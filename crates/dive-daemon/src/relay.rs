//! User-space `127.0.0.1`-only Smart Browser Relay & Local OAuth Callback Forwarder.
//!
//! Zero admin rights, zero virtual NIC/TUN drivers, zero system proxy registry mutations:
//! - Strictly binds to `127.0.0.1:<port>` (explicitly rejects `0.0.0.0` or non-loopback).
//! - `GET /proxy.pac` serves a split-routing `FindProxyForURL(url, host)` PAC script routing
//!   configured workspace / AI / OAuth hosts through `PROXY 127.0.0.1:<port>; DIRECT` while
//!   keeping localhost, corporate LAN, and everyday domestic traffic `DIRECT`.
//! - `GET /healthz` returns `200 OK` JSON `{"ok":true,"mode":"smart_pac_relay"}` (zero IPs).
//! - `GET /oauth/callback` captures (and optionally forwards) local OAuth callbacks cleanly.
//! - `CONNECT host:port HTTP/1.1` and HTTP proxy forwarding enforce an anti-abuse guard
//!   blocking SMTP (`25/465/587/2525`), SSH (`22`), BitTorrent, cloud metadata
//!   (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`), and private/loopback IPs
//!   (unless `port` is an explicitly allowed local OAuth callback port).

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use taodive_guard::scrub_network_addresses;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{lookup_host, TcpListener, TcpStream};
use tokio::sync::{watch, Notify};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
};

use crate::ledger::now_iso8601;

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_CAPTURED_OAUTH_CALLBACKS: usize = 64;

/// Default cloud workspace, AI model, and OAuth identity domains routed via the Smart PAC script.
pub const DEFAULT_PROXIED_DOMAINS: &[&str] = &[
    "taonex.cloud",
    "tnx-app.net",
    "claude.ai",
    "anthropic.com",
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "accounts.google.com",
    "googleapis.com",
    "ai.google.dev",
    "gemini.google.com",
    "github.com",
    "githubusercontent.com",
    "githubassets.com",
    "huggingface.co",
];

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Object-safe async bidirectional byte stream for direct TCP or WSS-multiplexed tunnels.
pub trait AsyncTunnelStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncTunnelStream for T {}

/// Pluggable upstream tunnel hook (e.g. multiplexed WSS edge-relay stream or custom transport).
pub trait RelayTunnelUpstream: Send + Sync {
    fn connect_stream<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Box<dyn AsyncTunnelStream>>>;
}

/// Outbound WSS stream-frame upstream (`open` / `data` / `close`) bridging local `CONNECT`
/// streams over TLS port 443 without exposing raw server IPs.
#[derive(Clone)]
pub struct WssTunnelUpstream {
    wss_url: String,
    bearer_token: Option<String>,
}

impl WssTunnelUpstream {
    pub fn new(wss_url: impl Into<String>, bearer_token: Option<String>) -> Self {
        Self {
            wss_url: wss_url.into(),
            bearer_token: bearer_token.filter(|t| !t.trim().is_empty()),
        }
    }
}

impl RelayTunnelUpstream for WssTunnelUpstream {
    fn connect_stream<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Box<dyn AsyncTunnelStream>>> {
        let target_host = host.to_string();
        let wss_url = self.wss_url.clone();
        let token = self.bearer_token.clone();
        Box::pin(async move {
            let mut req = wss_url
                .as_str()
                .into_client_request()
                .context("build WSS tunnel request")?;
            if let Some(tok) = token {
                let val = format!("Bearer {tok}")
                    .parse()
                    .context("invalid tunnel bearer header")?;
                req.headers_mut().insert("Authorization", val);
            }
            let (ws, _) = connect_async(req)
                .await
                .map_err(|e| anyhow::anyhow!("{}", scrub_network_addresses(&e.to_string())))?;
            let (mut ws_sink, mut ws_stream) = ws.split();

            let open_frame = json!({
                "type": "open",
                "target": format!("{target_host}:{port}"),
                "target_host": target_host,
                "target_port": port,
            });
            ws_sink
                .send(Message::Text(open_frame.to_string().into()))
                .await
                .map_err(|e| anyhow::anyhow!("{}", scrub_network_addresses(&e.to_string())))?;

            let (client_end, bridge_end) = tokio::io::duplex(32 * 1024);
            let (mut bridge_reader, mut bridge_writer) = tokio::io::split(bridge_end);

            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    match bridge_reader.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            let _ = ws_sink
                                .send(Message::Text(json!({ "type": "close" }).to_string().into()))
                                .await;
                            let _ = ws_sink.close().await;
                            break;
                        }
                        Ok(n) => {
                            if ws_sink
                                .send(Message::Binary(buf[..n].to_vec().into()))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            });

            tokio::spawn(async move {
                while let Some(Ok(msg)) = ws_stream.next().await {
                    match msg {
                        Message::Binary(bytes) => {
                            if bridge_writer.write_all(&bytes).await.is_err() {
                                break;
                            }
                        }
                        Message::Text(txt) => {
                            let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                                continue;
                            };
                            match v.get("type").and_then(Value::as_str) {
                                Some("data") => {
                                    if let Some(b64) = v
                                        .get("data_b64")
                                        .or_else(|| v.get("data"))
                                        .and_then(Value::as_str)
                                    {
                                        if let Ok(decoded) =
                                            base64::engine::general_purpose::STANDARD.decode(b64)
                                        {
                                            if bridge_writer.write_all(&decoded).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                                Some("close") | Some("error") => break,
                                _ => {}
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
                let _ = bridge_writer.shutdown().await;
            });

            Ok(Box::new(client_end) as Box<dyn AsyncTunnelStream>)
        })
    }
}

/// Sanitized anti-abuse / security block returned by the Smart Browser Relay.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RelayAbuseError {
    #[error("relay must bind strictly to 127.0.0.1 loopback (0.0.0.0 and external interfaces are forbidden)")]
    NonLoopbackBindForbidden,
    #[error("invalid target host or port")]
    InvalidTarget,
    #[error("port {port} ({service}) is blocked by anti-abuse policy")]
    BlockedPort { port: u16, service: &'static str },
    #[error("cloud instance metadata targets are strictly blocked")]
    CloudMetadataBlocked,
    #[error("loopback target port {port} is not in allowed local OAuth callback ports")]
    LoopbackPortNotAllowed { port: u16 },
    #[error("private LAN, link-local, and internal targets are blocked")]
    PrivateNetworkBlocked,
}

/// Enforces that the Smart Browser Relay binds ONLY to `127.0.0.1` (`Ipv4Addr::LOCALHOST`),
/// never `0.0.0.0`, `::`, or a LAN/WAN interface.
pub fn validate_bind_addr(addr: SocketAddr) -> Result<(), RelayAbuseError> {
    match addr.ip() {
        IpAddr::V4(v4) if v4 == Ipv4Addr::LOCALHOST => Ok(()),
        _ => Err(RelayAbuseError::NonLoopbackBindForbidden),
    }
}

fn normalize_domain_entry(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    // Never embed raw IPv4/IPv6 literals into PAC domain lists.
    if trimmed.parse::<IpAddr>().is_ok() || trimmed.contains(':') || trimmed.contains('/') {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    Some(trimmed)
}

fn normalize_host(raw_host: &str) -> Result<String, RelayAbuseError> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(RelayAbuseError::InvalidTarget);
    }
    let unwrapped = if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() > 2 {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    let clean = unwrapped.trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty()
        || clean
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'/' || b == b'\\')
    {
        return Err(RelayAbuseError::InvalidTarget);
    }
    Ok(clean)
}

fn blocked_port_service(port: u16) -> Option<&'static str> {
    match port {
        22 => Some("ssh"),
        23 => Some("telnet"),
        25 | 465 | 587 | 2525 => Some("smtp"),
        135 | 137..=139 | 445 => Some("smb"),
        6881..=6889 | 51413 => Some("bittorrent"),
        _ => None,
    }
}

fn classify_ipv4_target(
    ip: Ipv4Addr,
    port: u16,
    allowed_local_oauth_ports: &[u16],
) -> Result<(), RelayAbuseError> {
    let octets = ip.octets();
    // Cloud metadata IPs: AWS/GCP/Azure/OpenStack 169.254.169.254 & Alibaba Cloud 100.100.100.200.
    if ip == Ipv4Addr::new(169, 254, 169, 254) || ip == Ipv4Addr::new(100, 100, 100, 200) {
        return Err(RelayAbuseError::CloudMetadataBlocked);
    }
    // Loopback 127.0.0.0/8: blocked unless explicitly listed as a local OAuth callback port.
    if ip.is_loopback() {
        return if allowed_local_oauth_ports.contains(&port) {
            Ok(())
        } else {
            Err(RelayAbuseError::LoopbackPortNotAllowed { port })
        };
    }
    // Unspecified (0.0.0.0/8), RFC1918 private (10/8, 172.16/12, 192.168/16),
    // link-local (169.254/16), CGNAT (100.64/10), multicast/broadcast, benchmark/documentation.
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    if octets[0] == 0
        || ip.is_private()
        || ip.is_link_local()
        || is_cgnat
        || ip.is_multicast()
        || ip.is_broadcast()
    {
        return Err(RelayAbuseError::PrivateNetworkBlocked);
    }
    Ok(())
}

fn classify_ipv6_target(
    ip: Ipv6Addr,
    port: u16,
    allowed_local_oauth_ports: &[u16],
) -> Result<(), RelayAbuseError> {
    // Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:169.254.169.254 or ::ffff:192.168.1.1).
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return classify_ipv4_target(mapped_v4, port, allowed_local_oauth_ports);
    }
    // AWS EC2 IPv6 IMDS endpoint fd00:ec2::254.
    if ip == "fd00:ec2::254".parse::<Ipv6Addr>().unwrap() {
        return Err(RelayAbuseError::CloudMetadataBlocked);
    }
    if ip.is_loopback() {
        return if allowed_local_oauth_ports.contains(&port) {
            Ok(())
        } else {
            Err(RelayAbuseError::LoopbackPortNotAllowed { port })
        };
    }
    let seg0 = ip.segments()[0];
    let is_unique_local = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
    let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
    if ip.is_unspecified() || is_unique_local || is_link_local || ip.is_multicast() {
        return Err(RelayAbuseError::PrivateNetworkBlocked);
    }
    Ok(())
}

pub fn validate_resolved_ip(
    ip: IpAddr,
    port: u16,
    allowed_local_oauth_ports: &[u16],
) -> Result<(), RelayAbuseError> {
    match ip {
        IpAddr::V4(v4) => classify_ipv4_target(v4, port, allowed_local_oauth_ports),
        IpAddr::V6(v6) => classify_ipv6_target(v6, port, allowed_local_oauth_ports),
    }
}

/// Validates a `CONNECT` or HTTP proxy `(host, port)` target against anti-abuse & SSRF rules.
pub fn validate_relay_target(
    raw_host: &str,
    port: u16,
    allowed_local_oauth_ports: &[u16],
) -> Result<(), RelayAbuseError> {
    if port == 0 {
        return Err(RelayAbuseError::InvalidTarget);
    }
    let host = normalize_host(raw_host)?;

    if let Some(service) = blocked_port_service(port) {
        return Err(RelayAbuseError::BlockedPort { port, service });
    }

    if matches!(
        host.as_str(),
        "metadata.google.internal" | "metadata" | "instance-data"
    ) || host.ends_with(".metadata.google.internal")
    {
        return Err(RelayAbuseError::CloudMetadataBlocked);
    }

    if host == "localhost" || host.ends_with(".localhost") {
        return if allowed_local_oauth_ports.contains(&port) {
            Ok(())
        } else {
            Err(RelayAbuseError::LoopbackPortNotAllowed { port })
        };
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        return validate_resolved_ip(ip, port, allowed_local_oauth_ports);
    }

    // Reject single-label intranet names and mDNS / internal corporate suffixes.
    if !host.contains('.')
        || host.ends_with(".local")
        || host.ends_with(".lan")
        || host.ends_with(".internal")
        || host.ends_with(".home.arpa")
    {
        return Err(RelayAbuseError::PrivateNetworkBlocked);
    }

    Ok(())
}

/// Pure-Rust evaluation of the PAC split-routing policy for `host`.
///
/// Returns `true` when `host` should route through `PROXY 127.0.0.1:<port>; DIRECT`,
/// or `false` when `host` stays `DIRECT` (localhost, LAN, IP literals, domestic sites).
pub fn should_route_via_relay(raw_host: &str, configured_domains: &[String]) -> bool {
    let host_only = raw_host
        .trim()
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host_only.is_empty()
        || !host_only.contains('.')
        || host_only == "localhost"
        || host_only.ends_with(".localhost")
        || host_only.ends_with(".local")
        || host_only.ends_with(".lan")
        || host_only.ends_with(".internal")
        || host_only.parse::<IpAddr>().is_ok()
    {
        return false;
    }

    configured_domains.iter().any(|d| {
        let Some(norm) = normalize_domain_entry(d) else {
            return false;
        };
        host_only == norm || host_only.ends_with(&format!(".{norm}"))
    })
}

/// Generates a clean, DNS-non-blocking PAC script (`FindProxyForURL(url, host)`) routing
/// configured cloud workspace / AI / OAuth domains through `PROXY 127.0.0.1:<relay_port>; DIRECT`
/// and keeping all LAN, localhost, and everyday domestic traffic `DIRECT`.
pub fn generate_pac_script(relay_port: u16, configured_domains: &[String]) -> String {
    let mut domains: Vec<String> = configured_domains
        .iter()
        .filter_map(|d| normalize_domain_entry(d))
        .collect();
    domains.sort();
    domains.dedup();

    let domains_js = domains
        .iter()
        .map(|d| format!("    \"{d}\""))
        .collect::<Vec<_>>()
        .join(",\n");

    format!(
        r#"// Taonex Dive Smart Browser Relay PAC (127.0.0.1-only, zero-admin user-space)
var TAODIVE_PROXY = "PROXY 127.0.0.1:{relay_port}; DIRECT";
var TAODIVE_DOMAINS = [
{domains_js}
];

function FindProxyForURL(url, host) {{
  if (!host) return "DIRECT";
  var cleanHost = host.toLowerCase();
  var colonIdx = cleanHost.indexOf(":");
  if (colonIdx !== -1) {{
    cleanHost = cleanHost.substring(0, colonIdx);
  }}
  if (cleanHost.charAt(cleanHost.length - 1) === ".") {{
    cleanHost = cleanHost.substring(0, cleanHost.length - 1);
  }}

  // Keep plain hostnames, localhost, mDNS/LAN suffixes, and raw IP literals DIRECT (zero DNS block).
  if (
    isPlainHostName(cleanHost) ||
    cleanHost === "localhost" ||
    dnsDomainIs(cleanHost, ".localhost") ||
    dnsDomainIs(cleanHost, ".local") ||
    dnsDomainIs(cleanHost, ".lan") ||
    dnsDomainIs(cleanHost, ".internal") ||
    /^\d+\.\d+\.\d+\.\d+$/.test(cleanHost) ||
    cleanHost.indexOf("[") !== -1
  ) {{
    return "DIRECT";
  }}

  for (var i = 0; i < TAODIVE_DOMAINS.length; i++) {{
    var d = TAODIVE_DOMAINS[i];
    if (cleanHost === d || dnsDomainIs(cleanHost, "." + d)) {{
      return TAODIVE_PROXY;
    }}
  }}

  // Keep all everyday & domestic traffic DIRECT.
  return "DIRECT";
}}
"#
    )
}

/// Sanitized local OAuth callback event captured on `GET /oauth/callback`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthCallbackEvent {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub received_at: String,
}

/// Configuration for [`SmartBrowserRelay`].
#[derive(Clone)]
pub struct SmartBrowserRelayConfig {
    /// Port on `127.0.0.1` (`0` selects an ephemeral loopback port).
    pub bind_port: u16,
    /// Domains routed via `PROXY 127.0.0.1:<port>; DIRECT` in `/proxy.pac`.
    pub proxied_domains: Vec<String>,
    /// Explicit local OAuth callback ports allowed on `127.0.0.1` / `localhost`.
    pub allowed_local_oauth_ports: Vec<u16>,
    /// Optional local OAuth listener port to forward `GET /oauth/callback?...` requests to.
    pub oauth_forward_port: Option<u16>,
    /// Optional custom upstream tunnel (e.g. WSS edge-relay multiplexer). Falls back to
    /// DNS-rebinding-validated direct TCP when `None`.
    pub upstream_tunnel: Option<Arc<dyn RelayTunnelUpstream>>,
}

impl SmartBrowserRelayConfig {
    pub fn new(bind_port: u16) -> Self {
        Self {
            bind_port,
            proxied_domains: DEFAULT_PROXIED_DOMAINS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            allowed_local_oauth_ports: Vec::new(),
            oauth_forward_port: None,
            upstream_tunnel: None,
        }
    }

    pub fn with_extra_domain(mut self, domain: impl AsRef<str>) -> Self {
        if let Some(norm) = normalize_domain_entry(domain.as_ref()) {
            if !self.proxied_domains.contains(&norm) {
                self.proxied_domains.push(norm);
            }
        }
        self
    }

    pub fn with_allowed_local_oauth_ports(mut self, ports: Vec<u16>) -> Self {
        self.allowed_local_oauth_ports = ports;
        self
    }

    pub fn with_oauth_forward_port(mut self, port: u16) -> Self {
        if !self.allowed_local_oauth_ports.contains(&port) {
            self.allowed_local_oauth_ports.push(port);
        }
        self.oauth_forward_port = Some(port);
        self
    }

    pub fn with_upstream_tunnel(mut self, upstream: Arc<dyn RelayTunnelUpstream>) -> Self {
        self.upstream_tunnel = Some(upstream);
        self
    }
}

/// Running handle for a `127.0.0.1`-bound [`SmartBrowserRelay`].
pub struct SmartBrowserRelayHandle {
    local_addr: SocketAddr,
    shutdown_tx: Option<watch::Sender<bool>>,
    oauth_callbacks: Arc<Mutex<Vec<OAuthCallbackEvent>>>,
    oauth_notify: Arc<Notify>,
}

impl SmartBrowserRelayHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn port(&self) -> u16 {
        self.local_addr.port()
    }

    pub fn pac_url(&self) -> String {
        format!("http://127.0.0.1:{}/proxy.pac", self.port())
    }

    pub fn healthz_url(&self) -> String {
        format!("http://127.0.0.1:{}/healthz", self.port())
    }

    pub fn captured_oauth_callbacks(&self) -> Vec<OAuthCallbackEvent> {
        self.oauth_callbacks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub async fn wait_for_oauth_callback(&self, timeout: Duration) -> Option<OAuthCallbackEvent> {
        if let Some(existing) = self
            .oauth_callbacks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .last()
            .cloned()
        {
            return Some(existing);
        }
        let notified = self.oauth_notify.notified();
        if tokio::time::timeout(timeout, notified).await.is_ok() {
            return self
                .oauth_callbacks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .last()
                .cloned();
        }
        None
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }
}

impl Drop for SmartBrowserRelayHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// User-space `127.0.0.1`-only Smart Browser Relay.
pub struct SmartBrowserRelay;

impl SmartBrowserRelay {
    /// Starts the Smart Browser Relay bound strictly to `127.0.0.1:<config.bind_port>`.
    pub async fn start(config: SmartBrowserRelayConfig) -> Result<SmartBrowserRelayHandle> {
        let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, config.bind_port));
        validate_bind_addr(bind_addr).context("validate browser relay bind address")?;

        let listener = TcpListener::bind(bind_addr).await.with_context(|| {
            format!("bind smart browser relay on 127.0.0.1:{}", config.bind_port)
        })?;
        let local_addr = listener.local_addr().context("query local relay address")?;
        validate_bind_addr(local_addr).context("verify bound address is 127.0.0.1")?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let oauth_callbacks = Arc::new(Mutex::new(Vec::new()));
        let oauth_notify = Arc::new(Notify::new());

        let shared_cfg = Arc::new(config);
        let cb_store = Arc::clone(&oauth_callbacks);
        let cb_notify = Arc::clone(&oauth_notify);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        let Ok((stream, peer_addr)) = accept_res else {
                            continue;
                        };
                        // Enforce loopback client source as a second line of defense.
                        if !peer_addr.ip().is_loopback() {
                            continue;
                        }
                        let cfg = Arc::clone(&shared_cfg);
                        let cbs = Arc::clone(&cb_store);
                        let notify = Arc::clone(&cb_notify);
                        tokio::spawn(async move {
                            let _ = handle_client_connection(
                                stream,
                                local_addr.port(),
                                cfg,
                                cbs,
                                notify,
                            )
                            .await;
                        });
                    }
                }
            }
        });

        Ok(SmartBrowserRelayHandle {
            local_addr,
            shutdown_tx: Some(shutdown_tx),
            oauth_callbacks,
            oauth_notify,
        })
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status_line: &str,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let header = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16), RelayAbuseError> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return Err(RelayAbuseError::InvalidTarget);
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6_lit, after_bracket)) = rest.split_once(']') else {
            return Err(RelayAbuseError::InvalidTarget);
        };
        let port = if let Some(port_str) = after_bracket.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| RelayAbuseError::InvalidTarget)?
        } else if after_bracket.is_empty() {
            default_port
        } else {
            return Err(RelayAbuseError::InvalidTarget);
        };
        return Ok((ipv6_lit.to_string(), port));
    }

    if let Some((host_part, port_part)) = trimmed.rsplit_once(':') {
        if !host_part.contains(':') {
            let port = port_part
                .parse::<u16>()
                .map_err(|_| RelayAbuseError::InvalidTarget)?;
            return Ok((host_part.to_string(), port));
        }
    }
    Ok((trimmed.to_string(), default_port))
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    h == "localhost"
        || h.ends_with(".localhost")
        || h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

async fn open_validated_upstream(
    host: &str,
    port: u16,
    cfg: &SmartBrowserRelayConfig,
) -> Result<Box<dyn AsyncTunnelStream>> {
    validate_relay_target(host, port, &cfg.allowed_local_oauth_ports)?;

    // Route external targets through configured WSS/custom tunnel hook when present;
    // keep explicitly allowed local OAuth callback ports direct to local loopback.
    if !is_loopback_host(host) {
        if let Some(tunnel) = &cfg.upstream_tunnel {
            return tunnel.connect_stream(host, port).await;
        }
    }

    let clean_host = normalize_host(host)?;
    let resolved: Vec<SocketAddr> = lookup_host((clean_host.as_str(), port))
        .await
        .context("resolve upstream host")?
        .collect();
    if resolved.is_empty() {
        anyhow::bail!("no addresses resolved for target");
    }
    // Re-validate EVERY resolved IP to defeat DNS rebinding against 169.254.169.254 or LAN CIDRs.
    for addr in &resolved {
        validate_resolved_ip(addr.ip(), port, &cfg.allowed_local_oauth_ports)?;
    }

    let tcp = TcpStream::connect(resolved.as_slice())
        .await
        .context("connect upstream TCP target")?;
    Ok(Box::new(tcp))
}

async fn handle_client_connection(
    mut client: TcpStream,
    bound_port: u16,
    cfg: Arc<SmartBrowserRelayConfig>,
    oauth_callbacks: Arc<Mutex<Vec<OAuthCallbackEvent>>>,
    oauth_notify: Arc<Notify>,
) -> Result<()> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            write_http_response(
                &mut client,
                "431 Request Header Fields Too Large",
                "application/json",
                br#"{"ok":false,"error":"headers_too_large"}"#,
            )
            .await?;
            return Ok(());
        }
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let leftover = &buf[header_end..];
    let mut lines = header_text.split("\r\n");
    let Some(request_line) = lines.next() else {
        return Ok(());
    };
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(_version)) = (parts.next(), parts.next(), parts.next())
    else {
        write_http_response(
            &mut client,
            "400 Bad Request",
            "application/json",
            br#"{"ok":false,"error":"malformed_request_line"}"#,
        )
        .await?;
        return Ok(());
    };

    // 1. HTTPS / TCP Tunnel: `CONNECT host:port HTTP/1.1`
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = match parse_host_port(target, 443) {
            Ok(hp) => hp,
            Err(err) => {
                let payload = json!({
                    "ok": false,
                    "error": "blocked_by_anti_abuse_guard",
                    "reason": scrub_network_addresses(&err.to_string()),
                })
                .to_string();
                write_http_response(
                    &mut client,
                    "400 Bad Request",
                    "application/json",
                    payload.as_bytes(),
                )
                .await?;
                return Ok(());
            }
        };

        if let Err(err) = validate_relay_target(&host, port, &cfg.allowed_local_oauth_ports) {
            let payload = json!({
                "ok": false,
                "error": "blocked_by_anti_abuse_guard",
                "reason": scrub_network_addresses(&err.to_string()),
            })
            .to_string();
            write_http_response(
                &mut client,
                "403 Forbidden",
                "application/json",
                payload.as_bytes(),
            )
            .await?;
            return Ok(());
        }

        let mut upstream = match open_validated_upstream(&host, port, &cfg).await {
            Ok(s) => s,
            Err(err) => {
                let status = if err.downcast_ref::<RelayAbuseError>().is_some() {
                    "403 Forbidden"
                } else {
                    "502 Bad Gateway"
                };
                let payload = json!({
                    "ok": false,
                    "error": "upstream_connect_failed",
                    "reason": scrub_network_addresses(&err.to_string()),
                })
                .to_string();
                write_http_response(&mut client, status, "application/json", payload.as_bytes())
                    .await?;
                return Ok(());
            }
        };

        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        client.flush().await?;
        if !leftover.is_empty() {
            upstream.write_all(leftover).await?;
            upstream.flush().await?;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    // 2. Absolute-URI HTTP Proxy request (`GET http://host:port/path HTTP/1.1`)
    if target.starts_with("http://") || target.starts_with("HTTP://") {
        let parsed = match url::Url::parse(target) {
            Ok(u) => u,
            Err(_) => {
                write_http_response(
                    &mut client,
                    "400 Bad Request",
                    "application/json",
                    br#"{"ok":false,"error":"invalid_proxy_url"}"#,
                )
                .await?;
                return Ok(());
            }
        };
        let host = parsed.host_str().unwrap_or("").to_string();
        let port = parsed.port_or_known_default().unwrap_or(80);
        if let Err(err) = validate_relay_target(&host, port, &cfg.allowed_local_oauth_ports) {
            let payload = json!({
                "ok": false,
                "error": "blocked_by_anti_abuse_guard",
                "reason": scrub_network_addresses(&err.to_string()),
            })
            .to_string();
            write_http_response(
                &mut client,
                "403 Forbidden",
                "application/json",
                payload.as_bytes(),
            )
            .await?;
            return Ok(());
        }

        let mut upstream = match open_validated_upstream(&host, port, &cfg).await {
            Ok(s) => s,
            Err(err) => {
                let status = if err.downcast_ref::<RelayAbuseError>().is_some() {
                    "403 Forbidden"
                } else {
                    "502 Bad Gateway"
                };
                let payload = json!({
                    "ok": false,
                    "error": "upstream_connect_failed",
                    "reason": scrub_network_addresses(&err.to_string()),
                })
                .to_string();
                write_http_response(&mut client, status, "application/json", payload.as_bytes())
                    .await?;
                return Ok(());
            }
        };

        let mut origin_path = parsed.path().to_string();
        if origin_path.is_empty() {
            origin_path.push('/');
        }
        if let Some(q) = parsed.query() {
            origin_path.push('?');
            origin_path.push_str(q);
        }

        let mut rewritten = format!("{method} {origin_path} HTTP/1.1\r\n");
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
                continue;
            }
            rewritten.push_str(line);
            rewritten.push_str("\r\n");
        }
        rewritten.push_str("\r\n");

        upstream.write_all(rewritten.as_bytes()).await?;
        if !leftover.is_empty() {
            upstream.write_all(leftover).await?;
        }
        upstream.flush().await?;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    // 3. Direct local relay endpoints (`GET /proxy.pac`, `GET /healthz`, `GET /oauth/callback...`)
    let path_only = target.split('?').next().unwrap_or(target);
    match (method.to_ascii_uppercase().as_str(), path_only) {
        ("GET", "/healthz") => {
            let body = json!({
                "ok": true,
                "mode": "smart_pac_relay",
            })
            .to_string();
            write_http_response(&mut client, "200 OK", "application/json", body.as_bytes()).await?;
        }
        ("GET", "/proxy.pac") | ("GET", "/wpad.dat") => {
            let pac = generate_pac_script(bound_port, &cfg.proxied_domains);
            write_http_response(
                &mut client,
                "200 OK",
                "application/x-ns-proxy-autoconfig; charset=utf-8",
                pac.as_bytes(),
            )
            .await?;
        }
        ("GET", p) if p == "/oauth/callback" || p.starts_with("/oauth/callback/") => {
            let synthetic = format!("http://localhost{target}");
            let parsed = url::Url::parse(&synthetic).ok();
            let get_q = |key: &str| -> Option<String> {
                parsed.as_ref().and_then(|u| {
                    u.query_pairs()
                        .find(|(k, _)| k == key)
                        .map(|(_, v)| scrub_network_addresses(&v))
                })
            };
            let event = OAuthCallbackEvent {
                path: scrub_network_addresses(p),
                state: get_q("state"),
                code: get_q("code"),
                error: get_q("error"),
                received_at: now_iso8601(),
            };
            {
                let mut guard = oauth_callbacks.lock().unwrap_or_else(|e| e.into_inner());
                if guard.len() >= MAX_CAPTURED_OAUTH_CALLBACKS {
                    guard.remove(0);
                }
                guard.push(event);
            }
            oauth_notify.notify_waiters();

            // Optionally forward straight to an explicitly allowed local OAuth callback listener.
            if let Some(fwd_port) = cfg.oauth_forward_port {
                if fwd_port != bound_port
                    && validate_relay_target("127.0.0.1", fwd_port, &cfg.allowed_local_oauth_ports)
                        .is_ok()
                {
                    if let Ok(mut local_oauth) =
                        TcpStream::connect((Ipv4Addr::LOCALHOST, fwd_port)).await
                    {
                        local_oauth.write_all(&buf).await?;
                        local_oauth.flush().await?;
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut local_oauth).await;
                        return Ok(());
                    }
                }
            }

            let html = b"<!doctype html><html><head><meta charset=\"utf-8\"><title>Taonex Dive OAuth</title></head><body><p>Authentication callback captured locally by Taonex Dive. You may close this window.</p></body></html>";
            write_http_response(&mut client, "200 OK", "text/html; charset=utf-8", html).await?;
        }
        _ => {
            write_http_response(
                &mut client,
                "404 Not Found",
                "application/json",
                br#"{"ok":false,"error":"not_found"}"#,
            )
            .await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::accept_async;

    #[test]
    fn bind_guard_strictly_allows_127_0_0_1_and_rejects_0_0_0_0() {
        assert!(validate_bind_addr("127.0.0.1:0".parse().unwrap()).is_ok());
        assert!(validate_bind_addr("127.0.0.1:18080".parse().unwrap()).is_ok());
        assert_eq!(
            validate_bind_addr("0.0.0.0:18080".parse().unwrap()),
            Err(RelayAbuseError::NonLoopbackBindForbidden)
        );
        assert_eq!(
            validate_bind_addr("192.168.1.50:18080".parse().unwrap()),
            Err(RelayAbuseError::NonLoopbackBindForbidden)
        );
        assert_eq!(
            validate_bind_addr("[::]:18080".parse().unwrap()),
            Err(RelayAbuseError::NonLoopbackBindForbidden)
        );
    }

    #[test]
    fn pac_generation_splits_ai_workspace_hosts_from_lan_and_domestic_traffic() {
        let cfg = SmartBrowserRelayConfig::new(18888);
        let pac = generate_pac_script(cfg.bind_port, &cfg.proxied_domains);
        assert!(pac.contains("function FindProxyForURL(url, host)"));
        assert!(pac.contains("PROXY 127.0.0.1:18888; DIRECT"));
        assert!(pac.contains("\"taonex.cloud\""));
        assert!(pac.contains("\"tnx-app.net\""));
        assert!(pac.contains("\"claude.ai\""));
        assert!(pac.contains("\"openai.com\""));
        assert!(pac.contains("\"accounts.google.com\""));
        assert!(pac.contains("\"github.com\""));

        // Routed through smart relay:
        for routed in [
            "taonex.cloud",
            "app.taonex.cloud",
            "wa-demo.ws-1.tnx-app.net",
            "claude.ai",
            "api.anthropic.com",
            "chatgpt.com",
            "api.openai.com",
            "accounts.google.com",
            "github.com",
        ] {
            assert!(
                should_route_via_relay(routed, &cfg.proxied_domains),
                "expected {routed} to route via Smart Browser Relay"
            );
        }

        // Kept DIRECT (localhost, corporate LAN, raw IPs, everyday domestic websites):
        for direct in [
            "localhost",
            "127.0.0.1",
            "192.168.1.1",
            "10.0.0.12",
            "intranet",
            "printer.local",
            "git.corp.internal",
            "www.baidu.com",
            "www.feishu.cn",
            "www.qq.com",
            "www.taobao.com",
            "www.bilibili.com",
        ] {
            assert!(
                !should_route_via_relay(direct, &cfg.proxied_domains),
                "expected {direct} to stay DIRECT"
            );
        }
    }

    #[test]
    fn anti_abuse_filter_blocks_cloud_metadata_smtp_ssh_and_private_lan() {
        let allowed_oauth = vec![1455u16];

        // Cloud metadata IPs & hostnames blocked unconditionally:
        assert_eq!(
            validate_relay_target("169.254.169.254", 80, &allowed_oauth),
            Err(RelayAbuseError::CloudMetadataBlocked)
        );
        assert_eq!(
            validate_relay_target("::ffff:169.254.169.254", 80, &allowed_oauth),
            Err(RelayAbuseError::CloudMetadataBlocked)
        );
        assert_eq!(
            validate_relay_target("100.100.100.200", 80, &allowed_oauth),
            Err(RelayAbuseError::CloudMetadataBlocked)
        );
        assert_eq!(
            validate_relay_target("[fd00:ec2::254]", 80, &allowed_oauth),
            Err(RelayAbuseError::CloudMetadataBlocked)
        );
        assert_eq!(
            validate_relay_target("metadata.google.internal", 80, &allowed_oauth),
            Err(RelayAbuseError::CloudMetadataBlocked)
        );

        // SMTP (25/465/587/2525) and SSH (22) blocked:
        for smtp_port in [25, 465, 587, 2525] {
            assert_eq!(
                validate_relay_target("mail.example.com", smtp_port, &allowed_oauth),
                Err(RelayAbuseError::BlockedPort {
                    port: smtp_port,
                    service: "smtp"
                })
            );
        }
        assert_eq!(
            validate_relay_target("github.com", 22, &allowed_oauth),
            Err(RelayAbuseError::BlockedPort {
                port: 22,
                service: "ssh"
            })
        );

        // Private LAN IPs & internal names blocked:
        for lan in [
            "10.0.0.5",
            "172.16.4.9",
            "172.31.255.1",
            "192.168.1.100",
            "100.64.10.1",
            "nas.local",
            "erp.internal",
        ] {
            assert_eq!(
                validate_relay_target(lan, 443, &allowed_oauth),
                Err(RelayAbuseError::PrivateNetworkBlocked),
                "expected {lan} to be blocked as private LAN"
            );
        }

        // Loopback blocked unless explicitly in allowed_local_oauth_ports:
        assert_eq!(
            validate_relay_target("127.0.0.1", 8080, &allowed_oauth),
            Err(RelayAbuseError::LoopbackPortNotAllowed { port: 8080 })
        );
        assert!(validate_relay_target("127.0.0.1", 1455, &allowed_oauth).is_ok());
        assert!(validate_relay_target("localhost", 1455, &allowed_oauth).is_ok());

        // Normal external HTTPS targets allowed:
        assert!(validate_relay_target("claude.ai", 443, &allowed_oauth).is_ok());
        assert!(validate_relay_target("api.openai.com", 443, &allowed_oauth).is_ok());
        assert!(validate_relay_target("app.taonex.cloud", 443, &allowed_oauth).is_ok());
    }

    struct MockWssTunnelUpstream;

    impl RelayTunnelUpstream for MockWssTunnelUpstream {
        fn connect_stream<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, Result<Box<dyn AsyncTunnelStream>>> {
            let banner = format!("TUNNELED:{host}:{port}:");
            Box::pin(async move {
                let (client_side, mut remote_side) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    if let Ok(n) = remote_side.read(&mut buf).await {
                        let mut reply = banner.into_bytes();
                        reply.extend_from_slice(&buf[..n]);
                        let _ = remote_side.write_all(&reply).await;
                        let _ = remote_side.shutdown().await;
                    }
                });
                Ok(Box::new(client_side) as Box<dyn AsyncTunnelStream>)
            })
        }
    }

    #[tokio::test]
    async fn loopback_healthz_pac_oauth_and_connect_tunnel_round_trip_on_ephemeral_port() {
        // Spawn a real local TCP echo target on 127.0.0.1:0 simulating an allowed local OAuth/dev port.
        let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 256];
                if let Ok(n) = sock.read(&mut buf).await {
                    let mut out = b"LOCAL_ECHO:".to_vec();
                    out.extend_from_slice(&buf[..n]);
                    let _ = sock.write_all(&out).await;
                    let _ = sock.shutdown().await;
                }
            }
        });

        let cfg = SmartBrowserRelayConfig::new(0)
            .with_allowed_local_oauth_ports(vec![echo_port])
            .with_upstream_tunnel(Arc::new(MockWssTunnelUpstream));
        let relay = SmartBrowserRelay::start(cfg).await.unwrap();
        assert_eq!(relay.local_addr().ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(relay.port(), 0);

        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // 1. GET /healthz -> 200 OK {"ok": true, "mode": "smart_pac_relay"} with zero server IPs.
        let health_resp = client.get(relay.healthz_url()).send().await.unwrap();
        assert_eq!(health_resp.status(), 200);
        let health_json: Value = health_resp.json().await.unwrap();
        assert_eq!(
            health_json,
            json!({
                "ok": true,
                "mode": "smart_pac_relay"
            })
        );

        // 2. GET /proxy.pac -> serves split-routing PAC bound to the actual ephemeral port.
        let pac_resp = client.get(relay.pac_url()).send().await.unwrap();
        assert_eq!(pac_resp.status(), 200);
        let pac_body = pac_resp.text().await.unwrap();
        assert!(pac_body.contains(&format!("PROXY 127.0.0.1:{}; DIRECT", relay.port())));

        // 3. GET /oauth/callback -> captures OAuth code & state locally.
        let oauth_url = format!(
            "http://127.0.0.1:{}/oauth/callback?code=auth_code_777&state=st_abc",
            relay.port()
        );
        let oauth_resp = client.get(&oauth_url).send().await.unwrap();
        assert_eq!(oauth_resp.status(), 200);
        let captured = relay
            .wait_for_oauth_callback(Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(captured.code.as_deref(), Some("auth_code_777"));
        assert_eq!(captured.state.as_deref(), Some("st_abc"));

        // 4. Blocked CONNECT targets (169.254.169.254:80 and SMTP :25) return 403 Forbidden.
        for blocked in ["169.254.169.254:80", "smtp.example.com:25"] {
            let mut s = TcpStream::connect(relay.local_addr()).await.unwrap();
            let req = format!("CONNECT {blocked} HTTP/1.1\r\nHost: {blocked}\r\n\r\n");
            s.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.starts_with("HTTP/1.1 403 Forbidden"),
                "expected 403 for {blocked}, got: {text}"
            );
        }

        // 5. CONNECT tunnel round-trip through WSS tunnel hook (`claude.ai:443`).
        {
            let mut s = TcpStream::connect(relay.local_addr()).await.unwrap();
            s.write_all(b"CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n")
                .await
                .unwrap();
            let mut hdr = [0u8; 64];
            let mut read_len = 0usize;
            while !hdr[..read_len].windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut hdr[read_len..]).await.unwrap();
                assert!(n > 0);
                read_len += n;
            }
            let status_txt = String::from_utf8_lossy(&hdr[..read_len]);
            assert!(status_txt.starts_with("HTTP/1.1 200 Connection Established"));

            s.write_all(b"hello-wss-tunnel").await.unwrap();
            let mut payload = Vec::new();
            s.read_to_end(&mut payload).await.unwrap();
            assert_eq!(
                String::from_utf8_lossy(&payload),
                "TUNNELED:claude.ai:443:hello-wss-tunnel"
            );
        }

        // 6. CONNECT tunnel round-trip over real loopback TCP to explicitly allowed local port.
        {
            let mut s = TcpStream::connect(relay.local_addr()).await.unwrap();
            let connect_req = format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n"
            );
            s.write_all(connect_req.as_bytes()).await.unwrap();
            let mut hdr = [0u8; 64];
            let mut read_len = 0usize;
            while !hdr[..read_len].windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut hdr[read_len..]).await.unwrap();
                assert!(n > 0);
                read_len += n;
            }
            assert!(String::from_utf8_lossy(&hdr[..read_len])
                .starts_with("HTTP/1.1 200 Connection Established"));

            s.write_all(b"oauth-ping").await.unwrap();
            let mut payload = Vec::new();
            s.read_to_end(&mut payload).await.unwrap();
            assert_eq!(String::from_utf8_lossy(&payload), "LOCAL_ECHO:oauth-ping");
        }
    }

    #[tokio::test]
    async fn wss_tunnel_upstream_relays_connect_frames_end_to_end() {
        let ws_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (tcp, _) = ws_listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();

            let open_txt = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let open_val: Value = serde_json::from_str(&open_txt).unwrap();
            assert_eq!(open_val["type"], json!("open"));
            assert_eq!(open_val["target_host"], json!("openai.com"));
            assert_eq!(open_val["target_port"], json!(443));

            if let Some(Ok(Message::Binary(frame))) = ws.next().await {
                let encoded = base64::engine::general_purpose::STANDARD
                    .encode([b"WSS_OK:".as_slice(), &frame].concat());
                let _ = ws
                    .send(Message::Text(
                        json!({ "type": "data", "data_b64": encoded })
                            .to_string()
                            .into(),
                    ))
                    .await;
                let _ = ws
                    .send(Message::Text(json!({ "type": "close" }).to_string().into()))
                    .await;
            }
        });

        let wss_hook = Arc::new(WssTunnelUpstream::new(
            format!("ws://{ws_addr}/v1/edge-relay"),
            Some("relay_tok_1".into()),
        ));
        let relay = SmartBrowserRelay::start(
            SmartBrowserRelayConfig::new(0).with_upstream_tunnel(wss_hook),
        )
        .await
        .unwrap();

        let mut client = TcpStream::connect(relay.local_addr()).await.unwrap();
        client
            .write_all(b"CONNECT openai.com:443 HTTP/1.1\r\nHost: openai.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut hdr = [0u8; 64];
        let mut n_read = 0usize;
        while !hdr[..n_read].windows(4).any(|w| w == b"\r\n\r\n") {
            let n = client.read(&mut hdr[n_read..]).await.unwrap();
            assert!(n > 0);
            n_read += n;
        }
        assert!(String::from_utf8_lossy(&hdr[..n_read])
            .starts_with("HTTP/1.1 200 Connection Established"));

        client.write_all(b"stream-bytes").await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&out), "WSS_OK:stream-bytes");
    }

    #[tokio::test]
    async fn oauth_callback_forwarder_proxies_to_allowed_local_oauth_listener() {
        let oauth_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let oauth_port = oauth_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = oauth_listener.accept().await {
                let mut req_buf = [0u8; 512];
                let n = sock.read(&mut req_buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                assert!(req_str.starts_with("GET /oauth/callback?code=fwd_999&state=st_xyz"));
                let body = b"{\"forwarded\":true}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = sock.shutdown().await;
            }
        });

        let relay = SmartBrowserRelay::start(
            SmartBrowserRelayConfig::new(0).with_oauth_forward_port(oauth_port),
        )
        .await
        .unwrap();

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let resp = client
            .get(format!(
                "http://127.0.0.1:{}/oauth/callback?code=fwd_999&state=st_xyz",
                relay.port()
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body_json: Value = resp.json().await.unwrap();
        assert_eq!(body_json, json!({ "forwarded": true }));

        let captured = relay.captured_oauth_callbacks();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].code.as_deref(), Some("fwd_999"));
    }
}
