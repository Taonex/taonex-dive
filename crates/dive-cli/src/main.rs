//! `taodive` — Open-source Skydive-style remote-brain desktop body CLI & MCP server.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use taodive_daemon::{
    discover_work_dir_ledgers, now_iso8601, SmartBrowserRelay, SmartBrowserRelayConfig,
    UnitReceiptLedger,
};
use taodive_guard::{now_ms, ApprovalGate, AuditRing, EmergencyStop, ScopeFirewall, TakeoverLease};
use taodive_os::{default_operator, sha256_hex, DesktopOperator, NodeCredentials, PortablePaths};
use taodive_protocol::{
    mcp_tools_manifest, resolve_active_tier, AtomicStep, BatchPlan, BatchReport, DiveHello,
    JsonRpcRequest, JsonRpcResponse, ModelRouterConfig, ModelSourceTier, StepAssertion,
    UnitReceipt, VisibilityScope, MCP_PROTOCOL_VERSION, PROTOCOL_VERSION,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
};

const RECONNECT_BACKOFF_SECS: &[u64] = &[1, 2, 5];

#[derive(Parser)]
#[command(
    name = "taodive",
    version,
    about = "Open-source Skydive-style remote-brain desktop body (zero-admin user-space, App-Scoped privacy)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Check user-space directory, OS backend, privacy scope, and 3-tier model credit routing.
    Doctor {
        #[arg(long)]
        portable: bool,
        #[arg(long)]
        mock: bool,
        #[arg(long = "allow-app")]
        allow_app: Vec<String>,
        #[arg(long)]
        full_desktop: bool,
    },
    /// Preview which windows are visible after passing through the local ScopeFirewall.
    Scope {
        #[arg(long)]
        mock: bool,
        #[arg(long = "allow-app")]
        allow_app: Vec<String>,
        #[arg(long)]
        full_desktop: bool,
    },
    /// Pair this machine with a Taonex Remote Brain using an 8-character one-time code.
    Pair {
        #[arg(long)]
        url: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        portable: bool,
    },
    /// Run a standalone MCP 2025-06-18 stdio JSON-RPC server (fail-closed unless --allow-app or --full-desktop).
    Mcp {
        #[arg(long)]
        portable: bool,
        #[arg(long)]
        mock: bool,
        #[arg(long = "allow-app")]
        allow_app: Vec<String>,
        #[arg(long)]
        full_desktop: bool,
    },
    /// Connect outbound over TLS WSS (443) to a Taonex Remote Brain with zero inbound ports.
    Connect {
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "TAONEX_DIVE_TOKEN")]
        token_env: String,
        #[arg(long)]
        pair: Option<String>,
        #[arg(long)]
        once: bool,
        #[arg(long)]
        portable: bool,
        #[arg(long)]
        mock: bool,
        #[arg(long = "allow-app")]
        allow_app: Vec<String>,
        #[arg(long)]
        full_desktop: bool,
        /// Optional local 127.0.0.1-only Smart Browser Relay port (off unless requested).
        #[arg(
            long = "browser-relay-port",
            value_name = "PORT",
            env = "TAODIVE_BROWSER_RELAY_PORT"
        )]
        browser_relay_port: Option<u16>,
    },
    /// Immediately write the local emergency-stop flag to pause running mcp/connect loops.
    Stop {
        #[arg(long)]
        portable: bool,
        #[arg(long, default_value = "stopped via taodive stop")]
        reason: String,
    },
}

fn build_scope(allow_app: Vec<String>, full_desktop: bool) -> VisibilityScope {
    if full_desktop {
        VisibilityScope::FullDesktop {
            extra_denylist: Vec::new(),
        }
    } else {
        VisibilityScope::AppScoped {
            allowed_apps: allow_app,
            allowed_titles: Vec::new(),
        }
    }
}

fn active_model_tier_name(tier: Option<&ModelSourceTier>) -> Option<&'static str> {
    match tier {
        Some(ModelSourceTier::TaonexPlatformCredits { .. }) => Some("taonex_platform_credits"),
        Some(ModelSourceTier::TaonexVaultByok { .. }) => Some("taonex_vault_byok"),
        Some(ModelSourceTier::LocalModelEndpoint { .. }) => Some("local_model_endpoint"),
        None => None,
    }
}

fn normalize_http_and_ws_bases(raw: &str) -> Result<(String, String)> {
    let parsed = url::Url::parse(raw.trim()).context("invalid --url")?;
    let host = parsed.host_str().context("--url missing host")?;
    let (http_scheme, ws_scheme) = match parsed.scheme() {
        "https" | "wss" => ("https", "wss"),
        "http" | "ws" => ("http", "ws"),
        other => anyhow::bail!("unsupported URL scheme: {other} (expected http/https/ws/wss)"),
    };
    let port_suffix = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
    let http_base = format!("{http_scheme}://{host}{port_suffix}");
    let ws_base = format!("{ws_scheme}://{host}{port_suffix}");
    Ok((http_base, ws_base))
}

struct Runtime {
    node_name: String,
    paths: PortablePaths,
    operator: Box<dyn DesktopOperator>,
    stop: EmergencyStop,
    takeover: TakeoverLease,
    firewall: Mutex<ScopeFirewall>,
    approvals: ApprovalGate,
    audit: AuditRing,
    router: ModelRouterConfig,
    pending_notifications: Mutex<Vec<JsonRpcRequest>>,
}

impl Runtime {
    fn new(
        node_name: impl Into<String>,
        paths: PortablePaths,
        operator: Box<dyn DesktopOperator>,
        scope: VisibilityScope,
    ) -> Self {
        Self {
            node_name: node_name.into(),
            paths,
            operator,
            stop: EmergencyStop::new(),
            takeover: TakeoverLease::default(),
            firewall: Mutex::new(ScopeFirewall::new(scope)),
            approvals: ApprovalGate::new(),
            audit: AuditRing::default(),
            router: ModelRouterConfig::default(),
            pending_notifications: Mutex::new(Vec::new()),
        }
    }

    fn work_dir(&self) -> std::path::PathBuf {
        if self.paths.root.file_name().and_then(|s| s.to_str()) == Some(".taodive") {
            self.paths
                .root
                .parent()
                .map(std::path::Path::to_path_buf)
                .unwrap_or_else(|| self.paths.root.clone())
        } else {
            self.paths.root.clone()
        }
    }

    fn reconcile_notifications(&self) -> (Vec<UnitReceipt>, Vec<JsonRpcRequest>) {
        let Ok(ledgers) = discover_work_dir_ledgers(self.work_dir()) else {
            return (Vec::new(), Vec::new());
        };
        let mut all_receipts = Vec::new();
        let mut notifications = Vec::with_capacity(ledgers.len());
        for ledger in ledgers {
            let receipts = ledger.receipts();
            if receipts.is_empty() {
                continue;
            }
            all_receipts.extend(receipts);
            notifications.push(ledger.build_reconcile_notification(None, None));
        }
        (all_receipts, notifications)
    }

    fn queue_notification(&self, notif: JsonRpcRequest) {
        if let Ok(mut q) = self.pending_notifications.lock() {
            q.push(notif);
        }
    }

    fn drain_pending_notifications(&self) -> Vec<JsonRpcRequest> {
        self.pending_notifications
            .lock()
            .map(|mut q| std::mem::take(&mut *q))
            .unwrap_or_default()
    }

    fn check_guards(&self) -> Result<(), String> {
        if let Some(reason) = self.paths.read_stop_flag() {
            self.stop.trip(reason);
        }
        self.stop.check().map_err(|e| e.to_string())?;
        self.takeover
            .check_agent_allowed(now_ms())
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn handle_server_push(&self, v: &Value) -> bool {
        if v.get("type").and_then(|t| t.as_str()) == Some("dive.grant_approval") {
            if let Some(tok) = v.get("token").and_then(|t| t.as_str()) {
                if !tok.is_empty() {
                    let ttl_ms = v
                        .get("ttl_ms")
                        .and_then(|t| t.as_u64())
                        .unwrap_or(60_000)
                        .min(3_600_000);
                    self.approvals
                        .issue_token(tok, now_ms().saturating_add(ttl_ms));
                    self.audit
                        .record(now_ms(), "grant_approval", "*", 0, "issued");
                }
            }
            return true;
        }
        false
    }

    fn handle_tool_call(&self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "dive_status" => {
                let scope = self
                    .firewall
                    .lock()
                    .map_err(|_| "firewall lock poisoned")?
                    .scope()
                    .clone();
                let active_tier = resolve_active_tier(&self.router, false, false);
                Ok(json!({
                    "machine": self.node_name,
                    "online": true,
                    "os": std::env::consts::OS,
                    "scope": scope,
                    "stopped": self.stop.is_tripped() || self.paths.read_stop_flag().is_some(),
                    "active_model_tier": active_model_tier_name(active_tier.as_ref()),
                    "audit_entries": self.audit.len(),
                }))
            }
            "dive_emergency_stop" => {
                let reason = args
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .unwrap_or("tripped by dive_emergency_stop");
                self.stop.trip(reason);
                let _ = self.paths.write_stop_flag(reason);
                self.audit
                    .record(now_ms(), "emergency_stop", "*", 0, "tripped");
                Ok(json!({ "stopped": true, "reason": reason }))
            }
            "dive_set_scope" => {
                self.check_guards()?;
                let raw = args
                    .get("scope")
                    .ok_or_else(|| "missing scope field".to_string())?;
                let next: VisibilityScope =
                    serde_json::from_value(raw.clone()).map_err(|e| e.to_string())?;
                self.firewall
                    .lock()
                    .map_err(|_| "firewall lock poisoned")?
                    .set_scope(next.clone());
                self.audit.record(now_ms(), "set_scope", "*", 0, "ok");
                Ok(json!({ "scope": next }))
            }
            "dive_list_windows" => {
                self.check_guards()?;
                let all = self.operator.list_windows().map_err(|e| e.to_string())?;
                let visible = self
                    .firewall
                    .lock()
                    .map_err(|_| "firewall lock poisoned")?
                    .filter_windows(all);
                self.audit.record(now_ms(), "list_windows", "*", 0, "ok");
                Ok(json!({ "windows": visible }))
            }
            "dive_snapshot_tree" => {
                self.check_guards()?;
                let app_filter = args.get("app_name").and_then(|v| v.as_str());
                let raw = self
                    .operator
                    .snapshot_tree(app_filter)
                    .map_err(|e| e.to_string())?;
                let clean = self
                    .firewall
                    .lock()
                    .map_err(|_| "firewall lock poisoned")?
                    .filter_and_redact_tree(raw)
                    .map_err(|e| e.to_string())?;
                self.audit
                    .record(now_ms(), "snapshot_tree", &clean.app_name, 0, "ok");
                Ok(serde_json::to_value(clean).map_err(|e| e.to_string())?)
            }
            "dive_capture_frame" => {
                self.check_guards()?;
                let window_id = args
                    .get("window_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "missing window_id".to_string())?;
                let prev = args.get("prev_sha256").and_then(|v| v.as_str());
                let all = self.operator.list_windows().map_err(|e| e.to_string())?;
                let visible = self
                    .firewall
                    .lock()
                    .map_err(|_| "firewall lock poisoned")?
                    .filter_windows(all);
                let target = visible
                    .iter()
                    .find(|w| w.window_id == window_id)
                    .ok_or_else(|| format!("OutOfScope: window_id={window_id} is not visible"))?;
                let frame = self
                    .operator
                    .capture_frame(window_id, prev)
                    .map_err(|e| e.to_string())?;
                self.audit
                    .record(now_ms(), "capture_frame", &target.app_name, 0, "ok");
                Ok(serde_json::to_value(frame).map_err(|e| e.to_string())?)
            }
            "dive_exec_batch" => {
                self.check_guards()?;
                let raw = args
                    .get("plan")
                    .ok_or_else(|| "missing plan field".to_string())?;
                let plan: BatchPlan =
                    serde_json::from_value(raw.clone()).map_err(|e| e.to_string())?;
                self.exec_batch(&plan)
            }
            other => Err(format!("unknown tool: {other}")),
        }
    }

    fn check_step_assertions(&self, target_app: &str, step: &AtomicStep) -> Result<(), String> {
        if step.assertions.is_empty() {
            return Ok(());
        }
        let all = self.operator.list_windows().map_err(|e| e.to_string())?;
        let visible = self
            .firewall
            .lock()
            .map_err(|_| "firewall lock poisoned")?
            .filter_windows(all);
        for assertion in &step.assertions {
            match assertion {
                StepAssertion::ExpectApp(app) => {
                    if !target_app.eq_ignore_ascii_case(app)
                        && !visible
                            .iter()
                            .any(|w| w.app_name.eq_ignore_ascii_case(app) && w.focused)
                    {
                        return Err(format!("assertion failed: ExpectApp({app})"));
                    }
                }
                StepAssertion::ExpectTitleContains(substr) => {
                    let s = substr.to_lowercase();
                    if !visible.iter().any(|w| w.title.to_lowercase().contains(&s)) {
                        return Err(format!("assertion failed: ExpectTitleContains({substr})"));
                    }
                }
                StepAssertion::ExpectNodeName(name) => {
                    let tree = self
                        .operator
                        .snapshot_tree(Some(target_app))
                        .map_err(|e| e.to_string())?;
                    let clean = self
                        .firewall
                        .lock()
                        .map_err(|_| "firewall lock poisoned")?
                        .filter_and_redact_tree(tree)
                        .map_err(|e| e.to_string())?;
                    let needle = name.to_lowercase();
                    let found = clean
                        .nodes
                        .iter()
                        .any(|n| n.name.to_lowercase().contains(&needle));
                    if !found {
                        return Err(format!("assertion failed: ExpectNodeName({name})"));
                    }
                }
            }
        }
        Ok(())
    }

    fn exec_batch(&self, plan: &BatchPlan) -> Result<Value, String> {
        {
            let fw = self.firewall.lock().map_err(|_| "firewall lock poisoned")?;
            fw.check_target_app(&plan.target_app, "")
                .map_err(|e| e.to_string())?;
        }

        let unit_ledger = match (plan.task_id.as_deref(), plan.unit_key.as_deref()) {
            (Some(task_id), Some(unit_key))
                if !task_id.trim().is_empty() && !unit_key.trim().is_empty() =>
            {
                let ledger =
                    UnitReceiptLedger::open(self.work_dir(), task_id).map_err(|e| e.to_string())?;
                if let Some(existing) = ledger.get_receipt(unit_key) {
                    self.audit.record(
                        now_ms(),
                        "batch_unit_skipped",
                        &plan.target_app,
                        0,
                        "already_completed",
                    );
                    return Ok(serde_json::to_value(BatchReport {
                        plan_id: plan.plan_id.clone(),
                        executed_steps: 0,
                        aborted_at: None,
                        abort_reason: None,
                        skipped_completed_unit: true,
                        unit_receipt: Some(existing),
                    })
                    .unwrap());
                }
                Some((ledger, unit_key.to_string()))
            }
            _ => None,
        };

        let mut executed = 0usize;
        for (idx, step) in plan.steps.iter().enumerate() {
            if let Err(e) = self.check_guards() {
                return Ok(serde_json::to_value(BatchReport {
                    plan_id: plan.plan_id.clone(),
                    executed_steps: executed,
                    aborted_at: Some(idx),
                    abort_reason: Some(e),
                    skipped_completed_unit: false,
                    unit_receipt: None,
                })
                .unwrap());
            }
            if let Err(e) = self.approvals.check_and_consume(
                &step.risk,
                step.approval_token.as_deref(),
                now_ms(),
            ) {
                self.audit.record(
                    now_ms(),
                    "batch_step",
                    &plan.target_app,
                    0,
                    "blocked_approval",
                );
                return Ok(serde_json::to_value(BatchReport {
                    plan_id: plan.plan_id.clone(),
                    executed_steps: executed,
                    aborted_at: Some(idx),
                    abort_reason: Some(e.to_string()),
                    skipped_completed_unit: false,
                    unit_receipt: None,
                })
                .unwrap());
            }
            if let Err(e) = self.check_step_assertions(&plan.target_app, step) {
                return Ok(serde_json::to_value(BatchReport {
                    plan_id: plan.plan_id.clone(),
                    executed_steps: executed,
                    aborted_at: Some(idx),
                    abort_reason: Some(e),
                    skipped_completed_unit: false,
                    unit_receipt: None,
                })
                .unwrap());
            }
            self.operator
                .execute_verb(&step.verb)
                .map_err(|e| e.to_string())?;
            let char_count = match &step.verb {
                taodive_protocol::InstantVerb::TypeText { text } => text.chars().count(),
                _ => 0,
            };
            self.audit
                .record(now_ms(), "batch_step", &plan.target_app, char_count, "ok");
            executed += 1;
        }

        let recorded_receipt = if let Some((ledger, unit_key)) = unit_ledger {
            let unit_index = plan.unit_index.unwrap_or_else(|| ledger.next_unit_index());
            let steps_bytes = serde_json::to_vec(&plan.steps).unwrap_or_default();
            let input_hash = format!("sha256:{}", sha256_hex(&steps_bytes));
            let output_hash = format!(
                "sha256:{}",
                sha256_hex(format!("{}:{executed}", plan.plan_id).as_bytes())
            );
            let receipt = UnitReceipt::new(
                ledger.task_id(),
                unit_key,
                unit_index,
                input_hash,
                output_hash,
                plan.artifact_path.clone(),
                now_iso8601(),
            );
            ledger
                .record_receipt(receipt.clone())
                .map_err(|e| e.to_string())?;
            self.queue_notification(UnitReceiptLedger::build_unit_receipt_notification(
                receipt.clone(),
                None,
                None,
            ));
            Some(receipt)
        } else {
            None
        };

        Ok(serde_json::to_value(BatchReport {
            plan_id: plan.plan_id.clone(),
            executed_steps: executed,
            aborted_at: None,
            abort_reason: None,
            skipped_completed_unit: false,
            unit_receipt: recorded_receipt,
        })
        .unwrap())
    }

    fn handle_rpc(&self, req: JsonRpcRequest) -> Option<JsonRpcResponse> {
        let id = req.id?;
        match req.method.as_str() {
            "initialize" => Some(JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "taodive",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }),
            )),
            "tools/list" => Some(JsonRpcResponse::ok(
                id,
                json!({ "tools": mcp_tools_manifest() }),
            )),
            "tools/call" => {
                let name = req
                    .params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let args = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match self.handle_tool_call(name, &args) {
                    Ok(val) => Some(JsonRpcResponse::ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": val.to_string() }],
                            "structuredContent": val,
                            "isError": false
                        }),
                    )),
                    Err(msg) => Some(JsonRpcResponse::ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": msg }],
                            "isError": true
                        }),
                    )),
                }
            }
            "ping" => Some(JsonRpcResponse::ok(id, json!({}))),
            other => Some(JsonRpcResponse::err(
                id,
                -32601,
                format!("method not found: {other}"),
            )),
        }
    }
}

async fn run_mcp_stdio(rt: Arc<Runtime>) -> Result<()> {
    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut stdout = tokio::io::stdout();
    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let err = JsonRpcResponse::err(Value::Null, -32700, format!("parse error: {e}"));
                let out = serde_json::to_string(&err)?;
                stdout.write_all(out.as_bytes()).await?;
                stdout.write_all(b"\n").await?;
                stdout.flush().await?;
                continue;
            }
        };
        if let Some(resp) = rt.handle_rpc(req) {
            let out = serde_json::to_string(&resp)?;
            stdout.write_all(out.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

async fn run_pair(paths: &PortablePaths, raw_url: &str, name: &str) -> Result<()> {
    let (http_base, ws_base) = normalize_http_and_ws_bases(raw_url)?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .context("build HTTP client")?;

    let req_url = format!("{http_base}/v1/dive/pairings/request");
    let req_resp = client
        .post(&req_url)
        .json(&json!({
            "name": name,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        }))
        .send()
        .await
        .with_context(|| format!("POST {req_url}"))?;
    if !req_resp.status().is_success() {
        let status = req_resp.status();
        let body = req_resp.text().await.unwrap_or_default();
        anyhow::bail!("pairing request failed ({status}): {body}");
    }
    let req_json: Value = req_resp.json().await.context("parse pairing response")?;
    let code = req_json
        .get("code")
        .or_else(|| req_json.get("pair_code"))
        .and_then(|v| v.as_str())
        .context("pairing response missing `code`")?
        .to_string();
    let poll_token = req_json
        .get("poll_token")
        .and_then(|v| v.as_str())
        .map(String::from);
    let pairing_id = req_json
        .get("pairing_id")
        .or_else(|| req_json.get("id"))
        .and_then(|v| v.as_str())
        .map(String::from);

    println!("Pairing code: {code}");
    println!("Approve this code in Taonex Cloud to link machine \"{name}\". Waiting...");

    let poll_url = format!("{http_base}/v1/dive/pairings/poll");
    let mut poll_body = serde_json::Map::new();
    poll_body.insert("code".to_string(), Value::String(code.clone()));
    if let Some(pt) = poll_token {
        poll_body.insert("poll_token".to_string(), Value::String(pt));
    }
    if let Some(pid) = pairing_id {
        poll_body.insert("pairing_id".to_string(), Value::String(pid));
    }
    let poll_payload = Value::Object(poll_body);

    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let poll_resp = client
            .post(&poll_url)
            .json(&poll_payload)
            .send()
            .await
            .with_context(|| format!("POST {poll_url}"))?;
        if !poll_resp.status().is_success() {
            let status = poll_resp.status();
            let body = poll_resp.text().await.unwrap_or_default();
            anyhow::bail!("pairing poll failed ({status}): {body}");
        }
        let body: Value = poll_resp.json().await.context("parse poll response")?;
        let status = body
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("pending");
        let approved = status.eq_ignore_ascii_case("approved")
            || body
                .get("approved")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        if status.eq_ignore_ascii_case("expired")
            || status.eq_ignore_ascii_case("denied")
            || status.eq_ignore_ascii_case("rejected")
        {
            anyhow::bail!("pairing {status}");
        }
        if approved {
            let token = body
                .get("token")
                .or_else(|| body.get("node_token"))
                .and_then(|v| v.as_str())
                .context("approved pairing response missing `token`")?
                .to_string();
            let wss_url = body
                .get("wss_url")
                .or_else(|| body.get("ws_url"))
                .or_else(|| body.get("url"))
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| format!("{ws_base}/v1/dive/ws"));
            let creds = NodeCredentials {
                url: wss_url.clone(),
                name: name.to_string(),
                token,
            };
            paths.save_node_credentials(&creds)?;
            println!(
                "Paired machine \"{}\" and saved credentials to {}",
                creds.name,
                paths.node_credentials_path().display()
            );
            return Ok(());
        }
    }
}

async fn connect_session(
    rt: Arc<Runtime>,
    wss_url: &str,
    token: Option<&str>,
    pair_code: Option<String>,
) -> Result<()> {
    let mut request = wss_url.into_client_request().context("build WSS request")?;
    if let Some(tok) = token.filter(|s| !s.is_empty()) {
        let header_val = format!("Bearer {tok}")
            .parse()
            .context("invalid Authorization header value")?;
        request.headers_mut().insert("Authorization", header_val);
    }

    let (ws, _) = connect_async(request)
        .await
        .with_context(|| format!("connect outbound to {wss_url}"))?;
    let (mut sink, mut stream) = ws.split();

    let scope = rt
        .firewall
        .lock()
        .map(|f| f.scope().clone())
        .unwrap_or_default();
    let (completed_receipts, reconcile_notifications) = rt.reconcile_notifications();
    let hello = DiveHello {
        protocol_version: PROTOCOL_VERSION.to_string(),
        node_name: rt.node_name.clone(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        portable: rt.paths.portable,
        scope,
        model_router: rt.router.clone(),
        pair_code,
        completed_receipts,
    };
    sink.send(Message::Text(
        json!({ "type": "dive.hello", "payload": hello })
            .to_string()
            .into(),
    ))
    .await?;

    // Reconcile all locally persisted unit checkpoints immediately on (re)connect BEFORE resuming work.
    for notif in reconcile_notifications {
        sink.send(Message::Text(serde_json::to_string(&notif)?.into()))
            .await?;
    }

    while let Some(frame) = stream.next().await {
        let msg = frame?;
        match msg {
            Message::Text(txt) => {
                if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                    if rt.handle_server_push(&val) {
                        continue;
                    }
                    if let Ok(req) = serde_json::from_value::<JsonRpcRequest>(val) {
                        let resp = rt.handle_rpc(req);
                        for notif in rt.drain_pending_notifications() {
                            sink.send(Message::Text(serde_json::to_string(&notif)?.into()))
                                .await?;
                        }
                        if let Some(resp) = resp {
                            sink.send(Message::Text(serde_json::to_string(&resp)?.into()))
                                .await?;
                        }
                    }
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
    Ok(())
}

async fn run_connect(
    rt: Arc<Runtime>,
    wss_url: &str,
    token: Option<&str>,
    pair_code: Option<String>,
    once: bool,
) -> Result<()> {
    let parsed = url::Url::parse(wss_url).context("invalid --url")?;
    if parsed.scheme() != "wss" && parsed.scheme() != "ws" {
        anyhow::bail!("--url must use wss:// (or ws:// for local testing)");
    }

    let mut attempt = 0usize;
    loop {
        match connect_session(Arc::clone(&rt), wss_url, token, pair_code.clone()).await {
            Ok(()) => {
                if once {
                    return Ok(());
                }
                attempt = 0;
            }
            Err(err) => {
                if once {
                    return Err(err);
                }
                let delay = RECONNECT_BACKOFF_SECS[attempt.min(RECONNECT_BACKOFF_SECS.len() - 1)];
                eprintln!("taodive connect error: {err:#}; reconnecting in {delay}s");
                tokio::time::sleep(Duration::from_secs(delay)).await;
                attempt = attempt.saturating_add(1);
                continue;
            }
        }
        let delay = RECONNECT_BACKOFF_SECS[attempt.min(RECONNECT_BACKOFF_SECS.len() - 1)];
        eprintln!("taodive disconnected; reconnecting in {delay}s");
        tokio::time::sleep(Duration::from_secs(delay)).await;
        attempt = attempt.saturating_add(1);
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Commands::Stop { portable, reason } => {
            let paths = PortablePaths::resolve(portable)?;
            paths.write_stop_flag(&reason)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "stopped": true,
                    "flag": paths.stop_flag_path(),
                    "reason": reason,
                }))?
            );
        }
        Commands::Doctor {
            portable,
            mock,
            allow_app,
            full_desktop,
        } => {
            let paths = PortablePaths::resolve(portable)?;
            paths.ensure_dir()?;
            let scope = build_scope(allow_app, full_desktop);
            let op = default_operator(mock);
            let router = ModelRouterConfig::default();
            let report = json!({
                "protocol_version": PROTOCOL_VERSION,
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "backend": op.backend_name(),
                "portable": paths.portable,
                "runtime_dir": paths.root,
                "emergency_stop": paths.read_stop_flag(),
                "scope": scope,
                "model_routing": {
                    "priority_1_future_default": "taonex_platform_credits",
                    "priority_2_current_active": "taonex_vault_byok",
                    "priority_3_airgapped_lan": "local_model_endpoint",
                    "gateway_url": router.gateway_url,
                },
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Scope {
            mock,
            allow_app,
            full_desktop,
        } => {
            let op = default_operator(mock);
            let fw = ScopeFirewall::new(build_scope(allow_app, full_desktop));
            let visible = fw.filter_windows(op.list_windows()?);
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "backend": op.backend_name(),
                    "scope": fw.scope(),
                    "visible_windows": visible,
                }))?
            );
        }
        Commands::Pair {
            url,
            name,
            portable,
        } => {
            let paths = PortablePaths::resolve(portable)?;
            paths.ensure_dir()?;
            run_pair(&paths, &url, &name).await?;
        }
        Commands::Mcp {
            portable,
            mock,
            allow_app,
            full_desktop,
        } => {
            let paths = PortablePaths::resolve(portable)?;
            paths.ensure_dir()?;
            let node_name = paths
                .load_node_credentials()
                .map(|c| c.name)
                .unwrap_or_else(|| "local-mcp".to_string());
            let rt = Arc::new(Runtime::new(
                node_name,
                paths,
                default_operator(mock),
                build_scope(allow_app, full_desktop),
            ));
            run_mcp_stdio(rt).await?;
        }
        Commands::Connect {
            url,
            name,
            token_env,
            pair,
            once,
            portable,
            mock,
            allow_app,
            full_desktop,
            browser_relay_port,
        } => {
            let paths = PortablePaths::resolve(portable)?;
            paths.ensure_dir()?;
            let saved = paths.load_node_credentials();
            let wss_url = url
                .or_else(|| saved.as_ref().map(|c| c.url.clone()))
                .context("missing --url (run `taodive pair` first or pass --url)")?;
            let node_name = name
                .or_else(|| saved.as_ref().map(|c| c.name.clone()))
                .unwrap_or_else(|| "my-pc".to_string());
            let token = std::env::var(&token_env)
                .ok()
                .filter(|s| !s.is_empty())
                .or_else(|| saved.as_ref().map(|c| c.token.clone()))
                .filter(|s| !s.is_empty());

            // Optional 127.0.0.1-only user-space Smart Browser Relay (off unless requested).
            let _browser_relay = if let Some(relay_port) = browser_relay_port {
                let mut relay_cfg = SmartBrowserRelayConfig::new(relay_port);
                if let Ok(parsed_url) = url::Url::parse(&wss_url) {
                    if let Some(host) = parsed_url.host_str() {
                        relay_cfg = relay_cfg.with_extra_domain(host);
                    }
                }
                let handle = SmartBrowserRelay::start(relay_cfg).await?;
                eprintln!(
                    "taodive smart browser relay listening on http://127.0.0.1:{}/proxy.pac",
                    handle.port()
                );
                Some(handle)
            } else {
                None
            };

            let rt = Arc::new(Runtime::new(
                node_name,
                paths,
                default_operator(mock),
                build_scope(allow_app, full_desktop),
            ));
            run_connect(rt, &wss_url, token.as_deref(), pair, once).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use taodive_os::MockOperator;
    use taodive_protocol::RiskClass;

    fn test_runtime(name: &str) -> Runtime {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.keep();
        let paths = PortablePaths {
            root,
            portable: true,
        };
        Runtime::new(
            name,
            paths,
            Box::new(MockOperator),
            VisibilityScope::AppScoped {
                allowed_apps: vec!["Feishu".into()],
                allowed_titles: vec![],
            },
        )
    }

    #[test]
    fn dive_status_is_sanitized_and_omits_internal_fields() {
        let rt = test_runtime("office-laptop");
        let val = rt.handle_tool_call("dive_status", &json!({})).unwrap();
        let obj = val.as_object().unwrap();
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "active_model_tier",
                "audit_entries",
                "machine",
                "online",
                "os",
                "scope",
                "stopped",
            ]
        );
        assert_eq!(obj["machine"], json!("office-laptop"));
        assert_eq!(obj["online"], json!(true));
        assert!(obj.get("gateway_url").is_none());
        assert!(obj.get("runtime_dir").is_none());
        assert!(obj.get("model_router").is_none());
        assert!(obj.get("portable").is_none());
    }

    #[test]
    fn grant_approval_push_issues_one_time_token() {
        let rt = test_runtime("home-mac");
        let handled = rt.handle_server_push(&json!({
            "type": "dive.grant_approval",
            "token": "appr-123",
            "ttl_ms": 60_000
        }));
        assert!(handled);
        let risky = RiskClass::ConfirmRequired {
            reason: "send external message".into(),
        };
        assert!(rt
            .approvals
            .check_and_consume(&risky, Some("appr-123"), now_ms())
            .is_ok());
        assert!(rt
            .approvals
            .check_and_consume(&risky, Some("appr-123"), now_ms())
            .is_err());
    }

    #[test]
    fn active_model_tier_name_returns_clean_identifiers_without_urls() {
        let t1 = ModelSourceTier::TaonexPlatformCredits {
            gateway_url: "https://secret.internal".into(),
        };
        let t2 = ModelSourceTier::TaonexVaultByok {
            gateway_url: "https://secret.internal".into(),
            provider_hint: Some("gemini".into()),
        };
        let t3 = ModelSourceTier::LocalModelEndpoint {
            base_url: "http://127.0.0.1:11434".into(),
            model: "qwen".into(),
        };
        assert_eq!(
            active_model_tier_name(Some(&t1)),
            Some("taonex_platform_credits")
        );
        assert_eq!(active_model_tier_name(Some(&t2)), Some("taonex_vault_byok"));
        assert_eq!(
            active_model_tier_name(Some(&t3)),
            Some("local_model_endpoint")
        );
        assert_eq!(active_model_tier_name(None), None);
    }

    #[test]
    fn normalize_http_and_ws_bases_converts_schemes() {
        assert_eq!(
            normalize_http_and_ws_bases("wss://taonex.cloud/v1/dive/ws").unwrap(),
            (
                "https://taonex.cloud".to_string(),
                "wss://taonex.cloud".to_string()
            )
        );
        assert_eq!(
            normalize_http_and_ws_bases("http://127.0.0.1:8080/api").unwrap(),
            (
                "http://127.0.0.1:8080".to_string(),
                "ws://127.0.0.1:8080".to_string()
            )
        );
    }

    #[test]
    fn cli_connect_browser_relay_port_is_off_by_default_and_parses_explicit_port() {
        let default_cli =
            Cli::try_parse_from(["taodive", "connect", "--url", "wss://taonex.cloud/v1/dive"])
                .unwrap();
        match default_cli.cmd {
            Commands::Connect {
                browser_relay_port, ..
            } => assert_eq!(browser_relay_port, None),
            _ => panic!("expected Connect command"),
        }

        let relay_cli = Cli::try_parse_from([
            "taodive",
            "connect",
            "--url",
            "wss://taonex.cloud/v1/dive",
            "--browser-relay-port",
            "18080",
        ])
        .unwrap();
        match relay_cli.cmd {
            Commands::Connect {
                browser_relay_port, ..
            } => assert_eq!(browser_relay_port, Some(18080)),
            _ => panic!("expected Connect command"),
        }
    }

    #[tokio::test]
    async fn connect_session_reconciles_units_1_to_18_over_ws_before_resuming_unit_19() {
        use std::net::Ipv4Addr;
        use taodive_protocol::{
            InstantVerb, METHOD_DIVE_RECONCILE_UNITS, METHOD_DIVE_UNIT_RECEIPT,
        };
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_async;

        let dir = tempfile::tempdir().unwrap();
        let work_dir = dir.path().to_path_buf();
        let paths = PortablePaths {
            root: work_dir.join(".taodive"),
            portable: true,
        };

        // Pre-record completed units 1..=18 prior to simulated disconnect.
        let ledger = UnitReceiptLedger::open(&work_dir, "task-resume-20").unwrap();
        for idx in 1..=18u32 {
            ledger
                .record_receipt(UnitReceipt::new(
                    "task-resume-20",
                    format!("unit-{idx}"),
                    idx,
                    format!("in-{idx}"),
                    format!("out-{idx}"),
                    None,
                    now_iso8601(),
                ))
                .unwrap();
        }
        drop(ledger);

        // Start a local WebSocket remote-brain harness on 127.0.0.1:0.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();

            // 1. First message: dive.hello carrying completed_receipts.
            let hello_raw = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let hello_val: Value = serde_json::from_str(&hello_raw).unwrap();
            assert_eq!(hello_val["type"], json!("dive.hello"));
            assert_eq!(
                hello_val["payload"]["completed_receipts"]
                    .as_array()
                    .unwrap()
                    .len(),
                18
            );

            // 2. Second message (before any tool call!): dive.reconcile_units with next_unit_index == 19.
            let reconcile_raw = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let reconcile_val: Value = serde_json::from_str(&reconcile_raw).unwrap();
            assert_eq!(reconcile_val["method"], json!(METHOD_DIVE_RECONCILE_UNITS));
            assert_eq!(reconcile_val["params"]["task_id"], json!("task-resume-20"));
            assert_eq!(reconcile_val["params"]["next_unit_index"], json!(19));

            // 3. Re-sending already-completed unit-18 is skipped idempotently locally.
            ws.send(Message::Text(
                json!({
                    "jsonrpc": "2.0",
                    "id": "call-18",
                    "method": "tools/call",
                    "params": {
                        "name": "dive_exec_batch",
                        "arguments": {
                            "plan": {
                                "plan_id": "p-18",
                                "target_app": "Feishu",
                                "task_id": "task-resume-20",
                                "unit_key": "unit-18",
                                "unit_index": 18,
                                "steps": [{
                                    "verb": { "verb": "focus_app", "app_name": "Feishu" }
                                }]
                            }
                        }
                    }
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
            let resp18_raw = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let resp18: Value = serde_json::from_str(&resp18_raw).unwrap();
            assert_eq!(resp18["id"], json!("call-18"));
            assert_eq!(
                resp18["result"]["structuredContent"]["skipped_completed_unit"],
                json!(true)
            );
            assert_eq!(
                resp18["result"]["structuredContent"]["executed_steps"],
                json!(0)
            );

            // 4. Sending fresh unit-19 executes, emits dive.unit_receipt notification, and returns BatchReport.
            let step19 = AtomicStep {
                assertions: vec![],
                verb: InstantVerb::FocusApp {
                    app_name: "Feishu".into(),
                },
                risk: RiskClass::Standard,
                approval_token: None,
            };
            ws.send(Message::Text(
                json!({
                    "jsonrpc": "2.0",
                    "id": "call-19",
                    "method": "tools/call",
                    "params": {
                        "name": "dive_exec_batch",
                        "arguments": {
                            "plan": {
                                "plan_id": "p-19",
                                "target_app": "Feishu",
                                "task_id": "task-resume-20",
                                "unit_key": "unit-19",
                                "unit_index": 19,
                                "steps": [step19]
                            }
                        }
                    }
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();

            let notif19_raw = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let notif19: Value = serde_json::from_str(&notif19_raw).unwrap();
            assert_eq!(notif19["method"], json!(METHOD_DIVE_UNIT_RECEIPT));
            assert_eq!(notif19["params"]["unit_key"], json!("unit-19"));
            assert_eq!(notif19["params"]["unit_index"], json!(19));

            let resp19_raw = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let resp19: Value = serde_json::from_str(&resp19_raw).unwrap();
            assert_eq!(resp19["id"], json!("call-19"));
            assert_eq!(
                resp19["result"]["structuredContent"]["executed_steps"],
                json!(1)
            );

            let _ = ws.close(None).await;
        });

        let rt = Arc::new(Runtime::new(
            "home-laptop",
            paths,
            Box::new(MockOperator),
            VisibilityScope::AppScoped {
                allowed_apps: vec!["Feishu".into()],
                allowed_titles: vec![],
            },
        ));
        let ws_url = format!("ws://{addr}/v1/dive/ws");
        connect_session(Arc::clone(&rt), &ws_url, Some("tok_test"), None)
            .await
            .unwrap();
        server_task.await.unwrap();

        let final_ledger = UnitReceiptLedger::open(&work_dir, "task-resume-20").unwrap();
        assert!(final_ledger.is_unit_completed("unit-19"));
        assert_eq!(final_ledger.next_unit_index(), 20);
    }
}
