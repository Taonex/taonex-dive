//! Local, non-bypassable safety guardrails for **Taonex Dive (`taodive`)**.
//!
//! Enforces five hardware-grade guarantees that neither a remote Brain nor a local MCP
//! client can override:
//! 1. `EmergencyStop` — atomic trip blocking all subsequent reads & actions.
//! 2. `TakeoverLease` — physical human input pauses the agent (default 30s), blocking
//!    both actions and screen captures.
//! 3. `ScopeFirewall` — strict `AppScoped` allowlist for office PCs, sensitive-app
//!    denylist for home PCs, and `[REDACTED]` masking for password/secure text nodes.
//! 4. `ApprovalGate` — fail-closed token verification for `ConfirmRequired` steps.
//! 5. `AuditRing` — bounded in-memory ring buffer logging metadata only (zero text/pixels).

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use taodive_protocol::{
    AuditEntry, RiskClass, UiNode, UiTreeSnapshot, VisibilityScope, WindowSummary,
    DEFAULT_SENSITIVE_APPS, DEFAULT_SENSITIVE_TITLE_KEYWORDS,
};
use thiserror::Error;

pub const DEFAULT_TAKEOVER_LEASE_MS: u64 = 30_000;
pub const DEFAULT_AUDIT_CAPACITY: usize = 256;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GuardBlock {
    #[error("emergency stop is active: {reason}")]
    EmergencyStopped { reason: String },
    #[error("human takeover lease active ({remaining_ms} ms remaining)")]
    HumanTakeoverActive { remaining_ms: u64 },
    #[error("target app or window is outside active visibility scope: {target}")]
    OutOfScope { target: String },
    #[error("explicit approval required for sensitive step: {reason}")]
    ApprovalRequired { reason: String },
}

/// 1. Atomic local emergency stop.
pub struct EmergencyStop {
    tripped: AtomicBool,
    reason: Mutex<String>,
}

impl Default for EmergencyStop {
    fn default() -> Self {
        Self::new()
    }
}

impl EmergencyStop {
    pub fn new() -> Self {
        Self {
            tripped: AtomicBool::new(false),
            reason: Mutex::new(String::new()),
        }
    }

    pub fn trip(&self, reason: impl Into<String>) {
        if let Ok(mut g) = self.reason.lock() {
            *g = reason.into();
        }
        self.tripped.store(true, Ordering::SeqCst);
    }

    pub fn reset(&self) {
        if let Ok(mut g) = self.reason.lock() {
            g.clear();
        }
        self.tripped.store(false, Ordering::SeqCst);
    }

    pub fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst)
    }

    pub fn check(&self) -> Result<(), GuardBlock> {
        if self.is_tripped() {
            let reason = self
                .reason
                .lock()
                .map(|g| {
                    if g.is_empty() {
                        "stopped locally".to_string()
                    } else {
                        g.clone()
                    }
                })
                .unwrap_or_else(|_| "stopped locally".to_string());
            return Err(GuardBlock::EmergencyStopped { reason });
        }
        Ok(())
    }
}

/// 2. Human takeover lease: physical mouse/keyboard input pauses AI reads & actions.
pub struct TakeoverLease {
    lease_duration_ms: u64,
    lease_until_ms: Mutex<u64>,
}

impl Default for TakeoverLease {
    fn default() -> Self {
        Self::new(DEFAULT_TAKEOVER_LEASE_MS)
    }
}

impl TakeoverLease {
    pub fn new(lease_duration_ms: u64) -> Self {
        Self {
            lease_duration_ms,
            lease_until_ms: Mutex::new(0),
        }
    }

    pub fn notify_human_input(&self, at_ms: u64) {
        if let Ok(mut until) = self.lease_until_ms.lock() {
            let target = at_ms.saturating_add(self.lease_duration_ms);
            if target > *until {
                *until = target;
            }
        }
    }

    pub fn check_agent_allowed(&self, at_ms: u64) -> Result<(), GuardBlock> {
        if let Ok(until) = self.lease_until_ms.lock() {
            if at_ms < *until {
                return Err(GuardBlock::HumanTakeoverActive {
                    remaining_ms: until.saturating_sub(at_ms),
                });
            }
        }
        Ok(())
    }
}

pub const ADDR_REDACTED: &str = "[ADDR-REDACTED]";

fn is_valid_ipv4_literal(s: &str) -> bool {
    let mut parts = s.split('.');
    let mut count = 0usize;
    for part in &mut parts {
        count += 1;
        if count > 4 || part.is_empty() || part.len() > 3 {
            return false;
        }
        if part.len() > 1 && part.starts_with('0') {
            return false;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    count == 4 && s.parse::<Ipv4Addr>().is_ok()
}

fn is_valid_ipv6_base(s: &str) -> bool {
    s.contains(':') && s.bytes().any(|b| b.is_ascii_hexdigit()) && s.parse::<Ipv6Addr>().is_ok()
}

fn try_match_bracketed_ipv6(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'[') {
        return None;
    }
    let limit = (start + 66).min(bytes.len());
    let mut end = start + 1;
    while end < limit && bytes[end] != b']' {
        let b = bytes[end];
        if !(b.is_ascii_hexdigit() || b == b':' || b == b'.' || b == b'%' || b == b'-' || b == b'_')
        {
            // allow alphanumeric zone IDs after '%'
            if !b.is_ascii_alphanumeric() {
                return None;
            }
        }
        end += 1;
    }
    if end >= limit || bytes[end] != b']' {
        return None;
    }
    let inner = std::str::from_utf8(&bytes[start + 1..end]).ok()?;
    let base = match inner.split_once('%') {
        Some((b, zone)) => {
            if zone.is_empty()
                || !zone
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            {
                return None;
            }
            b
        }
        None => inner,
    };
    if is_valid_ipv6_base(base) {
        Some(end + 1)
    } else {
        None
    }
}

fn try_match_ipv6(bytes: &[u8], start: usize) -> Option<usize> {
    let first = *bytes.get(start)?;
    if !(first.is_ascii_hexdigit() || first == b':') {
        return None;
    }
    let mut end = start;
    while end < bytes.len()
        && (bytes[end].is_ascii_hexdigit() || bytes[end] == b':' || bytes[end] == b'.')
    {
        end += 1;
    }
    if end == start {
        return None;
    }
    // Check optional %zone suffix immediately following the address body
    let (has_zone, zone_end) = if bytes.get(end) == Some(&b'%') {
        let mut z = end + 1;
        while z < bytes.len()
            && (bytes[z].is_ascii_alphanumeric() || bytes[z] == b'-' || bytes[z] == b'_')
        {
            z += 1;
        }
        if z > end + 1 {
            (true, z)
        } else {
            (false, end)
        }
    } else {
        (false, end)
    };

    let candidate_end = if has_zone {
        // Next byte after zone must not be alphanumeric
        if zone_end < bytes.len() && bytes[zone_end].is_ascii_alphanumeric() {
            return None;
        }
        let base = std::str::from_utf8(&bytes[start..end]).ok()?;
        return is_valid_ipv6_base(base).then_some(zone_end);
    } else {
        // If followed directly by non-hex alphanumeric (e.g. `2001:db8::1z`), reject
        if end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
            return None;
        }
        end
    };

    // Trim trailing sentence punctuation (`.` or single trailing `:` not part of `::`)
    let mut trim_end = candidate_end;
    while trim_end > start && bytes[trim_end - 1] == b'.' {
        trim_end -= 1;
    }
    if trim_end > start
        && bytes[trim_end - 1] == b':'
        && !(trim_end >= start + 2 && bytes[trim_end - 2] == b':')
    {
        trim_end -= 1;
    }
    let base = std::str::from_utf8(&bytes[start..trim_end]).ok()?;
    is_valid_ipv6_base(base).then_some(trim_end)
}

fn try_match_ipv4(bytes: &[u8], start: usize) -> Option<usize> {
    if !bytes.get(start)?.is_ascii_digit() {
        return None;
    }
    let mut end = start;
    while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
        end += 1;
    }
    if end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
        return None;
    }
    // Trim trailing sentence dot(s) (e.g. "Connected to 10.0.0.5.")
    let mut trim_end = end;
    while trim_end > start && bytes[trim_end - 1] == b'.' {
        trim_end -= 1;
    }
    // Reject if trimmed dot belonged to a longer dotted sequence like 1.2.3.4.5
    if trim_end < bytes.len()
        && bytes[trim_end] == b'.'
        && trim_end + 1 < bytes.len()
        && bytes[trim_end + 1].is_ascii_digit()
    {
        return None;
    }
    let candidate = std::str::from_utf8(&bytes[start..trim_end]).ok()?;
    is_valid_ipv4_literal(candidate).then_some(trim_end)
}

/// Scrubs valid IPv4 and IPv6 literals from user-facing UI metadata with `[ADDR-REDACTED]`.
///
/// Preserves normal version strings (`v1.2.3`, `10.20.30`), dates (`2026-12-29`),
/// timestamps (`12:34:56`), and Rust/C++ scope separators (`std::fmt::Debug`).
pub fn scrub_network_addresses(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(end) = try_match_bracketed_ipv6(bytes, i) {
            out.push_str(ADDR_REDACTED);
            i = end;
            continue;
        }
        let prev_ok = i == 0
            || (!bytes[i - 1].is_ascii_alphanumeric()
                && bytes[i - 1] != b'.'
                && bytes[i - 1] != b':');
        if prev_ok {
            if let Some(end) = try_match_ipv6(bytes, i).or_else(|| try_match_ipv4(bytes, i)) {
                out.push_str(ADDR_REDACTED);
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// 3. Scope firewall enforcing company-PC `AppScoped` isolation and password redaction.
#[derive(Debug, Clone)]
pub struct ScopeFirewall {
    scope: VisibilityScope,
}

impl ScopeFirewall {
    pub fn new(scope: VisibilityScope) -> Self {
        Self { scope }
    }

    pub fn scope(&self) -> &VisibilityScope {
        &self.scope
    }

    pub fn set_scope(&mut self, scope: VisibilityScope) {
        self.scope = scope;
    }

    pub fn is_app_allowed(&self, app_name: &str, title: &str) -> bool {
        let app_lc = app_name.to_lowercase();
        let title_lc = title.to_lowercase();
        match &self.scope {
            VisibilityScope::AppScoped {
                allowed_apps,
                allowed_titles,
            } => {
                if allowed_apps.is_empty() && allowed_titles.is_empty() {
                    return false;
                }
                let app_ok = allowed_apps
                    .iter()
                    .any(|p| !p.trim().is_empty() && app_lc.contains(&p.trim().to_lowercase()));
                let title_ok = allowed_titles
                    .iter()
                    .any(|p| !p.trim().is_empty() && title_lc.contains(&p.trim().to_lowercase()));
                app_ok || title_ok
            }
            VisibilityScope::FullDesktop { extra_denylist } => {
                let denied_app = DEFAULT_SENSITIVE_APPS
                    .iter()
                    .any(|d| app_lc.contains(&d.to_lowercase()))
                    || extra_denylist
                        .iter()
                        .any(|d| !d.trim().is_empty() && app_lc.contains(&d.trim().to_lowercase()));
                let denied_title = DEFAULT_SENSITIVE_TITLE_KEYWORDS
                    .iter()
                    .any(|kw| title_lc.contains(&kw.to_lowercase()));
                !(denied_app || denied_title)
            }
        }
    }

    pub fn filter_windows(&self, windows: Vec<WindowSummary>) -> Vec<WindowSummary> {
        windows
            .into_iter()
            .filter(|w| self.is_app_allowed(&w.app_name, &w.title))
            .map(|mut w| {
                w.title = scrub_network_addresses(&w.title);
                w
            })
            .collect()
    }

    pub fn check_target_app(&self, app_name: &str, title: &str) -> Result<(), GuardBlock> {
        if self.is_app_allowed(app_name, title) {
            Ok(())
        } else {
            Err(GuardBlock::OutOfScope {
                target: app_name.to_string(),
            })
        }
    }

    pub fn filter_and_redact_tree(
        &self,
        mut snapshot: UiTreeSnapshot,
    ) -> Result<UiTreeSnapshot, GuardBlock> {
        self.check_target_app(&snapshot.app_name, &snapshot.title)?;
        snapshot.title = scrub_network_addresses(&snapshot.title);
        for node in &mut snapshot.nodes {
            redact_node(node);
        }
        Ok(snapshot)
    }
}

fn is_sensitive_node(node: &UiNode) -> bool {
    let role_lc = node.role.to_lowercase();
    let name_lc = node.name.to_lowercase();
    role_lc.contains("password")
        || role_lc.contains("secure")
        || name_lc.contains("password")
        || name_lc.contains("passcode")
        || name_lc.contains("密码")
        || name_lc.contains("api key")
}

fn redact_node(node: &mut UiNode) {
    node.name = scrub_network_addresses(&node.name);
    if is_sensitive_node(node) && node.value.is_some() {
        node.value = Some("[REDACTED]".to_string());
        node.value_redacted = true;
    } else if !node.value_redacted {
        if let Some(val) = node.value.as_mut() {
            *val = scrub_network_addresses(val);
        }
    }
    for child in &mut node.children {
        redact_node(child);
    }
}

/// 4. Fail-closed approval gate for high-risk actions.
pub struct ApprovalGate {
    issued_tokens: Mutex<HashMap<String, u64>>, // token -> expires_at_ms
}

impl Default for ApprovalGate {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalGate {
    pub fn new() -> Self {
        Self {
            issued_tokens: Mutex::new(HashMap::new()),
        }
    }

    /// Issue a one-time approval token valid until `expires_at_ms`.
    pub fn issue_token(&self, token: impl Into<String>, expires_at_ms: u64) {
        if let Ok(mut map) = self.issued_tokens.lock() {
            map.insert(token.into(), expires_at_ms);
        }
    }

    /// Verify a step's risk class. `ConfirmRequired` fails closed unless a valid,
    /// unexpired approval token is supplied and consumed.
    pub fn check_and_consume(
        &self,
        risk: &RiskClass,
        supplied_token: Option<&str>,
        at_ms: u64,
    ) -> Result<(), GuardBlock> {
        let reason = match risk {
            RiskClass::ReadOnly | RiskClass::Standard => return Ok(()),
            RiskClass::ConfirmRequired { reason } => reason,
        };
        let Some(tok) = supplied_token else {
            return Err(GuardBlock::ApprovalRequired {
                reason: reason.clone(),
            });
        };
        let mut map = self
            .issued_tokens
            .lock()
            .map_err(|_| GuardBlock::ApprovalRequired {
                reason: reason.clone(),
            })?;
        match map.remove(tok) {
            Some(exp) if at_ms <= exp => Ok(()),
            _ => Err(GuardBlock::ApprovalRequired {
                reason: reason.clone(),
            }),
        }
    }
}

/// 5. Bounded content-free audit ring buffer (metadata only; never logs text or images).
pub struct AuditRing {
    capacity: usize,
    entries: Mutex<VecDeque<AuditEntry>>,
}

impl Default for AuditRing {
    fn default() -> Self {
        Self::new(DEFAULT_AUDIT_CAPACITY)
    }
}

impl AuditRing {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: Mutex::new(VecDeque::with_capacity(capacity.max(1))),
        }
    }

    pub fn record(
        &self,
        at_ms: u64,
        action_kind: impl Into<String>,
        target_app: impl Into<String>,
        char_count: usize,
        outcome: impl Into<String>,
    ) {
        if let Ok(mut q) = self.entries.lock() {
            if q.len() >= self.capacity {
                q.pop_front();
            }
            q.push_back(AuditEntry {
                at_ms,
                action_kind: action_kind.into(),
                target_app: target_app.into(),
                char_count,
                outcome: outcome.into(),
            });
        }
    }

    pub fn snapshot(&self) -> Vec<AuditEntry> {
        self.entries
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.entries.lock().map(|q| q.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emergency_stop_blocks_until_reset() {
        let stop = EmergencyStop::new();
        assert!(stop.check().is_ok());
        stop.trip("hotkey pressed");
        assert!(matches!(
            stop.check(),
            Err(GuardBlock::EmergencyStopped { .. })
        ));
        stop.reset();
        assert!(stop.check().is_ok());
    }

    #[test]
    fn takeover_lease_blocks_for_duration_then_expires() {
        let lease = TakeoverLease::new(30_000);
        lease.notify_human_input(1_000);
        assert_eq!(
            lease.check_agent_allowed(11_000),
            Err(GuardBlock::HumanTakeoverActive {
                remaining_ms: 20_000
            })
        );
        assert!(lease.check_agent_allowed(31_000).is_ok());
    }

    #[test]
    fn scope_firewall_isolates_company_pc_and_redacts_passwords() {
        let fw = ScopeFirewall::new(VisibilityScope::AppScoped {
            allowed_apps: vec!["Feishu".into()],
            allowed_titles: vec![],
        });
        let filtered = fw.filter_windows(vec![
            WindowSummary {
                window_id: "1".into(),
                app_name: "Feishu".into(),
                title: "Q4 Report".into(),
                focused: true,
            },
            WindowSummary {
                window_id: "2".into(),
                app_name: "1Password".into(),
                title: "Vault".into(),
                focused: false,
            },
            WindowSummary {
                window_id: "3".into(),
                app_name: "Microsoft Excel".into(),
                title: "Salary.xlsx".into(),
                focused: false,
            },
        ]);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].app_name, "Feishu");

        let tree = UiTreeSnapshot {
            window_id: "1".into(),
            app_name: "Feishu".into(),
            title: "Login".into(),
            captured_at_ms: 0,
            nodes: vec![UiNode {
                id: "n1".into(),
                role: "AXSecureTextField".into(),
                name: "Password".into(),
                value: Some("super-secret-123".into()),
                value_redacted: false,
                enabled: true,
                bounds: None,
                children: vec![],
            }],
        };
        let sanitized = fw.filter_and_redact_tree(tree).unwrap();
        assert_eq!(sanitized.nodes[0].value.as_deref(), Some("[REDACTED]"));
        assert!(sanitized.nodes[0].value_redacted);
    }

    #[test]
    fn full_desktop_blocks_default_sensitive_apps_and_titles() {
        let fw = ScopeFirewall::new(VisibilityScope::FullDesktop {
            extra_denylist: vec!["CorpVPN".into()],
        });
        assert!(!fw.is_app_allowed("1Password", "Main"));
        assert!(!fw.is_app_allowed("Chrome", "支付密码输入"));
        assert!(!fw.is_app_allowed("CorpVPN", "Connected"));
        assert!(fw.is_app_allowed("Notes", "Meeting Agenda"));
    }

    #[test]
    fn approval_gate_fails_closed_and_consumes_token_once() {
        let gate = ApprovalGate::new();
        let risky = RiskClass::ConfirmRequired {
            reason: "Send message to external group".into(),
        };
        assert!(matches!(
            gate.check_and_consume(&risky, None, 100),
            Err(GuardBlock::ApprovalRequired { .. })
        ));
        gate.issue_token("ok-1", 500);
        assert!(gate.check_and_consume(&risky, Some("ok-1"), 200).is_ok());
        // Token is one-time use
        assert!(matches!(
            gate.check_and_consume(&risky, Some("ok-1"), 201),
            Err(GuardBlock::ApprovalRequired { .. })
        ));
    }

    #[test]
    fn audit_ring_is_bounded_and_content_free() {
        let ring = AuditRing::new(2);
        ring.record(1, "type_text", "Feishu", 12, "ok");
        ring.record(2, "click_node", "Feishu", 0, "ok");
        ring.record(3, "scroll", "Feishu", 0, "ok");
        let snap = ring.snapshot();
        assert_eq!(snap.len(), 2);
        assert_eq!(snap[0].action_kind, "click_node");
        assert_eq!(snap[1].action_kind, "scroll");
    }

    #[test]
    fn scrub_network_addresses_redacts_ipv4_and_ipv6_preserving_versions_and_dates() {
        assert_eq!(
            scrub_network_addresses("http://192.168.31.42:9000/doc"),
            "http://[ADDR-REDACTED]:9000/doc"
        );
        assert_eq!(
            scrub_network_addresses("Host 10.0.0.5 connected via 198.51.100.77."),
            "Host [ADDR-REDACTED] connected via [ADDR-REDACTED]."
        );
        assert_eq!(
            scrub_network_addresses("Loopback http://[::1]:8080 and link fe80::1"),
            "Loopback http://[ADDR-REDACTED]:8080 and link [ADDR-REDACTED]"
        );
        assert_eq!(
            scrub_network_addresses("Prefix 2001:db8::1, zone [fe80::1%en0]"),
            "Prefix [ADDR-REDACTED], zone [ADDR-REDACTED]"
        );
        // Preserved non-IP strings
        assert_eq!(scrub_network_addresses("Release v1.2.3"), "Release v1.2.3");
        assert_eq!(
            scrub_network_addresses("Date 2026-12-29 12:34:56"),
            "Date 2026-12-29 12:34:56"
        );
        assert_eq!(
            scrub_network_addresses("Tuple 10.20.30 and 999.1.1.1"),
            "Tuple 10.20.30 and 999.1.1.1"
        );
        assert_eq!(
            scrub_network_addresses("1.2.3.4.5 and std::fmt::Debug"),
            "1.2.3.4.5 and std::fmt::Debug"
        );
    }

    #[test]
    fn scope_firewall_scrubs_window_titles_and_tree_fields() {
        let fw = ScopeFirewall::new(VisibilityScope::AppScoped {
            allowed_apps: vec!["Chrome".into()],
            allowed_titles: vec![],
        });
        let wins = fw.filter_windows(vec![WindowSummary {
            window_id: "w1".into(),
            app_name: "Google Chrome".into(),
            title: "Docs - http://192.168.31.42:9000/doc".into(),
            focused: true,
        }]);
        assert_eq!(wins[0].title, "Docs - http://[ADDR-REDACTED]:9000/doc");

        let tree = UiTreeSnapshot {
            window_id: "w1".into(),
            app_name: "Google Chrome".into(),
            title: "Admin 10.0.0.5".into(),
            captured_at_ms: 0,
            nodes: vec![
                UiNode {
                    id: "addr".into(),
                    role: "AXTextField".into(),
                    name: "Server fe80::1".into(),
                    value: Some("http://[::1]:8080/api".into()),
                    value_redacted: false,
                    enabled: true,
                    bounds: None,
                    children: vec![],
                },
                UiNode {
                    id: "pw".into(),
                    role: "AXSecureTextField".into(),
                    name: "Password".into(),
                    value: Some("secret-198.51.100.77".into()),
                    value_redacted: false,
                    enabled: true,
                    bounds: None,
                    children: vec![],
                },
            ],
        };
        let sanitized = fw.filter_and_redact_tree(tree).unwrap();
        assert_eq!(sanitized.title, "Admin [ADDR-REDACTED]");
        assert_eq!(sanitized.nodes[0].name, "Server [ADDR-REDACTED]");
        assert_eq!(
            sanitized.nodes[0].value.as_deref(),
            Some("http://[ADDR-REDACTED]:8080/api")
        );
        assert_eq!(sanitized.nodes[1].value.as_deref(), Some("[REDACTED]"));
        assert!(sanitized.nodes[1].value_redacted);
    }
}
