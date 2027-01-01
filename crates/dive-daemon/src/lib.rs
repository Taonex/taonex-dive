//! Daemon runtime primitives for **Taonex Dive (`taodive`)**:
//!
//! 1. [`ledger`] — Idempotent local unit checkpoint ledger persisting append-only JSONL
//!    receipts under `<work_dir>/.taodive/receipts/<sanitized_task_id>.jsonl` so interrupted
//!    multi-unit runs skip already-completed units locally and reconcile over WSS via
//!    `dive.reconcile_units` before resuming.
//! 2. [`relay`] — Zero-admin, zero-driver `127.0.0.1`-only user-space Smart Browser Relay
//!    (`/proxy.pac`, `/healthz`, guarded `CONNECT` / HTTP proxy, and `/oauth/callback`
//!    local OAuth callback capture & forwarding) with anti-abuse SSRF/port guards and
//!    zero raw server IP exposure.

pub mod ledger;
pub mod relay;

pub use ledger::{
    discover_work_dir_ledgers, format_utc_iso8601, now_iso8601, sanitize_task_id,
    UnitExecutionOutcome, UnitReceiptLedger,
};
pub use relay::{
    generate_pac_script, should_route_via_relay, validate_bind_addr, validate_relay_target,
    AsyncTunnelStream, BoxFuture, OAuthCallbackEvent, RelayAbuseError, RelayTunnelUpstream,
    SmartBrowserRelay, SmartBrowserRelayConfig, SmartBrowserRelayHandle, WssTunnelUpstream,
    DEFAULT_PROXIED_DOMAINS,
};
