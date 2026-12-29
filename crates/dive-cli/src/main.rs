//! `taodive` — Open-source Skydive-style remote-brain desktop body CLI & MCP server.

use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use taodive_guard::{now_ms, ApprovalGate, AuditRing, EmergencyStop, ScopeFirewall, TakeoverLease};
use taodive_os::{default_operator, DesktopOperator, PortablePaths};
use taodive_protocol::{
    mcp_tools_manifest, resolve_active_tier, AtomicStep, BatchPlan, BatchReport, DiveHello,
    JsonRpcRequest, JsonRpcResponse, ModelRouterConfig, StepAssertion, VisibilityScope,
    MCP_PROTOCOL_VERSION, PROTOCOL_VERSION,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio_tungstenite::{connect_async, tungstenite::Message};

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
        url: String,
        #[arg(long, default_value = "my-pc")]
        name: String,
        #[arg(long, default_value = "TAONEX_DIVE_TOKEN")]
        token_env: String,
        #[arg(long)]
        pair: Option<String>,
        #[arg(long)]
        portable: bool,
        #[arg(long)]
        mock: bool,
        #[arg(long = "allow-app")]
        allow_app: Vec<String>,
        #[arg(long)]
        full_desktop: bool,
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

struct Runtime {
    paths: PortablePaths,
    operator: Box<dyn DesktopOperator>,
    stop: EmergencyStop,
    takeover: TakeoverLease,
    firewall: Mutex<ScopeFirewall>,
    approvals: ApprovalGate,
    audit: AuditRing,
    router: ModelRouterConfig,
}

impl Runtime {
    fn new(
        paths: PortablePaths,
        operator: Box<dyn DesktopOperator>,
        scope: VisibilityScope,
    ) -> Self {
        Self {
            paths,
            operator,
            stop: EmergencyStop::new(),
            takeover: TakeoverLease::default(),
            firewall: Mutex::new(ScopeFirewall::new(scope)),
            approvals: ApprovalGate::new(),
            audit: AuditRing::default(),
            router: ModelRouterConfig::default(),
        }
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
                    "protocol_version": PROTOCOL_VERSION,
                    "backend": self.operator.backend_name(),
                    "portable": self.paths.portable,
                    "stopped": self.stop.is_tripped() || self.paths.read_stop_flag().is_some(),
                    "scope": scope,
                    "model_router": self.router,
                    "active_model_tier": active_tier,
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
        let mut executed = 0usize;
        for (idx, step) in plan.steps.iter().enumerate() {
            if let Err(e) = self.check_guards() {
                return Ok(serde_json::to_value(BatchReport {
                    plan_id: plan.plan_id.clone(),
                    executed_steps: executed,
                    aborted_at: Some(idx),
                    abort_reason: Some(e),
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
                })
                .unwrap());
            }
            if let Err(e) = self.check_step_assertions(&plan.target_app, step) {
                return Ok(serde_json::to_value(BatchReport {
                    plan_id: plan.plan_id.clone(),
                    executed_steps: executed,
                    aborted_at: Some(idx),
                    abort_reason: Some(e),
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
        Ok(serde_json::to_value(BatchReport {
            plan_id: plan.plan_id.clone(),
            executed_steps: executed,
            aborted_at: None,
            abort_reason: None,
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

async fn run_connect(
    rt: Arc<Runtime>,
    wss_url: &str,
    node_name: &str,
    token_env: &str,
    pair_code: Option<String>,
) -> Result<()> {
    let parsed = url::Url::parse(wss_url).context("invalid --url")?;
    if parsed.scheme() != "wss" && parsed.scheme() != "ws" {
        anyhow::bail!("--url must use wss:// (or ws:// for local testing)");
    }
    let _token = std::env::var(token_env).ok();
    let (ws, _) = connect_async(wss_url)
        .await
        .with_context(|| format!("connect outbound to {wss_url}"))?;
    let (mut sink, mut stream) = ws.split();

    let scope = rt
        .firewall
        .lock()
        .map(|f| f.scope().clone())
        .unwrap_or_default();
    let hello = DiveHello {
        protocol_version: PROTOCOL_VERSION.to_string(),
        node_name: node_name.to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        portable: rt.paths.portable,
        scope,
        model_router: rt.router.clone(),
        pair_code,
    };
    sink.send(Message::Text(
        json!({ "type": "dive.hello", "payload": hello })
            .to_string()
            .into(),
    ))
    .await?;

    while let Some(frame) = stream.next().await {
        let msg = frame?;
        if let Message::Text(txt) = msg {
            if let Ok(req) = serde_json::from_str::<JsonRpcRequest>(&txt) {
                if let Some(resp) = rt.handle_rpc(req) {
                    sink.send(Message::Text(serde_json::to_string(&resp)?.into()))
                        .await?;
                }
            }
        }
    }
    Ok(())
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
        Commands::Mcp {
            portable,
            mock,
            allow_app,
            full_desktop,
        } => {
            let paths = PortablePaths::resolve(portable)?;
            paths.ensure_dir()?;
            let rt = Arc::new(Runtime::new(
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
            portable,
            mock,
            allow_app,
            full_desktop,
        } => {
            let paths = PortablePaths::resolve(portable)?;
            paths.ensure_dir()?;
            let rt = Arc::new(Runtime::new(
                paths,
                default_operator(mock),
                build_scope(allow_app, full_desktop),
            ));
            run_connect(rt, &url, &name, &token_env, pair).await?;
        }
    }
    Ok(())
}
