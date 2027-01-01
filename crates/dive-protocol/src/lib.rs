//! Open wire protocol for **Taonex Dive (`taodive`)**.
//!
//! Defines semantic UI perception, SHA-256 deduplicated frame captures,
//! assertion-checked batch execution plans, company-PC `AppScoped` visibility rules,
//! 3-tier model credit routing, and MCP 2025-06-18 tool schemas.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const PROTOCOL_VERSION: &str = "2026-12-29";
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

/// JSON-RPC 2.0 notification method emitted when an individual task unit finishes locally.
pub const METHOD_DIVE_UNIT_RECEIPT: &str = "dive.unit_receipt";

/// JSON-RPC 2.0 notification method emitted upon WSS (re)connect to reconcile local unit checkpoints.
pub const METHOD_DIVE_RECONCILE_UNITS: &str = "dive.reconcile_units";

/// Built-in sensitive app denylist enforced in `FullDesktop` mode.
pub const DEFAULT_SENSITIVE_APPS: &[&str] = &[
    "1Password",
    "Bitwarden",
    "Keychain Access",
    "KeePassXC",
    "LastPass",
    "WeChat Pay",
    "Alipay",
];

/// Built-in sensitive window title keywords enforced in `FullDesktop` mode.
pub const DEFAULT_SENSITIVE_TITLE_KEYWORDS: &[&str] = &[
    "password",
    "passcode",
    "private key",
    "seed phrase",
    "密码",
    "钥匙串",
    "助记词",
    "支付密码",
];

/// Defines which windows and UI controls an AI agent is allowed to see and operate.
///
/// For company PCs, `AppScoped` is the default and fail-closed mode: an empty
/// `allowed_apps` and `allowed_titles` list exposes zero windows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum VisibilityScope {
    /// Strict allowlist mode for office/company laptops.
    /// Any window not matching `allowed_apps` (or `allowed_titles`) is strictly invisible.
    AppScoped {
        #[serde(default)]
        allowed_apps: Vec<String>,
        #[serde(default)]
        allowed_titles: Vec<String>,
    },
    /// Home-PC mode allowing desktop access except built-in sensitive password/payment apps.
    FullDesktop {
        #[serde(default)]
        extra_denylist: Vec<String>,
    },
}

impl Default for VisibilityScope {
    fn default() -> Self {
        Self::AppScoped {
            allowed_apps: Vec::new(),
            allowed_titles: Vec::new(),
        }
    }
}

/// Summary metadata of a visible OS window.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowSummary {
    pub window_id: String,
    pub app_name: String,
    pub title: String,
    #[serde(default)]
    pub focused: bool,
}

/// A compact semantic node from an OS accessibility tree.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UiNode {
    pub id: String,
    pub role: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default)]
    pub value_redacted: bool,
    #[serde(default)]
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bounds: Option<[i32; 4]>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<UiNode>,
}

/// Accessibility tree snapshot for a single window.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UiTreeSnapshot {
    pub window_id: String,
    pub app_name: String,
    pub title: String,
    pub captured_at_ms: u64,
    pub nodes: Vec<UiNode>,
}

/// Deduplicated screen frame capture. Identical consecutive frames transmit 0 image bytes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum FrameCapture {
    Changed {
        sha256: String,
        mime: String,
        width: u32,
        height: u32,
        data_b64: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        scoped_window_id: Option<String>,
    },
    Unchanged {
        sha256: String,
    },
}

/// Precondition checked locally before executing a step; aborts batch immediately on drift.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum StepAssertion {
    ExpectApp(String),
    ExpectTitleContains(String),
    ExpectNodeName(String),
}

/// Deterministic zero-LLM verbs executed directly on the edge device (`instantBypass`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "verb", rename_all = "snake_case")]
pub enum InstantVerb {
    FocusApp {
        app_name: String,
    },
    ClickNode {
        node_id: String,
    },
    ClickPoint {
        x: i32,
        y: i32,
        #[serde(default)]
        double: bool,
    },
    TypeText {
        text: String,
    },
    KeyCombo {
        keys: Vec<String>,
    },
    Scroll {
        dx: i32,
        dy: i32,
    },
    WaitMs {
        ms: u64,
    },
}

/// Risk classification enforced by `taodive-guard`'s fail-closed `ApprovalGate`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(tag = "level", rename_all = "snake_case")]
pub enum RiskClass {
    ReadOnly,
    #[default]
    Standard,
    ConfirmRequired {
        reason: String,
    },
}

/// One atomic step inside a `BatchPlan`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AtomicStep {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assertions: Vec<StepAssertion>,
    pub verb: InstantVerb,
    #[serde(default)]
    pub risk: RiskClass,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_token: Option<String>,
}

/// Idempotent unit-level checkpoint receipt persisted under
/// `<work_dir>/.taodive/receipts/<sanitized_task_id>.jsonl` and reconciled over WSS.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnitReceipt {
    #[serde(alias = "taskId")]
    pub task_id: String,
    #[serde(alias = "unitKey")]
    pub unit_key: String,
    #[serde(alias = "unitIndex")]
    pub unit_index: u32,
    #[serde(default, alias = "inputHash")]
    pub input_hash: String,
    #[serde(default, alias = "outputHash")]
    pub output_hash: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "artifactPath"
    )]
    pub artifact_path: Option<String>,
    #[serde(alias = "completedAt")]
    pub completed_at: String,
}

impl UnitReceipt {
    pub fn new(
        task_id: impl Into<String>,
        unit_key: impl Into<String>,
        unit_index: u32,
        input_hash: impl Into<String>,
        output_hash: impl Into<String>,
        artifact_path: Option<String>,
        completed_at: impl Into<String>,
    ) -> Self {
        Self {
            task_id: task_id.into(),
            unit_key: unit_key.into(),
            unit_index,
            input_hash: input_hash.into(),
            output_hash: output_hash.into(),
            artifact_path,
            completed_at: completed_at.into(),
        }
    }
}

/// JSON-RPC params payload for `dive.unit_receipt`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiveUnitReceiptParams {
    #[serde(flatten)]
    pub receipt: UnitReceipt,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "totalUnits")]
    pub total_units: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "unitLabel")]
    pub unit_label: Option<String>,
}

impl DiveUnitReceiptParams {
    pub fn new(receipt: UnitReceipt) -> Self {
        Self {
            receipt,
            total_units: None,
            unit_label: None,
        }
    }
}

/// JSON-RPC params payload for `dive.reconcile_units`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiveReconcileUnitsParams {
    #[serde(alias = "taskId")]
    pub task_id: String,
    pub receipts: Vec<UnitReceipt>,
    #[serde(alias = "nextUnitIndex")]
    pub next_unit_index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "totalUnits")]
    pub total_units: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "unitLabel")]
    pub unit_label: Option<String>,
}

/// Batch of micro-steps sent from the Remote Brain to minimize round-trip latency.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BatchPlan {
    pub plan_id: String,
    pub target_app: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_id: Option<String>,
    pub steps: Vec<AtomicStep>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "taskId")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "unitKey")]
    pub unit_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "unitIndex")]
    pub unit_index: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "artifactPath"
    )]
    pub artifact_path: Option<String>,
}

/// Result of executing a `BatchPlan`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BatchReport {
    pub plan_id: String,
    pub executed_steps: usize,
    pub aborted_at: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abort_reason: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skipped_completed_unit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_receipt: Option<UnitReceipt>,
}

/// 3-tier model routing for visual grounding and voice STT.
///
/// Priority 1 (`TaonexPlatformCredits`) automatically becomes the default once enabled;
/// today, Priority 2 (`TaonexVaultByok`) routes through the user's own API keys stored
/// safely in Taonex Cloud Vault so plaintext keys never touch the edge PC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "tier", rename_all = "snake_case")]
pub enum ModelSourceTier {
    /// Future default: built-in Taonex platform multimodal & voice credits.
    TaonexPlatformCredits { gateway_url: String },
    /// Current active default: user-configured API keys stored in Taonex Cloud Vault.
    TaonexVaultByok {
        gateway_url: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        provider_hint: Option<String>,
    },
    /// Optional air-gapped corporate LAN / localhost model so pixels never leave the office.
    LocalModelEndpoint { base_url: String, model: String },
}

/// Declarative configuration advertised during `dive.hello` and `taodive doctor`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelRouterConfig {
    pub gateway_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault_provider_hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_endpoint: Option<LocalEndpointSpec>,
    #[serde(default)]
    pub prefer_local_for_pixels: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalEndpointSpec {
    pub base_url: String,
    pub model: String,
}

impl Default for ModelRouterConfig {
    fn default() -> Self {
        Self {
            gateway_url: "https://taonex.cloud/v1/model-gateway".to_string(),
            vault_provider_hint: None,
            local_endpoint: None,
            prefer_local_for_pixels: false,
        }
    }
}

/// Resolves the active model tier cleanly:
/// - Air-gapped local endpoint wins if `prefer_local_for_pixels` is set and configured.
/// - Otherwise `TaonexPlatformCredits` wins immediately once available.
/// - Otherwise falls back to `TaonexVaultByok` (current active stage) if configured.
/// - Returns `None` if no tier is currently configured (semantic Accessibility-tree mode still works!).
pub fn resolve_active_tier(
    cfg: &ModelRouterConfig,
    platform_credits_available: bool,
    vault_key_configured: bool,
) -> Option<ModelSourceTier> {
    if cfg.prefer_local_for_pixels {
        if let Some(local) = &cfg.local_endpoint {
            return Some(ModelSourceTier::LocalModelEndpoint {
                base_url: local.base_url.clone(),
                model: local.model.clone(),
            });
        }
    }
    if platform_credits_available {
        return Some(ModelSourceTier::TaonexPlatformCredits {
            gateway_url: cfg.gateway_url.clone(),
        });
    }
    if vault_key_configured {
        return Some(ModelSourceTier::TaonexVaultByok {
            gateway_url: cfg.gateway_url.clone(),
            provider_hint: cfg.vault_provider_hint.clone(),
        });
    }
    cfg.local_endpoint
        .as_ref()
        .map(|local| ModelSourceTier::LocalModelEndpoint {
            base_url: local.base_url.clone(),
            model: local.model.clone(),
        })
}

/// Outbound handshake sent by `taodive connect` upon opening the WSS tunnel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiveHello {
    pub protocol_version: String,
    pub node_name: String,
    pub os: String,
    pub arch: String,
    pub portable: bool,
    pub scope: VisibilityScope,
    pub model_router: ModelRouterConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pair_code: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        alias = "completedReceipts"
    )]
    pub completed_receipts: Vec<UnitReceipt>,
}

/// Content-free audit entry stored in the bounded local ring buffer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub at_ms: u64,
    pub action_kind: String,
    pub target_app: String,
    pub char_count: usize,
    pub outcome: String,
}

/// Standard JSON-RPC 2.0 request / notification envelope used for both MCP stdio and remote WSS.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

impl JsonRpcRequest {
    /// Builds a JSON-RPC 2.0 notification (`id` omitted).
    pub fn notification(method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id: None,
            method: method.into(),
            params,
        }
    }

    /// Builds a `dive.unit_receipt` JSON-RPC 2.0 notification.
    pub fn unit_receipt_notification(params: &DiveUnitReceiptParams) -> Self {
        Self::notification(
            METHOD_DIVE_UNIT_RECEIPT,
            serde_json::to_value(params).unwrap_or(Value::Null),
        )
    }

    /// Builds a `dive.reconcile_units` JSON-RPC 2.0 notification.
    pub fn reconcile_units_notification(params: &DiveReconcileUnitsParams) -> Self {
        Self::notification(
            METHOD_DIVE_RECONCILE_UNITS,
            serde_json::to_value(params).unwrap_or(Value::Null),
        )
    }
}

/// Standard JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }
}

/// Returns the canonical MCP tool manifest exposed by `taodive mcp` and `taodive connect`.
pub fn mcp_tools_manifest() -> Vec<Value> {
    vec![
        json!({
            "name": "dive_status",
            "description": "Report device scope, emergency-stop state, takeover lease, active model credit tier, and recent content-free audit count.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "dive_list_windows",
            "description": "List visible windows after enforcing the local App-Scoped or denylist ScopeFirewall.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "dive_snapshot_tree",
            "description": "Read a compact Accessibility UI tree for an allowed window (secure/password fields are always redacted).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app_name": { "type": "string", "description": "Optional app name filter" }
                }
            }
        }),
        json!({
            "name": "dive_capture_frame",
            "description": "Capture a single allowed window frame with SHA-256 deduplication (unchanged frames return 0 image bytes).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "window_id": { "type": "string", "description": "Target window ID (must be allowed by active ScopeFirewall)" },
                    "prev_sha256": { "type": "string", "description": "Previous frame SHA-256 to skip unchanged frames" }
                },
                "required": ["window_id"]
            }
        }),
        json!({
            "name": "dive_exec_batch",
            "description": "Execute an assertion-checked batch of deterministic UI verbs locally. ConfirmRequired steps fail closed without a valid approval_token.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "plan": { "type": "object", "description": "BatchPlan payload matching taodive-protocol schema" }
                },
                "required": ["plan"]
            }
        }),
        json!({
            "name": "dive_set_scope",
            "description": "Restrict or update the active VisibilityScope (AppScoped vs FullDesktop).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scope": { "type": "object", "description": "VisibilityScope JSON object" }
                },
                "required": ["scope"]
            }
        }),
        json!({
            "name": "dive_emergency_stop",
            "description": "Immediately trip the local emergency stop blocking all subsequent captures and actions.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "reason": { "type": "string" }
                }
            }
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_scope_is_fail_closed_app_scoped() {
        assert_eq!(
            VisibilityScope::default(),
            VisibilityScope::AppScoped {
                allowed_apps: vec![],
                allowed_titles: vec![],
            }
        );
    }

    #[test]
    fn model_router_prefers_platform_credits_then_vault_byok() {
        let cfg = ModelRouterConfig {
            gateway_url: "https://gw.taonex.test".into(),
            vault_provider_hint: Some("gemini".into()),
            local_endpoint: Some(LocalEndpointSpec {
                base_url: "http://127.0.0.1:11434".into(),
                model: "qwen2.5-vl".into(),
            }),
            prefer_local_for_pixels: false,
        };

        // Future default: platform credits enabled
        assert_eq!(
            resolve_active_tier(&cfg, true, true),
            Some(ModelSourceTier::TaonexPlatformCredits {
                gateway_url: "https://gw.taonex.test".into()
            })
        );

        // Current active stage: platform credits off, user Vault BYOK configured
        assert_eq!(
            resolve_active_tier(&cfg, false, true),
            Some(ModelSourceTier::TaonexVaultByok {
                gateway_url: "https://gw.taonex.test".into(),
                provider_hint: Some("gemini".into()),
            })
        );

        // Air-gapped corporate LAN override
        let lan_cfg = ModelRouterConfig {
            prefer_local_for_pixels: true,
            ..cfg
        };
        assert_eq!(
            resolve_active_tier(&lan_cfg, true, true),
            Some(ModelSourceTier::LocalModelEndpoint {
                base_url: "http://127.0.0.1:11434".into(),
                model: "qwen2.5-vl".into(),
            })
        );
    }

    #[test]
    fn mcp_manifest_lists_all_seven_core_tools() {
        let names: Vec<&str> = mcp_tools_manifest()
            .into_iter()
            .filter_map(|v| v.get("name").and_then(|n| n.as_str()).map(String::from))
            .collect::<Vec<_>>()
            .leak()
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(
            names,
            vec![
                "dive_status",
                "dive_list_windows",
                "dive_snapshot_tree",
                "dive_capture_frame",
                "dive_exec_batch",
                "dive_set_scope",
                "dive_emergency_stop",
            ]
        );
    }

    #[test]
    fn unit_receipt_and_jsonrpc_notifications_round_trip_snake_and_camel_case() {
        let receipt = UnitReceipt::new(
            "task-99",
            "unit-18",
            18,
            "sha256:in-18",
            "sha256:out-18",
            Some("artifacts/slide-18.png".into()),
            "2027-01-01T15:30:00.000Z",
        );
        let unit_notif =
            JsonRpcRequest::unit_receipt_notification(&DiveUnitReceiptParams::new(receipt.clone()));
        assert_eq!(unit_notif.jsonrpc, "2.0");
        assert!(unit_notif.id.is_none());
        assert_eq!(unit_notif.method, METHOD_DIVE_UNIT_RECEIPT);
        assert_eq!(unit_notif.params["task_id"], json!("task-99"));
        assert_eq!(unit_notif.params["unit_key"], json!("unit-18"));
        assert_eq!(unit_notif.params["unit_index"], json!(18));

        let reconcile_params = DiveReconcileUnitsParams {
            task_id: "task-99".into(),
            receipts: vec![receipt],
            next_unit_index: 19,
            total_units: Some(20),
            unit_label: Some("slide".into()),
        };
        let reconcile_notif = JsonRpcRequest::reconcile_units_notification(&reconcile_params);
        assert!(reconcile_notif.id.is_none());
        assert_eq!(reconcile_notif.method, METHOD_DIVE_RECONCILE_UNITS);
        assert_eq!(reconcile_notif.params["next_unit_index"], json!(19));
        assert_eq!(
            reconcile_notif.params["receipts"][0]["unit_index"],
            json!(18)
        );

        // Deserializes camelCase payloads from TypeScript control-plane seamlessly
        let from_camel: UnitReceipt = serde_json::from_value(json!({
            "taskId": "task-99",
            "unitKey": "unit-19",
            "unitIndex": 19,
            "inputHash": "in-19",
            "outputHash": "out-19",
            "artifactPath": "artifacts/slide-19.png",
            "completedAt": "2027-01-01T15:31:00.000Z"
        }))
        .unwrap();
        assert_eq!(from_camel.task_id, "task-99");
        assert_eq!(from_camel.unit_key, "unit-19");
        assert_eq!(from_camel.unit_index, 19);
        assert_eq!(
            from_camel.artifact_path.as_deref(),
            Some("artifacts/slide-19.png")
        );
    }
}
