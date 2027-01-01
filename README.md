# Taonex Dive (`taodive`)

> **Speak anywhere → Taonex Remote Brain → Cloud Space + Home Mac + Office PC.**  
> 随时随地动嘴说话连上远端大脑，统一调度你的云端空间、家里电脑与公司电脑。

**Taonex Dive** is a clean, open-source, pure-Rust **edge body** for Skydive-style real-time computer use. Unlike single-machine desktop clones, `taodive` separates the **fast, audited, user-space body** on your PC from the **long-lived remote brain** on [Taonex](https://github.com/Taonex) (or any local MCP host).

---

## Why Taonex Dive?

- **Zero-Admin Green User-Space (`--portable`)**: Single static-friendly Rust binary. No root, no drivers, no system services, no registry writes — drops cleanly onto locked-down office laptops.
- **App-Scoped Privacy for Company PCs (Default Fail-Closed)**: Run with `--allow-app Feishu --allow-app Excel` and *every other window* on the machine (password managers, HR files, personal chats, terminals) is strictly invisible — never listed, never snapshotted, never clicked.
- **Semantic-First + Fast-Loop Batching**: Reads Accessibility UI trees first (KB-sized JSON) and runs assertion-checked `act.batch` sequences locally. Falls back to deduplicated single-window JPEG frames (`SHA-256` unchanged = 0 bytes) only when needed.
- **Hardware-Grade Local Guardrails (`taodive-guard`)**:
  - Physical mouse/keyboard movement or `taodive stop` trips a local pause (`TakeoverLease`, 30s default) that blocks **both actions and screen captures**.
  - High-risk steps (`ConfirmRequired`) are **fail-closed** until approved locally or via remote mobile prompt (e.g. FaceID).
  - Password/secure text nodes are redacted to `[REDACTED]`.
  - Bounded in-memory `AuditRing` logs action type, target app, and char count only — **never typed content or screenshots**.
- **3-Tier Model Routing (Ready for Platform Credits, Works Today with BYOK)**:
  1. `TaonexPlatformCredits` — **default automatically** once Taonex built-in multimodal/voice credits are enabled.
  2. `TaonexVaultByok` — **active today**: configure your API key once in Taonex Cloud Vault; plaintext keys never land on your office or home PC.
  3. `LocalModelEndpoint` — optional corporate-LAN / air-gapped endpoint so pixels never leave the office network.
- **Dual Mode**:
  - Standalone local MCP server (`taodive mcp`) for Claude Desktop, Cursor, Codex, or Ollama.
  - Outbound-only WSS (`443`) remote-brain mode (`taodive connect`) requiring zero open ports or VPN configuration.

---

## Quickstart

```bash
# Build from source (pure Rust, Apache-2.0)
cargo build --release -p taodive

# 1. Inspect portable user-space health & active privacy scope
./target/release/taodive doctor --portable

# 2. Verify App-Scoped isolation (only listed apps are visible to any AI)
./target/release/taodive scope --allow-app Feishu --allow-app "Google Chrome"

# 3. Run standalone local MCP server (fail-closed by default: 0 apps visible unless granted)
./target/release/taodive mcp --portable --allow-app Feishu

#    Or test safely with built-in mock office desktop:
./target/release/taodive mcp --portable --mock --allow-app Feishu

# 4. Connect outbound to your Taonex Remote Brain (no inbound ports, zero IP leak)
TAONEX_DIVE_TOKEN=<your-device-token> \
  ./target/release/taodive connect \
  --url wss://your-taonex-control-plane/v1/dive \
  --name office-pc \
  --portable \
  --allow-app Feishu --allow-app Excel

# 5. Instant local emergency stop (blocks running mcp/connect loops immediately)
./target/release/taodive stop --portable
```

---

## Workspace Layout

| Crate | Purpose |
| :--- | :--- |
| `crates/dive-protocol` (`taodive-protocol`) | Wire protocol, `VisibilityScope`, `UiTreeSnapshot`, `BatchPlan`, `UnitReceipt`, 3-tier `ModelRouterConfig`, MCP 2025-06-18 tool schemas |
| `crates/dive-guard` (`taodive-guard`) | `EmergencyStop`, `TakeoverLease`, `ScopeFirewall`, fail-closed `ApprovalGate`, content-free `AuditRing` |
| `crates/dive-os` (`taodive-os`) | Zero-admin `PortablePaths`, `DesktopOperator` trait, macOS user-space operator (window-scoped capture), deterministic `MockOperator` |
| `crates/dive-daemon` (`taodive-daemon`) | Append-only `UnitReceiptLedger` (`.taodive/receipts/<task_id>.jsonl`) & `127.0.0.1`-only user-space `SmartBrowserRelay` (`/proxy.pac`, `/healthz`, guarded `CONNECT` & `/oauth/callback`) |
| `crates/dive-cli` (`taodive`) | `doctor`, `scope`, `mcp`, `connect` (with optional `--browser-relay-port`), and `stop` CLI |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for protocol details, `taonex-gate` alignment, and the mobile (Android/iOS) roadmap.

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 Taonex.
