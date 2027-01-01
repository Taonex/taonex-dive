# Taonex Dive Architecture

## 1. Design Goal

Enable a single remote AI brain (Taonex Cloud, accessible by voice from any phone or browser) to coordinate a user's **Cloud Space**, **Home Computer**, and **Office Computer** safely — without requiring administrator rights, inbound ports, or plaintext API keys on edge machines.

```
[Phone / Browser / Voice]
          │  HTTPS / WSS
          ▼
[Taonex Control Plane / Account Node]  ◄── 3-Tier Model Router:
   │  (Identity, Approvals, Memory)          1) TaonexPlatformCredits (future default)
   │                                         2) TaonexVaultByok (active today)
   ├─ Control WSS (JSON-RPC, tiny)           3) LocalModelEndpoint (air-gapped LAN)
   └─ Media Ticket ──► [taonex-gate] (per-host relay, zero IP leak to tenant)
                           │
                           │  Outbound-only 443 WSS (no open ports)
                           ▼
               [taodive on Office / Home PC]
                 ├─ dive-guard:  EmergencyStop · TakeoverLease · ScopeFirewall · ApprovalGate · AuditRing
                 ├─ dive-os:     PortablePaths · Accessibility Tree · Window-Scoped Capture
                 ├─ dive-daemon: UnitReceiptLedger (.taodive/receipts/*.jsonl) · 127.0.0.1 SmartBrowserRelay (/proxy.pac)
                 └─ dive-cli:    mcp (local) | connect (remote + --browser-relay-port) | scope | doctor | stop
```

## 2. Why Pure-Rust + Zero-Admin + App-Scoped?

1. **Trust & Auditability**: Users rightly distrust closed-source agents that can view their screens. Keeping the entire edge body open source under **Apache-2.0** makes every security boundary inspectable.
2. **Company-PC Survival**: Corporate laptops block unsigned drivers, admin installers, and inbound tunnels. `taodive --portable` lives entirely inside `./.taodive/` (user-space `0700` dir) and dials out over standard TLS port `443`.
3. **App-Scoped Privacy (Default Fail-Closed)**: Running `taodive mcp` or `taodive connect` without explicit `--allow-app` flags exposes **zero windows**. Even when apps are allowed, `ScopeFirewall` strips all other windows, redacts password/secure input fields, and drops denylisted vault/payment windows in `FullDesktop` mode.

## 3. Protocol Primitives (`taodive-protocol`)

| Method / Tool | Purpose | Guarded By |
| :--- | :--- | :--- |
| `dive_status` | Reports scope, guard state, active model tier, and recent content-free audit count | Read-only |
| `dive_list_windows` | Enumerates visible windows strictly filtered through `ScopeFirewall` | `TakeoverLease`, `EmergencyStop`, `ScopeFirewall` |
| `dive_snapshot_tree` | Returns compact semantic UI tree (password values redacted to `[REDACTED]`) | `TakeoverLease`, `EmergencyStop`, `ScopeFirewall` |
| `dive_capture_frame` | Single-window SHA-256 deduplicated capture (`Unchanged` returns 0 bytes) | `TakeoverLease`, `EmergencyStop`, `ScopeFirewall` |
| `dive_exec_batch` | Executes assertion-checked micro-steps (`ExpectApp` / `ExpectTitleContains` / `ExpectNodeName`) | All 5 guardrails (`ApprovalGate` fail-closed on `ConfirmRequired`) |
| `dive_set_scope` | Tightens or updates allowed apps (can be restricted from remote; expanding scope requires local user action in production UI) | `ScopeFirewall`, `EmergencyStop` |
| `dive_emergency_stop` | Immediately trips local pause flag until user resets locally | Always allowed |

## 4. Alignment with `taonex-gate`

- Control messages, batch plans, and approval cards are tiny JSON-RPC payloads carried over outbound WSS.
- High-bandwidth frames or future WebRTC video streams stay off `/v1/daemon` and ride a dedicated `taonex-gate` ticketed channel on the compute node so heavy media traffic can never starve daemon orchestration.
- The edge PC's public IP is never exposed to tenant sandboxes.

## 5. Multi-Platform Roadmap

| Platform | Phase | Mechanism |
| :--- | :--- | :--- |
| **macOS** | MVP (included) | User-space `osascript`/window metadata + `screencapture -x -o -l <window_id>` |
| **Windows / Linux** | Next | Native UI Automation / DXGI and AT-SPI2 / PipeWire behind `DesktopOperator` trait |
| **Android** | Phase 2 | Separate APK with `AccessibilityService` + `MediaProjection` H.264/WebRTC (4G/5G ready) |
| **iOS** | Phase 2 | Companion voice/approval controller (FaceID) + ReplayKit live co-pilot + optional Mac WDA bridge |
