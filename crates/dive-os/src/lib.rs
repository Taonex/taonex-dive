//! Zero-admin user-space OS backend for **Taonex Dive (`taodive`)**.
//!
//! - `PortablePaths`: keeps all state inside `./.taodive/` (portable green mode for
//!   locked-down company PCs) or the user config directory — never touches root paths,
//!   system services, drivers, or registry keys.
//! - `NodeCredentials`: paired remote-brain connection credentials stored at
//!   `<root>/node.json` (`0o600` on Unix).
//! - `DesktopOperator`: abstract OS perception/action surface used by `taodive mcp` and
//!   `taodive connect`.
//! - `MacOsUserSpaceOperator`: user-space macOS implementation using `osascript`
//!   (`System Events` + JXA `CoreGraphics`) and window-scoped `screencapture -x -o -l <id>`.
//! - `WindowsUserSpaceOperator`: user-space Windows implementation using PowerShell,
//!   `.NET CopyFromScreen`, and `user32.dll`/`WScript.Shell`.
//! - `LinuxUserSpaceOperator`: user-space Linux implementation using `wmctrl`, `xdotool`,
//!   and `import`/`grim` with graceful headless fallback.
//! - `MockOperator`: deterministic simulated office desktop for safe demos and CI tests.

use std::fs;
#[cfg(target_os = "macos")]
use std::path::Path;
use std::path::PathBuf;

use anyhow::{Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use taodive_guard::now_ms;
use taodive_protocol::{FrameCapture, InstantVerb, UiNode, UiTreeSnapshot, WindowSummary};

/// Paired remote-brain credentials persisted in user-space (`node.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeCredentials {
    pub url: String,
    pub name: String,
    pub token: String,
}

/// User-space runtime directory layout (zero root/admin privileges required).
#[derive(Debug, Clone)]
pub struct PortablePaths {
    pub root: PathBuf,
    pub portable: bool,
}

impl PortablePaths {
    pub fn resolve(force_portable: bool) -> Result<Self> {
        let env_portable = std::env::var("TAODIVE_PORTABLE")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let portable = force_portable || env_portable;
        let root = if portable {
            std::env::current_dir()
                .context("resolve cwd for portable directory")?
                .join(".taodive")
        } else {
            dirs::config_dir()
                .context("resolve user config directory")?
                .join("taodive")
        };
        Ok(Self { root, portable })
    }

    pub fn ensure_dir(&self) -> Result<()> {
        fs::create_dir_all(&self.root)
            .with_context(|| format!("create user-space dir {}", self.root.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.root, fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    pub fn stop_flag_path(&self) -> PathBuf {
        self.root.join("EMERGENCY_STOP")
    }

    pub fn write_stop_flag(&self, reason: &str) -> Result<()> {
        self.ensure_dir()?;
        fs::write(self.stop_flag_path(), reason)
            .with_context(|| format!("write stop flag {}", self.stop_flag_path().display()))
    }

    pub fn clear_stop_flag(&self) -> Result<()> {
        let p = self.stop_flag_path();
        if p.exists() {
            fs::remove_file(&p).with_context(|| format!("clear stop flag {}", p.display()))?;
        }
        Ok(())
    }

    pub fn read_stop_flag(&self) -> Option<String> {
        let p = self.stop_flag_path();
        fs::read_to_string(p).ok()
    }

    pub fn node_credentials_path(&self) -> PathBuf {
        self.root.join("node.json")
    }

    pub fn save_node_credentials(&self, creds: &NodeCredentials) -> Result<()> {
        self.ensure_dir()?;
        let path = self.node_credentials_path();
        let data = serde_json::to_vec_pretty(creds).context("serialize node credentials")?;
        fs::write(&path, data)
            .with_context(|| format!("write node credentials {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .with_context(|| format!("chmod 0600 {}", path.display()))?;
        }
        Ok(())
    }

    pub fn load_node_credentials(&self) -> Option<NodeCredentials> {
        let raw = fs::read_to_string(self.node_credentials_path()).ok()?;
        serde_json::from_str(&raw).ok()
    }
}

/// Abstract OS operator implemented per platform.
pub trait DesktopOperator: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn list_windows(&self) -> Result<Vec<WindowSummary>>;
    fn snapshot_tree(&self, app_filter: Option<&str>) -> Result<UiTreeSnapshot>;
    fn capture_frame(&self, window_id: &str, prev_sha256: Option<&str>) -> Result<FrameCapture>;
    fn execute_verb(&self, verb: &InstantVerb) -> Result<()>;
}

/// Computes SHA-256 hex digest for frame deduplication.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Builds a deduplicated `FrameCapture`, returning `Unchanged` when hash matches `prev`.
pub fn deduplicate_frame(
    bytes: &[u8],
    mime: &str,
    width: u32,
    height: u32,
    scoped_window_id: Option<String>,
    prev_sha256: Option<&str>,
) -> FrameCapture {
    let digest = sha256_hex(bytes);
    if prev_sha256 == Some(digest.as_str()) {
        return FrameCapture::Unchanged { sha256: digest };
    }
    FrameCapture::Changed {
        sha256: digest,
        mime: mime.to_string(),
        width,
        height,
        data_b64: base64::engine::general_purpose::STANDARD.encode(bytes),
        scoped_window_id,
    }
}

/// Deterministic mock desktop representing a typical office PC with both allowed
/// work apps (`Feishu`, `Google Chrome`) and sensitive apps (`1Password`, `Terminal`, `Salary.xlsx`).
pub struct MockOperator;

impl DesktopOperator for MockOperator {
    fn backend_name(&self) -> &'static str {
        "mock"
    }

    fn list_windows(&self) -> Result<Vec<WindowSummary>> {
        Ok(vec![
            WindowSummary {
                window_id: "win-feishu-1".into(),
                app_name: "Feishu".into(),
                title: "Q4 Sales Sync - Feishu".into(),
                focused: true,
            },
            WindowSummary {
                window_id: "win-excel-2".into(),
                app_name: "Microsoft Excel".into(),
                title: "Salary.xlsx".into(),
                focused: false,
            },
            WindowSummary {
                window_id: "win-1pass-3".into(),
                app_name: "1Password".into(),
                title: "Private Vault".into(),
                focused: false,
            },
            WindowSummary {
                window_id: "win-term-4".into(),
                app_name: "Terminal".into(),
                title: "zsh — ssh prod".into(),
                focused: false,
            },
        ])
    }

    fn snapshot_tree(&self, app_filter: Option<&str>) -> Result<UiTreeSnapshot> {
        let windows = self.list_windows()?;
        let target = if let Some(filter) = app_filter {
            let fl = filter.to_lowercase();
            windows
                .into_iter()
                .find(|w| w.app_name.to_lowercase().contains(&fl))
        } else {
            windows.into_iter().next()
        }
        .context("no matching window in mock desktop")?;

        Ok(UiTreeSnapshot {
            window_id: target.window_id,
            app_name: target.app_name,
            title: target.title,
            captured_at_ms: now_ms(),
            nodes: vec![
                UiNode {
                    id: "search-box".into(),
                    role: "AXTextField".into(),
                    name: "Search chats".into(),
                    value: Some("Q4 report".into()),
                    value_redacted: false,
                    enabled: true,
                    bounds: Some([120, 80, 320, 34]),
                    children: vec![],
                },
                UiNode {
                    id: "api-key-field".into(),
                    role: "AXSecureTextField".into(),
                    name: "Password".into(),
                    value: Some("sk-must-be-redacted".into()),
                    value_redacted: false,
                    enabled: true,
                    bounds: Some([120, 140, 320, 34]),
                    children: vec![],
                },
                UiNode {
                    id: "send-btn".into(),
                    role: "AXButton".into(),
                    name: "Send".into(),
                    value: None,
                    value_redacted: false,
                    enabled: true,
                    bounds: Some([460, 420, 72, 32]),
                    children: vec![],
                },
            ],
        })
    }

    fn capture_frame(&self, window_id: &str, prev_sha256: Option<&str>) -> Result<FrameCapture> {
        let synthetic = format!("MOCK_FRAME:{window_id}");
        Ok(deduplicate_frame(
            synthetic.as_bytes(),
            "image/png",
            1280,
            720,
            Some(window_id.to_string()),
            prev_sha256,
        ))
    }

    fn execute_verb(&self, _verb: &InstantVerb) -> Result<()> {
        Ok(())
    }
}

/// Best-effort user-space macOS operator (zero root, no driver installation).
#[cfg(target_os = "macos")]
pub struct MacOsUserSpaceOperator;

#[cfg(target_os = "macos")]
impl MacOsUserSpaceOperator {
    fn escape_applescript(s: &str) -> String {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace(['\r', '\n'], " ")
    }

    fn run_osascript(script: &str) -> Result<String> {
        let out = std::process::Command::new("osascript")
            .arg("-e")
            .arg(script)
            .output()
            .context("invoke osascript")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!("osascript failed (check macOS Accessibility permission): {err}");
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn run_jxa(script: &str) -> Result<String> {
        let out = std::process::Command::new("osascript")
            .args(["-l", "JavaScript", "-e", script])
            .output()
            .context("invoke osascript JXA")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!("JXA failed (check macOS Accessibility permission): {err}");
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn key_code_for_name(key: &str) -> Option<u16> {
        match key.to_ascii_lowercase().as_str() {
            "return" | "enter" => Some(36),
            "tab" => Some(48),
            "space" => Some(49),
            "delete" | "backspace" => Some(51),
            "escape" | "esc" => Some(53),
            "left" => Some(123),
            "right" => Some(124),
            "down" => Some(125),
            "up" => Some(126),
            "home" => Some(115),
            "end" => Some(119),
            "pageup" => Some(116),
            "pagedown" => Some(121),
            "forwarddelete" => Some(117),
            _ => None,
        }
    }
}

#[cfg(target_os = "macos")]
impl DesktopOperator for MacOsUserSpaceOperator {
    fn backend_name(&self) -> &'static str {
        "macos-userspace"
    }

    fn list_windows(&self) -> Result<Vec<WindowSummary>> {
        let script = r#"
tell application "System Events"
  set frontName to name of first application process whose frontmost is true
  set out to {}
  repeat with p in (every application process whose background only is false)
    set pName to name of p
    try
      repeat with w in (every window of p)
        set wName to name of w
        set wId to ""
        try
          set wId to (value of attribute "AXWindowNumber" of w) as text
        end try
        set isFront to "0"
        if pName is frontName then set isFront to "1"
        set end of out to (pName & "\t" & wName & "\t" & wId & "\t" & isFront)
      end repeat
    end try
  end repeat
  set AppleScript's text item delimiters to linefeed
  return out as text
end tell
"#;
        let raw = Self::run_osascript(script)?;
        let mut windows = Vec::new();
        for (idx, line) in raw.lines().enumerate() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() < 2 {
                continue;
            }
            let app_name = parts[0].trim().to_string();
            let title = parts[1].trim().to_string();
            let win_id = parts
                .get(2)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(String::from)
                .unwrap_or_else(|| format!("mac-{idx}"));
            let focused = parts.get(3).map(|s| *s == "1").unwrap_or(false);
            windows.push(WindowSummary {
                window_id: win_id,
                app_name,
                title,
                focused,
            });
        }
        Ok(windows)
    }

    fn snapshot_tree(&self, app_filter: Option<&str>) -> Result<UiTreeSnapshot> {
        let windows = self.list_windows()?;
        let target = if let Some(filter) = app_filter {
            let fl = filter.to_lowercase();
            windows
                .into_iter()
                .find(|w| w.app_name.to_lowercase().contains(&fl))
        } else {
            windows
                .iter()
                .find(|w| w.focused)
                .cloned()
                .or_else(|| windows.into_iter().next())
        }
        .context("no accessible matching window found")?;

        let app_esc = Self::escape_applescript(&target.app_name);
        let script = format!(
            r#"
tell application "System Events"
  tell process "{app_esc}"
    if (count of windows) is 0 then return ""
    set w to front window
    set queue to (UI elements of w)
    set out to {{}}
    set idx to 0
    repeat while (count of queue) > 0 and idx < 60
      set el to item 1 of queue
      if (count of queue) > 1 then
        set queue to items 2 thru -1 of queue
      else
        set queue to {{}}
      end if
      try
        set r to role of el
        set n to ""
        try
          set nv to name of el
          if nv is not missing value then set n to nv as text
        end try
        if n is "" then
          try
            set dv to description of el
            if dv is not missing value then set n to dv as text
          end try
        end if
        set px to 0
        set py to 0
        try
          set pos to position of el
          set px to item 1 of pos
          set py to item 2 of pos
        end try
        set sw to 0
        set sh to 0
        try
          set sz to size of el
          set sw to item 1 of sz
          set sh to item 2 of sz
        end try
        set en to "1"
        try
          if (enabled of el) is false then set en to "0"
        end try
        set n to my replaceChars(n, tab, " ")
        set n to my replaceChars(n, linefeed, " ")
        set end of out to (r & tab & n & tab & (px as text) & tab & (py as text) & tab & (sw as text) & tab & (sh as text) & tab & en)
        set idx to idx + 1
        if idx < 60 and (count of queue) < 120 then
          try
            set kids to UI elements of el
            repeat with k in kids
              if (count of queue) < 120 then set end of queue to k
            end repeat
          end try
        end if
      end try
    end repeat
    set AppleScript's text item delimiters to linefeed
    return out as text
  end tell
end tell
on replaceChars(txt, srch, repl)
  set AppleScript's text item delimiters to srch
  set parts to text items of txt
  set AppleScript's text item delimiters to repl
  set res to parts as text
  set AppleScript's text item delimiters to ""
  return res
end replaceChars
"#
        );

        let mut nodes = Vec::new();
        if let Ok(raw) = Self::run_osascript(&script) {
            for (idx, line) in raw.lines().take(60).enumerate() {
                let parts: Vec<&str> = line.split('\t').collect();
                if parts.len() < 7 {
                    continue;
                }
                let role = parts[0].trim().to_string();
                let name = parts[1].trim().to_string();
                let x = parts[2].trim().parse::<i32>().unwrap_or(0);
                let y = parts[3].trim().parse::<i32>().unwrap_or(0);
                let w = parts[4].trim().parse::<i32>().unwrap_or(0);
                let h = parts[5].trim().parse::<i32>().unwrap_or(0);
                let enabled = parts[6].trim() != "0";
                let id = if name.is_empty() {
                    format!("node-{idx}")
                } else {
                    format!("node-{idx}:{}", name.chars().take(32).collect::<String>())
                };
                nodes.push(UiNode {
                    id,
                    role,
                    name,
                    value: None,
                    value_redacted: false,
                    enabled,
                    bounds: Some([x, y, w, h]),
                    children: vec![],
                });
            }
        }

        Ok(UiTreeSnapshot {
            window_id: target.window_id,
            app_name: target.app_name,
            title: target.title,
            captured_at_ms: now_ms(),
            nodes,
        })
    }

    fn capture_frame(&self, window_id: &str, prev_sha256: Option<&str>) -> Result<FrameCapture> {
        // Zero-disk-persistence single-window capture: temp file is deleted immediately on drop.
        let tmp = tempfile::Builder::new()
            .prefix("taodive-frame-")
            .suffix(".png")
            .tempfile()
            .context("create temp frame file")?;
        let path: &Path = tmp.path();
        let status = std::process::Command::new("screencapture")
            .args(["-x", "-o", "-l", window_id])
            .arg(path)
            .status()
            .context("invoke macOS screencapture")?;
        if !status.success() {
            anyhow::bail!(
                "window-scoped screencapture failed for window_id={window_id} (check Screen Recording permission)"
            );
        }
        let bytes = fs::read(path).context("read captured window frame")?;
        Ok(deduplicate_frame(
            &bytes,
            "image/png",
            0,
            0,
            Some(window_id.to_string()),
            prev_sha256,
        ))
    }

    fn execute_verb(&self, verb: &InstantVerb) -> Result<()> {
        match verb {
            InstantVerb::FocusApp { app_name } => {
                let escaped = Self::escape_applescript(app_name);
                let _ =
                    Self::run_osascript(&format!("tell application \"{escaped}\" to activate"))?;
                Ok(())
            }
            InstantVerb::ClickPoint { x, y, double } => {
                let clicks = if *double { 2 } else { 1 };
                let script = format!(
                    r#"
ObjC.import('CoreGraphics');
var pt = $.CGPointMake({x}, {y});
for (var i = 1; i <= {clicks}; i++) {{
  var down = $.CGEventCreateMouseEvent(null, $.kCGEventLeftMouseDown, pt, $.kCGMouseButtonLeft);
  $.CGEventSetIntegerValueField(down, $.kCGMouseEventClickState, i);
  $.CGEventPost($.kCGHIDEventTap, down);
  var up = $.CGEventCreateMouseEvent(null, $.kCGEventLeftMouseUp, pt, $.kCGMouseButtonLeft);
  $.CGEventSetIntegerValueField(up, $.kCGMouseEventClickState, i);
  $.CGEventPost($.kCGHIDEventTap, up);
}}
"#
                );
                let _ = Self::run_jxa(&script)?;
                Ok(())
            }
            InstantVerb::ClickNode { node_id } => {
                let target_name = node_id
                    .split_once(':')
                    .map(|(_, rest)| rest)
                    .unwrap_or(node_id);
                let escaped = Self::escape_applescript(target_name);
                let script = format!(
                    r#"
tell application "System Events"
  set frontProc to first application process whose frontmost is true
  tell frontProc
    set w to front window
    set matches to (every UI element of w whose name is "{escaped}")
    if (count of matches) > 0 then
      click item 1 of matches
      return "ok"
    end if
    set matches to (every UI element of entire contents of w whose name is "{escaped}")
    if (count of matches) > 0 then
      click item 1 of matches
      return "ok"
    end if
  end tell
end tell
error "UI node not found: {escaped}"
"#
                );
                let _ = Self::run_osascript(&script)?;
                Ok(())
            }
            InstantVerb::TypeText { text } => {
                let mut lines = Vec::new();
                for (idx, chunk) in text.split('\n').enumerate() {
                    if idx > 0 {
                        lines.push("key code 36".to_string());
                    }
                    if !chunk.is_empty() {
                        let escaped = chunk
                            .replace('\\', "\\\\")
                            .replace('"', "\\\"")
                            .replace('\r', "");
                        lines.push(format!("keystroke \"{escaped}\""));
                    }
                }
                if !lines.is_empty() {
                    let body = lines.join("\n  ");
                    let script = format!("tell application \"System Events\"\n  {body}\nend tell");
                    let _ = Self::run_osascript(&script)?;
                }
                Ok(())
            }
            InstantVerb::KeyCombo { keys } => {
                if keys.is_empty() {
                    return Ok(());
                }
                let mut modifiers = Vec::new();
                let mut main_key: Option<&str> = None;
                for k in keys {
                    match k.to_ascii_lowercase().as_str() {
                        "cmd" | "command" | "super" | "meta" => modifiers.push("command down"),
                        "ctrl" | "control" => modifiers.push("control down"),
                        "alt" | "opt" | "option" => modifiers.push("option down"),
                        "shift" => modifiers.push("shift down"),
                        _ => main_key = Some(k.as_str()),
                    }
                }
                let using_clause = if modifiers.is_empty() {
                    String::new()
                } else {
                    format!(" using {{{}}}", modifiers.join(", "))
                };
                if let Some(key) = main_key {
                    let cmd = if let Some(code) = Self::key_code_for_name(key) {
                        format!("key code {code}{using_clause}")
                    } else {
                        let escaped = Self::escape_applescript(key);
                        format!("keystroke \"{escaped}\"{using_clause}")
                    };
                    let script = format!("tell application \"System Events\" to {cmd}");
                    let _ = Self::run_osascript(&script)?;
                }
                Ok(())
            }
            InstantVerb::Scroll { dx, dy } => {
                let script = format!(
                    r#"
ObjC.import('CoreGraphics');
var ev = $.CGEventCreateScrollWheelEvent(null, 0, 2, {dy}, {dx});
$.CGEventPost($.kCGHIDEventTap, ev);
"#
                );
                let _ = Self::run_jxa(&script)?;
                Ok(())
            }
            InstantVerb::WaitMs { ms } => {
                std::thread::sleep(std::time::Duration::from_millis((*ms).min(10_000)));
                Ok(())
            }
        }
    }
}

/// Best-effort user-space Windows operator using PowerShell, `.NET CopyFromScreen`,
/// and `user32.dll` / `WScript.Shell` (zero admin rights or driver installation).
#[cfg(target_os = "windows")]
pub struct WindowsUserSpaceOperator;

#[cfg(target_os = "windows")]
impl WindowsUserSpaceOperator {
    fn escape_ps(s: &str) -> String {
        s.replace('\'', "''")
    }

    fn escape_sendkeys(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for ch in s.chars() {
            match ch {
                '+' | '^' | '%' | '~' | '(' | ')' | '{' | '}' | '[' | ']' => {
                    out.push('{');
                    out.push(ch);
                    out.push('}');
                }
                '\n' => out.push_str("{ENTER}"),
                '\r' => {}
                '\t' => out.push_str("{TAB}"),
                other => out.push(other),
            }
        }
        out
    }

    fn run_powershell(script: &str) -> Result<String> {
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            .context("invoke powershell")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!("powershell failed: {err}");
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }
}

#[cfg(target_os = "windows")]
impl DesktopOperator for WindowsUserSpaceOperator {
    fn backend_name(&self) -> &'static str {
        "windows-userspace"
    }

    fn list_windows(&self) -> Result<Vec<WindowSummary>> {
        let script = r#"Get-Process | Where-Object { $_.MainWindowTitle } | ForEach-Object { "$($_.MainWindowHandle)`t$($_.ProcessName)`t$($_.MainWindowTitle)" }"#;
        let raw = Self::run_powershell(script).unwrap_or_default();
        let mut windows = Vec::new();
        for (idx, line) in raw.lines().enumerate() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() < 3 {
                continue;
            }
            windows.push(WindowSummary {
                window_id: parts[0].trim().to_string(),
                app_name: parts[1].trim().to_string(),
                title: parts[2].trim().to_string(),
                focused: idx == 0,
            });
        }
        Ok(windows)
    }

    fn snapshot_tree(&self, app_filter: Option<&str>) -> Result<UiTreeSnapshot> {
        let windows = self.list_windows()?;
        let target = if let Some(filter) = app_filter {
            let fl = filter.to_lowercase();
            windows
                .into_iter()
                .find(|w| w.app_name.to_lowercase().contains(&fl))
        } else {
            windows
                .iter()
                .find(|w| w.focused)
                .cloned()
                .or_else(|| windows.into_iter().next())
        }
        .context("no accessible matching window found")?;

        Ok(UiTreeSnapshot {
            window_id: target.window_id,
            app_name: target.app_name,
            title: target.title,
            captured_at_ms: now_ms(),
            nodes: vec![],
        })
    }

    fn capture_frame(&self, window_id: &str, prev_sha256: Option<&str>) -> Result<FrameCapture> {
        let hwnd: i64 = window_id
            .trim()
            .parse()
            .context("window_id must be a numeric HWND on Windows")?;
        let tmp = tempfile::Builder::new()
            .prefix("taodive-frame-")
            .suffix(".png")
            .tempfile()
            .context("create temp frame file")?;
        let path_esc = Self::escape_ps(&tmp.path().to_string_lossy());
        let script = format!(
            r#"
Add-Type -AssemblyName System.Drawing
Add-Type -MemberDefinition '
[System.Runtime.InteropServices.DllImport("user32.dll")]
public static extern bool GetWindowRect(System.IntPtr hWnd, out RECT lpRect);
public struct RECT {{ public int Left; public int Top; public int Right; public int Bottom; }}
' -Name WinRect -Namespace Taodive
$r = New-Object Taodive.WinRect+RECT
if (-not [Taodive.WinRect]::GetWindowRect([IntPtr]{hwnd}, [ref]$r)) {{ exit 1 }}
$w = [Math]::Max(1, $r.Right - $r.Left)
$h = [Math]::Max(1, $r.Bottom - $r.Top)
$bmp = New-Object System.Drawing.Bitmap($w, $h)
$gfx = [System.Drawing.Graphics]::FromImage($bmp)
$gfx.CopyFromScreen($r.Left, $r.Top, 0, 0, $bmp.Size)
$bmp.Save('{path_esc}', [System.Drawing.Imaging.ImageFormat]::Png)
$gfx.Dispose(); $bmp.Dispose()
"#
        );
        Self::run_powershell(&script)?;
        let bytes = fs::read(tmp.path()).context("read captured window frame")?;
        Ok(deduplicate_frame(
            &bytes,
            "image/png",
            0,
            0,
            Some(window_id.to_string()),
            prev_sha256,
        ))
    }

    fn execute_verb(&self, verb: &InstantVerb) -> Result<()> {
        match verb {
            InstantVerb::FocusApp { app_name } => {
                let app_esc = Self::escape_ps(app_name);
                let script = format!(
                    r#"$ws = New-Object -ComObject WScript.Shell; $null = $ws.AppActivate('{app_esc}')"#
                );
                let _ = Self::run_powershell(&script)?;
                Ok(())
            }
            InstantVerb::ClickPoint { x, y, double } => {
                let clicks = if *double { 2 } else { 1 };
                let script = format!(
                    r#"
Add-Type -MemberDefinition '
[System.Runtime.InteropServices.DllImport("user32.dll")]
public static extern bool SetCursorPos(int X, int Y);
[System.Runtime.InteropServices.DllImport("user32.dll")]
public static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, int dwExtraInfo);
' -Name WinMouse -Namespace Taodive
[Taodive.WinMouse]::SetCursorPos({x}, {y}) | Out-Null
for ($i = 0; $i -lt {clicks}; $i++) {{
  [Taodive.WinMouse]::mouse_event(0x0002, 0, 0, 0, 0)
  [Taodive.WinMouse]::mouse_event(0x0004, 0, 0, 0, 0)
}}
"#
                );
                let _ = Self::run_powershell(&script)?;
                Ok(())
            }
            InstantVerb::ClickNode { .. } => {
                anyhow::bail!("ClickNode requires UI Automation on Windows (use ClickPoint)");
            }
            InstantVerb::TypeText { text } => {
                let keys = Self::escape_ps(&Self::escape_sendkeys(text));
                let script =
                    format!(r#"$ws = New-Object -ComObject WScript.Shell; $ws.SendKeys('{keys}')"#);
                let _ = Self::run_powershell(&script)?;
                Ok(())
            }
            InstantVerb::KeyCombo { keys } => {
                let mut prefix = String::new();
                let mut main = String::new();
                for k in keys {
                    match k.to_ascii_lowercase().as_str() {
                        "ctrl" | "control" => prefix.push('^'),
                        "alt" | "opt" | "option" => prefix.push('%'),
                        "shift" => prefix.push('+'),
                        "enter" | "return" => main = "{ENTER}".to_string(),
                        "tab" => main = "{TAB}".to_string(),
                        "esc" | "escape" => main = "{ESC}".to_string(),
                        "backspace" | "delete" => main = "{BACKSPACE}".to_string(),
                        "up" => main = "{UP}".to_string(),
                        "down" => main = "{DOWN}".to_string(),
                        "left" => main = "{LEFT}".to_string(),
                        "right" => main = "{RIGHT}".to_string(),
                        other => main = Self::escape_sendkeys(other),
                    }
                }
                if !main.is_empty() {
                    let combo = Self::escape_ps(&format!("{prefix}{main}"));
                    let script = format!(
                        r#"$ws = New-Object -ComObject WScript.Shell; $ws.SendKeys('{combo}')"#
                    );
                    let _ = Self::run_powershell(&script)?;
                }
                Ok(())
            }
            InstantVerb::Scroll { dx, dy } => {
                let script = format!(
                    r#"
Add-Type -MemberDefinition '
[System.Runtime.InteropServices.DllImport("user32.dll")]
public static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, int dwExtraInfo);
' -Name WinScroll -Namespace Taodive
if ({dy} -ne 0) {{ [Taodive.WinScroll]::mouse_event(0x0800, 0, 0, {dy}, 0) }}
if ({dx} -ne 0) {{ [Taodive.WinScroll]::mouse_event(0x1000, 0, 0, {dx}, 0) }}
"#
                );
                let _ = Self::run_powershell(&script)?;
                Ok(())
            }
            InstantVerb::WaitMs { ms } => {
                std::thread::sleep(std::time::Duration::from_millis((*ms).min(10_000)));
                Ok(())
            }
        }
    }
}

/// Best-effort user-space Linux operator using `wmctrl`, `xdotool`, and `import`/`grim`.
/// Gracefully falls back when running headless (no X11/Wayland display).
#[cfg(target_os = "linux")]
pub struct LinuxUserSpaceOperator;

#[cfg(target_os = "linux")]
impl LinuxUserSpaceOperator {
    fn run_cmd(program: &str, args: &[&str]) -> Result<String> {
        let out = std::process::Command::new(program)
            .args(args)
            .output()
            .with_context(|| format!("invoke {program}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!("{program} failed: {err}");
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn xdotool_key(key: &str) -> String {
        match key.to_ascii_lowercase().as_str() {
            "cmd" | "command" | "super" | "meta" => "super".to_string(),
            "ctrl" | "control" => "ctrl".to_string(),
            "alt" | "opt" | "option" => "alt".to_string(),
            "shift" => "shift".to_string(),
            "enter" | "return" => "Return".to_string(),
            "esc" | "escape" => "Escape".to_string(),
            "tab" => "Tab".to_string(),
            "space" => "space".to_string(),
            "backspace" | "delete" => "BackSpace".to_string(),
            "up" => "Up".to_string(),
            "down" => "Down".to_string(),
            "left" => "Left".to_string(),
            "right" => "Right".to_string(),
            other => other.to_string(),
        }
    }
}

#[cfg(target_os = "linux")]
impl DesktopOperator for LinuxUserSpaceOperator {
    fn backend_name(&self) -> &'static str {
        "linux-userspace"
    }

    fn list_windows(&self) -> Result<Vec<WindowSummary>> {
        let raw = match Self::run_cmd("wmctrl", &["-l", "-x"]) {
            Ok(out) => out,
            Err(_) => return Ok(vec![]),
        };
        let mut windows = Vec::new();
        for (idx, line) in raw.lines().enumerate() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            let win_id = parts[0].to_string();
            let app_name = parts[2]
                .split('.')
                .next_back()
                .unwrap_or(parts[2])
                .to_string();
            let title = parts[4..].join(" ");
            windows.push(WindowSummary {
                window_id: win_id,
                app_name,
                title,
                focused: idx == 0,
            });
        }
        Ok(windows)
    }

    fn snapshot_tree(&self, app_filter: Option<&str>) -> Result<UiTreeSnapshot> {
        let windows = self.list_windows()?;
        let target = if let Some(filter) = app_filter {
            let fl = filter.to_lowercase();
            windows
                .into_iter()
                .find(|w| w.app_name.to_lowercase().contains(&fl))
        } else {
            windows
                .iter()
                .find(|w| w.focused)
                .cloned()
                .or_else(|| windows.into_iter().next())
        }
        .context("no accessible matching window found (or display is headless)")?;

        Ok(UiTreeSnapshot {
            window_id: target.window_id,
            app_name: target.app_name,
            title: target.title,
            captured_at_ms: now_ms(),
            nodes: vec![],
        })
    }

    fn capture_frame(&self, window_id: &str, prev_sha256: Option<&str>) -> Result<FrameCapture> {
        let tmp = tempfile::Builder::new()
            .prefix("taodive-frame-")
            .suffix(".png")
            .tempfile()
            .context("create temp frame file")?;
        let path_str = tmp.path().to_string_lossy().to_string();

        let import_ok = std::process::Command::new("import")
            .args(["-window", window_id, &path_str])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

        if !import_ok {
            let grim_ok = std::process::Command::new("grim")
                .arg(&path_str)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !grim_ok {
                anyhow::bail!(
                    "failed to capture window_id={window_id} via `import` or `grim` (headless or tool missing)"
                );
            }
        }

        let bytes = fs::read(tmp.path()).context("read captured window frame")?;
        Ok(deduplicate_frame(
            &bytes,
            "image/png",
            0,
            0,
            Some(window_id.to_string()),
            prev_sha256,
        ))
    }

    fn execute_verb(&self, verb: &InstantVerb) -> Result<()> {
        match verb {
            InstantVerb::FocusApp { app_name } => {
                if Self::run_cmd("wmctrl", &["-xa", app_name]).is_err() {
                    let _ = Self::run_cmd(
                        "xdotool",
                        &["search", "--name", app_name, "windowactivate"],
                    )?;
                }
                Ok(())
            }
            InstantVerb::ClickPoint { x, y, double } => {
                let xs = x.to_string();
                let ys = y.to_string();
                if *double {
                    let _ = Self::run_cmd(
                        "xdotool",
                        &["mousemove", &xs, &ys, "click", "--repeat", "2", "1"],
                    )?;
                } else {
                    let _ = Self::run_cmd("xdotool", &["mousemove", &xs, &ys, "click", "1"])?;
                }
                Ok(())
            }
            InstantVerb::ClickNode { .. } => {
                anyhow::bail!(
                    "ClickNode is unavailable on Linux user-space backend (use ClickPoint)"
                );
            }
            InstantVerb::TypeText { text } => {
                let _ = Self::run_cmd("xdotool", &["type", "--clearmodifiers", "--", text])?;
                Ok(())
            }
            InstantVerb::KeyCombo { keys } => {
                if !keys.is_empty() {
                    let combo = keys
                        .iter()
                        .map(|k| Self::xdotool_key(k))
                        .collect::<Vec<_>>()
                        .join("+");
                    let _ = Self::run_cmd("xdotool", &["key", &combo])?;
                }
                Ok(())
            }
            InstantVerb::Scroll { dx, dy } => {
                if *dy != 0 {
                    let button = if *dy > 0 { "4" } else { "5" };
                    let count = (*dy).unsigned_abs().clamp(1, 20).to_string();
                    let _ = Self::run_cmd("xdotool", &["click", "--repeat", &count, button])?;
                }
                if *dx != 0 {
                    let button = if *dx > 0 { "7" } else { "6" };
                    let count = (*dx).unsigned_abs().clamp(1, 20).to_string();
                    let _ = Self::run_cmd("xdotool", &["click", "--repeat", &count, button])?;
                }
                Ok(())
            }
            InstantVerb::WaitMs { ms } => {
                std::thread::sleep(std::time::Duration::from_millis((*ms).min(10_000)));
                Ok(())
            }
        }
    }
}

/// Returns the default platform operator (`mock` when `use_mock` is true).
pub fn default_operator(use_mock: bool) -> Box<dyn DesktopOperator> {
    if use_mock {
        return Box::new(MockOperator);
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(MacOsUserSpaceOperator)
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(WindowsUserSpaceOperator)
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(LinuxUserSpaceOperator)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Box::new(MockOperator)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_deduplication_skips_identical_bytes() {
        let first = deduplicate_frame(b"hello-frame", "image/png", 10, 10, Some("w1".into()), None);
        let hash = match first {
            FrameCapture::Changed { sha256, .. } => sha256,
            _ => panic!("expected Changed"),
        };
        let second = deduplicate_frame(
            b"hello-frame",
            "image/png",
            10,
            10,
            Some("w1".into()),
            Some(&hash),
        );
        assert_eq!(second, FrameCapture::Unchanged { sha256: hash });
    }

    #[test]
    fn node_credentials_round_trip_with_private_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let paths = PortablePaths {
            root: dir.path().join(".taodive"),
            portable: true,
        };
        assert_eq!(paths.load_node_credentials(), None);
        let creds = NodeCredentials {
            url: "wss://taonex.cloud/v1/dive/ws".into(),
            name: "office-mac".into(),
            token: "tok_secret_123".into(),
        };
        paths.save_node_credentials(&creds).unwrap();
        assert_eq!(paths.load_node_credentials(), Some(creds));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(paths.node_credentials_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
