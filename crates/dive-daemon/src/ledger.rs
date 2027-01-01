//! Idempotent local unit checkpoint ledger (`.taodive/receipts/<sanitized_task_id>.jsonl`).

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use taodive_guard::{now_ms, scrub_network_addresses};
use taodive_os::sha256_hex;
use taodive_protocol::{
    DiveReconcileUnitsParams, DiveUnitReceiptParams, JsonRpcRequest, UnitReceipt,
};

const MAX_SANITIZED_TASK_ID_LEN: usize = 120;

/// Formats Unix epoch milliseconds into an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
pub fn format_utc_iso8601(epoch_ms: u64) -> String {
    let secs = (epoch_ms / 1_000) as i64;
    let millis = epoch_ms % 1_000;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;

    // Civil calendar conversion from days since 1970-01-01 (proleptic Gregorian).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Returns the current wall-clock UTC time formatted as ISO-8601 (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
pub fn now_iso8601() -> String {
    format_utc_iso8601(now_ms())
}

/// Sanitizes an arbitrary `task_id` into a safe, traversal-free filename stem.
///
/// Only ASCII `[A-Za-z0-9_-]` characters are retained; any separator, dot, or special byte
/// is collapsed to `_` and trimmed. Inputs with zero alphanumeric characters fall back to a
/// deterministic SHA-256 prefix (`task_<16hex>`).
pub fn sanitize_task_id(task_id: &str) -> String {
    let mut out = String::with_capacity(task_id.len().min(MAX_SANITIZED_TASK_ID_LEN));
    let mut prev_underscore = false;
    for ch in task_id.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
            prev_underscore = ch == '_';
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
        if out.len() >= MAX_SANITIZED_TASK_ID_LEN {
            break;
        }
    }
    let trimmed = out.trim_matches(['_', '-']).to_string();
    if trimmed.is_empty() || !trimmed.chars().any(|c| c.is_ascii_alphanumeric()) {
        let digest = sha256_hex(task_id.as_bytes());
        return format!("task_{}", &digest[..16]);
    }
    trimmed
}

fn sanitize_receipt(mut receipt: UnitReceipt, fallback_task_id: &str) -> UnitReceipt {
    if receipt.task_id.trim().is_empty() {
        receipt.task_id = fallback_task_id.to_string();
    }
    receipt.task_id = scrub_network_addresses(receipt.task_id.trim());
    receipt.unit_key = scrub_network_addresses(receipt.unit_key.trim());
    receipt.input_hash = scrub_network_addresses(receipt.input_hash.trim());
    receipt.output_hash = scrub_network_addresses(receipt.output_hash.trim());
    receipt.artifact_path = receipt
        .artifact_path
        .map(|p| scrub_network_addresses(p.trim()))
        .filter(|p| !p.is_empty());
    if receipt.completed_at.trim().is_empty() {
        receipt.completed_at = now_iso8601();
    } else {
        receipt.completed_at = scrub_network_addresses(receipt.completed_at.trim());
    }
    receipt
}

#[derive(Debug, Default)]
struct LedgerInner {
    receipts: Vec<UnitReceipt>,
    by_key: HashMap<String, usize>,
    completed_indices: HashSet<u32>,
}

impl LedgerInner {
    fn clear(&mut self) {
        self.receipts.clear();
        self.by_key.clear();
        self.completed_indices.clear();
    }

    fn insert_if_absent(&mut self, receipt: UnitReceipt) -> bool {
        if self.by_key.contains_key(&receipt.unit_key) {
            return false;
        }
        let pos = self.receipts.len();
        self.completed_indices.insert(receipt.unit_index);
        self.by_key.insert(receipt.unit_key.clone(), pos);
        self.receipts.push(receipt);
        true
    }
}

/// Outcome of guarded unit execution through [`UnitReceiptLedger::execute_unit_once`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnitExecutionOutcome<T> {
    /// Unit was already recorded in the local JSONL ledger; callback was NOT re-executed.
    SkippedCompleted(UnitReceipt),
    /// Unit executed freshly and its receipt was persisted to disk.
    Executed { output: T, receipt: UnitReceipt },
}

/// Append-only local checkpoint ledger stored at
/// `<work_dir>/.taodive/receipts/<sanitized_task_id>.jsonl`.
pub struct UnitReceiptLedger {
    task_id: String,
    sanitized_task_id: String,
    file_path: PathBuf,
    inner: Mutex<LedgerInner>,
}

impl UnitReceiptLedger {
    /// Opens (or initializes) the ledger for `task_id` under `<work_dir>/.taodive/receipts/`
    /// and hydrates any previously persisted receipts from disk.
    pub fn open(work_dir: impl AsRef<Path>, task_id: impl Into<String>) -> Result<Self> {
        let raw_task_id = scrub_network_addresses(task_id.into().trim());
        let sanitized = sanitize_task_id(&raw_task_id);
        let receipts_dir = work_dir.as_ref().join(".taodive").join("receipts");
        fs::create_dir_all(&receipts_dir)
            .with_context(|| format!("create receipts directory {}", receipts_dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&receipts_dir, fs::Permissions::from_mode(0o700));
        }
        let file_path = receipts_dir.join(format!("{sanitized}.jsonl"));
        let ledger = Self {
            task_id: raw_task_id,
            sanitized_task_id: sanitized,
            file_path,
            inner: Mutex::new(LedgerInner::default()),
        };
        ledger.load_receipts()?;
        Ok(ledger)
    }

    /// Alias for [`Self::open`].
    pub fn new(work_dir: impl AsRef<Path>, task_id: impl Into<String>) -> Result<Self> {
        Self::open(work_dir, task_id)
    }

    pub fn task_id(&self) -> &str {
        &self.task_id
    }

    pub fn sanitized_task_id(&self) -> &str {
        &self.sanitized_task_id
    }

    pub fn file_path(&self) -> &Path {
        &self.file_path
    }

    /// Reloads all append-only JSONL receipts from disk into memory.
    ///
    /// Tolerates trailing blank lines or an incomplete final line left by an abrupt
    /// power loss or process crash so earlier completed units (`#1..#18`) remain intact.
    pub fn load_receipts(&self) -> Result<Vec<UnitReceipt>> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.clear();

        if !self.file_path.exists() {
            return Ok(Vec::new());
        }

        let raw = fs::read_to_string(&self.file_path)
            .with_context(|| format!("read receipt ledger {}", self.file_path.display()))?;
        let non_empty_lines: Vec<&str> = raw
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        let total_lines = non_empty_lines.len();

        for (idx, line) in non_empty_lines.into_iter().enumerate() {
            match serde_json::from_str::<UnitReceipt>(line) {
                Ok(parsed) => {
                    let clean = sanitize_receipt(parsed, &self.task_id);
                    if self.task_id.is_empty() || clean.task_id == self.task_id {
                        guard.insert_if_absent(clean);
                    }
                }
                Err(err) => {
                    // Ignore a truncated trailing line caused by mid-write crash/power loss.
                    if idx + 1 == total_lines {
                        break;
                    }
                    return Err(err).with_context(|| {
                        format!(
                            "corrupt JSONL entry at line {} in {}",
                            idx + 1,
                            self.file_path.display()
                        )
                    });
                }
            }
        }

        Ok(guard.receipts.clone())
    }

    /// Returns a snapshot of currently loaded receipts without re-reading disk.
    pub fn receipts(&self) -> Vec<UnitReceipt> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .receipts
            .clone()
    }

    /// Appends `receipt` to `<work_dir>/.taodive/receipts/<sanitized_task_id>.jsonl` if
    /// `receipt.unit_key` has not already been completed.
    ///
    /// Returns `Ok(true)` if newly persisted, or `Ok(false)` if `unit_key` was already recorded.
    pub fn record_receipt(&self, receipt: UnitReceipt) -> Result<bool> {
        if receipt.unit_key.trim().is_empty() {
            anyhow::bail!("unit_key must not be empty");
        }
        let clean = sanitize_receipt(receipt, &self.task_id);

        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.by_key.contains_key(&clean.unit_key) {
            return Ok(false);
        }

        if let Some(parent) = self.file_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("ensure receipts dir {}", parent.display()))?;
        }

        let mut line = serde_json::to_string(&clean).context("serialize UnitReceipt")?;
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.file_path)
            .with_context(|| format!("open receipt ledger {}", self.file_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
        file.write_all(line.as_bytes())
            .with_context(|| format!("append receipt to {}", self.file_path.display()))?;
        file.flush()
            .with_context(|| format!("flush receipt ledger {}", self.file_path.display()))?;
        let _ = file.sync_data();

        guard.insert_if_absent(clean);
        Ok(true)
    }

    /// Returns `true` if `unit_key` has already been recorded as completed.
    pub fn is_unit_completed(&self, unit_key: &str) -> bool {
        let scrubbed = scrub_network_addresses(unit_key.trim());
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .by_key
            .contains_key(&scrubbed)
    }

    /// Returns `true` if `unit_index` has already been recorded as completed.
    pub fn is_unit_index_completed(&self, unit_index: u32) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .completed_indices
            .contains(&unit_index)
    }

    /// Looks up a previously completed receipt by `unit_key`.
    pub fn get_receipt(&self, unit_key: &str) -> Option<UnitReceipt> {
        let scrubbed = scrub_network_addresses(unit_key.trim());
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .by_key
            .get(&scrubbed)
            .and_then(|&pos| guard.receipts.get(pos))
            .cloned()
    }

    /// Returns the number of distinct completed units in this ledger.
    pub fn completed_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .receipts
            .len()
    }

    /// Returns the 1-based next unit index to execute (`1` when empty, or `max(unit_index) + 1`,
    /// e.g. `19` after units `1..=18` are recorded).
    pub fn next_unit_index(&self) -> u32 {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .receipts
            .iter()
            .map(|r| r.unit_index)
            .max()
            .map_or(1, |max_idx| max_idx.saturating_add(1))
    }

    /// Executes `run_fn` at most once per `unit_key`: skips execution if `unit_key` is already
    /// in the ledger, otherwise runs `run_fn`, persists the receipt, and returns the result.
    pub fn execute_unit_once<T, F>(
        &self,
        unit_key: &str,
        unit_index: u32,
        input_hash: impl Into<String>,
        run_fn: F,
    ) -> Result<UnitExecutionOutcome<T>>
    where
        F: FnOnce() -> Result<(T, String, Option<String>)>,
    {
        if let Some(existing) = self.get_receipt(unit_key) {
            return Ok(UnitExecutionOutcome::SkippedCompleted(existing));
        }
        let (output, output_hash, artifact_path) = run_fn()?;
        let receipt = sanitize_receipt(
            UnitReceipt::new(
                &self.task_id,
                unit_key,
                unit_index,
                input_hash,
                output_hash,
                artifact_path,
                now_iso8601(),
            ),
            &self.task_id,
        );
        self.record_receipt(receipt.clone())?;
        Ok(UnitExecutionOutcome::Executed { output, receipt })
    }

    /// Builds `DiveReconcileUnitsParams` for `dive.reconcile_units`.
    pub fn build_reconcile_params(
        &self,
        total_units: Option<u32>,
        unit_label: Option<String>,
    ) -> DiveReconcileUnitsParams {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let resolved_task_id = if !self.task_id.is_empty() {
            self.task_id.clone()
        } else {
            guard
                .receipts
                .first()
                .map(|r| r.task_id.clone())
                .unwrap_or_else(|| self.sanitized_task_id.clone())
        };
        let next_unit_index = guard
            .receipts
            .iter()
            .map(|r| r.unit_index)
            .max()
            .map_or(1, |max_idx| max_idx.saturating_add(1));
        DiveReconcileUnitsParams {
            task_id: resolved_task_id,
            receipts: guard.receipts.clone(),
            next_unit_index,
            total_units,
            unit_label,
        }
    }

    /// Generates the JSON-RPC 2.0 notification (`dive.reconcile_units`) sent over WSS on reconnect.
    pub fn build_reconcile_notification(
        &self,
        total_units: Option<u32>,
        unit_label: Option<String>,
    ) -> JsonRpcRequest {
        let params = self.build_reconcile_params(total_units, unit_label);
        JsonRpcRequest::reconcile_units_notification(&params)
    }

    /// Generates a JSON-RPC 2.0 notification (`dive.unit_receipt`) for a newly completed unit.
    pub fn build_unit_receipt_notification(
        receipt: UnitReceipt,
        total_units: Option<u32>,
        unit_label: Option<String>,
    ) -> JsonRpcRequest {
        JsonRpcRequest::unit_receipt_notification(&DiveUnitReceiptParams {
            receipt,
            total_units,
            unit_label,
        })
    }
}

/// Discovers and loads all non-empty task receipt ledgers under `<work_dir>/.taodive/receipts/*.jsonl`.
pub fn discover_work_dir_ledgers(work_dir: impl AsRef<Path>) -> Result<Vec<UnitReceiptLedger>> {
    let receipts_dir = work_dir.as_ref().join(".taodive").join("receipts");
    if !receipts_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut paths: Vec<PathBuf> = fs::read_dir(&receipts_dir)
        .with_context(|| format!("scan receipts dir {}", receipts_dir.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("jsonl"))
        .collect();
    paths.sort();

    let mut ledgers = Vec::new();
    for path in paths {
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let ledger = UnitReceiptLedger {
            task_id: String::new(),
            sanitized_task_id: stem.to_string(),
            file_path: path,
            inner: Mutex::new(LedgerInner::default()),
        };
        let loaded = ledger.load_receipts()?;
        if let Some(first) = loaded.first() {
            let task_id = first.task_id.clone();
            let hydrated = UnitReceiptLedger {
                task_id,
                sanitized_task_id: ledger.sanitized_task_id,
                file_path: ledger.file_path,
                inner: ledger.inner,
            };
            ledgers.push(hydrated);
        }
    }
    Ok(ledgers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use taodive_protocol::{METHOD_DIVE_RECONCILE_UNITS, METHOD_DIVE_UNIT_RECEIPT};

    #[test]
    fn records_units_1_through_18_reloads_after_crash_and_builds_reconcile_payload() {
        let dir = tempfile::tempdir().unwrap();
        let work_dir = dir.path();
        let task_id = "task-batch-20-slides";

        // Phase 1: Record units 1..=18 before simulated laptop disconnect/crash.
        {
            let ledger = UnitReceiptLedger::open(work_dir, task_id).unwrap();
            assert_eq!(ledger.next_unit_index(), 1);

            for idx in 1..=18u32 {
                let key = format!("unit-{idx}");
                let receipt = UnitReceipt::new(
                    task_id,
                    &key,
                    idx,
                    format!("sha256:in-{idx}"),
                    format!("sha256:out-{idx}"),
                    Some(format!("outputs/slide-{idx}.png")),
                    format_utc_iso8601(1_798_817_400_000 + u64::from(idx) * 1_000),
                );
                assert!(ledger.record_receipt(receipt.clone()).unwrap());
                // Duplicate record_receipt of the exact same unit_key is idempotent (no duplicate line).
                assert!(!ledger.record_receipt(receipt).unwrap());
            }

            assert_eq!(ledger.completed_count(), 18);
            assert!(ledger.is_unit_completed("unit-18"));
            assert!(!ledger.is_unit_completed("unit-19"));
            assert_eq!(ledger.next_unit_index(), 19);

            // Simulate a sudden mid-write crash while unit-19 was half-written to disk.
            let mut f = OpenOptions::new()
                .append(true)
                .open(ledger.file_path())
                .unwrap();
            f.write_all(b"{\"task_id\":\"task-batch-20-slides\",\"unit_key\":\"unit-19\"")
                .unwrap();
        }

        // Verify expected on-disk path `<work_dir>/.taodive/receipts/<sanitized_task_id>.jsonl`.
        let expected_path = work_dir
            .join(".taodive")
            .join("receipts")
            .join("task-batch-20-slides.jsonl");
        assert!(expected_path.is_file());

        // Phase 2: Reload ledger after simulated crash/disconnect.
        let reloaded = UnitReceiptLedger::open(work_dir, task_id).unwrap();
        assert_eq!(reloaded.completed_count(), 18);
        assert!(reloaded.is_unit_completed("unit-1"));
        assert!(reloaded.is_unit_completed("unit-18"));
        assert!(!reloaded.is_unit_completed("unit-19"));
        assert_eq!(reloaded.next_unit_index(), 19);

        // Verify guarded execution skips unit 1..=18 locally and runs unit 19!
        let mut invoked = 0usize;
        let skip_18 = reloaded
            .execute_unit_once("unit-18", 18, "sha256:in-18", || {
                invoked += 1;
                Ok(("should-not-run", "sha256:x".into(), None))
            })
            .unwrap();
        assert_eq!(invoked, 0);
        assert!(matches!(skip_18, UnitExecutionOutcome::SkippedCompleted(_)));

        // Generate `dive.reconcile_units` JSON-RPC 2.0 payload for WSS reconnect BEFORE resuming #19.
        let reconcile_rpc = reloaded.build_reconcile_notification(Some(20), Some("slide".into()));
        assert_eq!(reconcile_rpc.jsonrpc, "2.0");
        assert!(reconcile_rpc.id.is_none());
        assert_eq!(reconcile_rpc.method, METHOD_DIVE_RECONCILE_UNITS);
        assert_eq!(reconcile_rpc.params["task_id"], json!(task_id));
        assert_eq!(reconcile_rpc.params["next_unit_index"], json!(19));
        assert_eq!(reconcile_rpc.params["total_units"], json!(20));
        assert_eq!(
            reconcile_rpc.params["receipts"].as_array().unwrap().len(),
            18
        );
        assert_eq!(
            reconcile_rpc.params["receipts"][17]["unit_key"],
            json!("unit-18")
        );

        // Now resume and execute unit #19!
        let exec_19 = reloaded
            .execute_unit_once("unit-19", 19, "sha256:in-19", || {
                invoked += 1;
                Ok((
                    "rendered-19",
                    "sha256:out-19".into(),
                    Some("outputs/slide-19.png".into()),
                ))
            })
            .unwrap();
        assert_eq!(invoked, 1);
        let receipt_19 = match exec_19 {
            UnitExecutionOutcome::Executed { output, receipt } => {
                assert_eq!(output, "rendered-19");
                receipt
            }
            _ => panic!("expected unit-19 to execute"),
        };
        assert_eq!(reloaded.next_unit_index(), 20);

        let receipt_rpc =
            UnitReceiptLedger::build_unit_receipt_notification(receipt_19, Some(20), None);
        assert_eq!(receipt_rpc.method, METHOD_DIVE_UNIT_RECEIPT);
        assert_eq!(receipt_rpc.params["unit_key"], json!("unit-19"));
        assert_eq!(receipt_rpc.params["unit_index"], json!(19));
    }

    #[test]
    fn sanitize_task_id_blocks_path_traversal_and_scrubs_ips_in_receipts() {
        assert_eq!(sanitize_task_id("../../etc/passwd"), "etc_passwd");
        assert_eq!(sanitize_task_id(".."), "task_5ec1f7e700f37c3d");
        assert_ne!(sanitize_task_id(".."), sanitize_task_id("..."));
        assert_eq!(
            sanitize_task_id("task:alpha/beta\\gamma"),
            "task_alpha_beta_gamma"
        );

        let dir = tempfile::tempdir().unwrap();
        let ledger = UnitReceiptLedger::open(dir.path(), "../unsafe/task-1").unwrap();
        assert!(ledger
            .file_path()
            .starts_with(dir.path().join(".taodive").join("receipts")));

        // Verify zero raw IP leakage into persisted receipt JSONL.
        let r = UnitReceipt::new(
            "task-1",
            "fetch-from-198.51.100.42",
            1,
            "in-1",
            "out-1",
            Some("/tmp/10.0.0.8/report.json".into()),
            "2027-01-01T00:00:00.000Z",
        );
        ledger.record_receipt(r).unwrap();
        let raw_on_disk = fs::read_to_string(ledger.file_path()).unwrap();
        assert!(!raw_on_disk.contains("198.51.100.42"));
        assert!(!raw_on_disk.contains("10.0.0.8"));
        assert!(raw_on_disk.contains("[ADDR-REDACTED]"));

        let discovered = discover_work_dir_ledgers(dir.path()).unwrap();
        assert_eq!(discovered.len(), 1);
        assert_eq!(discovered[0].completed_count(), 1);
    }
}
