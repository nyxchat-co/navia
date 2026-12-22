//! Error log with file-based persistence.
//!
//! The collector is off by default: nothing is recorded, in memory or in the file, until the app
//! calls `set_error_logging_enabled(true)`. When it is on, every recorded error text passes
//! through [`redact_dids`] first, so the log, its file and its export never hold a peer DID.

use crate::error::{NaviaError, NaviaResult};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

const MAX_ENTRIES: usize = 1000;

/// Whether `byte` can be part of a DID or a DID URL (`did:peer:2.Vz6Mk...#key-1`).
fn is_did_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b':' | b'-' | b'_' | b'.' | b'%' | b'~' | b'+' | b'#' | b'?' | b'=' | b'&' | b'/'
        )
}

/// Length of the DID that starts `text`, or `None` when `text` does not start with
/// `did:<method>:<id>`. A DID URL's fragment and query count as part of it.
fn did_len(text: &[u8]) -> Option<usize> {
    if !text.get(..4)?.eq_ignore_ascii_case(b"did:") {
        return None;
    }
    let len = text.iter().take_while(|&&b| is_did_byte(b)).count();
    let rest = &text[4..len];
    let method_len = rest
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric())
        .count();
    // A method name, a colon after it, and at least one byte of identifier.
    (method_len > 0 && rest.get(method_len) == Some(&b':') && rest.len() > method_len + 1)
        .then_some(len)
}

/// Replaces every DID in `text` with `did:<method>:[<8 hex digits>]`: the method and a 32-bit
/// prefix of a hash of the whole DID, so two log lines about the same peer can be matched but the
/// DID cannot be read back (a did:peer carries its keys and service endpoint). Text that is not a
/// DID is left as it is.
///
/// The hash is `DefaultHasher` with its fixed keys, stable within one build; it is no commitment
/// to the DID, only a correlation tag.
pub fn redact_dids(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut at = 0;
    while at < bytes.len() {
        let starts_word = at == 0 || !bytes[at - 1].is_ascii_alphanumeric();
        match starts_word.then(|| did_len(&bytes[at..])).flatten() {
            Some(len) => {
                let did = &text[at..at + len];
                let method = did[4..].split(':').next().unwrap_or_default();
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                did.hash(&mut hasher);
                out.push_str(&text[copied..at]);
                out.push_str(&format!(
                    "did:{method}:[{:08x}]",
                    (hasher.finish() >> 32) as u32
                ));
                at += len;
                copied = at;
            }
            None => at += 1,
        }
    }
    out.push_str(&text[copied..]);
    out
}

/// A single logged entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricEntry {
    /// When the entry was recorded.
    pub timestamp: SystemTime,
    /// The operation or event name.
    pub name: String,
    /// The recorded value.
    pub value: MetricValue,
}

/// What an entry holds
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MetricValue {
    /// An error: the redacted message and the operation that failed.
    Error {
        /// The error message, with peer DIDs redacted.
        message: String,
        /// The operation that failed.
        operation: String,
    },
}

/// Error log collector with file-based persistence
pub struct MetricsCollector {
    entries: Arc<RwLock<VecDeque<MetricEntry>>>,
    file_path: Arc<RwLock<Option<PathBuf>>>,
    enabled: Arc<RwLock<bool>>,
}

impl Default for MetricsCollector {
    fn default() -> Self {
        Self {
            entries: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_ENTRIES))),
            file_path: Arc::new(RwLock::new(None)),
            enabled: Arc::new(RwLock::new(false)),
        }
    }
}

impl MetricsCollector {
    /// Create a collector that is off
    pub fn new() -> Self {
        Self::default()
    }

    /// Initialize with a log file path
    pub fn init(&self, path: PathBuf) -> NaviaResult<()> {
        if path.exists() {
            self.load_from_file(&path)?;
        }

        *self.file_path.write() = Some(path);
        Ok(())
    }

    /// Turn recording on or off. It starts off, and a collector that is off records nothing.
    pub fn set_enabled(&self, enabled: bool) {
        *self.enabled.write() = enabled;
    }

    /// Whether recording is on
    pub fn is_enabled(&self) -> bool {
        *self.enabled.read()
    }

    /// Log an error with context. Any DID in either text is replaced by [`redact_dids`] before
    /// the entry is stored.
    pub fn log_error(&self, operation: &str, error: &str) {
        if !self.is_enabled() {
            return;
        }

        let operation = redact_dids(operation);
        let entry = MetricEntry {
            timestamp: SystemTime::now(),
            name: format!("error.{operation}"),
            value: MetricValue::Error {
                message: redact_dids(error),
                operation,
            },
        };

        self.append_entry(entry);
    }

    /// Export the log as JSON
    pub fn export_json(&self) -> NaviaResult<String> {
        let entries = self.entries.read();
        let vec: Vec<MetricEntry> = entries.iter().cloned().collect();
        serde_json::to_string_pretty(&vec)
            .map_err(|e| NaviaError::External(format!("Failed to export metrics: {e}")))
    }

    /// Clear the log
    pub fn clear(&self) {
        self.entries.write().clear();

        if let Some(path) = &*self.file_path.read() {
            let _ = std::fs::write(path, "");
        }
    }

    fn append_entry(&self, entry: MetricEntry) {
        let mut entries = self.entries.write();

        entries.push_back(entry.clone());

        while entries.len() > MAX_ENTRIES {
            entries.pop_front();
        }

        if let Some(path) = &*self.file_path.read() {
            // Silently ignore file write errors - mobile app should handle its own logging
            let _ = Self::append_to_file(path, &entry);
        }
    }

    fn append_to_file(path: &Path, entry: &MetricEntry) -> NaviaResult<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| NaviaError::External(format!("Failed to open metrics file: {e}")))?;

        let line = serde_json::to_string(entry)
            .map_err(|e| NaviaError::External(format!("Failed to serialize metric: {e}")))?;

        writeln!(file, "{line}")
            .map_err(|e| NaviaError::External(format!("Failed to write metric: {e}")))?;

        Ok(())
    }

    fn load_from_file(&self, path: &Path) -> NaviaResult<()> {
        let file = File::open(path)
            .map_err(|e| NaviaError::External(format!("Failed to open metrics file: {e}")))?;
        let reader = BufReader::new(file);

        let mut entries = self.entries.write();
        entries.clear();

        let lines: Vec<String> = reader.lines().map_while(Result::ok).collect();

        let start_idx = if lines.len() > MAX_ENTRIES {
            lines.len() - MAX_ENTRIES
        } else {
            0
        };

        for line in &lines[start_idx..] {
            if let Ok(entry) = serde_json::from_str::<MetricEntry>(line) {
                entries.push_back(entry);
            }
        }

        Ok(())
    }
}

/// The process-wide error log behind `export_error_logs`, `clear_error_logs` and the logging switches.
pub static METRICS: once_cell::sync::Lazy<MetricsCollector> =
    once_cell::sync::Lazy::new(MetricsCollector::new);

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    const PEER_DID: &str =
        "did:peer:2.Vz6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK.Ez6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";

    fn enabled() -> MetricsCollector {
        let collector = MetricsCollector::new();
        collector.set_enabled(true);
        collector
    }

    fn exported(collector: &MetricsCollector) -> String {
        collector.export_json().unwrap()
    }

    #[test]
    fn a_new_collector_loads_the_entries_of_the_file() {
        let temp_file = NamedTempFile::new().unwrap();
        let collector = enabled();
        collector.init(temp_file.path().to_path_buf()).unwrap();
        collector.log_error("test.operation", "Test error message");
        collector.log_error("test.other", "Another error message");

        let reloaded = MetricsCollector::new();
        reloaded.init(temp_file.path().to_path_buf()).unwrap();

        assert_eq!(reloaded.entries.read().len(), 2);
    }

    #[test]
    fn the_log_keeps_only_the_last_entries() {
        let collector = enabled();
        for i in 0..MAX_ENTRIES + 500 {
            collector.log_error(&format!("test.{i}"), "Error message");
        }

        assert_eq!(collector.entries.read().len(), MAX_ENTRIES);
    }

    #[test]
    fn a_new_collector_is_off_and_records_nothing() {
        let temp_file = NamedTempFile::new().unwrap();
        let collector = MetricsCollector::new();
        assert!(!collector.is_enabled());
        collector.init(temp_file.path().to_path_buf()).unwrap();

        collector.log_error("packing", &format!("no keys for {PEER_DID}"));

        assert_eq!(exported(&collector).trim(), "[]");
        assert_eq!(std::fs::read_to_string(temp_file.path()).unwrap(), "");
    }

    #[test]
    fn a_logged_error_holds_no_did_in_memory_export_or_file() {
        let temp_file = NamedTempFile::new().unwrap();
        let collector = enabled();
        collector.init(temp_file.path().to_path_buf()).unwrap();

        collector.log_error(
            &format!("pack {PEER_DID}"),
            &format!("Invalid DID: {PEER_DID}#key-1 - contains invalid characters"),
        );

        let file = std::fs::read_to_string(temp_file.path()).unwrap();
        for text in [exported(&collector), file] {
            assert!(!text.contains("Vz6Mkha"), "{text}");
            assert!(!text.contains("Ez6LSby"), "{text}");
            assert!(text.contains("did:peer:["), "{text}");
            assert!(text.contains("contains invalid characters"), "{text}");
        }
    }

    #[test]
    fn redaction_keeps_the_method_and_a_stable_short_tag() {
        let a = redact_dids(PEER_DID);
        assert_eq!(a, redact_dids(PEER_DID));
        assert!(a.starts_with("did:peer:["), "{a}");
        assert_eq!(a.len(), "did:peer:[".len() + 8 + 1);
        assert_ne!(a, redact_dids("did:peer:2.Vz6MkOther"));
        assert!(redact_dids("did:web:example.com").starts_with("did:web:["));
        assert!(redact_dids("DID:KEY:z6Mkabc").starts_with("did:KEY:["));
    }

    #[test]
    fn redaction_leaves_other_text_alone_and_finds_every_did() {
        for text in [
            "Not initialized",
            "invalid: did",
            "did:",
            "did:peer",
            "did:peer:",
            "valid:did:x",
            "é did: é",
        ] {
            assert_eq!(redact_dids(text), text);
        }
        let two = redact_dids("from did:peer:2.Aa to \"did:web:b.example\"; kid did:peer:2.Aa#k1.");
        assert!(!two.contains("Aa"), "{two}");
        assert!(!two.contains("b.example"), "{two}");
        assert!(two.starts_with("from did:peer:["), "{two}");
        assert!(two.contains("\"; kid "), "{two}");
        // A multibyte neighbour does not split a character.
        let around = redact_dids("é did:key:zQ3 é");
        assert!(
            around.starts_with("é did:key:[") && around.ends_with("] é"),
            "{around}"
        );
    }
}
