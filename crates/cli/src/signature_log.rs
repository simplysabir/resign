//! A local record of every intent the wallet has signed.
//!
//! The chain only sees signatures that landed. Signatures that never landed
//! (a double click, a timeout, a second device) still revealed leaves of the
//! key, so the CLI keeps its own count. The log is one JSON object per line,
//! next to the wallet file.
//!
//! The log only drives warnings. Losing it never puts funds at risk by
//! itself; it only means the CLI under-counts.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use resign_fors::KeyIndex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub key_index: u64,
    /// The exact signed bytes. Signing is deterministic, so these are enough
    /// to rebuild the signature for `resend`.
    pub intent: Vec<u8>,
}

pub struct SignatureLog {
    path: PathBuf,
}

impl SignatureLog {
    /// The log for `resign-wallet.json` is `resign-wallet.signatures.jsonl`.
    #[must_use]
    pub fn for_wallet(wallet_path: &Path) -> Self {
        Self {
            path: wallet_path.with_extension("signatures.jsonl"),
        }
    }

    /// Adds an entry, unless the same intent is already logged.
    pub fn record(&self, key_index: KeyIndex, intent: &[u8]) -> Result<()> {
        let entry = LogEntry {
            key_index: key_index.0,
            intent: intent.to_vec(),
        };
        if self.entries()?.contains(&entry) {
            return Ok(());
        }
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&self.path)
            .with_context(|| format!("could not open {}", self.path.display()))?;
        serde_json::to_writer(&mut file, &entry)?;
        file.write_all(b"\n")?;
        Ok(())
    }

    /// How many different intents the key at `key_index` has signed.
    pub fn signature_count(&self, key_index: KeyIndex) -> Result<usize> {
        let entries = self.entries()?;
        Ok(entries
            .iter()
            .filter(|entry| entry.key_index == key_index.0)
            .count())
    }

    /// The most recently signed intent.
    pub fn latest(&self) -> Result<Option<LogEntry>> {
        Ok(self.entries()?.pop())
    }

    fn entries(&self) -> Result<Vec<LogEntry>> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("could not read {}", self.path.display()));
            }
        };
        BufReader::new(file)
            .lines()
            .map(|line| Ok(serde_json::from_str(&line?)?))
            .collect::<Result<Vec<LogEntry>>>()
            .with_context(|| format!("{} is corrupted", self.path.display()))
    }
}

#[cfg(test)]
mod tests {
    use resign_fors::KeyIndex;

    use super::SignatureLog;

    fn temporary_log(name: &str) -> SignatureLog {
        let path =
            std::env::temp_dir().join(format!("resign-test-{name}-{}.json", std::process::id()));
        let log = SignatureLog::for_wallet(&path);
        let _ = std::fs::remove_file(&log.path);
        log
    }

    #[test]
    fn counts_different_intents_per_key_and_ignores_repeats() {
        let log = temporary_log("count");
        log.record(KeyIndex(0), b"first").unwrap();
        log.record(KeyIndex(0), b"first").unwrap();
        log.record(KeyIndex(0), b"second").unwrap();
        log.record(KeyIndex(1), b"third").unwrap();

        assert_eq!(log.signature_count(KeyIndex(0)).unwrap(), 2);
        assert_eq!(log.signature_count(KeyIndex(1)).unwrap(), 1);
        assert_eq!(log.signature_count(KeyIndex(2)).unwrap(), 0);
        assert_eq!(
            log.latest().unwrap().map(|entry| entry.intent),
            Some(b"third".to_vec())
        );
        std::fs::remove_file(&log.path).unwrap();
    }

    #[test]
    fn missing_log_is_empty() {
        let log = temporary_log("missing");
        assert_eq!(log.signature_count(KeyIndex(0)).unwrap(), 0);
        assert_eq!(log.latest().unwrap(), None);
    }
}
