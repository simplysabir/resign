//! The wallet file: the master seed plus where the wallet lives.
//!
//! ```json
//! { "master_seed": [32 numbers], "cluster": "devnet", "program_id": "<base58>" }
//! ```
//!
//! The seed is stored as a JSON array of numbers, like Solana CLI keypair
//! files. Anyone who reads this file controls the wallet.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::str::FromStr;

use anyhow::{Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use solana_address::Address;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Cluster {
    Devnet,
    Localnet,
}

impl Cluster {
    /// Mixed into key derivation, so one master seed gives unrelated keys on
    /// each cluster and a devnet signature can never be replayed elsewhere.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Devnet => "devnet",
            Self::Localnet => "localnet",
        }
    }

    #[must_use]
    pub fn default_rpc_url(self) -> &'static str {
        match self {
            Self::Devnet => "https://api.devnet.solana.com",
            Self::Localnet => "http://127.0.0.1:8899",
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct WalletFile {
    pub master_seed: [u8; 32],
    pub cluster: Cluster,
    program_id: String,
}

impl WalletFile {
    #[must_use]
    pub fn new(master_seed: [u8; 32], cluster: Cluster, program_id: Address) -> Self {
        Self {
            master_seed,
            cluster,
            program_id: program_id.to_string(),
        }
    }

    pub fn program_id(&self) -> Result<Address> {
        Address::from_str(&self.program_id)
            .with_context(|| format!("`{}` is not a valid program id", self.program_id))
    }

    /// Writes a new wallet file readable only by the current user.
    /// Refuses to overwrite an existing file, so a wallet is never lost by accident.
    pub fn create(&self, path: &Path) -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| {
                format!(
                    "could not create {} (does it already exist?)",
                    path.display()
                )
            })?;
        serde_json::to_writer_pretty(&mut file, self)?;
        file.write_all(b"\n")?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| {
            format!(
                "could not open {}. Create a wallet with `resign new`",
                path.display()
            )
        })?;
        serde_json::from_reader(file)
            .with_context(|| format!("{} is not a valid wallet file", path.display()))
    }
}
