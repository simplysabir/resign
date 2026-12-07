//! Talking to a Solana cluster: reading accounts and sending v1 transactions.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use resign_program::error::ResignError;
use resign_program::wallet::WalletState;
use solana_address::Address;
use solana_commitment_config::CommitmentConfig;
use solana_instruction::Instruction;
use solana_instruction_error::InstructionError;
use solana_keypair::{Keypair, read_keypair_file};
use solana_message::{VersionedMessage, v1};
use solana_rpc_client::rpc_client::RpcClient;
use solana_signature::Signature;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_error::TransactionError;

/// Solana's size limit for v1 transactions.
const MAX_TRANSACTION_SIZE: usize = 4096;

/// v1 transactions must state their compute and loaded-data limits.
/// `Execute` uses about 38,000 compute units; this leaves a wide margin.
const COMPUTE_UNIT_LIMIT: u32 = 200_000;
const LOADED_ACCOUNTS_DATA_LIMIT: u32 = 128 * 1024;

const RPC_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Chain {
    rpc: RpcClient,
    fee_payer: Keypair,
}

impl Chain {
    pub fn connect(rpc_url: &str, fee_payer_path: &Path) -> Result<Self> {
        let fee_payer = read_keypair_file(fee_payer_path).map_err(|error| {
            anyhow!(
                "could not read fee payer keypair {}: {error}",
                fee_payer_path.display()
            )
        })?;
        let rpc = RpcClient::new_with_timeout_and_commitment(
            rpc_url,
            RPC_TIMEOUT,
            CommitmentConfig::confirmed(),
        );
        Ok(Self { rpc, fee_payer })
    }

    #[must_use]
    pub fn fee_payer(&self) -> Address {
        self.fee_payer.pubkey()
    }

    pub fn current_slot(&self) -> Result<u64> {
        self.rpc
            .get_slot()
            .context("could not read the current slot")
    }

    pub fn balance(&self, address: &Address) -> Result<u64> {
        self.rpc
            .get_balance(address)
            .with_context(|| format!("could not read the balance of {address}"))
    }

    /// The lowest balance an account of `data_len` bytes may hold.
    pub fn rent_exempt_minimum(&self, data_len: usize) -> Result<u64> {
        self.rpc
            .get_minimum_balance_for_rent_exemption(data_len)
            .context("could not read the rent-exempt minimum")
    }

    /// The wallet's on-chain state, or `None` if the account does not exist yet.
    pub fn wallet_state(&self, wallet: &Address) -> Result<Option<WalletState>> {
        let account = self
            .rpc
            .get_account_with_commitment(wallet, CommitmentConfig::confirmed())
            .with_context(|| format!("could not read wallet account {wallet}"))?
            .value;
        account
            .map(|account| {
                WalletState::read(&account.data).map_err(|error| anyhow!("{wallet}: {error}"))
            })
            .transpose()
    }

    /// Signs with the fee payer, sends as a v1 transaction, and waits for
    /// confirmation. A program error comes back with its name and meaning.
    pub fn send(&self, instruction: Instruction) -> Result<Signature> {
        let config = v1::TransactionConfig::empty()
            .with_compute_unit_limit(COMPUTE_UNIT_LIMIT)
            .with_loaded_accounts_data_size_limit(LOADED_ACCOUNTS_DATA_LIMIT);
        let blockhash = self
            .rpc
            .get_latest_blockhash()
            .context("could not read a recent blockhash")?;
        let message = v1::Message::try_compile_with_config(
            &self.fee_payer.pubkey(),
            &[instruction],
            blockhash,
            config,
        )?;
        let message = VersionedMessage::V1(message);

        // A v1 transaction is the message followed by its signatures.
        let size = message.serialize().len() + 64;
        if size > MAX_TRANSACTION_SIZE {
            bail!("transaction is {size} bytes, over the {MAX_TRANSACTION_SIZE}-byte limit");
        }

        let transaction = VersionedTransaction::try_new(message, &[&self.fee_payer])?;
        self.rpc
            .send_and_confirm_transaction(&transaction)
            .map_err(|error| match error.get_transaction_error() {
                Some(TransactionError::InstructionError(_, InstructionError::Custom(code))) => {
                    match ResignError::from_code(code) {
                        Some(program_error) => anyhow!("the program rejected the transaction: {program_error} ({program_error:?})"),
                        None => anyhow!("the transaction failed with custom error {code}"),
                    }
                }
                _other => anyhow!("the transaction failed: {error}"),
            })
    }
}
