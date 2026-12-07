//! One function per CLI command.

use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, bail};
use resign_fors::{ForsSignature, ForsSigner, KeyIndex};
use resign_program::instruction::{execute_data, initialize_data};
use resign_program::intent::{Action, Intent};
use resign_program::wallet::{WALLET_ACCOUNT_LEN, WalletState, find_wallet_address};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signature::Signature;
use solana_signer::Signer;

use crate::amount::format_sol;
use crate::chain::Chain;
use crate::keys::wallet_signer;
use crate::security::{REFUSE_TRANSFERS_AT_SIGNATURES, WARN_AT_SIGNATURES, forgery_cost_bits};
use crate::signature_log::SignatureLog;
use crate::wallet_file::{Cluster, WalletFile};

/// An intent stays valid for 1,500 slots, about 10 minutes at 400 ms a slot.
const INTENT_LIFETIME_SLOTS: u64 = 1_500;

/// The system program's address is all zeros.
const SYSTEM_PROGRAM_ID: Address = Address::new_from_array([0; 32]);

/// 0.001 SOL. A new recipient account needs at least the rent-exempt minimum
/// of an empty account (about 0.00089 SOL) or the transfer fails.
const DEMO_TRANSFER_LAMPORTS: u64 = 1_000_000;
const DEMO_INTENT_COUNT: usize = 4;

/// Options shared by every command.
pub struct Options {
    pub wallet_path: PathBuf,
    pub fee_payer_path: Option<PathBuf>,
    pub rpc_url: Option<String>,
}

pub fn new_wallet(options: &Options, program_id: Address, cluster: Cluster) -> Result<()> {
    let mut master_seed = [0u8; 32];
    getrandom::fill(&mut master_seed)
        .map_err(|error| anyhow!("could not read random bytes: {error}"))?;
    WalletFile::new(master_seed, cluster, program_id).create(&options.wallet_path)?;

    let signer = wallet_signer(&master_seed, cluster)?;
    let (wallet_address, _bump) = find_wallet_address(
        &program_id,
        &signer.public_seed(),
        &signer.public_key(KeyIndex(0)),
    );
    println!("Created {}", options.wallet_path.display());
    println!("Wallet address: {wallet_address}");
    println!("Keep this file secret: it controls the wallet. Next, run `resign init`.");
    Ok(())
}

pub fn init(options: &Options) -> Result<()> {
    let session = Session::open(options)?;
    if session
        .chain
        .wallet_state(&session.wallet_address)?
        .is_some()
    {
        bail!("wallet {} is already initialized", session.wallet_address);
    }
    let instruction = Instruction::new_with_bytes(
        session.program_id,
        &initialize_data(
            &session.signer.public_seed(),
            &session.signer.public_key(KeyIndex(0)),
        ),
        vec![
            AccountMeta::new(session.chain.fee_payer(), true),
            AccountMeta::new(session.wallet_address, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
    );
    let signature = session.chain.send(instruction)?;
    println!("Initialized wallet {}", session.wallet_address);
    println!("Transaction: {signature}");
    Ok(())
}

pub fn status(options: &Options) -> Result<()> {
    let session = Session::open(options)?;
    println!("Wallet:     {}", session.wallet_address);
    println!("Cluster:    {}", session.wallet_file.cluster.name());
    println!("Program:    {}", session.program_id);
    println!("Fee payer:  {}", session.chain.fee_payer());
    println!(
        "Balance:    {}",
        format_sol(session.chain.balance(&session.wallet_address)?)
    );

    let Some(state) = session.chain.wallet_state(&session.wallet_address)? else {
        println!("Not initialized yet. Run `resign init`.");
        return Ok(());
    };
    let signature_count = session.log.signature_count(state.current_key_index)?;
    println!("Current key: {}", state.current_key_index.0);
    println!("Signed with current key: {signature_count} different intent(s)");
    if signature_count > 0 {
        println!(
            "Forgery cost for current key: about 2^{:.0}",
            forgery_cost_bits(signature_count)
        );
    }
    Ok(())
}

pub fn send(options: &Options, recipient: Address, lamports: u64) -> Result<()> {
    let session = Session::open(options)?;
    let state = session.current_state()?;
    let signature_count = session.log.signature_count(state.current_key_index)?;
    if signature_count >= REFUSE_TRANSFERS_AT_SIGNATURES {
        bail!(
            "key {} has already signed {signature_count} different intents. Run `resign rotate` to move to a fresh key first",
            state.current_key_index.0
        );
    }

    // The program rejects a transfer that would leave the wallet below its
    // rent-exempt minimum. Check first, so a failing transfer is never signed.
    let balance = session.chain.balance(&session.wallet_address)?;
    let rent_minimum = session.chain.rent_exempt_minimum(WALLET_ACCOUNT_LEN)?;
    let spendable = balance.saturating_sub(rent_minimum);
    if lamports > spendable {
        bail!(
            "the wallet can send at most {} ({} balance, {} kept for rent). Nothing was signed",
            format_sol(spendable),
            format_sol(balance),
            format_sol(rent_minimum)
        );
    }

    let intent = session.build_intent(
        &state,
        Action::TransferSol {
            recipient,
            lamports,
        },
    )?;
    let (signed_intent, signature) = session.sign(&intent)?;
    let transaction = session.submit(&intent, &signed_intent, &signature)?;
    println!("Sent {} to {recipient}", format_sol(lamports));
    println!("Transaction: {transaction}");
    println!("The wallet is now on key {}.", intent.key_index.0 + 1);
    Ok(())
}

pub fn resend(options: &Options) -> Result<()> {
    let session = Session::open(options)?;
    let entry = session
        .log
        .latest()?
        .context("nothing has been signed yet")?;
    let intent = Intent::parse(&entry.intent)
        .map_err(|error| anyhow!("the last logged intent is unreadable: {error}"))?;

    let state = session.current_state()?;
    if intent.key_index != state.current_key_index {
        bail!(
            "the last intent was signed with key {}, but the wallet is on key {}. It already landed, or another intent replaced it",
            intent.key_index.0,
            state.current_key_index.0
        );
    }
    if session.chain.current_slot()? > intent.expiry_slot {
        bail!("the last intent has expired. Sign a new one with `resign send` or `resign rotate`");
    }

    // Signing is deterministic: this produces the same signature as before
    // and reveals nothing new about the key.
    let signature = session.signer.sign(intent.key_index, &entry.intent);
    let transaction = session.submit(&intent, &entry.intent, &signature)?;
    println!("Resent the intent signed with key {}", intent.key_index.0);
    println!("Transaction: {transaction}");
    Ok(())
}

pub fn rotate(options: &Options) -> Result<()> {
    let session = Session::open(options)?;
    let state = session.current_state()?;
    let intent = session.build_intent(&state, Action::Rotate)?;
    let (signed_intent, signature) = session.sign(&intent)?;
    let transaction = session.submit(&intent, &signed_intent, &signature)?;
    println!("Rotated to key {}", intent.key_index.0 + 1);
    println!("Transaction: {transaction}");
    Ok(())
}

pub fn params() {
    println!("FORS with the SLH-DSA-SHA2-128s parameters: 14 trees of 4,096 leaves.");
    println!(
        "Signature: 2,928 bytes. Each different message signed by one key reveals 14 more leaves."
    );
    println!();
    println!("Different messages signed | Forgery cost (classical) | Naive Grover");
    for signature_count in [1, 2, 4, 8, 16] {
        let bits = forgery_cost_bits(signature_count);
        println!(
            "{signature_count:>25} | {:>21.0} bits | {:>7.0} bits",
            bits,
            bits / 2.0
        );
    }
    println!();
    println!(
        "The CLI warns at {WARN_AT_SIGNATURES} and refuses transfers at {REFUSE_TRANSFERS_AT_SIGNATURES}."
    );
}

pub fn demo_double_sign(options: &Options) -> Result<()> {
    let session = Session::open(options)?;
    let state = session.current_state()?;
    let key_index = state.current_key_index;

    println!(
        "Signing {DEMO_INTENT_COUNT} different transfers with key {}, as a double click or a second device would.",
        key_index.0
    );
    let signed_intents = (0..DEMO_INTENT_COUNT)
        .map(|_| {
            let recipient = Keypair::new().pubkey();
            let intent = session.build_intent(
                &state,
                Action::TransferSol {
                    recipient,
                    lamports: DEMO_TRANSFER_LAMPORTS,
                },
            )?;
            let (signed_intent, signature) = session.sign(&intent)?;
            Ok((intent, signed_intent, signature))
        })
        .collect::<Result<Vec<_>>>()?;

    let signature_count = session.log.signature_count(key_index)?;
    println!(
        "Key {} has now signed {signature_count} different intents. Forging with it would still cost about 2^{:.0} work.",
        key_index.0,
        forgery_cost_bits(signature_count)
    );
    println!();

    for (number, (intent, signed_intent, signature)) in (1..).zip(&signed_intents) {
        match session.submit(intent, signed_intent, signature) {
            Ok(transaction) => println!("Intent {number}: landed ({transaction})"),
            Err(error) => println!("Intent {number}: rejected: {error}"),
        }
    }

    let state_after = session.current_state()?;
    println!();
    println!(
        "The wallet is now on key {}. Key {} is retired, so its other signatures can never be used.",
        state_after.current_key_index.0, key_index.0
    );
    Ok(())
}

/// Everything a command needs once the wallet file is loaded.
struct Session {
    wallet_file: WalletFile,
    program_id: Address,
    signer: ForsSigner,
    wallet_address: Address,
    chain: Chain,
    log: SignatureLog,
}

impl Session {
    fn open(options: &Options) -> Result<Self> {
        let wallet_file = WalletFile::load(&options.wallet_path)?;
        let program_id = wallet_file.program_id()?;
        let signer = wallet_signer(&wallet_file.master_seed, wallet_file.cluster)?;
        let (wallet_address, _bump) = find_wallet_address(
            &program_id,
            &signer.public_seed(),
            &signer.public_key(KeyIndex(0)),
        );

        let rpc_url = options
            .rpc_url
            .as_deref()
            .unwrap_or(wallet_file.cluster.default_rpc_url());
        let fee_payer_path = match &options.fee_payer_path {
            Some(path) => path.clone(),
            None => default_fee_payer_path()?,
        };
        Ok(Self {
            program_id,
            signer,
            wallet_address,
            chain: Chain::connect(rpc_url, &fee_payer_path)?,
            log: SignatureLog::for_wallet(&options.wallet_path),
            wallet_file,
        })
    }

    fn current_state(&self) -> Result<WalletState> {
        self.chain
            .wallet_state(&self.wallet_address)?
            .with_context(|| {
                format!(
                    "wallet {} is not initialized. Run `resign init`",
                    self.wallet_address
                )
            })
    }

    /// An intent for the wallet's current key that expires in about 10 minutes.
    fn build_intent(&self, state: &WalletState, action: Action) -> Result<Intent> {
        let next_key_index = state
            .current_key_index
            .next()
            .context("the wallet has used every key index")?;
        let expiry_slot = self
            .chain
            .current_slot()?
            .checked_add(INTENT_LIFETIME_SLOTS)
            .context("slot number overflow")?;
        Ok(Intent {
            program_id: self.program_id,
            wallet: self.wallet_address,
            key_index: state.current_key_index,
            expiry_slot,
            next_public_key: self.signer.public_key(next_key_index),
            action,
        })
    }

    /// Logs the intent before signing it, so the count of revealed leaves is
    /// right even if the program crashes before the transaction is sent.
    fn sign(&self, intent: &Intent) -> Result<(Vec<u8>, ForsSignature)> {
        let signed_intent = intent.to_bytes();
        self.log.record(intent.key_index, &signed_intent)?;

        let signature_count = self.log.signature_count(intent.key_index)?;
        if signature_count >= WARN_AT_SIGNATURES {
            eprintln!(
                "warning: key {} has signed {signature_count} different intents. Forgery would cost about 2^{:.0} work. Consider `resign rotate`.",
                intent.key_index.0,
                forgery_cost_bits(signature_count)
            );
        }
        let signature = self.signer.sign(intent.key_index, &signed_intent);
        Ok((signed_intent, signature))
    }

    fn submit(
        &self,
        intent: &Intent,
        signed_intent: &[u8],
        signature: &ForsSignature,
    ) -> Result<Signature> {
        let mut accounts = vec![AccountMeta::new(self.wallet_address, false)];
        match intent.action {
            Action::TransferSol { recipient, .. } => {
                accounts.push(AccountMeta::new(recipient, false))
            }
            Action::Rotate => {}
        }
        let instruction = Instruction::new_with_bytes(
            self.program_id,
            &execute_data(signed_intent, signature.as_bytes()),
            accounts,
        );
        self.chain.send(instruction)
    }
}

/// The Solana CLI's default keypair, `~/.config/solana/id.json`.
fn default_fee_payer_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set. Pass --fee-payer")?;
    Ok(PathBuf::from(home).join(".config/solana/id.json"))
}
