//! End-to-end tests: the compiled program running in LiteSVM.
//!
//! Build the program before running these tests:
//!
//! ```text
//! cargo build-sbf --tools-version v1.53 --arch v3 --manifest-path crates/program/Cargo.toml
//! ```
//!
//! `--arch v3` matters: Solana no longer accepts new deployments of older sBPF versions.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use litesvm::LiteSVM;
use litesvm::types::{FailedTransactionMetadata, TransactionMetadata};
use resign_fors::{
    ForsPublicKey, ForsSignature, ForsSigner, KeyIndex, PublicSeed, RandomizerKey, SecretSeed,
};
use resign_program::error::ResignError;
use resign_program::instruction::{execute_data, initialize_data};
use resign_program::intent::{Action, Intent};
use resign_program::wallet::{WALLET_ACCOUNT_LEN, WalletState, find_wallet_address};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_message::{VersionedMessage, v1};
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_error::TransactionError;

const PROGRAM_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../target/deploy/resign_program.so"
);

/// Solana's limit for v1 transactions. LiteSVM does not enforce it, so every
/// test transaction is checked against it here.
const MAX_TRANSACTION_SIZE: usize = 4096;

/// Compute budget for `Execute` with a SOL transfer. Verification alone costs
/// about 37,500 compute units, so this leaves room for the rest of the work.
const EXECUTE_COMPUTE_UNIT_TARGET: u64 = 60_000;

/// Tests set the clock themselves, because LiteSVM does not start at slot 0.
const START_SLOT: u64 = 100;
const EXPIRY_SLOT: u64 = 1_000;
const ONE_SOL: u64 = 1_000_000_000;

/// The system program's address is all zeros.
const SYSTEM_PROGRAM_ID: Address = Address::new_from_array([0; 32]);

const PUBLIC_SEED: PublicSeed = PublicSeed([0x5e; 16]);

fn test_signer() -> ForsSigner {
    ForsSigner::new(
        SecretSeed::from_bytes([0x5a; 16]),
        RandomizerKey::from_bytes([0x5b; 16]),
        PUBLIC_SEED,
    )
}

/// Computing a public key takes about 172,000 hashes, and every test needs the
/// same few keys. They are computed once and shared between tests.
fn public_key(key_index: u64) -> ForsPublicKey {
    static CACHE: OnceLock<Mutex<HashMap<u64, ForsPublicKey>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(key) = cache.lock().unwrap().get(&key_index) {
        return *key;
    }
    let key = test_signer().public_key(KeyIndex(key_index));
    cache.lock().unwrap().insert(key_index, key);
    key
}

/// The failure is boxed because LiteSVM's failure type is large.
type TransactionOutcome = Result<SentTransaction, Box<FailedTransactionMetadata>>;

struct SentTransaction {
    size: usize,
    compute_units: u64,
}

struct TestEnvironment {
    svm: LiteSVM,
    fee_payer: Keypair,
    program_id: Address,
    wallet: Address,
}

impl TestEnvironment {
    fn new() -> Self {
        let program_bytes = std::fs::read(PROGRAM_PATH).unwrap_or_else(|_| {
            panic!("{PROGRAM_PATH} not found. Build it first: cargo build-sbf --tools-version v1.53 --arch v3 --manifest-path crates/program/Cargo.toml")
        });
        let mut svm = LiteSVM::new();
        svm.warp_to_slot(START_SLOT);
        let program_id = Address::new_unique();
        svm.add_program(program_id, &program_bytes).unwrap();

        let fee_payer = Keypair::new();
        svm.airdrop(&fee_payer.pubkey(), 100 * ONE_SOL).unwrap();

        let (wallet, _bump) = find_wallet_address(&program_id, &PUBLIC_SEED, &public_key(0));
        Self {
            svm,
            fee_payer,
            program_id,
            wallet,
        }
    }

    /// A wallet that is initialized and holds `lamports` on top of rent.
    fn with_funded_wallet(lamports: u64) -> Self {
        let mut environment = Self::new();
        environment.initialize(&public_key(0)).unwrap();
        environment
            .svm
            .airdrop(&environment.wallet, lamports)
            .unwrap();
        environment
    }

    fn send(&mut self, instruction: Instruction) -> TransactionOutcome {
        let config = v1::TransactionConfig::empty()
            .with_compute_unit_limit(1_400_000)
            .with_loaded_accounts_data_size_limit(128 * 1024);
        let message = v1::Message::try_compile_with_config(
            &self.fee_payer.pubkey(),
            &[instruction],
            self.svm.latest_blockhash(),
            config,
        )
        .unwrap();
        let message = VersionedMessage::V1(message);

        // A v1 transaction is the message followed by its signatures, with no
        // signature count in front.
        let size = message.serialize().len() + 64;
        assert!(
            size <= MAX_TRANSACTION_SIZE,
            "transaction is {size} bytes, over the {MAX_TRANSACTION_SIZE} limit"
        );

        let transaction = VersionedTransaction::try_new(message, &[&self.fee_payer]).unwrap();
        let result = self.svm.send_transaction(transaction);
        // A fresh blockhash lets the next test transaction have the same bytes
        // without being rejected as a duplicate.
        self.svm.expire_blockhash();
        result
            .map(|metadata: TransactionMetadata| SentTransaction {
                size,
                compute_units: metadata.compute_units_consumed,
            })
            .map_err(Box::new)
    }

    fn initialize(&mut self, first_public_key: &ForsPublicKey) -> TransactionOutcome {
        let instruction = Instruction::new_with_bytes(
            self.program_id,
            &initialize_data(&PUBLIC_SEED, first_public_key),
            vec![
                AccountMeta::new(self.fee_payer.pubkey(), true),
                AccountMeta::new(self.wallet, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            ],
        );
        self.send(instruction)
    }

    fn intent(&self, key_index: u64, action: Action) -> Intent {
        Intent {
            program_id: self.program_id,
            wallet: self.wallet,
            key_index: KeyIndex(key_index),
            expiry_slot: EXPIRY_SLOT,
            next_public_key: public_key(key_index + 1),
            action,
        }
    }

    fn execute(
        &mut self,
        signed_intent: &[u8],
        signature: &ForsSignature,
        recipient: Option<Address>,
    ) -> TransactionOutcome {
        let mut accounts = vec![AccountMeta::new(self.wallet, false)];
        accounts.extend(recipient.map(|recipient| AccountMeta::new(recipient, false)));
        let instruction = Instruction::new_with_bytes(
            self.program_id,
            &execute_data(signed_intent, signature.as_bytes()),
            accounts,
        );
        self.send(instruction)
    }

    /// Signs `intent` with the key it names and submits it.
    fn sign_and_execute(&mut self, intent: &Intent) -> TransactionOutcome {
        let signed_intent = intent.to_bytes();
        let signature = test_signer().sign(intent.key_index, &signed_intent);
        self.execute(&signed_intent, &signature, recipient_of(intent))
    }

    fn wallet_state(&self) -> WalletState {
        let account = self.svm.get_account(&self.wallet).unwrap();
        WalletState::read(&account.data).unwrap()
    }

    fn balance(&self, address: &Address) -> u64 {
        self.svm
            .get_account(address)
            .map_or(0, |account| account.lamports)
    }

    fn wallet_rent(&self) -> u64 {
        self.svm
            .minimum_balance_for_rent_exemption(WALLET_ACCOUNT_LEN)
    }
}

fn transfer(recipient: Address, lamports: u64) -> Action {
    Action::TransferSol {
        recipient,
        lamports,
    }
}

fn recipient_of(intent: &Intent) -> Option<Address> {
    match intent.action {
        Action::TransferSol { recipient, .. } => Some(recipient),
        Action::Rotate => None,
    }
}

#[track_caller]
fn assert_program_error(result: TransactionOutcome, expected: ResignError) {
    let Err(failure) = result else {
        panic!("expected {expected:?}, but the transaction succeeded");
    };
    assert_eq!(
        failure.err,
        TransactionError::InstructionError(0, InstructionError::Custom(expected as u32)),
        "expected {expected:?}"
    );
}

// ---------------------------------------------------------------- Initialize

#[test]
fn initialize_creates_wallet_at_key_zero() {
    let mut environment = TestEnvironment::new();
    environment.initialize(&public_key(0)).unwrap();

    let state = environment.wallet_state();
    assert_eq!(state.public_seed, PUBLIC_SEED);
    assert_eq!(state.first_public_key, public_key(0));
    assert_eq!(state.current_public_key, public_key(0));
    assert_eq!(state.current_key_index, KeyIndex(0));
    assert_eq!(
        environment.balance(&environment.wallet),
        environment.wallet_rent()
    );
}

#[test]
fn initialize_keeps_sol_sent_before_the_wallet_existed() {
    let mut environment = TestEnvironment::new();
    environment
        .svm
        .airdrop(&environment.wallet, 5 * ONE_SOL)
        .unwrap();
    environment.initialize(&public_key(0)).unwrap();

    assert_eq!(environment.balance(&environment.wallet), 5 * ONE_SOL);
    assert_eq!(environment.wallet_state().current_key_index, KeyIndex(0));
}

/// The rent-exempt minimum of an empty account is enough for the address to
/// hold SOL, but less than a 58-byte wallet needs, so `Initialize` must top
/// it up.
#[test]
fn initialize_tops_up_a_small_prefunded_balance_to_rent() {
    let mut environment = TestEnvironment::new();
    let empty_account_rent = environment.svm.minimum_balance_for_rent_exemption(0);
    assert!(empty_account_rent < environment.wallet_rent());
    environment
        .svm
        .airdrop(&environment.wallet, empty_account_rent)
        .unwrap();
    environment.initialize(&public_key(0)).unwrap();

    assert_eq!(
        environment.balance(&environment.wallet),
        environment.wallet_rent()
    );
}

/// The wallet address commits to the first key. Initializing someone's
/// address with a different key must fail, or anyone could take it over.
#[test]
fn initialize_rejects_a_key_that_does_not_match_the_address() {
    let mut environment = TestEnvironment::new();
    let attacker_key = ForsPublicKey([0xee; 16]);
    assert_program_error(
        environment.initialize(&attacker_key),
        ResignError::WrongWalletAddress,
    );
}

#[test]
fn initialize_twice_fails() {
    let mut environment = TestEnvironment::new();
    environment.initialize(&public_key(0)).unwrap();
    assert_program_error(
        environment.initialize(&public_key(0)),
        ResignError::WalletAlreadyInitialized,
    );
}

// ------------------------------------------------------------------- Execute

#[test]
fn transfer_sol_moves_funds_and_rotates_to_the_next_key() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let recipient = Address::new_unique();
    let wallet_balance_before = environment.balance(&environment.wallet);

    let intent = environment.intent(0, transfer(recipient, ONE_SOL));
    let sent = environment.sign_and_execute(&intent).unwrap();

    assert_eq!(environment.balance(&recipient), ONE_SOL);
    assert_eq!(
        environment.balance(&environment.wallet),
        wallet_balance_before - ONE_SOL
    );
    let state = environment.wallet_state();
    assert_eq!(state.current_key_index, KeyIndex(1));
    assert_eq!(state.current_public_key, public_key(1));

    println!(
        "execute transfer: {} bytes, {} compute units",
        sent.size, sent.compute_units
    );
    assert!(
        sent.compute_units < EXECUTE_COMPUTE_UNIT_TARGET,
        "used {} compute units, target is under {EXECUTE_COMPUTE_UNIT_TARGET}",
        sent.compute_units
    );
}

#[test]
fn consecutive_transfers_walk_the_key_chain() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let recipient = Address::new_unique();
    for key_index in 0..3 {
        let intent = environment.intent(key_index, transfer(recipient, ONE_SOL / 2));
        environment.sign_and_execute(&intent).unwrap();
    }
    assert_eq!(environment.wallet_state().current_key_index, KeyIndex(3));
    assert_eq!(environment.balance(&recipient), 3 * ONE_SOL / 2);
}

#[test]
fn rotate_moves_to_the_next_key_without_moving_funds() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    let balance_before = environment.balance(&environment.wallet);

    let intent = environment.intent(0, Action::Rotate);
    environment.sign_and_execute(&intent).unwrap();

    assert_eq!(environment.wallet_state().current_key_index, KeyIndex(1));
    assert_eq!(environment.balance(&environment.wallet), balance_before);
}

/// The case Resign exists for: the user signs two different intents with the
/// same key (a double click, two devices, a re-sign after a timeout). Exactly
/// one lands. The other is rejected because the wallet has moved on.
#[test]
fn two_intents_signed_with_the_same_key_only_one_lands() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let alice = Address::new_unique();
    let bob = Address::new_unique();

    let to_alice = environment.intent(0, transfer(alice, ONE_SOL));
    let to_bob = environment.intent(0, transfer(bob, 2 * ONE_SOL));
    let to_alice_bytes = to_alice.to_bytes();
    let to_alice_signature = test_signer().sign(KeyIndex(0), &to_alice_bytes);

    environment.sign_and_execute(&to_bob).unwrap();
    assert_program_error(
        environment.execute(&to_alice_bytes, &to_alice_signature, Some(alice)),
        ResignError::WrongKeyIndex,
    );
    assert_eq!(environment.balance(&alice), 0);
    assert_eq!(environment.balance(&bob), 2 * ONE_SOL);
}

#[test]
fn replaying_a_landed_intent_fails() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let recipient = Address::new_unique();
    let intent = environment.intent(0, transfer(recipient, ONE_SOL));
    let signed_intent = intent.to_bytes();
    let signature = test_signer().sign(KeyIndex(0), &signed_intent);

    environment
        .execute(&signed_intent, &signature, Some(recipient))
        .unwrap();
    assert_program_error(
        environment.execute(&signed_intent, &signature, Some(recipient)),
        ResignError::WrongKeyIndex,
    );
    assert_eq!(environment.balance(&recipient), ONE_SOL);
}

#[test]
fn intent_for_a_future_key_is_rejected() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    let intent = environment.intent(1, Action::Rotate);
    assert_program_error(
        environment.sign_and_execute(&intent),
        ResignError::WrongKeyIndex,
    );
}

#[test]
fn expired_intent_is_rejected() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    environment.svm.warp_to_slot(EXPIRY_SLOT + 1);
    let intent = environment.intent(0, Action::Rotate);
    assert_program_error(
        environment.sign_and_execute(&intent),
        ResignError::IntentExpired,
    );
}

#[test]
fn tampered_signature_is_rejected() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    let signed_intent = environment.intent(0, Action::Rotate).to_bytes();
    let mut signature_bytes = *test_signer().sign(KeyIndex(0), &signed_intent).as_bytes();
    signature_bytes[500] ^= 1;
    let tampered = ForsSignature::from_bytes(signature_bytes);

    assert_program_error(
        environment.execute(&signed_intent, &tampered, None),
        ResignError::InvalidSignature,
    );
}

/// Whoever submits the transaction cannot replace the next key with their own,
/// because the next key is part of the signed bytes.
#[test]
fn swapping_the_next_key_breaks_the_signature() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    let honest_intent = environment.intent(0, Action::Rotate);
    let signature = test_signer().sign(KeyIndex(0), &honest_intent.to_bytes());

    let hijacked_intent = Intent {
        next_public_key: ForsPublicKey([0xee; 16]),
        ..honest_intent
    };
    assert_program_error(
        environment.execute(&hijacked_intent.to_bytes(), &signature, None),
        ResignError::InvalidSignature,
    );
}

#[test]
fn intent_for_another_program_is_rejected() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    let intent = Intent {
        program_id: Address::new_unique(),
        ..environment.intent(0, Action::Rotate)
    };
    assert_program_error(
        environment.sign_and_execute(&intent),
        ResignError::WrongProgram,
    );
}

#[test]
fn intent_for_another_wallet_is_rejected() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    let intent = Intent {
        wallet: Address::new_unique(),
        ..environment.intent(0, Action::Rotate)
    };
    assert_program_error(
        environment.sign_and_execute(&intent),
        ResignError::WrongWallet,
    );
}

#[test]
fn recipient_account_must_match_the_intent() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let signed_intent = environment
        .intent(0, transfer(Address::new_unique(), ONE_SOL))
        .to_bytes();
    let signature = test_signer().sign(KeyIndex(0), &signed_intent);

    let someone_else = Address::new_unique();
    assert_program_error(
        environment.execute(&signed_intent, &signature, Some(someone_else)),
        ResignError::WrongRecipient,
    );
}

#[test]
fn transfer_to_the_wallet_itself_is_rejected() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let wallet = environment.wallet;
    let intent = environment.intent(0, transfer(wallet, ONE_SOL));
    assert_program_error(
        environment.sign_and_execute(&intent),
        ResignError::RecipientIsWallet,
    );
}

#[test]
fn transfer_cannot_dip_into_rent() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    let intent = environment.intent(0, transfer(Address::new_unique(), ONE_SOL + 1));
    assert_program_error(
        environment.sign_and_execute(&intent),
        ResignError::InsufficientFunds,
    );
}

#[test]
fn execute_on_an_uninitialized_wallet_fails() {
    let mut environment = TestEnvironment::new();
    environment
        .svm
        .airdrop(&environment.wallet, ONE_SOL)
        .unwrap();
    let intent = environment.intent(0, Action::Rotate);
    assert_program_error(
        environment.sign_and_execute(&intent),
        ResignError::WalletNotInitialized,
    );
}
