//! `Initialize`: create a wallet account for a given public seed and first key.

use pinocchio::cpi::{Seed, Signer};
use pinocchio::error::ProgramError;
use pinocchio::sysvars::Sysvar;
use pinocchio::sysvars::rent::Rent;
use pinocchio::{AccountView, Address, ProgramResult};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
use resign_fors::{ForsPublicKey, KeyIndex, PublicSeed};

use crate::error::ResignError;
use crate::wallet::{WALLET_ACCOUNT_LEN, WALLET_SEED_PREFIX, WalletState, find_wallet_address};

pub(crate) fn initialize(
    program_id: &Address,
    accounts: &mut [AccountView],
    public_seed: PublicSeed,
    first_public_key: ForsPublicKey,
) -> ProgramResult {
    let [payer, wallet_account, _system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !payer.is_writable() || !wallet_account.is_writable() {
        return Err(ResignError::AccountNotWritable.into());
    }

    let (expected_address, bump) = find_wallet_address(program_id, &public_seed, &first_public_key);
    if wallet_account.address() != &expected_address {
        return Err(ResignError::WrongWalletAddress.into());
    }
    if wallet_account.owned_by(program_id) {
        return Err(ResignError::WalletAlreadyInitialized.into());
    }

    let bump_seed = [bump];
    let seeds = [
        Seed::from(WALLET_SEED_PREFIX),
        Seed::from(&public_seed.0),
        Seed::from(&first_public_key.0),
        Seed::from(&bump_seed),
    ];
    create_wallet_account(program_id, payer, wallet_account, Signer::from(&seeds))?;

    let wallet = WalletState {
        bump,
        public_seed,
        first_public_key,
        current_public_key: first_public_key,
        current_key_index: KeyIndex(0),
    };
    wallet.write(&mut wallet_account.try_borrow_mut()?)?;
    Ok(())
}

/// Creates the wallet account, owned by this program and rent-exempt.
///
/// The address is known before the wallet exists, so someone may already have
/// sent SOL to it. The system program's `CreateAccount` refuses an address
/// that holds lamports. In that case we do its three steps one by one: top up
/// to the rent-exempt minimum, allocate the data, and assign the owner. Any SOL
/// already there stays in the wallet.
fn create_wallet_account(
    program_id: &Address,
    payer: &AccountView,
    wallet_account: &AccountView,
    wallet_signer: Signer<'_, '_>,
) -> ProgramResult {
    let rent_exempt_minimum = Rent::get()?.try_minimum_balance(WALLET_ACCOUNT_LEN)?;
    let space = WALLET_ACCOUNT_LEN as u64;

    if wallet_account.lamports() == 0 {
        return CreateAccount {
            from: payer,
            to: wallet_account,
            lamports: rent_exempt_minimum,
            space,
            owner: program_id,
        }
        .invoke_signed(&[wallet_signer]);
    }

    let top_up = rent_exempt_minimum.saturating_sub(wallet_account.lamports());
    if top_up > 0 {
        Transfer {
            from: payer,
            to: wallet_account,
            lamports: top_up,
        }
        .invoke()?;
    }
    Allocate {
        account: wallet_account,
        space,
    }
    .invoke_signed(core::slice::from_ref(&wallet_signer))?;
    Assign {
        account: wallet_account,
        owner: program_id,
    }
    .invoke_signed(&[wallet_signer])
}
