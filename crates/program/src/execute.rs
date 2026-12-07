//! `Execute`: check a signed intent, run its action, and move the wallet to
//! its next key.

use pinocchio::error::ProgramError;
use pinocchio::sysvars::Sysvar;
use pinocchio::sysvars::clock::Clock;
use pinocchio::sysvars::rent::Rent;
use pinocchio::{AccountView, Address, ProgramResult};
use resign_fors::params::SIGNATURE_LEN;
use resign_fors::verify_signature;

use crate::error::ResignError;
use crate::intent::{Action, Intent};
use crate::wallet::{WALLET_ACCOUNT_LEN, WalletState};

pub(crate) fn execute(
    program_id: &Address,
    accounts: &mut [AccountView],
    signed_intent: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> ProgramResult {
    let [wallet_account, action_accounts @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !wallet_account.owned_by(program_id) {
        return Err(ResignError::WalletNotInitialized.into());
    }
    if !wallet_account.is_writable() {
        return Err(ResignError::AccountNotWritable.into());
    }
    let mut wallet = WalletState::read(&wallet_account.try_borrow()?)?;

    let intent = Intent::parse(signed_intent)?;
    check_intent_matches_wallet(&intent, program_id, wallet_account.address(), &wallet)?;

    // The signed bytes are the intent exactly as it arrived, so the program
    // hashes them in place instead of re-encoding the parsed intent.
    verify_signature(
        &wallet.public_seed,
        &wallet.current_public_key,
        wallet.current_key_index,
        signed_intent,
        signature,
    )
    .map_err(|_| ResignError::InvalidSignature)?;

    match intent.action {
        Action::TransferSol {
            recipient,
            lamports,
        } => {
            transfer_sol(wallet_account, action_accounts, &recipient, lamports)?;
        }
        Action::Rotate => {}
    }

    wallet.current_public_key = intent.next_public_key;
    wallet.current_key_index = wallet
        .current_key_index
        .next()
        .ok_or(ResignError::KeyIndexExhausted)?;
    wallet.write(&mut wallet_account.try_borrow_mut()?)?;
    Ok(())
}

/// Checks that the intent was signed for this program, this wallet, and the
/// wallet's current key, and that it has not expired.
fn check_intent_matches_wallet(
    intent: &Intent,
    program_id: &Address,
    wallet_address: &Address,
    wallet: &WalletState,
) -> Result<(), ProgramError> {
    if intent.program_id != *program_id {
        return Err(ResignError::WrongProgram.into());
    }
    if intent.wallet != *wallet_address {
        return Err(ResignError::WrongWallet.into());
    }
    if intent.key_index != wallet.current_key_index {
        return Err(ResignError::WrongKeyIndex.into());
    }
    if Clock::get()?.slot > intent.expiry_slot {
        return Err(ResignError::IntentExpired.into());
    }
    Ok(())
}

/// Moves lamports from the wallet to the recipient.
///
/// The wallet is owned by this program, so the program can lower its balance
/// directly; no system program call is needed. The wallet must keep at least
/// its rent-exempt minimum.
fn transfer_sol(
    wallet_account: &mut AccountView,
    action_accounts: &mut [AccountView],
    recipient: &Address,
    lamports: u64,
) -> ProgramResult {
    let [recipient_account, ..] = action_accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if recipient_account.address() != recipient {
        return Err(ResignError::WrongRecipient.into());
    }
    // Paying itself would debit and credit the same account.
    if recipient == wallet_account.address() {
        return Err(ResignError::RecipientIsWallet.into());
    }
    if !recipient_account.is_writable() {
        return Err(ResignError::AccountNotWritable.into());
    }

    let rent_exempt_minimum = Rent::get()?.try_minimum_balance(WALLET_ACCOUNT_LEN)?;
    let wallet_balance_after = wallet_account
        .lamports()
        .checked_sub(lamports)
        .filter(|balance| *balance >= rent_exempt_minimum)
        .ok_or(ResignError::InsufficientFunds)?;
    let recipient_balance_after = recipient_account
        .lamports()
        .checked_add(lamports)
        .ok_or(ResignError::LamportOverflow)?;

    wallet_account.set_lamports(wallet_balance_after);
    recipient_account.set_lamports(recipient_balance_after);
    Ok(())
}
