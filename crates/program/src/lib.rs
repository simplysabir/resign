//! The Resign Solana program.
//!
//! A Resign wallet is a PDA owned by this program. It holds SOL, and the only
//! way to move that SOL is a FORS signature from the wallet's current key.
//! Every successful action moves the wallet to its next key, which the
//! signature itself names.
//!
//! Ed25519 is used only by whoever pays the transaction fee. Breaking Ed25519
//! does not give control of a wallet.

// Off-chain builds (tests, the CLI) link the standard library so the crate
// also works as an ordinary host library.
#![cfg_attr(target_os = "solana", no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

#[cfg(feature = "client")]
extern crate alloc;

mod byte_io;
#[cfg(not(feature = "no-entrypoint"))]
mod entrypoint;
pub mod error;
mod execute;
mod initialize;
pub mod instruction;
pub mod intent;
pub mod wallet;

use pinocchio::{AccountView, Address, ProgramResult};

use crate::execute::execute;
use crate::initialize::initialize;
use crate::instruction::ResignInstruction;

/// Runs one instruction. The on-chain entrypoint calls this.
pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    match ResignInstruction::parse(instruction_data)? {
        ResignInstruction::Initialize {
            public_seed,
            first_public_key,
        } => initialize(program_id, accounts, public_seed, first_public_key),
        ResignInstruction::Execute {
            signed_intent,
            signature,
        } => execute(program_id, accounts, signed_intent, signature),
    }
}
