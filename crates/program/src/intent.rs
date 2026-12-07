//! The intent: the exact bytes a wallet's key signs.
//!
//! Layout (integers are little-endian):
//!
//! | Bytes | Field                                              |
//! |-------|----------------------------------------------------|
//! | 9     | domain tag `resign/v1`                             |
//! | 32    | program id                                         |
//! | 32    | wallet address                                     |
//! | 8     | key index that signs this intent                   |
//! | 8     | last slot in which the intent may run              |
//! | 16    | public key of the next key                         |
//! | 1     | action type: 0 = transfer SOL, 1 = rotate          |
//! | ...   | action fields (transfer SOL: recipient 32, lamports 8) |
//!
//! The program id and wallet are inside the signed bytes, so a signature for
//! one wallet or program cannot be used on another. The program checks both
//! against the real accounts.
//!
//! The next public key is also signed. Whoever submits the transaction cannot
//! swap in a key of their own.

use pinocchio::Address;
use resign_fors::{ForsPublicKey, KeyIndex};

use crate::byte_io::ByteReader;
use crate::error::ResignError;

pub const DOMAIN_TAG: &[u8; 9] = b"resign/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Intent {
    pub program_id: Address,
    pub wallet: Address,
    pub key_index: KeyIndex,
    pub expiry_slot: u64,
    pub next_public_key: ForsPublicKey,
    pub action: Action,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Move `lamports` from the wallet to `recipient`.
    TransferSol { recipient: Address, lamports: u64 },
    /// Do nothing except move to the next key. Used when the current key may
    /// have signed too many different messages.
    Rotate,
}

const ACTION_TRANSFER_SOL: u8 = 0;
const ACTION_ROTATE: u8 = 1;

impl Intent {
    /// Decodes an intent. Rejects a wrong domain tag, an unknown action, and
    /// any extra bytes at the end.
    pub fn parse(bytes: &[u8]) -> Result<Self, ResignError> {
        Self::read_fields(&mut ByteReader::new(bytes)).ok_or(ResignError::InvalidIntent)
    }

    fn read_fields(reader: &mut ByteReader<'_>) -> Option<Self> {
        if reader.read_array()? != DOMAIN_TAG {
            return None;
        }
        let intent = Self {
            program_id: Address::new_from_array(*reader.read_array()?),
            wallet: Address::new_from_array(*reader.read_array()?),
            key_index: KeyIndex(reader.read_u64_le()?),
            expiry_slot: reader.read_u64_le()?,
            next_public_key: ForsPublicKey(*reader.read_array()?),
            action: Action::read_fields(reader)?,
        };
        reader.is_empty().then_some(intent)
    }

    /// Encodes the intent into the bytes that get signed.
    #[cfg(feature = "client")]
    #[must_use]
    pub fn to_bytes(&self) -> alloc::vec::Vec<u8> {
        let mut bytes = alloc::vec::Vec::new();
        bytes.extend_from_slice(DOMAIN_TAG);
        bytes.extend_from_slice(self.program_id.as_ref());
        bytes.extend_from_slice(self.wallet.as_ref());
        bytes.extend_from_slice(&self.key_index.0.to_le_bytes());
        bytes.extend_from_slice(&self.expiry_slot.to_le_bytes());
        bytes.extend_from_slice(&self.next_public_key.0);
        match self.action {
            Action::TransferSol {
                recipient,
                lamports,
            } => {
                bytes.push(ACTION_TRANSFER_SOL);
                bytes.extend_from_slice(recipient.as_ref());
                bytes.extend_from_slice(&lamports.to_le_bytes());
            }
            Action::Rotate => bytes.push(ACTION_ROTATE),
        }
        bytes
    }
}

impl Action {
    fn read_fields(reader: &mut ByteReader<'_>) -> Option<Self> {
        match reader.read_u8()? {
            ACTION_TRANSFER_SOL => Some(Self::TransferSol {
                recipient: Address::new_from_array(*reader.read_array()?),
                lamports: reader.read_u64_le()?,
            }),
            ACTION_ROTATE => Some(Self::Rotate),
            _unknown_action => None,
        }
    }
}
