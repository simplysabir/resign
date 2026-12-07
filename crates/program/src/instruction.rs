//! Instruction data. The first byte says which instruction it is.
//!
//! `Initialize` (tag 0): `public_seed (16) || first_public_key (16)`
//!
//! | # | Account        | Signer | Writable |
//! |---|----------------|--------|----------|
//! | 0 | payer          | yes    | yes      |
//! | 1 | wallet         | no     | yes      |
//! | 2 | system program | no     | no       |
//!
//! `Execute` (tag 1): `signed intent || signature (2,928)`. The signature is
//! always the last 2,928 bytes; everything between the tag and the signature
//! is the signed intent (see `intent.rs`).
//!
//! | # | Account                               | Signer | Writable |
//! |---|---------------------------------------|--------|----------|
//! | 0 | wallet                                | no     | yes      |
//! | 1 | recipient (transfer SOL only)         | no     | yes      |
//!
//! `Execute` needs no signer. The FORS signature is the only authority.

use resign_fors::params::SIGNATURE_LEN;
use resign_fors::{ForsPublicKey, PublicSeed};

use crate::byte_io::ByteReader;
use crate::error::ResignError;

const TAG_INITIALIZE: u8 = 0;
const TAG_EXECUTE: u8 = 1;

pub(crate) enum ResignInstruction<'a> {
    Initialize {
        public_seed: PublicSeed,
        first_public_key: ForsPublicKey,
    },
    Execute {
        signed_intent: &'a [u8],
        signature: &'a [u8; SIGNATURE_LEN],
    },
}

impl<'a> ResignInstruction<'a> {
    pub(crate) fn parse(data: &'a [u8]) -> Result<Self, ResignError> {
        let (&tag, body) = data
            .split_first()
            .ok_or(ResignError::InvalidInstructionData)?;
        match tag {
            TAG_INITIALIZE => Self::parse_initialize(body),
            TAG_EXECUTE => Self::parse_execute(body),
            _unknown_tag => Err(ResignError::InvalidInstructionData),
        }
    }

    fn parse_initialize(body: &'a [u8]) -> Result<Self, ResignError> {
        let mut reader = ByteReader::new(body);
        let public_seed = reader
            .read_array()
            .ok_or(ResignError::InvalidInstructionData)?;
        let first_public_key = reader
            .read_array()
            .ok_or(ResignError::InvalidInstructionData)?;
        if !reader.is_empty() {
            return Err(ResignError::InvalidInstructionData);
        }
        Ok(Self::Initialize {
            public_seed: PublicSeed(*public_seed),
            first_public_key: ForsPublicKey(*first_public_key),
        })
    }

    fn parse_execute(body: &'a [u8]) -> Result<Self, ResignError> {
        let (signed_intent, signature) = body
            .split_last_chunk::<SIGNATURE_LEN>()
            .ok_or(ResignError::InvalidInstructionData)?;
        Ok(Self::Execute {
            signed_intent,
            signature,
        })
    }
}

/// Builds `Initialize` instruction data.
#[cfg(feature = "client")]
#[must_use]
pub fn initialize_data(
    public_seed: &PublicSeed,
    first_public_key: &ForsPublicKey,
) -> alloc::vec::Vec<u8> {
    [&[TAG_INITIALIZE][..], &public_seed.0, &first_public_key.0].concat()
}

/// Builds `Execute` instruction data from the signed intent bytes and their signature.
#[cfg(feature = "client")]
#[must_use]
pub fn execute_data(signed_intent: &[u8], signature: &[u8; SIGNATURE_LEN]) -> alloc::vec::Vec<u8> {
    [&[TAG_EXECUTE][..], signed_intent, signature].concat()
}
