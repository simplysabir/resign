//! The wallet account.
//!
//! A wallet is a PDA owned by this program. Its address comes from the
//! wallet's public seed and its first public key, so anyone can create the
//! account, but only for a key they were given. Nobody can create a wallet at
//! someone else's address with a different key.
//!
//! Account data layout (58 bytes):
//!
//! | Bytes  | Field                                  |
//! |--------|----------------------------------------|
//! | 0      | layout version (1)                     |
//! | 1      | PDA bump                               |
//! | 2..18  | public seed                            |
//! | 18..34 | first public key (part of the address) |
//! | 34..50 | current public key                     |
//! | 50..58 | current key index, little-endian       |

use pinocchio::Address;
use resign_fors::{ForsPublicKey, KeyIndex, PublicSeed};

use crate::byte_io::{ByteReader, ByteWriter};
use crate::error::ResignError;

pub const WALLET_SEED_PREFIX: &[u8] = b"resign";
pub const WALLET_ACCOUNT_LEN: usize = 58;
const LAYOUT_VERSION: u8 = 1;

/// The PDA seeds of a wallet, without the bump.
#[must_use]
pub fn wallet_seeds<'a>(
    public_seed: &'a PublicSeed,
    first_public_key: &'a ForsPublicKey,
) -> [&'a [u8]; 3] {
    [WALLET_SEED_PREFIX, &public_seed.0, &first_public_key.0]
}

/// Finds the wallet address and its PDA bump.
#[must_use]
pub fn find_wallet_address(
    program_id: &Address,
    public_seed: &PublicSeed,
    first_public_key: &ForsPublicKey,
) -> (Address, u8) {
    Address::find_program_address(&wallet_seeds(public_seed, first_public_key), program_id)
}

/// The decoded contents of a wallet account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalletState {
    pub bump: u8,
    pub public_seed: PublicSeed,
    pub first_public_key: ForsPublicKey,
    pub current_public_key: ForsPublicKey,
    pub current_key_index: KeyIndex,
}

impl WalletState {
    pub fn read(data: &[u8]) -> Result<Self, ResignError> {
        if data.len() != WALLET_ACCOUNT_LEN {
            return Err(ResignError::WalletNotInitialized);
        }
        Self::read_fields(&mut ByteReader::new(data)).ok_or(ResignError::WalletNotInitialized)
    }

    pub fn write(&self, data: &mut [u8]) -> Result<(), ResignError> {
        if data.len() != WALLET_ACCOUNT_LEN {
            return Err(ResignError::WalletNotInitialized);
        }
        self.write_fields(&mut ByteWriter::new(data))
            .ok_or(ResignError::WalletNotInitialized)
    }

    fn read_fields(reader: &mut ByteReader<'_>) -> Option<Self> {
        if reader.read_u8()? != LAYOUT_VERSION {
            return None;
        }
        Some(Self {
            bump: reader.read_u8()?,
            public_seed: PublicSeed(*reader.read_array()?),
            first_public_key: ForsPublicKey(*reader.read_array()?),
            current_public_key: ForsPublicKey(*reader.read_array()?),
            current_key_index: KeyIndex(reader.read_u64_le()?),
        })
    }

    fn write_fields(&self, writer: &mut ByteWriter<'_>) -> Option<()> {
        writer.write(&[LAYOUT_VERSION, self.bump])?;
        writer.write(&self.public_seed.0)?;
        writer.write(&self.first_public_key.0)?;
        writer.write(&self.current_public_key.0)?;
        writer.write(&self.current_key_index.0.to_le_bytes())
    }
}
