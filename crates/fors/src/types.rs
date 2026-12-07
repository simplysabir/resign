//! Public values. Any byte string is a valid value for these types, so their
//! fields are public.

use crate::params::HASH_LEN;

/// The public seed (FIPS 205: PK.seed).
///
/// It is part of every hash input. Each wallet has its own, so hashing work an
/// attacker does against one wallet does not help against another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicSeed(pub [u8; HASH_LEN]);

/// A FORS public key: one hash of the 14 tree roots.
///
/// A Resign wallet stores the public key of its current key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForsPublicKey(pub [u8; HASH_LEN]);

/// The position of a key in a wallet's chain of keys.
///
/// Key 0 is the first key. Every successful action moves the wallet to the
/// next key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyIndex(pub u64);

impl KeyIndex {
    /// The index of the key after this one, or `None` if the counter is full.
    #[must_use]
    pub fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }
}
