//! The signature byte layout.
//!
//! A signature is 183 hash values of 16 bytes each, back to back:
//!
//! ```text
//! [randomizer]
//! [tree 0: revealed leaf secret][tree 0: 12 sibling hashes, bottom level first]
//! [tree 1: revealed leaf secret][tree 1: 12 sibling hashes, bottom level first]
//! ...
//! [tree 13: revealed leaf secret][tree 13: 12 sibling hashes, bottom level first]
//! ```
//!
//! This is the FIPS 205 layout of `R || SIG_FORS`.

use crate::hashing::HashValue;
use crate::params::{HASH_LEN, SIGNATURE_LEN, TREE_HEIGHT, TREE_PROOF_HASH_COUNT};

/// A signature that owns its bytes. Produced by signing.
#[derive(Clone, PartialEq, Eq)]
pub struct ForsSignature(pub(crate) [u8; SIGNATURE_LEN]);

impl ForsSignature {
    /// Wraps signature bytes, for example ones read from a file.
    #[must_use]
    pub fn from_bytes(bytes: [u8; SIGNATURE_LEN]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }
}

impl core::fmt::Debug for ForsSignature {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ForsSignature(2928 bytes)")
    }
}

/// Reads the parts of a signature straight from its bytes, without copying.
/// On-chain, the bytes are inside the instruction data.
#[derive(Clone, Copy)]
pub(crate) struct SignatureParts<'a> {
    hash_values: &'a [HashValue],
}

impl<'a> SignatureParts<'a> {
    pub(crate) fn new(bytes: &'a [u8; SIGNATURE_LEN]) -> Self {
        // SIGNATURE_LEN is a multiple of HASH_LEN, so nothing is left over.
        let (hash_values, _) = bytes.as_chunks::<HASH_LEN>();
        Self { hash_values }
    }

    pub(crate) fn randomizer(self) -> &'a HashValue {
        &self.hash_values[0]
    }

    pub(crate) fn revealed_leaf_secret(self, tree: usize) -> &'a HashValue {
        &self.hash_values[Self::tree_proof_start(tree)]
    }

    /// The sibling hashes from the leaf up to the root, bottom level first.
    pub(crate) fn sibling_path(self, tree: usize) -> &'a [HashValue] {
        let start = Self::tree_proof_start(tree) + 1;
        &self.hash_values[start..start + TREE_HEIGHT]
    }

    fn tree_proof_start(tree: usize) -> usize {
        1 + tree * TREE_PROOF_HASH_COUNT
    }
}
