//! FORS few-time signatures, as defined in FIPS 205 (SLH-DSA), using the
//! parameters of SLH-DSA-SHA2-128s.
//!
//! FORS is the part of SLH-DSA that signs the message. A FORS key is 14 Merkle
//! trees of 4,096 secret leaves each. A signature reveals one leaf per tree,
//! chosen by the message digest, plus the hashes needed to rebuild each tree's
//! root. The public key is a hash of the 14 roots.
//!
//! "Few-time" means one key can sign a handful of different messages before
//! forgery becomes practical. Each signature reveals 14 more leaves, and a
//! forger needs a message whose 14 chosen leaves are all already revealed.
//!
//! Verification works without the standard library or a heap, so the same code
//! runs inside a Solana program. Key generation and signing need the `signing`
//! feature.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "signing")]
extern crate alloc;
#[cfg(test)]
extern crate std;

mod hash_address;
mod hashing;
mod leaf_indices;
pub mod params;
mod signature;
#[cfg(feature = "signing")]
mod signing;
mod types;
mod verification;

#[cfg(all(test, feature = "signing"))]
mod tests;

pub use signature::ForsSignature;
#[cfg(feature = "signing")]
pub use signing::{ForsSigner, RandomizerKey, SecretSeed};
pub use types::{ForsPublicKey, KeyIndex, PublicSeed};
pub use verification::{VerificationError, verify_signature};
