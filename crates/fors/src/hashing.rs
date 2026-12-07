//! The hash functions FORS uses, from NIST FIPS 205 section 11.2.1 (SHA2 version,
//! security category 1).
//!
//! Each function is SHA-256 over a fixed layout of inputs, cut to 16 bytes.
//! On Solana, `hashv` calls the `sol_sha256` syscall. Everywhere else it uses
//! the `sha2` crate. Passing several slices to `hashv` hashes them as if they
//! were joined end to end, without copying them into one buffer.

use solana_sha256_hasher::hashv;

use crate::hash_address::CompressedAddress;
use crate::params::{HASH_LEN, TREE_COUNT};
use crate::types::PublicSeed;

/// One 16-byte hash value: a leaf secret, a tree node, a root, or a key.
pub(crate) type HashValue = [u8; HASH_LEN];

/// FIPS 205 pads the public seed with zeros to fill one 64-byte SHA-256
/// block. Fast implementations can then hash the seed once and reuse it.
const PUBLIC_SEED_PADDING: [u8; 64 - HASH_LEN] = [0; 64 - HASH_LEN];

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    hashv(parts).to_bytes()
}

fn truncated_sha256(parts: &[&[u8]]) -> HashValue {
    let full_hash = sha256(parts);
    let mut truncated = [0u8; HASH_LEN];
    truncated.copy_from_slice(&full_hash[..HASH_LEN]);
    truncated
}

/// Derives the secret value of one leaf (FIPS 205: PRF).
#[cfg(feature = "signing")]
#[must_use]
pub(crate) fn derive_leaf_secret(
    public_seed: &PublicSeed,
    secret_seed: &HashValue,
    address: &CompressedAddress,
) -> HashValue {
    truncated_sha256(&[&public_seed.0, &PUBLIC_SEED_PADDING, address, secret_seed])
}

/// Hashes a leaf secret into a leaf node (FIPS 205: F).
#[must_use]
pub(crate) fn hash_leaf(
    public_seed: &PublicSeed,
    address: &CompressedAddress,
    leaf_secret: &HashValue,
) -> HashValue {
    truncated_sha256(&[&public_seed.0, &PUBLIC_SEED_PADDING, address, leaf_secret])
}

/// Hashes two child nodes into their parent (FIPS 205: H).
#[must_use]
pub(crate) fn hash_node_pair(
    public_seed: &PublicSeed,
    address: &CompressedAddress,
    left_child: &HashValue,
    right_child: &HashValue,
) -> HashValue {
    truncated_sha256(&[
        &public_seed.0,
        &PUBLIC_SEED_PADDING,
        address,
        left_child,
        right_child,
    ])
}

/// Hashes the 14 tree roots into the FORS public key (FIPS 205: T_k).
#[must_use]
pub(crate) fn hash_tree_roots(
    public_seed: &PublicSeed,
    address: &CompressedAddress,
    tree_roots: &[HashValue; TREE_COUNT],
) -> HashValue {
    truncated_sha256(&[
        &public_seed.0,
        &PUBLIC_SEED_PADDING,
        address,
        tree_roots.as_flattened(),
    ])
}

/// Computes the message digest that chooses which leaves get revealed
/// (FIPS 205: H_msg).
///
/// FIPS 205 defines this as MGF1-SHA-256 over
/// `randomizer || public_seed || SHA-256(randomizer || public_seed || public_root || message)`.
/// MGF1 output is a series of 32-byte blocks. SLH-DSA-SHA2-128s needs 30
/// bytes, so only the first block is computed and returned. FORS uses the
/// first 21 bytes. SLH-DSA uses bytes 21..30 to pick a place in its
/// hypertree, which Resign does not have.
///
/// `public_root` is FIPS 205's PK.root. In SLH-DSA it is the hypertree root.
/// In Resign it is the FORS public key of the key that is signing.
#[must_use]
pub(crate) fn message_digest(
    randomizer: &HashValue,
    public_seed: &PublicSeed,
    public_root: &HashValue,
    message: &[u8],
) -> [u8; 32] {
    let inner_hash = sha256(&[randomizer, &public_seed.0, public_root, message]);
    let first_block_counter = 0u32.to_be_bytes();
    sha256(&[
        randomizer,
        &public_seed.0,
        &inner_hash,
        &first_block_counter,
    ])
}

/// Computes the randomizer that goes at the start of every signature
/// (FIPS 205: PRF_msg).
///
/// FIPS 205 defines this as HMAC-SHA-256 with key `randomizer_key` over
/// `extra_randomness || message`, cut to 16 bytes. Resign uses the public seed
/// as `extra_randomness`, which is FIPS 205's deterministic variant. Signing
/// the same message twice then gives the same signature and reveals no new
/// leaves.
#[cfg(feature = "signing")]
#[must_use]
pub(crate) fn message_randomizer(
    randomizer_key: &HashValue,
    public_seed: &PublicSeed,
    message: &[u8],
) -> HashValue {
    use hmac::digest::KeyInit;
    use hmac::{Hmac, Mac};

    // HMAC pads any key shorter than the 64-byte SHA-256 block with zeros.
    // Padding it here gives the same result and lets us use the constructor
    // that cannot fail.
    let mut padded_key = [0u8; 64];
    padded_key[..HASH_LEN].copy_from_slice(randomizer_key);

    let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new(&padded_key.into());
    mac.update(&public_seed.0);
    mac.update(message);
    let full_mac = mac.finalize().into_bytes();

    let mut truncated = [0u8; HASH_LEN];
    truncated.copy_from_slice(&full_mac[..HASH_LEN]);
    truncated
}
