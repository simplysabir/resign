//! Signature verification. Runs without the standard library or a heap.

use crate::hash_address::ForsKeyAddress;
use crate::hashing::{HashValue, hash_leaf, hash_node_pair, hash_tree_roots, message_digest};
use crate::leaf_indices::{global_leaf_index, leaf_indices_from_digest};
use crate::params::{SIGNATURE_LEN, TREE_COUNT};
use crate::signature::SignatureParts;
use crate::types::{ForsPublicKey, KeyIndex, PublicSeed};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerificationError {
    #[error("the signature does not match the public key")]
    PublicKeyMismatch,
}

/// Checks that `signature` is a valid signature of `message` by the key at
/// `key_index`, whose public key is `public_key`.
///
/// It rebuilds the public key from the signature and compares. Any change to
/// the message, the signature, the key index, or the seed gives a different
/// rebuilt key.
pub fn verify_signature(
    public_seed: &PublicSeed,
    public_key: &ForsPublicKey,
    key_index: KeyIndex,
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), VerificationError> {
    let signature = SignatureParts::new(signature);
    let digest = message_digest(signature.randomizer(), public_seed, &public_key.0, message);
    let leaf_indices = leaf_indices_from_digest(&digest);
    let key_address = ForsKeyAddress::for_key_index(key_index);

    let rebuilt_public_key =
        public_key_from_signature(public_seed, key_address, &leaf_indices, signature);
    if rebuilt_public_key == *public_key {
        Ok(())
    } else {
        Err(VerificationError::PublicKeyMismatch)
    }
}

/// Rebuilds the public key a signature belongs to (FIPS 205: fors_pkFromSig).
#[must_use]
pub(crate) fn public_key_from_signature(
    public_seed: &PublicSeed,
    key_address: ForsKeyAddress,
    leaf_indices: &[u32; TREE_COUNT],
    signature: SignatureParts<'_>,
) -> ForsPublicKey {
    let tree_roots: [HashValue; TREE_COUNT] = core::array::from_fn(|tree| {
        tree_root_from_proof(
            public_seed,
            key_address,
            tree,
            leaf_indices[tree],
            signature,
        )
    });
    ForsPublicKey(hash_tree_roots(
        public_seed,
        &key_address.tree_roots(),
        &tree_roots,
    ))
}

/// Rebuilds one tree's root from the revealed leaf and its sibling path.
///
/// Start at the leaf and hash upward one level at a time. At each level the
/// signature gives the sibling node. An even node index means our node is the
/// left child, so the sibling goes on the right, and the other way round for
/// an odd index.
fn tree_root_from_proof(
    public_seed: &PublicSeed,
    key_address: ForsKeyAddress,
    tree: usize,
    leaf_index_in_tree: u32,
    signature: SignatureParts<'_>,
) -> HashValue {
    let mut node_index = global_leaf_index(tree, leaf_index_in_tree);
    let mut node = hash_leaf(
        public_seed,
        &key_address.tree_node(0, node_index),
        signature.revealed_leaf_secret(tree),
    );

    for (height, sibling) in (1u32..).zip(signature.sibling_path(tree)) {
        let node_is_right_child = node_index % 2 == 1;
        node_index /= 2;
        let parent_address = key_address.tree_node(height, node_index);
        node = if node_is_right_child {
            hash_node_pair(public_seed, &parent_address, sibling, &node)
        } else {
            hash_node_pair(public_seed, &parent_address, &node, sibling)
        };
    }
    node
}
