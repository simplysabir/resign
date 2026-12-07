//! Key generation and signing. Off-chain only.
//!
//! Every key is computed from the secrets on demand: nothing about individual
//! keys is stored. Building one key means hashing all 14 × 4,096 leaves and
//! every tree level above them, about 172,000 SHA-256 calls.

use alloc::vec::Vec;

use crate::hash_address::ForsKeyAddress;
use crate::hashing::{
    HashValue, derive_leaf_secret, hash_leaf, hash_node_pair, hash_tree_roots, message_digest,
    message_randomizer,
};
use crate::leaf_indices::{global_leaf_index, leaf_indices_from_digest};
use crate::params::{
    HASH_LEN, LEAVES_PER_TREE, SIGNATURE_LEN, TREE_COUNT, TREE_HEIGHT, TREE_PROOF_HASH_COUNT,
};
use crate::signature::ForsSignature;
use crate::types::{ForsPublicKey, KeyIndex, PublicSeed};

/// The secret seed (FIPS 205: SK.seed). Every leaf secret of every key is
/// derived from it.
pub struct SecretSeed([u8; HASH_LEN]);

impl SecretSeed {
    #[must_use]
    pub fn from_bytes(bytes: [u8; HASH_LEN]) -> Self {
        Self(bytes)
    }
}

/// The secret key for the randomizer at the start of each signature
/// (FIPS 205: SK.prf).
pub struct RandomizerKey([u8; HASH_LEN]);

impl RandomizerKey {
    #[must_use]
    pub fn from_bytes(bytes: [u8; HASH_LEN]) -> Self {
        Self(bytes)
    }
}

/// Holds a wallet's secrets and produces its public keys and signatures.
pub struct ForsSigner {
    secret_seed: SecretSeed,
    randomizer_key: RandomizerKey,
    public_seed: PublicSeed,
}

impl ForsSigner {
    #[must_use]
    pub fn new(
        secret_seed: SecretSeed,
        randomizer_key: RandomizerKey,
        public_seed: PublicSeed,
    ) -> Self {
        Self {
            secret_seed,
            randomizer_key,
            public_seed,
        }
    }

    #[must_use]
    pub fn public_seed(&self) -> PublicSeed {
        self.public_seed
    }

    /// The public key of the key at `key_index`.
    #[must_use]
    pub fn public_key(&self, key_index: KeyIndex) -> ForsPublicKey {
        KeyTrees::build(self, ForsKeyAddress::for_key_index(key_index)).public_key()
    }

    /// Signs `message` with the key at `key_index`.
    ///
    /// Signing is deterministic: the same key and message always give the same
    /// signature. Only a different message reveals new leaves.
    #[must_use]
    pub fn sign(&self, key_index: KeyIndex, message: &[u8]) -> ForsSignature {
        let trees = KeyTrees::build(self, ForsKeyAddress::for_key_index(key_index));
        let randomizer = message_randomizer(&self.randomizer_key.0, &self.public_seed, message);
        let digest = message_digest(
            &randomizer,
            &self.public_seed,
            &trees.public_key().0,
            message,
        );
        trees.signature(self, &randomizer, &leaf_indices_from_digest(&digest))
    }
}

/// Every node of every tree of one FORS key, kept so that the public key and
/// any sibling path can be read without hashing again.
pub(crate) struct KeyTrees {
    key_address: ForsKeyAddress,
    public_key: ForsPublicKey,
    /// `trees[tree][height][index_in_level]`. Height 0 holds the 4,096 hashed
    /// leaves; height 12 holds only the root.
    trees: Vec<Vec<Vec<HashValue>>>,
}

impl KeyTrees {
    #[must_use]
    pub(crate) fn build(signer: &ForsSigner, key_address: ForsKeyAddress) -> Self {
        let trees: Vec<Vec<Vec<HashValue>>> = (0..TREE_COUNT)
            .map(|tree| build_tree_levels(signer, key_address, tree))
            .collect();

        let tree_roots: [HashValue; TREE_COUNT] =
            core::array::from_fn(|tree| trees[tree][TREE_HEIGHT][0]);
        let public_key = ForsPublicKey(hash_tree_roots(
            &signer.public_seed,
            &key_address.tree_roots(),
            &tree_roots,
        ));

        Self {
            key_address,
            public_key,
            trees,
        }
    }

    #[must_use]
    pub(crate) fn public_key(&self) -> ForsPublicKey {
        self.public_key
    }

    /// Lays out the signature described in `signature.rs`: the randomizer,
    /// then for each tree the revealed leaf secret and its 12 sibling hashes.
    #[must_use]
    pub(crate) fn signature(
        &self,
        signer: &ForsSigner,
        randomizer: &HashValue,
        leaf_indices: &[u32; TREE_COUNT],
    ) -> ForsSignature {
        let mut bytes = [0u8; SIGNATURE_LEN];
        let (hash_slots, _) = bytes.as_chunks_mut::<HASH_LEN>();
        let (randomizer_slot, tree_proof_slots) = hash_slots.split_at_mut(1);
        randomizer_slot[0] = *randomizer;

        let (tree_proofs, _) = tree_proof_slots.as_chunks_mut::<TREE_PROOF_HASH_COUNT>();
        for (tree, (proof, &leaf_index)) in tree_proofs.iter_mut().zip(leaf_indices).enumerate() {
            let (leaf_secret_slot, sibling_slots) = proof.split_at_mut(1);
            leaf_secret_slot[0] = leaf_secret(
                signer,
                self.key_address,
                global_leaf_index(tree, leaf_index),
            );

            let levels = &self.trees[tree];
            for (height, sibling_slot) in sibling_slots.iter_mut().enumerate() {
                // The sibling of node `i` is `i + 1` when `i` is even and
                // `i - 1` when it is odd. Flipping the lowest bit does both.
                let node_index_at_height = (leaf_index >> height) as usize;
                *sibling_slot = levels[height][node_index_at_height ^ 1];
            }
        }
        ForsSignature(bytes)
    }
}

/// Builds every level of one tree, from the hashed leaves up to the root.
fn build_tree_levels(
    signer: &ForsSigner,
    key_address: ForsKeyAddress,
    tree: usize,
) -> Vec<Vec<HashValue>> {
    let hashed_leaves: Vec<HashValue> = (0..LEAVES_PER_TREE as u32)
        .map(|leaf_index| {
            let global_index = global_leaf_index(tree, leaf_index);
            let secret = leaf_secret(signer, key_address, global_index);
            hash_leaf(
                &signer.public_seed,
                &key_address.tree_node(0, global_index),
                &secret,
            )
        })
        .collect();

    let mut levels = Vec::with_capacity(TREE_HEIGHT + 1);
    levels.push(hashed_leaves);
    for height in 1..=TREE_HEIGHT as u32 {
        // Node indices count across all trees, so at this height tree `t`
        // starts at `t * (nodes per tree at this height)`.
        let nodes_per_tree_at_height = (LEAVES_PER_TREE >> height) as u32;
        let first_node_of_tree = tree as u32 * nodes_per_tree_at_height;

        let children = &levels[levels.len() - 1];
        let parents: Vec<HashValue> = children
            .as_chunks::<2>()
            .0
            .iter()
            .zip(first_node_of_tree..)
            .map(|([left_child, right_child], node_index)| {
                let address = key_address.tree_node(height, node_index);
                hash_node_pair(&signer.public_seed, &address, left_child, right_child)
            })
            .collect();
        levels.push(parents);
    }
    levels
}

fn leaf_secret(
    signer: &ForsSigner,
    key_address: ForsKeyAddress,
    global_leaf_index: u32,
) -> HashValue {
    derive_leaf_secret(
        &signer.public_seed,
        &signer.secret_seed.0,
        &key_address.leaf_secret(global_leaf_index),
    )
}
