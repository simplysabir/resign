//! The FORS parameters of SLH-DSA-SHA2-128s (FIPS 205, table 2).

/// Length in bytes of every hash value, secret, and seed (FIPS 205: n).
pub const HASH_LEN: usize = 16;

/// Number of trees in one FORS key (FIPS 205: k).
pub const TREE_COUNT: usize = 14;

/// Height of each tree (FIPS 205: a). A tree of height 12 has 4,096 leaves.
pub const TREE_HEIGHT: usize = 12;

/// Number of leaves in each tree.
pub const LEAVES_PER_TREE: usize = 1 << TREE_HEIGHT;

/// How many bytes of the message digest choose the leaves.
/// Each tree needs a 12-bit leaf index: 14 × 12 = 168 bits = 21 bytes.
pub(crate) const LEAF_SELECTOR_LEN: usize = (TREE_COUNT * TREE_HEIGHT).div_ceil(8);

/// Hash values in one tree's part of a signature:
/// the revealed leaf secret, then one sibling hash per level of the tree.
pub(crate) const TREE_PROOF_HASH_COUNT: usize = 1 + TREE_HEIGHT;

/// Signature length in bytes: the randomizer, then one proof per tree.
/// 16 + 14 × 13 × 16 = 2,928 bytes.
pub const SIGNATURE_LEN: usize = HASH_LEN * (1 + TREE_COUNT * TREE_PROOF_HASH_COUNT);

const _: () = assert!(SIGNATURE_LEN == 2928);
const _: () = assert!(LEAF_SELECTOR_LEN == 21);
