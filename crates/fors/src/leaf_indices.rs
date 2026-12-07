//! Turning the message digest into one leaf index per tree.

use crate::params::{LEAF_SELECTOR_LEN, LEAVES_PER_TREE, TREE_COUNT, TREE_HEIGHT};

// The bit unpacking below reads two 12-bit indices from every 3 bytes.
const _: () = assert!(TREE_HEIGHT == 12 && TREE_COUNT.is_multiple_of(2));

/// Reads 14 leaf indices of 12 bits each from the first 21 bytes of the
/// message digest, most significant bit first (FIPS 205: base_2b).
///
/// Every 3 bytes hold two indices:
///
/// ```text
/// byte:   [ b0             ] [ b1    |    b1 ] [ b2             ]
/// index:  [ first index: b0 and the high half of b1 ]
///                                    [ second index: low half of b1 and b2 ]
/// ```
#[must_use]
pub(crate) fn leaf_indices_from_digest(digest: &[u8; 32]) -> [u32; TREE_COUNT] {
    let (byte_triples, _) = digest[..LEAF_SELECTOR_LEN].as_chunks::<3>();
    let mut leaf_indices = [0u32; TREE_COUNT];
    let (index_pairs, _) = leaf_indices.as_chunks_mut::<2>();

    for ([first_index, second_index], [byte0, byte1, byte2]) in
        index_pairs.iter_mut().zip(byte_triples)
    {
        *first_index = (u32::from(*byte0) << 4) | (u32::from(*byte1) >> 4);
        *second_index = ((u32::from(*byte1) & 0x0f) << 8) | u32::from(*byte2);
    }
    leaf_indices
}

/// Leaf indices in FIPS 205 count across all 14 trees: tree `t`, leaf `i` is
/// `t * 4096 + i`. The largest value is 14 * 4096 - 1, which fits in a u32.
#[must_use]
pub(crate) fn global_leaf_index(tree: usize, leaf_index_in_tree: u32) -> u32 {
    (tree * LEAVES_PER_TREE) as u32 + leaf_index_in_tree
}
