//! How much one key degrades as it signs more different messages.

use resign_fors::params::{LEAVES_PER_TREE, TREE_COUNT};

/// Show a warning once the current key has signed this many different intents.
pub const WARN_AT_SIGNATURES: usize = 4;

/// Refuse new transfers once the current key has signed this many different
/// intents. `rotate` is still allowed, because it is the way to a fresh key.
pub const REFUSE_TRANSFERS_AT_SIGNATURES: usize = 8;

/// Approximate classical work, in bits, to forge a signature for a key that
/// has signed `signature_count` different messages.
///
/// Each signature reveals one leaf in each of the 14 trees. A forger needs a
/// message whose 14 chosen leaves are all already revealed. With `r`
/// signatures, a tree has at most `r` of its 4,096 leaves revealed, so one
/// try succeeds with probability about `(1 - (1 - 1/4096)^r)^14`. The forger
/// keeps trying, so the work is about one over that.
#[must_use]
pub fn forgery_cost_bits(signature_count: usize) -> f64 {
    let leaves = LEAVES_PER_TREE as f64;
    let revealed_fraction = 1.0 - (1.0 - 1.0 / leaves).powi(signature_count as i32);
    -(TREE_COUNT as f64) * revealed_fraction.log2()
}

#[cfg(test)]
mod tests {
    use super::forgery_cost_bits;

    #[test]
    fn matches_the_published_table() {
        let rounded = |count| forgery_cost_bits(count).round() as u32;
        assert_eq!(rounded(1), 168);
        assert_eq!(rounded(2), 154);
        assert_eq!(rounded(4), 140);
        assert_eq!(rounded(8), 126);
        assert_eq!(rounded(16), 112);
    }
}
