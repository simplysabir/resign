//! Hash addresses (FIPS 205: ADRS), in the 22-byte compressed form that the
//! SHA2 hash functions use (NIST FIPS 205, section 11.2).
//!
//! Every hash call in FORS includes an address that says exactly which node
//! it computes. No two hash calls in the scheme ever hash the same input,
//! which stops an attacker from attacking many nodes at once.
//!
//! Compressed layout:
//!
//! | Bytes  | Field                                   |
//! |--------|-----------------------------------------|
//! | 0      | layer address (always 0 for FORS)       |
//! | 1..9   | tree address, big-endian                |
//! | 9      | address type                            |
//! | 10..14 | key pair address, big-endian            |
//! | 14..18 | tree height, big-endian (0 if unused)   |
//! | 18..22 | tree index, big-endian (0 if unused)    |

use crate::types::KeyIndex;

pub(crate) const COMPRESSED_ADDRESS_LEN: usize = 22;

pub(crate) type CompressedAddress = [u8; COMPRESSED_ADDRESS_LEN];

/// Address types used by FORS (NIST FIPS 205, section 4.2).
#[derive(Clone, Copy)]
#[repr(u8)]
enum AddressType {
    /// A node in a FORS tree, including the hashed leaves.
    TreeNode = 3,
    /// The final hash that combines the 14 tree roots into the public key.
    TreeRoots = 4,
    /// Deriving a leaf secret from the secret seed. Only signing does this.
    #[cfg(feature = "signing")]
    LeafSecret = 6,
}

/// Identifies one FORS key.
///
/// In SLH-DSA these two fields locate a FORS key inside the hypertree.
/// Resign has no hypertree, so it puts the wallet's key index in
/// `tree_address` and leaves `keypair_address` at 0. Keys with different
/// indices therefore never share a hash input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ForsKeyAddress {
    pub(crate) tree_address: u64,
    pub(crate) keypair_address: u32,
}

impl ForsKeyAddress {
    #[must_use]
    pub(crate) fn for_key_index(key_index: KeyIndex) -> Self {
        Self {
            tree_address: key_index.0,
            keypair_address: 0,
        }
    }

    /// Address for deriving the secret of one leaf.
    /// `leaf_index` counts across all trees: tree `t`, leaf `i` is `t * 4096 + i`.
    #[cfg(feature = "signing")]
    #[must_use]
    pub(crate) fn leaf_secret(self, leaf_index: u32) -> CompressedAddress {
        self.encode(AddressType::LeafSecret, 0, leaf_index)
    }

    /// Address for one tree node. Height 0 is a hashed leaf.
    /// `node_index` counts across all trees at that height, like `leaf_index`.
    #[must_use]
    pub(crate) fn tree_node(self, height: u32, node_index: u32) -> CompressedAddress {
        self.encode(AddressType::TreeNode, height, node_index)
    }

    /// Address for combining the 14 tree roots into the public key.
    #[must_use]
    pub(crate) fn tree_roots(self) -> CompressedAddress {
        self.encode(AddressType::TreeRoots, 0, 0)
    }

    fn encode(
        self,
        address_type: AddressType,
        tree_height: u32,
        tree_index: u32,
    ) -> CompressedAddress {
        let mut address = [0u8; COMPRESSED_ADDRESS_LEN];
        address[1..9].copy_from_slice(&self.tree_address.to_be_bytes());
        address[9] = address_type as u8;
        address[10..14].copy_from_slice(&self.keypair_address.to_be_bytes());
        address[14..18].copy_from_slice(&tree_height.to_be_bytes());
        address[18..22].copy_from_slice(&tree_index.to_be_bytes());
        address
    }
}
