//! Turning the master seed into the wallet's FORS secrets.

use anyhow::{Result, anyhow};
use hkdf::Hkdf;
use resign_fors::{ForsSigner, PublicSeed, RandomizerKey, SecretSeed};
use sha2::Sha256;

use crate::wallet_file::Cluster;

const DERIVATION_LABEL: &[u8] = b"resign/v1/";

/// Derives the three 16-byte FORS values from the master seed with
/// HKDF-SHA256. The cluster name is part of the derivation, so each cluster
/// gets unrelated keys.
pub fn wallet_signer(master_seed: &[u8; 32], cluster: Cluster) -> Result<ForsSigner> {
    let mut derived = [[0u8; 16]; 3];
    Hkdf::<Sha256>::new(None, master_seed)
        .expand_multi_info(
            &[DERIVATION_LABEL, cluster.name().as_bytes()],
            derived.as_flattened_mut(),
        )
        .map_err(|_| anyhow!("HKDF could not produce 48 bytes"))?;
    let [secret_seed, randomizer_key, public_seed] = derived;

    Ok(ForsSigner::new(
        SecretSeed::from_bytes(secret_seed),
        RandomizerKey::from_bytes(randomizer_key),
        PublicSeed(public_seed),
    ))
}

#[cfg(test)]
mod tests {
    use super::wallet_signer;
    use crate::wallet_file::Cluster;

    #[test]
    fn each_cluster_gets_a_different_public_seed() {
        let devnet = wallet_signer(&[7; 32], Cluster::Devnet).unwrap();
        let localnet = wallet_signer(&[7; 32], Cluster::Localnet).unwrap();
        assert_ne!(devnet.public_seed(), localnet.public_seed());
    }

    #[test]
    fn derivation_is_deterministic() {
        let first = wallet_signer(&[7; 32], Cluster::Devnet).unwrap();
        let second = wallet_signer(&[7; 32], Cluster::Devnet).unwrap();
        assert_eq!(first.public_seed(), second.public_seed());
    }
}
