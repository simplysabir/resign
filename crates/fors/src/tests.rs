use std::sync::OnceLock;

use proptest::prelude::{ProptestConfig, any, prop_assert, prop_assert_eq, prop_assume, proptest};
use sha2::{Digest, Sha256};
use slh_dsa::{Sha2_128s, SigningKey};

use crate::hash_address::ForsKeyAddress;
use crate::hashing::{HashValue, hash_tree_roots, message_digest, message_randomizer};
use crate::leaf_indices::leaf_indices_from_digest;
use crate::params::{HASH_LEN, SIGNATURE_LEN, TREE_COUNT, TREE_HEIGHT};
use crate::signature::{ForsSignature, SignatureParts};
use crate::signing::{ForsSigner, KeyTrees, RandomizerKey, SecretSeed};
use crate::types::{ForsPublicKey, KeyIndex, PublicSeed};
use crate::verification::{VerificationError, public_key_from_signature, verify_signature};

const SECRET_SEED: [u8; HASH_LEN] = [0x11; HASH_LEN];
const RANDOMIZER_KEY: [u8; HASH_LEN] = [0x22; HASH_LEN];
const PUBLIC_SEED: [u8; HASH_LEN] = [0x33; HASH_LEN];
const MESSAGE: &[u8] = b"send 1 SOL to alice";
const KEY_INDEX: KeyIndex = KeyIndex(7);

fn test_signer() -> ForsSigner {
    ForsSigner::new(
        SecretSeed::from_bytes(SECRET_SEED),
        RandomizerKey::from_bytes(RANDOMIZER_KEY),
        PublicSeed(PUBLIC_SEED),
    )
}

/// Building a key takes about 172,000 hashes, so tests share one signature.
struct Fixture {
    public_key: ForsPublicKey,
    signature: ForsSignature,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let signer = test_signer();
        Fixture {
            public_key: signer.public_key(KEY_INDEX),
            signature: signer.sign(KEY_INDEX, MESSAGE),
        }
    })
}

fn verify_fixture_with(
    public_key: &ForsPublicKey,
    key_index: KeyIndex,
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), VerificationError> {
    verify_signature(
        &PublicSeed(PUBLIC_SEED),
        public_key,
        key_index,
        message,
        signature,
    )
}

#[test]
fn signature_verifies() {
    let fixture = fixture();
    let result = verify_fixture_with(
        &fixture.public_key,
        KEY_INDEX,
        MESSAGE,
        fixture.signature.as_bytes(),
    );
    assert_eq!(result, Ok(()));
}

#[test]
fn signing_is_deterministic() {
    let signer = test_signer();
    assert_eq!(signer.sign(KEY_INDEX, MESSAGE), fixture().signature);
}

#[test]
fn wrong_key_index_is_rejected() {
    let fixture = fixture();
    let result = verify_fixture_with(
        &fixture.public_key,
        KeyIndex(8),
        MESSAGE,
        fixture.signature.as_bytes(),
    );
    assert_eq!(result, Err(VerificationError::PublicKeyMismatch));
}

#[test]
fn wrong_public_key_is_rejected() {
    let fixture = fixture();
    let mut other_key = fixture.public_key;
    other_key.0[0] ^= 1;
    let result = verify_fixture_with(&other_key, KEY_INDEX, MESSAGE, fixture.signature.as_bytes());
    assert_eq!(result, Err(VerificationError::PublicKeyMismatch));
}

#[test]
fn wrong_public_seed_is_rejected() {
    let fixture = fixture();
    let result = verify_signature(
        &PublicSeed([0x44; HASH_LEN]),
        &fixture.public_key,
        KEY_INDEX,
        MESSAGE,
        fixture.signature.as_bytes(),
    );
    assert_eq!(result, Err(VerificationError::PublicKeyMismatch));
}

/// Flips one bit in every byte of the signature, one byte at a time.
/// Every single change must make verification fail.
#[test]
fn every_tampered_signature_byte_is_rejected() {
    let fixture = fixture();
    for position in 0..SIGNATURE_LEN {
        let mut tampered = *fixture.signature.as_bytes();
        tampered[position] ^= 0x01;
        let result = verify_fixture_with(&fixture.public_key, KEY_INDEX, MESSAGE, &tampered);
        assert_eq!(
            result,
            Err(VerificationError::PublicKeyMismatch),
            "byte {position} was not checked"
        );
    }
}

proptest! {
    #[test]
    fn signature_does_not_verify_a_different_message(other_message in proptest::collection::vec(any::<u8>(), 0..200)) {
        prop_assume!(other_message != MESSAGE);
        let fixture = fixture();
        let result = verify_fixture_with(&fixture.public_key, KEY_INDEX, &other_message, fixture.signature.as_bytes());
        prop_assert_eq!(result, Err(VerificationError::PublicKeyMismatch));
    }

    #[test]
    fn leaf_indices_match_the_fips_205_algorithm(digest in any::<[u8; 32]>()) {
        let indices = leaf_indices_from_digest(&digest);
        prop_assert_eq!(indices, base_2b_reference(&digest));
        prop_assert!(indices.iter().all(|&index| index < (1 << TREE_HEIGHT)));
    }
}

/// FIPS 205 Algorithm 4 (base_2b), written the way the standard writes it.
fn base_2b_reference(digest: &[u8; 32]) -> [u32; TREE_COUNT] {
    let mut bytes = digest.iter();
    let mut total: u64 = 0;
    let mut bits = 0;
    let mut output = [0u32; TREE_COUNT];
    for value in &mut output {
        while bits < TREE_HEIGHT {
            total = (total << 8) + u64::from(*bytes.next().unwrap_or(&0));
            bits += 8;
        }
        bits -= TREE_HEIGHT;
        *value = ((total >> bits) & ((1 << TREE_HEIGHT) - 1)) as u32;
    }
    output
}

#[test]
fn address_bytes_follow_the_fips_205_layout() {
    let key_address = ForsKeyAddress {
        tree_address: 0x0102_0304_0506_0708,
        keypair_address: 0x0a0b_0c0d,
    };
    let expected_tree_node: [u8; 22] = [
        0x00, // layer
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // tree address
        0x03, // type: tree node
        0x0a, 0x0b, 0x0c, 0x0d, // key pair address
        0x00, 0x00, 0x00, 0x05, // tree height
        0x00, 0x00, 0x12, 0x34, // tree index
    ];
    assert_eq!(key_address.tree_node(5, 0x1234), expected_tree_node);

    let mut expected_leaf_secret = expected_tree_node;
    expected_leaf_secret[9] = 0x06;
    expected_leaf_secret[14..18].copy_from_slice(&[0, 0, 0, 0]);
    assert_eq!(key_address.leaf_secret(0x1234), expected_leaf_secret);

    let mut expected_tree_roots = [0u8; 22];
    expected_tree_roots[..10].copy_from_slice(&expected_tree_node[..10]);
    expected_tree_roots[9] = 0x04;
    expected_tree_roots[10..14].copy_from_slice(&[0x0a, 0x0b, 0x0c, 0x0d]);
    assert_eq!(key_address.tree_roots(), expected_tree_roots);
}

/// The SLH-DSA comparison below cannot reach the final step that combines
/// the 14 roots, because the `slh-dsa` crate keeps it private. This checks
/// that step against the FIPS 205 formula written out by hand.
#[test]
fn tree_roots_hash_matches_the_fips_205_formula() {
    let key_address = ForsKeyAddress::for_key_index(KeyIndex(3));
    let tree_roots: [HashValue; TREE_COUNT] = core::array::from_fn(|tree| [tree as u8; HASH_LEN]);

    let mut hasher = Sha256::new();
    hasher.update(PUBLIC_SEED);
    hasher.update([0u8; 48]);
    hasher.update([
        0, 0, 0, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    hasher.update(tree_roots.as_flattened());
    let expected = hasher.finalize();

    let actual = hash_tree_roots(
        &PublicSeed(PUBLIC_SEED),
        &key_address.tree_roots(),
        &tree_roots,
    );
    assert_eq!(actual[..], expected[..HASH_LEN]);
}

/// Signs with the RustCrypto `slh-dsa` crate, an independent FIPS 205
/// implementation, and checks that our code produces the same randomizer and
/// the same FORS signature, byte for byte.
///
/// This covers PRF_msg, H_msg, PRF, F, H, base_2b, and the tree node and
/// leaf secret addresses.
#[test]
fn fors_signature_matches_slh_dsa_sha2_128s() {
    let messages: [&[u8]; 3] = [b"", b"resign", &[0xab; 300]];
    for message in messages {
        let slh_dsa_key = SigningKey::<Sha2_128s>::slh_keygen_internal(
            &SECRET_SEED,
            &RANDOMIZER_KEY,
            &PUBLIC_SEED,
        );
        let slh_dsa_signature = slh_dsa_key.slh_sign_internal(&[message], None).to_vec();
        let slh_dsa_public_key = slh_dsa_key.as_ref().to_vec();
        let mut hypertree_root = [0u8; HASH_LEN];
        hypertree_root.copy_from_slice(&slh_dsa_public_key[HASH_LEN..2 * HASH_LEN]);

        let signer = test_signer();
        let public_seed = PublicSeed(PUBLIC_SEED);
        let randomizer = message_randomizer(&RANDOMIZER_KEY, &public_seed, message);
        assert_eq!(
            randomizer[..],
            slh_dsa_signature[..HASH_LEN],
            "randomizer differs"
        );

        // SLH-DSA picks which FORS key to use from digest bytes 21..30:
        // 54 bits of tree address, then 9 bits of key pair address.
        let digest = message_digest(&randomizer, &public_seed, &hypertree_root, message);
        let mut tree_address_bytes = [0u8; 8];
        tree_address_bytes[1..].copy_from_slice(&digest[21..28]);
        let mut keypair_address_bytes = [0u8; 4];
        keypair_address_bytes[2..].copy_from_slice(&digest[28..30]);
        let key_address = ForsKeyAddress {
            tree_address: u64::from_be_bytes(tree_address_bytes) & ((1 << 54) - 1),
            keypair_address: u32::from_be_bytes(keypair_address_bytes) & ((1 << 9) - 1),
        };

        let leaf_indices = leaf_indices_from_digest(&digest);
        let trees = KeyTrees::build(&signer, key_address);
        let our_signature = trees.signature(&signer, &randomizer, &leaf_indices);
        assert_eq!(
            our_signature.as_bytes()[..],
            slh_dsa_signature[..SIGNATURE_LEN],
            "FORS signature differs"
        );

        let rebuilt_key = public_key_from_signature(
            &public_seed,
            key_address,
            &leaf_indices,
            SignatureParts::new(our_signature.as_bytes()),
        );
        assert_eq!(
            rebuilt_key,
            trees.public_key(),
            "verification does not rebuild the signing key"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4))]

    #[test]
    fn different_key_indices_give_different_public_keys(first in 0u64..1_000, second in 0u64..1_000) {
        prop_assume!(first != second);
        let signer = test_signer();
        prop_assert!(signer.public_key(KeyIndex(first)) != signer.public_key(KeyIndex(second)));
    }
}
