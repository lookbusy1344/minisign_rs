//! SLH-DSA key file formats, checked against keys from C minisign 2.0.1.

use minisign::crypto::{
    CHECKSUM_BYTES, KeyAlgorithm, KeyNum, PublicKey, blake2b_256, generate_keypair_for,
    slhdsa_public_key,
};
use minisign::errors::Error;
use minisign::formats::decode_base64;
use minisign::keys::{PubkeyStruct, SECKEY_STRUCT_SIZE, SeckeyStruct};

const C_PUB: &str = "tests/fixtures/keys/c_slhdsa_unencrypted.pub";
const C_KEY: &str = "tests/fixtures/keys/c_slhdsa_unencrypted.key";
const C_ENCRYPTED_PUB: &str = "tests/fixtures/keys/c_slhdsa_testpw.pub";
const C_ENCRYPTED_KEY: &str = "tests/fixtures/keys/c_slhdsa_testpw.key";
const C_ENCRYPTED_PASSWORD: &[u8] = b"testpw";

/// Secret key structure layout (C `SeckeyStruct`)
const KDF_ALG_RANGE: std::ops::Range<usize> = 2..4;
const KEYNUM_RANGE: std::ops::Range<usize> = 54..62;
const SK_RANGE: std::ops::Range<usize> = 62..126;
const CHECKSUM_RANGE: std::ops::Range<usize> = 126..158;

fn data_line(path: &str) -> Vec<u8> {
    let contents = std::fs::read_to_string(path).expect("fixture must exist");
    decode_base64(contents.lines().nth(1).expect("data line")).expect("base64")
}

fn c_public_key() -> PubkeyStruct {
    PubkeyStruct::from_bytes(&data_line(C_PUB)).expect("C SLH-DSA public key must parse")
}

/// Blake2b-256 over `sig_alg || keynum || sk`, as `seckey_compute_chk` computes it.
fn reference_checksum(sig_alg: [u8; 2], keynum: KeyNum, sk: &[u8]) -> [u8; CHECKSUM_BYTES] {
    let mut input = sig_alg.to_vec();
    input.extend_from_slice(keynum.as_bytes());
    input.extend_from_slice(sk);
    blake2b_256(&input)
}

#[test]
fn parses_c_slhdsa_public_key() {
    let bytes = data_line(C_PUB);
    let pubkey = c_public_key();
    assert_eq!(pubkey.algorithm(), KeyAlgorithm::SlhDsa);
    assert_eq!(&pubkey.to_bytes()[..], &bytes[..]);
}

#[test]
fn public_key_file_comment_names_minisign2_key() {
    let contents = std::fs::read_to_string(C_PUB).unwrap();
    let key_id = c_public_key().keynum().to_key_id();
    assert_eq!(
        contents.lines().next().unwrap(),
        format!("untrusted comment: minisign2 public key {key_id}")
    );
}

#[test]
fn public_key_serialization_keeps_algorithm() {
    let (_, public_key, keynum) = generate_keypair_for(KeyAlgorithm::SlhDsa).unwrap();
    let pubkey = PubkeyStruct::with_algorithm(KeyAlgorithm::SlhDsa, keynum, public_key);
    assert_eq!(&pubkey.to_bytes()[..2], b"SL");
    let parsed = PubkeyStruct::from_file_contents(&pubkey.to_file_contents("c").unwrap()).unwrap();
    assert_eq!(parsed, pubkey);
}

#[test]
fn ed25519_constructor_still_writes_ed() {
    let pubkey = PubkeyStruct::new(KeyNum::from_bytes([1; 8]), PublicKey::from_bytes([2; 32]));
    assert_eq!(pubkey.algorithm(), KeyAlgorithm::Ed25519);
    assert_eq!(&pubkey.to_bytes()[..2], b"Ed");
}

#[test]
fn rejects_public_key_with_unknown_algorithm() {
    let mut bytes = data_line(C_PUB);
    bytes[..2].copy_from_slice(b"XX");
    assert!(matches!(
        PubkeyStruct::from_bytes(&bytes),
        Err(Error::InvalidPublicKey(_))
    ));
}

#[test]
fn rejects_prehash_id_as_key_algorithm() {
    let mut bytes = data_line(C_PUB);
    bytes[..2].copy_from_slice(b"ED");
    assert!(matches!(
        PubkeyStruct::from_bytes(&bytes),
        Err(Error::InvalidPublicKey(_))
    ));
}

#[test]
fn loads_c_unencrypted_slhdsa_secret_key() {
    let seckey = SeckeyStruct::from_bytes(&data_line(C_KEY)).unwrap();
    assert_eq!(seckey.algorithm(), KeyAlgorithm::SlhDsa);
    assert!(!seckey.is_encrypted());

    let (secret_key, keynum) = seckey.extract_key(None).unwrap();
    let pubkey = c_public_key();
    assert_eq!(&keynum, pubkey.keynum());
    assert_eq!(
        &slhdsa_public_key(&secret_key).unwrap(),
        pubkey.public_key()
    );
}

#[test]
fn c_secret_key_serialization_roundtrip_is_exact() {
    let bytes = data_line(C_KEY);
    let seckey = SeckeyStruct::from_bytes(&bytes).unwrap();
    assert_eq!(&seckey.to_bytes()[..], &bytes[..]);
}

#[test]
fn unencrypted_slhdsa_key_with_damaged_checksum_is_rejected() {
    let mut bytes = data_line(C_KEY);
    bytes[CHECKSUM_RANGE.start] ^= 1;
    let seckey = SeckeyStruct::from_bytes(&bytes).unwrap();
    assert!(matches!(
        seckey.extract_key(None),
        Err(Error::SecretKeyDamaged)
    ));
}

#[test]
fn unencrypted_slhdsa_key_with_damaged_secret_is_rejected() {
    let mut bytes = data_line(C_KEY);
    bytes[SK_RANGE.start] ^= 1;
    let seckey = SeckeyStruct::from_bytes(&bytes).unwrap();
    assert!(matches!(
        seckey.extract_key(None),
        Err(Error::SecretKeyDamaged)
    ));
}

#[test]
fn unencrypted_slhdsa_key_with_damaged_keynum_is_rejected() {
    let mut bytes = data_line(C_KEY);
    bytes[KEYNUM_RANGE.start] ^= 1;
    let seckey = SeckeyStruct::from_bytes(&bytes).unwrap();
    assert!(matches!(
        seckey.extract_key(None),
        Err(Error::SecretKeyDamaged)
    ));
}

#[test]
fn unencrypted_ed25519_key_without_checksum_still_loads() {
    // C minisign 0.12 and earlier write a zero checksum for unencrypted keys.
    let contents = std::fs::read_to_string("tests/fixtures/keys/unencrypted.key").unwrap();
    let bytes = decode_base64(contents.lines().nth(1).unwrap()).unwrap();
    assert_eq!(&bytes[CHECKSUM_RANGE], &[0u8; CHECKSUM_BYTES]);
    let seckey = SeckeyStruct::from_bytes(&bytes).unwrap();
    assert_eq!(seckey.algorithm(), KeyAlgorithm::Ed25519);
    seckey.extract_key(None).unwrap();
}

#[test]
fn decrypts_c_encrypted_slhdsa_key() {
    let seckey = SeckeyStruct::from_bytes(&data_line(C_ENCRYPTED_KEY)).unwrap();
    assert_eq!(seckey.algorithm(), KeyAlgorithm::SlhDsa);
    let (secret_key, keynum) = seckey.decrypt(C_ENCRYPTED_PASSWORD).unwrap();

    let pubkey = PubkeyStruct::from_bytes(&data_line(C_ENCRYPTED_PUB)).unwrap();
    assert_eq!(&keynum, pubkey.keynum());
    assert_eq!(
        &slhdsa_public_key(&secret_key).unwrap(),
        pubkey.public_key()
    );
}

#[test]
fn checksum_binds_the_algorithm_id() {
    // Relabel the encrypted SLH-DSA key as Ed25519. The checksum covers
    // sig_alg, so decryption must fail.
    let mut bytes = data_line(C_ENCRYPTED_KEY);
    bytes[..2].copy_from_slice(b"Ed");
    let seckey = SeckeyStruct::from_bytes(&bytes).unwrap();
    assert!(matches!(
        seckey.decrypt(C_ENCRYPTED_PASSWORD),
        Err(Error::ChecksumFailed)
    ));
}

#[test]
fn new_unencrypted_slhdsa_key_has_c_compatible_layout() {
    let (secret_key, _, keynum) = generate_keypair_for(KeyAlgorithm::SlhDsa).unwrap();
    let seckey = SeckeyStruct::new_unencrypted_for(KeyAlgorithm::SlhDsa, keynum, &secret_key);
    let bytes = seckey.to_bytes();

    assert_eq!(bytes.len(), SECKEY_STRUCT_SIZE);
    assert_eq!(&bytes[..2], b"SL");
    assert_eq!(&bytes[KDF_ALG_RANGE], b"\0\0");
    assert_eq!(&bytes[KEYNUM_RANGE], keynum.as_bytes());
    assert_eq!(&bytes[SK_RANGE], secret_key.as_bytes());
    assert_eq!(
        bytes[CHECKSUM_RANGE],
        reference_checksum(*b"SL", keynum, secret_key.as_bytes())
    );
}

#[test]
fn new_unencrypted_ed25519_key_carries_checksum_like_c_2() {
    let (secret_key, _, keynum) = generate_keypair_for(KeyAlgorithm::Ed25519).unwrap();
    let bytes = SeckeyStruct::new_unencrypted(keynum, &secret_key).to_bytes();
    assert_eq!(&bytes[..2], b"Ed");
    assert_eq!(
        bytes[CHECKSUM_RANGE],
        reference_checksum(*b"Ed", keynum, secret_key.as_bytes())
    );
}

#[test]
fn encrypted_slhdsa_key_roundtrip() {
    const TEST_OPSLIMIT: u64 = 4 * (1 << 14) * 8;
    const TEST_MEMLIMIT: u64 = 128 * (1 << 14) * 8;

    let (secret_key, _, keynum) = generate_keypair_for(KeyAlgorithm::SlhDsa).unwrap();
    let seckey = SeckeyStruct::new_encrypted_for(
        KeyAlgorithm::SlhDsa,
        keynum,
        &secret_key,
        b"pw",
        [7; 32],
        TEST_OPSLIMIT,
        TEST_MEMLIMIT,
    )
    .unwrap();
    let parsed = SeckeyStruct::from_bytes(&seckey.to_bytes()).unwrap();
    assert_eq!(parsed.algorithm(), KeyAlgorithm::SlhDsa);
    let (decrypted, decrypted_keynum) = parsed.decrypt(b"pw").unwrap();
    assert_eq!(decrypted.as_bytes(), secret_key.as_bytes());
    assert_eq!(decrypted_keynum, keynum);
}
