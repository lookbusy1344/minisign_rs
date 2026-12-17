//! SLH-DSA-SHA2-128s primitives, checked against fixtures from C minisign 2.0.1.

use minisign::crypto::{
    KeyAlgorithm, PublicKey, SLHDSA_SIGNATURE_BYTES, SecretKey, SlhDsaSignature,
    generate_keypair_for, sha256_stream, slhdsa_public_key, slhdsa_sign, slhdsa_verify,
};
use minisign::errors::Error;
use minisign::formats::decode_base64;

const FIXTURE_PUB: &str = "tests/fixtures/keys/c_slhdsa_unencrypted.pub";
const FIXTURE_KEY: &str = "tests/fixtures/keys/c_slhdsa_unencrypted.key";
const FIXTURE_SIG: &str = "tests/fixtures/signatures/hello.txt.minisig2";
const FIXTURE_MSG: &str = "tests/fixtures/messages/hello.txt";
const FIXTURE_TRUSTED_COMMENT: &[u8] = b"slh-dsa fixture";

/// Offset of the key or signature bytes after `sig_alg` (2) and keynum (8).
const PAYLOAD_OFFSET: usize = 10;
/// Offset of the 64-byte secret key in the secret key structure.
const SECKEY_SK_OFFSET: usize = 62;
const SECKEY_SK_END: usize = 126;

fn base64_line(path: &str) -> Vec<u8> {
    let contents = std::fs::read_to_string(path).expect("fixture must exist");
    let line = contents
        .lines()
        .nth(1)
        .expect("fixture must have a data line");
    decode_base64(line).expect("fixture must be base64")
}

fn fixture_public_key() -> PublicKey {
    let bytes = base64_line(FIXTURE_PUB);
    PublicKey::from_bytes(bytes[PAYLOAD_OFFSET..].try_into().expect("32-byte key"))
}

fn fixture_secret_key() -> SecretKey {
    let bytes = base64_line(FIXTURE_KEY);
    SecretKey::from_bytes(
        bytes[SECKEY_SK_OFFSET..SECKEY_SK_END]
            .try_into()
            .expect("64-byte key"),
    )
}

fn fixture_signature() -> SlhDsaSignature {
    let bytes = base64_line(FIXTURE_SIG);
    SlhDsaSignature::from_slice(&bytes[PAYLOAD_OFFSET..]).expect("7856-byte signature")
}

/// The message C minisign signs with SLH-DSA: SHA-256(file) || trusted comment.
fn fixture_signed_message() -> Vec<u8> {
    let file = std::fs::File::open(FIXTURE_MSG).expect("fixture message");
    let mut message = sha256_stream(file).expect("hash").to_vec();
    message.extend_from_slice(FIXTURE_TRUSTED_COMMENT);
    message
}

#[test]
fn key_algorithm_ids_match_c_minisign() {
    assert_eq!(KeyAlgorithm::Ed25519.id(), b"Ed");
    assert_eq!(KeyAlgorithm::SlhDsa.id(), b"SL");
    assert_eq!(KeyAlgorithm::from_id(b"Ed").unwrap(), KeyAlgorithm::Ed25519);
    assert_eq!(KeyAlgorithm::from_id(b"SL").unwrap(), KeyAlgorithm::SlhDsa);
}

#[test]
fn key_algorithm_rejects_prehash_and_unknown_ids() {
    // "ED" names a signature format, never a key.
    for id in [b"ED", b"Sl", b"\0\0"] {
        assert!(
            matches!(
                KeyAlgorithm::from_id(id),
                Err(Error::UnsupportedAlgorithm(_))
            ),
            "{id:?} must be rejected"
        );
    }
}

#[test]
fn sha256_stream_matches_fips_180_vector() {
    // FIPS 180-2, appendix B.1: SHA-256("abc").
    let expected = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    assert_eq!(sha256_stream(&b"abc"[..]).unwrap(), expected);
}

#[test]
fn verifies_signature_made_by_c_minisign() {
    slhdsa_verify(
        &fixture_public_key(),
        &fixture_signed_message(),
        &fixture_signature(),
    )
    .expect("C minisign 2.0.1 signature must verify");
}

#[test]
fn rejects_c_signature_over_other_trusted_comment() {
    let mut message = fixture_signed_message();
    *message.last_mut().unwrap() ^= 1;
    assert!(matches!(
        slhdsa_verify(&fixture_public_key(), &message, &fixture_signature()),
        Err(Error::VerificationFailed)
    ));
}

#[test]
fn rejects_c_signature_with_flipped_bit() {
    let mut bytes = base64_line(FIXTURE_SIG);
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let signature = SlhDsaSignature::from_slice(&bytes[PAYLOAD_OFFSET..]).unwrap();
    assert!(matches!(
        slhdsa_verify(&fixture_public_key(), &fixture_signed_message(), &signature),
        Err(Error::VerificationFailed)
    ));
}

#[test]
fn signature_from_slice_requires_exact_length() {
    for len in [0, SLHDSA_SIGNATURE_BYTES - 1, SLHDSA_SIGNATURE_BYTES + 1] {
        assert!(
            matches!(
                SlhDsaSignature::from_slice(&vec![0u8; len]),
                Err(Error::InvalidSignatureFormat(_))
            ),
            "length {len} must be rejected"
        );
    }
}

#[test]
fn public_key_is_derived_from_c_secret_key() {
    assert_eq!(
        slhdsa_public_key(&fixture_secret_key()).unwrap(),
        fixture_public_key()
    );
}

#[test]
fn public_key_derivation_rejects_inconsistent_secret_key() {
    // Bytes 48..64 hold PK.root. A changed root no longer matches the seeds.
    let mut bytes = *fixture_secret_key().as_bytes();
    bytes[63] ^= 1;
    assert!(matches!(
        slhdsa_public_key(&SecretKey::from_bytes(bytes)),
        Err(Error::InvalidSecretKey(_))
    ));
}

#[test]
fn rust_signature_verifies_with_c_key_material() {
    let message = b"signed by the Rust implementation";
    let signature = slhdsa_sign(&fixture_secret_key(), message).unwrap();
    assert_eq!(signature.as_bytes().len(), SLHDSA_SIGNATURE_BYTES);
    slhdsa_verify(&fixture_public_key(), message, &signature).unwrap();
}

#[test]
fn signatures_are_hedged_with_fresh_randomness() {
    // C minisign passes 16 random bytes to each signature, so two signatures
    // over one message differ. A deterministic signature reuses PK.seed.
    let message = b"same message";
    let first = slhdsa_sign(&fixture_secret_key(), message).unwrap();
    let second = slhdsa_sign(&fixture_secret_key(), message).unwrap();
    assert_ne!(first.as_bytes()[..], second.as_bytes()[..]);
}

#[test]
fn generated_key_stores_public_key_in_last_32_bytes() {
    // FIPS 205 layout: SK.seed || SK.prf || PK.seed || PK.root. C minisign
    // recreates a public key by copying the last 32 bytes.
    let (secret_key, public_key, _) = generate_keypair_for(KeyAlgorithm::SlhDsa).unwrap();
    assert_eq!(&secret_key.as_bytes()[32..], public_key.as_bytes());
    assert_eq!(slhdsa_public_key(&secret_key).unwrap(), public_key);
}

#[test]
fn generated_ed25519_key_is_unchanged_by_algorithm_selection() {
    let (secret_key, public_key, _) = generate_keypair_for(KeyAlgorithm::Ed25519).unwrap();
    let signature = minisign::crypto::sign(&secret_key, b"m").unwrap();
    minisign::crypto::verify(&public_key, b"m", &signature).unwrap();
}
