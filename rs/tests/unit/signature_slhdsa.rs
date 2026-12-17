//! SLH-DSA signature files, checked against a signature from C minisign 2.0.1.

use minisign::crypto::{KeyAlgorithm, SLHDSA_SIGNATURE_BYTES, generate_keypair_for, sha256_stream};
use minisign::errors::Error;
use minisign::formats::{decode_base64, encode_base64};
use minisign::keys::PubkeyStruct;
use minisign::signature::{SLHDSA_SIG_STRUCT_SIZE, SignatureFile, SlhDsaSignatureBox};

const C_PUB: &str = "tests/fixtures/keys/c_slhdsa_unencrypted.pub";
const C_SIG: &str = "tests/fixtures/signatures/hello.txt.minisig2";
const ED25519_SIG: &str = "tests/fixtures/signatures/hello.txt.minisig";
const MESSAGE: &str = "tests/fixtures/messages/hello.txt";

fn c_pubkey() -> PubkeyStruct {
    PubkeyStruct::from_file_contents(&std::fs::read_to_string(C_PUB).unwrap()).unwrap()
}

fn c_sig_text() -> String {
    std::fs::read_to_string(C_SIG).unwrap()
}

fn message_hash() -> [u8; 32] {
    sha256_stream(std::fs::File::open(MESSAGE).unwrap()).unwrap()
}

/// Replace one line of a signature file.
fn with_line(text: &str, index: usize, line: &str) -> String {
    let mut lines: Vec<&str> = text.lines().collect();
    lines[index] = line;
    lines.join("\n") + "\n"
}

#[test]
fn slhdsa_sig_struct_size_matches_c() {
    // sig_alg (2) + keynum (8) + slhdsa_BYTES (7856)
    assert_eq!(SLHDSA_SIG_STRUCT_SIZE, 7866);
}

#[test]
fn parses_c_signature_file() {
    let sig = SlhDsaSignatureBox::from_file_contents(&c_sig_text()).unwrap();
    assert_eq!(
        sig.untrusted_comment(),
        "signature from minisign2 secret key"
    );
    assert_eq!(sig.trusted_comment(), "slh-dsa fixture");
    assert_eq!(sig.keynum(), c_pubkey().keynum());
}

#[test]
fn c_signature_file_roundtrip_is_byte_exact() {
    let text = c_sig_text();
    let sig = SlhDsaSignatureBox::from_file_contents(&text).unwrap();
    assert_eq!(sig.to_file_contents(), text);
}

#[test]
fn verifies_c_signature() {
    let sig = SlhDsaSignatureBox::from_file_contents(&c_sig_text()).unwrap();
    sig.verify(c_pubkey().public_key(), &message_hash())
        .unwrap();
}

#[test]
fn edited_trusted_comment_fails_verification() {
    // SLH-DSA has no global signature: the main signature covers the comment.
    let text = with_line(&c_sig_text(), 2, "trusted comment: slh-dsa fixturE");
    let sig = SlhDsaSignatureBox::from_file_contents(&text).unwrap();
    assert!(matches!(
        sig.verify(c_pubkey().public_key(), &message_hash()),
        Err(Error::VerificationFailed)
    ));
}

#[test]
fn other_message_fails_verification() {
    let sig = SlhDsaSignatureBox::from_file_contents(&c_sig_text()).unwrap();
    let mut hash = message_hash();
    hash[0] ^= 1;
    assert!(matches!(
        sig.verify(c_pubkey().public_key(), &hash),
        Err(Error::VerificationFailed)
    ));
}

#[test]
fn rejects_global_signature_line() {
    let text = c_sig_text() + &encode_base64([0u8; 64]) + "\n";
    assert!(matches!(
        SlhDsaSignatureBox::from_file_contents(&text),
        Err(Error::InvalidSignatureFormat(_))
    ));
}

#[test]
fn rejects_missing_trusted_comment() {
    let text = c_sig_text().lines().take(2).collect::<Vec<_>>().join("\n") + "\n";
    assert!(matches!(
        SlhDsaSignatureBox::from_file_contents(&text),
        Err(Error::InvalidSignatureFormat(_))
    ));
}

#[test]
fn rejects_truncated_signature() {
    let text = c_sig_text();
    let mut bytes = decode_base64(text.lines().nth(1).unwrap()).unwrap();
    bytes.pop();
    let text = with_line(&text, 1, &encode_base64(&bytes));
    assert!(matches!(
        SlhDsaSignatureBox::from_file_contents(&text),
        Err(Error::InvalidSignatureFormat(_))
    ));
}

#[test]
fn rejects_missing_trusted_comment_prefix() {
    let text = with_line(&c_sig_text(), 2, "slh-dsa fixture");
    assert!(matches!(
        SlhDsaSignatureBox::from_file_contents(&text),
        Err(Error::InvalidSignatureFormat(_))
    ));
}

#[test]
fn signature_file_selects_parser_by_algorithm() {
    assert!(matches!(
        SignatureFile::from_file_contents(&c_sig_text()).unwrap(),
        SignatureFile::SlhDsa(_)
    ));
    let ed = std::fs::read_to_string(ED25519_SIG).unwrap();
    assert!(matches!(
        SignatureFile::from_file_contents(&ed).unwrap(),
        SignatureFile::Ed25519(_)
    ));
}

#[test]
fn slhdsa_bytes_labelled_ed25519_are_rejected() {
    let text = c_sig_text();
    let mut bytes = decode_base64(text.lines().nth(1).unwrap()).unwrap();
    bytes[..2].copy_from_slice(b"ED");
    let text = with_line(&text, 1, &encode_base64(&bytes));
    assert!(matches!(
        SignatureFile::from_file_contents(&text),
        Err(Error::InvalidSignatureFormat(_))
    ));
}

#[test]
fn signature_file_rejects_unknown_algorithm() {
    let text = c_sig_text();
    let mut bytes = decode_base64(text.lines().nth(1).unwrap()).unwrap();
    bytes[..2].copy_from_slice(b"XX");
    let text = with_line(&text, 1, &encode_base64(&bytes));
    assert!(matches!(
        SignatureFile::from_file_contents(&text),
        Err(Error::InvalidSignatureFormat(_))
    ));
}

#[test]
fn created_signature_is_three_lines_and_verifies() {
    let (secret_key, public_key, keynum) = generate_keypair_for(KeyAlgorithm::SlhDsa).unwrap();
    let hash = [9u8; 32];
    let sig =
        SlhDsaSignatureBox::create(&secret_key, keynum, &hash, "untrusted", "trusted").unwrap();

    let text = sig.to_file_contents();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0], "untrusted comment: untrusted");
    assert_eq!(lines[2], "trusted comment: trusted");
    let bytes = decode_base64(lines[1]).unwrap();
    assert_eq!(bytes.len(), SLHDSA_SIG_STRUCT_SIZE);
    assert_eq!(&bytes[..2], b"SL");
    assert_eq!(&bytes[2..10], keynum.as_bytes());
    assert_eq!(bytes.len() - 10, SLHDSA_SIGNATURE_BYTES);

    SlhDsaSignatureBox::from_file_contents(&text)
        .unwrap()
        .verify(&public_key, &hash)
        .unwrap();
}

#[test]
fn create_rejects_multiline_trusted_comment() {
    let (secret_key, _, keynum) = generate_keypair_for(KeyAlgorithm::SlhDsa).unwrap();
    assert!(matches!(
        SlhDsaSignatureBox::create(&secret_key, keynum, &[0; 32], "u", "line1\nline2"),
        Err(Error::InvalidComment(_))
    ));
}
