//! Command-line checks that C minisign 2.0.1 added, with limits and messages from
//! its `src/minisign.c`.

use assert_cmd::Command;
use minisign::formats::{decode_base64, encode_base64};
use predicates::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

/// C: `COMMENTMAXBYTES - sizeof COMMENT_PREFIX - 2` = 1024 - 20 - 2
const MAX_UNTRUSTED_COMMENT_BYTES: usize = 1002;
/// C: `TRUSTEDCOMMENTMAXBYTES - sizeof TRUSTED_COMMENT_PREFIX - 2` = 8192 - 18 - 2
const MAX_TRUSTED_COMMENT_BYTES: usize = 8172;
const UNTRUSTED_COMMENT_ERROR: &str =
    "the untrusted comment must be a single line of up to 1002 bytes";
const TRUSTED_COMMENT_ERROR: &str = "trusted comment too long";
const PUBLIC_KEY_MISMATCH_ERROR: &str = "verification would fail with the given public key";
const DAMAGED_KDF_ERROR: &str = "the secret key can't be decrypted - the file may be damaged";
const C_SLHDSA_ENCRYPTED_KEY: &str = "tests/fixtures/keys/c_slhdsa_testpw.key";
/// Byte range of the little-endian scrypt `memlimit` in a secret key structure
const SECKEY_MEMLIMIT_RANGE: std::ops::Range<usize> = 46..54;
/// C rejects a `memlimit` below this value before it asks for a password
const C_MIN_KDF_MEMLIMIT: u64 = 1024;

fn minisign() -> Command {
    let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("minisign_rs"));
    cmd.env_remove("MINISIGN_CONFIG_DIR");
    cmd
}

fn generate(dir: &Path, name: &str, extra: &[&str]) {
    minisign()
        .args(["-G", "-W", "-q", "-s"])
        .arg(dir.join(format!("{name}.key")))
        .arg("-p")
        .arg(dir.join(format!("{name}.pub")))
        .args(extra)
        .assert()
        .success();
}

fn write_message(dir: &Path) -> PathBuf {
    let message = dir.join("message.txt");
    fs::write(&message, b"parity message\n").unwrap();
    message
}

fn sign(dir: &Path, key: &str, extra: &[&str]) -> Command {
    let message = write_message(dir);
    let mut cmd = minisign();
    cmd.args(["-S", "-W", "-s"])
        .arg(dir.join(format!("{key}.key")))
        .arg("-m")
        .arg(message)
        .arg("-x")
        .arg(dir.join("out.sig"))
        .args(extra);
    cmd
}

mod untrusted_comment {
    use super::*;

    #[test]
    fn sign_accepts_limit() {
        let dir = TempDir::new().unwrap();
        generate(dir.path(), "k", &[]);
        let comment = "a".repeat(MAX_UNTRUSTED_COMMENT_BYTES);
        sign(dir.path(), "k", &["-c", &comment]).assert().success();
        let sig = fs::read_to_string(dir.path().join("out.sig")).unwrap();
        assert_eq!(
            sig.lines().next().unwrap(),
            format!("untrusted comment: {comment}")
        );
    }

    #[test]
    fn sign_rejects_one_byte_over_limit() {
        let dir = TempDir::new().unwrap();
        generate(dir.path(), "k", &[]);
        let comment = "a".repeat(MAX_UNTRUSTED_COMMENT_BYTES + 1);
        sign(dir.path(), "k", &["-c", &comment])
            .assert()
            .failure()
            .stderr(predicate::str::contains(UNTRUSTED_COMMENT_ERROR));
        assert!(!dir.path().join("out.sig").exists());
    }

    #[test]
    fn generate_rejects_one_byte_over_limit() {
        let dir = TempDir::new().unwrap();
        let comment = "a".repeat(MAX_UNTRUSTED_COMMENT_BYTES + 1);
        minisign()
            .args(["-G", "-W", "-s"])
            .arg(dir.path().join("k.key"))
            .arg("-p")
            .arg(dir.path().join("k.pub"))
            .args(["-c", &comment])
            .assert()
            .failure()
            .stderr(predicate::str::contains(UNTRUSTED_COMMENT_ERROR));
        assert!(!dir.path().join("k.key").exists());
    }

    #[test]
    fn generate_accepts_limit() {
        let dir = TempDir::new().unwrap();
        let comment = "a".repeat(MAX_UNTRUSTED_COMMENT_BYTES);
        generate(dir.path(), "k", &["-c", &comment]);
        let pubkey = fs::read_to_string(dir.path().join("k.pub")).unwrap();
        assert_eq!(
            pubkey.lines().next().unwrap(),
            format!("untrusted comment: {comment}")
        );
    }

    #[test]
    fn generate_rejects_carriage_return() {
        let dir = TempDir::new().unwrap();
        minisign()
            .args(["-G", "-W", "-s"])
            .arg(dir.path().join("k.key"))
            .arg("-p")
            .arg(dir.path().join("k.pub"))
            .args(["-c", "a\rb"])
            .assert()
            .failure()
            .stderr(predicate::str::contains(UNTRUSTED_COMMENT_ERROR));
    }
}

mod trusted_comment {
    use super::*;

    #[test]
    fn slhdsa_accepts_limit() {
        let dir = TempDir::new().unwrap();
        generate(dir.path(), "k", &[]);
        let comment = "t".repeat(MAX_TRUSTED_COMMENT_BYTES);
        sign(dir.path(), "k", &["-t", &comment]).assert().success();
        let sig = fs::read_to_string(dir.path().join("out.sig")).unwrap();
        assert_eq!(
            sig.lines().nth(2).unwrap(),
            format!("trusted comment: {comment}")
        );
    }

    #[test]
    fn slhdsa_rejects_one_byte_over_limit() {
        let dir = TempDir::new().unwrap();
        generate(dir.path(), "k", &[]);
        let comment = "t".repeat(MAX_TRUSTED_COMMENT_BYTES + 1);
        sign(dir.path(), "k", &["-t", &comment])
            .assert()
            .failure()
            .stderr(predicate::str::contains(TRUSTED_COMMENT_ERROR));
        assert!(!dir.path().join("out.sig").exists());
    }

    #[test]
    fn ed25519_accepts_limit() {
        let dir = TempDir::new().unwrap();
        generate(dir.path(), "k", &["-E"]);
        let comment = "t".repeat(MAX_TRUSTED_COMMENT_BYTES);
        sign(dir.path(), "k", &["-t", &comment]).assert().success();
    }

    #[test]
    fn ed25519_rejects_one_byte_over_limit() {
        let dir = TempDir::new().unwrap();
        generate(dir.path(), "k", &["-E"]);
        let comment = "t".repeat(MAX_TRUSTED_COMMENT_BYTES + 1);
        sign(dir.path(), "k", &["-t", &comment])
            .assert()
            .failure()
            .stderr(predicate::str::contains(TRUSTED_COMMENT_ERROR));
        assert!(!dir.path().join("out.sig").exists());
    }
}

/// `-S` with `-p` or `-P` checks the new signature against that public key.
mod sign_with_public_key {
    use super::*;

    fn public_key_base64(path: &Path) -> String {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .nth(1)
            .unwrap()
            .to_string()
    }

    #[test]
    fn matching_public_key_succeeds() {
        let dir = TempDir::new().unwrap();
        generate(dir.path(), "k", &[]);
        let pk = dir.path().join("k.pub");
        sign(dir.path(), "k", &["-p", pk.to_str().unwrap()])
            .assert()
            .success();
        minisign()
            .args(["-V", "-p"])
            .arg(&pk)
            .arg("-m")
            .arg(dir.path().join("message.txt"))
            .arg("-x")
            .arg(dir.path().join("out.sig"))
            .assert()
            .success();
    }

    #[test]
    fn matching_public_key_string_succeeds_for_ed25519() {
        let dir = TempDir::new().unwrap();
        generate(dir.path(), "k", &["-E"]);
        let pk = public_key_base64(&dir.path().join("k.pub"));
        sign(dir.path(), "k", &["-P", &pk]).assert().success();
    }

    #[test]
    fn other_slhdsa_key_is_refused() {
        let dir = TempDir::new().unwrap();
        generate(dir.path(), "k", &[]);
        generate(dir.path(), "other", &[]);
        let pk = dir.path().join("other.pub");
        sign(dir.path(), "k", &["-p", pk.to_str().unwrap()])
            .assert()
            .failure()
            .stderr(predicate::str::contains(PUBLIC_KEY_MISMATCH_ERROR));
        assert!(!dir.path().join("out.sig").exists());
    }

    #[test]
    fn other_ed25519_key_string_is_refused() {
        let dir = TempDir::new().unwrap();
        generate(dir.path(), "k", &["-E"]);
        generate(dir.path(), "other", &["-E"]);
        let pk = public_key_base64(&dir.path().join("other.pub"));
        sign(dir.path(), "k", &["-P", &pk])
            .assert()
            .failure()
            .stderr(predicate::str::contains(PUBLIC_KEY_MISMATCH_ERROR));
        assert!(!dir.path().join("out.sig").exists());
    }

    /// Byte range of the key number in a public key structure
    const PUBKEY_KEYNUM_RANGE: std::ops::Range<usize> = 2..10;

    /// A public key with the signer's key number but other key bytes does not
    /// verify the signature.
    #[test]
    fn other_key_with_same_key_number_is_refused() {
        let dir = TempDir::new().unwrap();
        generate(dir.path(), "k", &[]);
        generate(dir.path(), "other", &[]);
        let own = decode_base64(public_key_base64(&dir.path().join("k.pub"))).unwrap();
        let mut forged = decode_base64(public_key_base64(&dir.path().join("other.pub"))).unwrap();
        forged[PUBKEY_KEYNUM_RANGE].copy_from_slice(&own[PUBKEY_KEYNUM_RANGE]);
        sign(dir.path(), "k", &["-P", &encode_base64(&forged)])
            .assert()
            .failure()
            .stderr(predicate::str::contains(PUBLIC_KEY_MISMATCH_ERROR));
        assert!(!dir.path().join("out.sig").exists());
    }

    #[test]
    fn ed25519_public_key_for_slhdsa_key_is_refused() {
        let dir = TempDir::new().unwrap();
        generate(dir.path(), "k", &[]);
        generate(dir.path(), "ed", &["-E"]);
        let pk = dir.path().join("ed.pub");
        sign(dir.path(), "k", &["-p", pk.to_str().unwrap()])
            .assert()
            .failure()
            .stderr(predicate::str::contains(PUBLIC_KEY_MISMATCH_ERROR));
        assert!(!dir.path().join("out.sig").exists());
    }

    /// C compares the algorithms before it unlocks the secret key, so no
    /// password is necessary to get the error.
    #[test]
    fn algorithm_mismatch_is_reported_before_password() {
        let dir = TempDir::new().unwrap();
        generate(dir.path(), "ed", &["-E"]);
        let message = write_message(dir.path());
        minisign()
            .args(["-S", "-s", C_SLHDSA_ENCRYPTED_KEY, "-p"])
            .arg(dir.path().join("ed.pub"))
            .arg("-m")
            .arg(&message)
            .write_stdin("")
            .assert()
            .failure()
            .stderr(predicate::str::contains(PUBLIC_KEY_MISMATCH_ERROR));
    }
}

/// A `memlimit` below 1024 bytes marks a damaged key in C, which refuses it
/// before the password prompt.
mod damaged_kdf_parameters {
    use super::*;

    fn key_with_memlimit(dir: &Path, memlimit: u64) -> PathBuf {
        let text = fs::read_to_string(C_SLHDSA_ENCRYPTED_KEY).unwrap();
        let mut lines: Vec<String> = text.lines().map(String::from).collect();
        let mut bytes = decode_base64(&lines[1]).unwrap();
        bytes[SECKEY_MEMLIMIT_RANGE].copy_from_slice(&memlimit.to_le_bytes());
        lines[1] = encode_base64(&bytes);
        let path = dir.join("damaged.key");
        fs::write(&path, lines.join("\n") + "\n").unwrap();
        path
    }

    #[test]
    fn sign_refuses_memlimit_below_minimum() {
        let dir = TempDir::new().unwrap();
        let key = key_with_memlimit(dir.path(), C_MIN_KDF_MEMLIMIT - 1);
        let message = write_message(dir.path());
        minisign()
            .args(["-S", "-s"])
            .arg(&key)
            .arg("-m")
            .arg(&message)
            .write_stdin("")
            .assert()
            .failure()
            .stderr(predicate::str::contains(DAMAGED_KDF_ERROR));
    }

    #[test]
    fn recreate_refuses_zero_memlimit() {
        let dir = TempDir::new().unwrap();
        let key = key_with_memlimit(dir.path(), 0);
        minisign()
            .args(["-R", "-s"])
            .arg(&key)
            .arg("-p")
            .arg(dir.path().join("out.pub"))
            .write_stdin("")
            .assert()
            .failure()
            .stderr(predicate::str::contains(DAMAGED_KDF_ERROR));
    }
}

/// C names the Ed25519 public key when the default SLH-DSA public key meets an
/// Ed25519 signature.
mod verify_hint {
    use super::*;

    fn prepare(dir: &Path) {
        generate(dir, "minisign2", &[]);
        generate(dir, "minisign", &["-E"]);
        let message = write_message(dir);
        minisign()
            .args(["-S", "-W", "-s"])
            .arg(dir.join("minisign.key"))
            .arg("-m")
            .arg(message)
            .assert()
            .success();
    }

    #[test]
    fn default_public_key_mismatch_suggests_ed25519_key() {
        let dir = TempDir::new().unwrap();
        prepare(dir.path());
        minisign()
            .current_dir(dir.path())
            .args(["-V", "-m", "message.txt", "-x", "message.txt.minisig"])
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "message.txt.minisig is an Ed25519 signature, but the public key is an SLH-DSA key",
            ))
            .stderr(predicate::str::contains("Try again with -p minisign.pub"));
    }

    #[test]
    fn explicit_public_key_mismatch_gives_no_hint() {
        let dir = TempDir::new().unwrap();
        prepare(dir.path());
        minisign()
            .current_dir(dir.path())
            .args([
                "-V",
                "-p",
                "minisign2.pub",
                "-m",
                "message.txt",
                "-x",
                "message.txt.minisig",
            ])
            .assert()
            .failure()
            .stderr(predicate::str::contains("Try again").not());
    }

    // A signature name from an untrusted directory must not inject terminal controls.
    #[cfg(unix)]
    #[test]
    fn mismatch_error_escapes_control_characters_in_signature_path() {
        let dir = TempDir::new().unwrap();
        prepare(dir.path());
        let hostile = "evil\x1b[2Jname.minisig";
        fs::rename(
            dir.path().join("message.txt.minisig"),
            dir.path().join(hostile),
        )
        .unwrap();
        minisign()
            .current_dir(dir.path())
            .args([
                "-V",
                "-p",
                "minisign2.pub",
                "-m",
                "message.txt",
                "-x",
                hostile,
            ])
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "evil\\x1B[2Jname.minisig is an Ed25519 signature",
            ))
            .stderr(predicate::str::contains("\x1b").not());
    }

    #[test]
    fn quiet_mode_gives_no_hint() {
        let dir = TempDir::new().unwrap();
        prepare(dir.path());
        minisign()
            .current_dir(dir.path())
            .args(["-V", "-q", "-m", "message.txt", "-x", "message.txt.minisig"])
            .assert()
            .failure()
            .stderr(predicate::str::is_empty());
    }
}
