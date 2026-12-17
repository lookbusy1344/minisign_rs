//! Command-line behaviour for SLH-DSA keys, matching C minisign 2.0.1.

use assert_cmd::Command;
use minisign::formats::decode_base64;
use predicates::prelude::*;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const USAGE_EXIT_CODE: i32 = 2;
const FAILURE_EXIT_CODE: i32 = 1;
const C_SLHDSA_KEY: &str = "tests/fixtures/keys/c_slhdsa_unencrypted.key";
/// Offset of the checksum in the secret key structure
const SECKEY_CHECKSUM_OFFSET: usize = 126;

fn minisign() -> Command {
    let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("minisign_rs"));
    cmd.env_remove("MINISIGN_CONFIG_DIR");
    cmd
}

fn sig_alg(path: &Path) -> Vec<u8> {
    let contents = fs::read_to_string(path).unwrap();
    decode_base64(contents.lines().nth(1).unwrap()).unwrap()[..2].to_vec()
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

fn write_message(dir: &Path) -> std::path::PathBuf {
    let message = dir.join("message.txt");
    fs::write(&message, b"post-quantum message\n").unwrap();
    message
}

#[test]
fn generate_makes_slhdsa_key_by_default() {
    let dir = TempDir::new().unwrap();
    generate(dir.path(), "k", &[]);

    assert_eq!(sig_alg(&dir.path().join("k.pub")), b"SL");
    assert_eq!(sig_alg(&dir.path().join("k.key")), b"SL");
    let pub_text = fs::read_to_string(dir.path().join("k.pub")).unwrap();
    assert!(
        pub_text.starts_with("untrusted comment: minisign2 public key "),
        "{pub_text}"
    );
}

#[test]
fn generate_with_e_makes_ed25519_key() {
    let dir = TempDir::new().unwrap();
    generate(dir.path(), "k", &["-E"]);

    assert_eq!(sig_alg(&dir.path().join("k.pub")), b"Ed");
    let pub_text = fs::read_to_string(dir.path().join("k.pub")).unwrap();
    assert!(pub_text.starts_with("untrusted comment: minisign public key "));
}

#[test]
fn sign_with_slhdsa_key_writes_minisig2_and_verifies() {
    let dir = TempDir::new().unwrap();
    generate(dir.path(), "k", &[]);
    let message = write_message(dir.path());

    minisign()
        .args(["-S", "-W", "-s"])
        .arg(dir.path().join("k.key"))
        .arg("-m")
        .arg(&message)
        .args(["-t", "pq comment"])
        .assert()
        .success();

    let sig = dir.path().join("message.txt.minisig2");
    assert!(!dir.path().join("message.txt.minisig").exists());
    let text = fs::read_to_string(&sig).unwrap();
    assert_eq!(text.lines().count(), 3);
    assert!(text.starts_with("untrusted comment: signature from minisign2 secret key\n"));
    assert_eq!(sig_alg(&sig), b"SL");

    minisign()
        .args(["-V", "-p"])
        .arg(dir.path().join("k.pub"))
        .arg("-m")
        .arg(&message)
        .assert()
        .success()
        .stdout(predicate::str::contains("Trusted comment: pq comment"));
}

#[test]
fn default_trusted_comment_marks_slhdsa_signature_as_hashed() {
    let dir = TempDir::new().unwrap();
    generate(dir.path(), "k", &[]);
    let message = write_message(dir.path());

    minisign()
        .args(["-S", "-W", "-s"])
        .arg(dir.path().join("k.key"))
        .arg("-m")
        .arg(&message)
        .assert()
        .success();

    let text = fs::read_to_string(dir.path().join("message.txt.minisig2")).unwrap();
    let trusted = text.lines().nth(2).unwrap();
    assert!(
        trusted.starts_with("trusted comment: timestamp:")
            && trusted.ends_with("\tfile:message.txt\thashed"),
        "{trusted}"
    );
}

#[test]
fn sign_with_ed25519_key_keeps_minisig_suffix() {
    let dir = TempDir::new().unwrap();
    generate(dir.path(), "k", &["-E"]);
    let message = write_message(dir.path());

    minisign()
        .args(["-S", "-W", "-s"])
        .arg(dir.path().join("k.key"))
        .arg("-m")
        .arg(&message)
        .assert()
        .success();

    assert_eq!(sig_alg(&dir.path().join("message.txt.minisig")), b"ED");
    assert!(!dir.path().join("message.txt.minisig2").exists());
}

#[test]
fn legacy_signing_rejects_slhdsa_key() {
    let dir = TempDir::new().unwrap();
    generate(dir.path(), "k", &[]);
    let message = write_message(dir.path());

    minisign()
        .args(["-S", "-W", "-l", "-s"])
        .arg(dir.path().join("k.key"))
        .arg("-m")
        .arg(&message)
        .assert()
        .failure()
        .code(USAGE_EXIT_CODE)
        .stderr(predicate::str::contains(
            "-E and -l require an Ed25519 key, but this is an SLH-DSA key",
        ));
    assert!(!dir.path().join("message.txt.minisig").exists());
    assert!(!dir.path().join("message.txt.minisig2").exists());
}

#[test]
fn e_with_explicit_secret_key_is_a_usage_error() {
    let dir = TempDir::new().unwrap();
    generate(dir.path(), "k", &["-E"]);
    let message = write_message(dir.path());

    minisign()
        .args(["-S", "-W", "-E", "-s"])
        .arg(dir.path().join("k.key"))
        .arg("-m")
        .arg(&message)
        .assert()
        .failure()
        .code(USAGE_EXIT_CODE)
        .stderr(predicate::str::contains(
            "-E can only be used with -G, or with -S, -R and -K without -s",
        ));
}

#[test]
fn e_with_verify_is_a_usage_error() {
    let dir = TempDir::new().unwrap();
    let message = write_message(dir.path());
    minisign()
        .args([
            "-V",
            "-E",
            "-P",
            "RWQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "-m",
        ])
        .arg(&message)
        .assert()
        .failure()
        .code(USAGE_EXIT_CODE)
        .stderr(predicate::str::contains("-E can only be used"));
}

#[test]
fn slhdsa_signature_with_ed25519_public_key_names_both_algorithms() {
    let dir = TempDir::new().unwrap();
    generate(dir.path(), "pq", &[]);
    generate(dir.path(), "ed", &["-E"]);
    let message = write_message(dir.path());

    minisign()
        .args(["-S", "-W", "-s"])
        .arg(dir.path().join("pq.key"))
        .arg("-m")
        .arg(&message)
        .assert()
        .success();

    minisign()
        .args(["-V", "-p"])
        .arg(dir.path().join("ed.pub"))
        .arg("-m")
        .arg(&message)
        .arg("-x")
        .arg(dir.path().join("message.txt.minisig2"))
        .assert()
        .failure()
        .code(FAILURE_EXIT_CODE)
        .stderr(predicate::str::contains(
            "is an SLH-DSA signature, but the public key is an Ed25519 key",
        ));
}

#[test]
fn prehash_requirement_accepts_slhdsa_signature() {
    let dir = TempDir::new().unwrap();
    generate(dir.path(), "k", &[]);
    let message = write_message(dir.path());
    minisign()
        .args(["-S", "-W", "-s"])
        .arg(dir.path().join("k.key"))
        .arg("-m")
        .arg(&message)
        .assert()
        .success();

    minisign()
        .args(["-V", "-H", "-p"])
        .arg(dir.path().join("k.pub"))
        .arg("-m")
        .arg(&message)
        .assert()
        .success();
}

#[test]
fn output_flag_prints_verified_message() {
    let dir = TempDir::new().unwrap();
    generate(dir.path(), "k", &[]);
    let message = write_message(dir.path());
    minisign()
        .args(["-S", "-W", "-s"])
        .arg(dir.path().join("k.key"))
        .arg("-m")
        .arg(&message)
        .assert()
        .success();

    minisign()
        .args(["-V", "-o", "-p"])
        .arg(dir.path().join("k.pub"))
        .arg("-m")
        .arg(&message)
        .assert()
        .success()
        .stdout("post-quantum message\n");
}

#[test]
fn batch_verify_uses_minisig2_for_slhdsa_key() {
    let dir = TempDir::new().unwrap();
    generate(dir.path(), "k", &[]);
    let first = dir.path().join("a.txt");
    let second = dir.path().join("b.txt");
    fs::write(&first, b"a").unwrap();
    fs::write(&second, b"b").unwrap();

    minisign()
        .args(["-S", "-W", "-s"])
        .arg(dir.path().join("k.key"))
        .arg("-m")
        .arg(&first)
        .arg(&second)
        .assert()
        .success()
        .stdout(predicate::str::contains("a.txt.minisig2"));
    assert!(dir.path().join("a.txt.minisig2").exists());
    assert!(dir.path().join("b.txt.minisig2").exists());

    minisign()
        .args(["-V", "-p"])
        .arg(dir.path().join("k.pub"))
        .arg("-m")
        .arg(&first)
        .arg(&second)
        .assert()
        .success();
}

#[test]
fn damaged_unencrypted_slhdsa_key_is_refused() {
    let dir = TempDir::new().unwrap();
    let contents = fs::read_to_string(C_SLHDSA_KEY).unwrap();
    let mut bytes = decode_base64(contents.lines().nth(1).unwrap()).unwrap();
    bytes[SECKEY_CHECKSUM_OFFSET] ^= 1;
    let key = dir.path().join("damaged.key");
    fs::write(
        &key,
        format!(
            "untrusted comment: damaged\n{}\n",
            minisign::formats::encode_base64(&bytes)
        ),
    )
    .unwrap();
    let message = write_message(dir.path());

    minisign()
        .args(["-S", "-W", "-s"])
        .arg(&key)
        .arg("-m")
        .arg(&message)
        .assert()
        .failure()
        .stderr(predicate::str::contains("the secret key is damaged"));
}

#[test]
fn recreate_writes_minisign2_pub_by_default() {
    let dir = TempDir::new().unwrap();
    generate(dir.path(), "k", &[]);
    let original = fs::read_to_string(dir.path().join("k.pub")).unwrap();

    minisign()
        .current_dir(dir.path())
        .args(["-R", "-s", "k.key"])
        .assert()
        .success();

    assert_eq!(
        fs::read_to_string(dir.path().join("minisign2.pub")).unwrap(),
        original
    );
    assert!(!dir.path().join("minisign.pub").exists());
}

#[test]
fn recreate_writes_minisign_pub_for_ed25519_key() {
    let dir = TempDir::new().unwrap();
    generate(dir.path(), "k", &["-E"]);
    let original = fs::read_to_string(dir.path().join("k.pub")).unwrap();

    minisign()
        .current_dir(dir.path())
        .args(["-R", "-s", "k.key"])
        .assert()
        .success();

    assert_eq!(
        fs::read_to_string(dir.path().join("minisign.pub")).unwrap(),
        original
    );
}

#[test]
fn change_password_keeps_slhdsa_algorithm() {
    let dir = TempDir::new().unwrap();
    generate(dir.path(), "k", &[]);
    let password = dir.path().join("pw.txt");
    fs::write(&password, "correct horse\n").unwrap();
    let key = dir.path().join("k.key");

    minisign()
        .args(["-K", "--force-weak-kdf", "--new-password-file"])
        .arg(&password)
        .arg("-s")
        .arg(&key)
        .assert()
        .success();
    assert_eq!(sig_alg(&key), b"SL");
    let key_text = fs::read_to_string(&key).unwrap();
    assert!(key_text.starts_with("untrusted comment: minisign2 encrypted secret key\n"));

    minisign()
        .args(["-K", "-W", "--password-file"])
        .arg(&password)
        .arg("-s")
        .arg(&key)
        .assert()
        .success();
    assert_eq!(sig_alg(&key), b"SL");

    // The unencrypted key carries a valid checksum again: signing succeeds.
    let message = write_message(dir.path());
    minisign()
        .args(["-S", "-W", "-s"])
        .arg(&key)
        .arg("-m")
        .arg(&message)
        .assert()
        .success();
}

mod default_files {
    use super::*;

    fn config_dir_with(keys: &[(&str, &[&str])]) -> TempDir {
        let dir = TempDir::new().unwrap();
        for (name, extra) in keys {
            generate(dir.path(), name, extra);
        }
        dir
    }

    fn sign_without_s(dir: &Path, extra: &[&str]) -> Command {
        let message = write_message(dir);
        let mut cmd = minisign();
        cmd.env("MINISIGN_CONFIG_DIR", dir)
            .args(["-S", "-W", "-m"])
            .arg(message)
            .args(extra);
        cmd
    }

    #[test]
    fn generate_without_s_writes_minisign2_key() {
        let dir = TempDir::new().unwrap();
        minisign()
            .env("MINISIGN_CONFIG_DIR", dir.path())
            .current_dir(dir.path())
            .args(["-G", "-W", "-q"])
            .assert()
            .success();
        assert_eq!(sig_alg(&dir.path().join("minisign2.key")), b"SL");
        assert_eq!(sig_alg(&dir.path().join("minisign2.pub")), b"SL");
        assert!(!dir.path().join("minisign.key").exists());
    }

    #[test]
    fn generate_e_without_s_writes_minisign_key() {
        let dir = TempDir::new().unwrap();
        minisign()
            .env("MINISIGN_CONFIG_DIR", dir.path())
            .current_dir(dir.path())
            .args(["-G", "-W", "-q", "-E"])
            .assert()
            .success();
        assert_eq!(sig_alg(&dir.path().join("minisign.key")), b"Ed");
        assert_eq!(sig_alg(&dir.path().join("minisign.pub")), b"Ed");
        assert!(!dir.path().join("minisign2.key").exists());
    }

    #[test]
    fn sign_prefers_minisign2_key() {
        let dir = config_dir_with(&[("minisign2", &[]), ("minisign", &["-E"])]);
        sign_without_s(dir.path(), &[]).assert().success();
        assert!(dir.path().join("message.txt.minisig2").exists());
        assert!(!dir.path().join("message.txt.minisig").exists());
    }

    #[test]
    fn sign_falls_back_to_minisign_key() {
        let dir = config_dir_with(&[("minisign", &["-E"])]);
        sign_without_s(dir.path(), &[]).assert().success();
        assert!(dir.path().join("message.txt.minisig").exists());
    }

    #[test]
    fn sign_with_e_selects_minisign_key() {
        let dir = config_dir_with(&[("minisign2", &[]), ("minisign", &["-E"])]);
        sign_without_s(dir.path(), &["-E"]).assert().success();
        assert!(dir.path().join("message.txt.minisig").exists());
        assert!(!dir.path().join("message.txt.minisig2").exists());
    }

    #[test]
    fn legacy_sign_selects_minisign_key() {
        let dir = config_dir_with(&[("minisign2", &[]), ("minisign", &["-E"])]);
        sign_without_s(dir.path(), &["-l"]).assert().success();
        assert_eq!(sig_alg(&dir.path().join("message.txt.minisig")), b"Ed");
    }

    #[test]
    fn verify_prefers_minisign2_pub_in_current_directory() {
        let dir = config_dir_with(&[("minisign2", &[]), ("minisign", &["-E"])]);
        sign_without_s(dir.path(), &[]).assert().success();
        minisign()
            .current_dir(dir.path())
            .args(["-V", "-m", "message.txt"])
            .assert()
            .success();
    }

    #[test]
    fn verify_falls_back_to_minisign_pub() {
        let dir = config_dir_with(&[("minisign", &["-E"])]);
        sign_without_s(dir.path(), &[]).assert().success();
        minisign()
            .current_dir(dir.path())
            .args(["-V", "-m", "message.txt"])
            .assert()
            .success();
    }

    #[test]
    fn verify_hints_at_ed25519_key_for_minisig_file() {
        let dir = config_dir_with(&[("minisign2", &[]), ("minisign", &["-E"])]);
        sign_without_s(dir.path(), &["-E"]).assert().success();
        minisign()
            .current_dir(dir.path())
            .args(["-V", "-m", "message.txt"])
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "To verify message.txt's Ed25519 signature, add -p minisign.pub",
            ));
    }
}
