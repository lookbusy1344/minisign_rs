//! Exit codes, as in C minisign 2.0.1 `src/minisign.c`.
//!
//! C exits with 1 when a signature does not verify (legacy signature with `-H`,
//! algorithm mismatch, key ID mismatch, bad signature or bad comment signature)
//! and when a key file already exists. `exit_msg`, `exit_err` and `usage` exit
//! with 2 for all other errors. Each scenario also runs against C minisign 2.x
//! when it is installed, to check the expected value.

use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

/// C `exit(1)`: a signature that does not verify, or an existing key file
const EXIT_REJECTED: i32 = 1;
/// C `exit_msg`, `exit_err` and `usage`: `exit(2)`
const EXIT_ERROR: i32 = 2;
const C_SLHDSA_ENCRYPTED_KEY: &str = "tests/fixtures/keys/c_slhdsa_testpw.key";
/// Byte offset of the checksum in a secret key structure
const SECKEY_CHECKSUM_OFFSET: usize = 126;
/// First C minisign major version with SLH-DSA keys
const MIN_C_MAJOR_VERSION: u32 = 2;

/// A command-line implementation under test
#[derive(Debug, Clone, Copy)]
enum Binary {
    Rust,
    C,
}

impl Binary {
    fn command(self) -> Command {
        let mut cmd = match self {
            Self::Rust => Command::new(assert_cmd::cargo::cargo_bin!("minisign_rs")),
            Self::C => Command::new("minisign"),
        };
        cmd.env_remove("MINISIGN_CONFIG_DIR");
        cmd
    }

    /// Run with empty stdin and return the exit code.
    fn exit_code(self, dir: &Path, args: &[&str]) -> i32 {
        self.command()
            .current_dir(dir)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("binary must run")
            .status
            .code()
            .expect("process must exit with a code")
    }

    fn run_ok(self, dir: &Path, args: &[&str]) {
        assert_eq!(self.exit_code(dir, args), 0, "{self:?} {args:?}");
    }
}

fn c_minisign_2_available() -> bool {
    Binary::C.command().arg("-v").output().is_ok_and(|o| {
        String::from_utf8_lossy(&o.stdout)
            .trim()
            .strip_prefix("minisign ")
            .and_then(|v| v.split('.').next())
            .and_then(|major| major.parse::<u32>().ok())
            .is_some_and(|major| major >= MIN_C_MAJOR_VERSION)
    })
}

/// Prepare a scenario in a new directory with `prepare`, run `args`, and check
/// the exit code of the Rust binary, and of C minisign 2.x when it is installed.
fn check(expected: i32, prepare: impl Fn(Binary, &Path), args: &[&str]) {
    let mut binaries = vec![Binary::Rust];
    if c_minisign_2_available() {
        binaries.push(Binary::C);
    }
    for binary in binaries {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("m.txt"), b"message\n").unwrap();
        prepare(binary, dir.path());
        let shown: Vec<&str> = args
            .iter()
            .map(|a| if a.len() > 40 { "<long>" } else { a })
            .collect();
        assert_eq!(
            binary.exit_code(dir.path(), args),
            expected,
            "{binary:?} {shown:?}"
        );
    }
}

fn keys(binary: Binary, dir: &Path) {
    binary.run_ok(dir, &["-G", "-W", "-s", "k.key", "-p", "k.pub"]);
}

fn ed25519_keys(binary: Binary, dir: &Path) {
    binary.run_ok(dir, &["-G", "-E", "-W", "-s", "k.key", "-p", "k.pub"]);
}

fn signed(binary: Binary, dir: &Path) {
    keys(binary, dir);
    binary.run_ok(
        dir,
        &["-S", "-W", "-s", "k.key", "-m", "m.txt", "-x", "m.sig"],
    );
}

mod rejected {
    use super::*;

    #[test]
    fn modified_message() {
        check(
            EXIT_REJECTED,
            |b, dir| {
                signed(b, dir);
                fs::write(dir.join("m.txt"), b"changed\n").unwrap();
            },
            &["-V", "-p", "k.pub", "-m", "m.txt", "-x", "m.sig"],
        );
    }

    #[test]
    fn modified_trusted_comment() {
        check(
            EXIT_REJECTED,
            |b, dir| {
                ed25519_keys(b, dir);
                b.run_ok(
                    dir,
                    &["-S", "-W", "-s", "k.key", "-m", "m.txt", "-x", "m.sig"],
                );
                let sig = fs::read_to_string(dir.join("m.sig")).unwrap();
                fs::write(
                    dir.join("m.sig"),
                    sig.replace("trusted comment: ", "trusted comment: x"),
                )
                .unwrap();
            },
            &["-V", "-p", "k.pub", "-m", "m.txt", "-x", "m.sig"],
        );
    }

    #[test]
    fn legacy_signature_with_prehash_requirement() {
        check(
            EXIT_REJECTED,
            |b, dir| {
                ed25519_keys(b, dir);
                b.run_ok(
                    dir,
                    &[
                        "-S", "-l", "-W", "-s", "k.key", "-m", "m.txt", "-x", "m.sig",
                    ],
                );
            },
            &["-V", "-H", "-p", "k.pub", "-m", "m.txt", "-x", "m.sig"],
        );
    }

    #[test]
    fn algorithm_mismatch() {
        check(
            EXIT_REJECTED,
            |b, dir| {
                signed(b, dir);
                b.run_ok(dir, &["-G", "-E", "-W", "-s", "e.key", "-p", "e.pub"]);
            },
            &["-V", "-p", "e.pub", "-m", "m.txt", "-x", "m.sig"],
        );
    }

    #[test]
    fn key_id_mismatch() {
        check(
            EXIT_REJECTED,
            |b, dir| {
                signed(b, dir);
                b.run_ok(dir, &["-G", "-W", "-s", "o.key", "-p", "o.pub"]);
            },
            &["-V", "-p", "o.pub", "-m", "m.txt", "-x", "m.sig"],
        );
    }

    #[test]
    fn generate_over_existing_key() {
        check(
            EXIT_REJECTED,
            keys,
            &["-G", "-W", "-s", "k.key", "-p", "k.pub"],
        );
    }

    #[test]
    fn recreate_over_existing_public_key() {
        check(EXIT_REJECTED, keys, &["-R", "-s", "k.key", "-p", "k.pub"]);
    }
}

mod error {
    use super::*;

    #[test]
    fn missing_message_file() {
        check(
            EXIT_ERROR,
            keys,
            &["-S", "-W", "-s", "k.key", "-m", "absent.txt"],
        );
    }

    #[test]
    fn missing_secret_key_file() {
        check(
            EXIT_ERROR,
            |_, _| {},
            &["-S", "-W", "-s", "absent.key", "-m", "m.txt"],
        );
    }

    #[test]
    fn missing_signature_file() {
        check(
            EXIT_ERROR,
            keys,
            &["-V", "-p", "k.pub", "-m", "m.txt", "-x", "absent.sig"],
        );
    }

    #[test]
    fn truncated_signature() {
        check(
            EXIT_ERROR,
            |b, dir| {
                signed(b, dir);
                let sig = fs::read_to_string(dir.join("m.sig")).unwrap();
                let mut lines: Vec<&str> = sig.lines().collect();
                let short = &lines[1][..lines[1].len() - 8];
                lines[1] = short;
                fs::write(dir.join("m.sig"), lines.join("\n") + "\n").unwrap();
            },
            &["-V", "-p", "k.pub", "-m", "m.txt", "-x", "m.sig"],
        );
    }

    #[test]
    fn damaged_secret_key() {
        check(
            EXIT_ERROR,
            |b, dir| {
                keys(b, dir);
                let text = fs::read_to_string(dir.join("k.key")).unwrap();
                let mut lines: Vec<String> = text.lines().map(String::from).collect();
                let mut bytes = minisign::formats::decode_base64(&lines[1]).unwrap();
                bytes[SECKEY_CHECKSUM_OFFSET] ^= 1;
                lines[1] = minisign::formats::encode_base64(&bytes);
                fs::write(dir.join("k.key"), lines.join("\n") + "\n").unwrap();
            },
            &["-S", "-W", "-s", "k.key", "-m", "m.txt"],
        );
    }

    #[test]
    fn untrusted_comment_too_long() {
        let comment = "a".repeat(1003);
        check(
            EXIT_ERROR,
            keys,
            &["-S", "-W", "-s", "k.key", "-m", "m.txt", "-c", &comment],
        );
    }

    #[test]
    fn trusted_comment_too_long() {
        let comment = "a".repeat(8173);
        check(
            EXIT_ERROR,
            keys,
            &["-S", "-W", "-s", "k.key", "-m", "m.txt", "-t", &comment],
        );
    }

    #[test]
    fn public_key_of_other_algorithm_when_signing() {
        check(
            EXIT_ERROR,
            |b, dir| {
                keys(b, dir);
                b.run_ok(dir, &["-G", "-E", "-W", "-s", "e.key", "-p", "e.pub"]);
            },
            &["-S", "-W", "-s", "k.key", "-p", "e.pub", "-m", "m.txt"],
        );
    }

    #[test]
    fn legacy_signing_with_slhdsa_key() {
        check(
            EXIT_ERROR,
            keys,
            &["-S", "-l", "-W", "-s", "k.key", "-m", "m.txt"],
        );
    }

    #[test]
    fn unsupported_public_key_algorithm() {
        check(
            EXIT_ERROR,
            |b, dir| {
                signed(b, dir);
                let text = fs::read_to_string(dir.join("k.pub")).unwrap();
                let mut lines: Vec<String> = text.lines().map(String::from).collect();
                let mut bytes = minisign::formats::decode_base64(&lines[1]).unwrap();
                bytes[..2].copy_from_slice(b"XX");
                lines[1] = minisign::formats::encode_base64(&bytes);
                fs::write(dir.join("k.pub"), lines.join("\n") + "\n").unwrap();
            },
            &["-V", "-p", "k.pub", "-m", "m.txt", "-x", "m.sig"],
        );
    }

    #[test]
    fn encrypted_key_without_password() {
        let key = Path::new(C_SLHDSA_ENCRYPTED_KEY)
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        check(EXIT_ERROR, |_, _| {}, &["-S", "-s", &key, "-m", "m.txt"]);
    }

    #[test]
    fn no_action() {
        check(EXIT_ERROR, |_, _| {}, &["-m", "m.txt"]);
    }
}
