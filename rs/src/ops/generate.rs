//! Key generation operations
//!
//! This module implements keypair generation for minisign.

use super::file_utils::{configure_write_options, reject_output_alias, sync_parent_directory};
use super::{EncryptionMode, OverwritePolicy};
use crate::{
    Result,
    constants::SCRYPT_LOG_N,
    crypto::{KeyAlgorithm, calculate_kdf_params, generate_keypair_for},
    errors::Error,
    formats::encode_base64,
    keys::{PubkeyStruct, SeckeyStruct, default_public_key_comment, default_secret_key_comment},
    validation::validate_key_comment,
};
use rand_core::RngCore;
use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    thread::sleep,
    time::{Duration, Instant, SystemTime},
};

const FORCE_OVERWRITE_LOCK_POLL_INTERVAL: Duration = Duration::from_millis(10);

const FORCE_OVERWRITE_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Mode for secret key directories that `generate` creates, matching C
/// minisign's `basedir_create_useronly`.
#[cfg(unix)]
const SECRET_KEY_DIR_MODE: u32 = 0o700;

fn warn_cleanup_failure(path: &Path, result: std::io::Result<()>) {
    if let Err(e) = result {
        eprintln!(
            "Warning: could not remove '{}': {e}; delete manually",
            path.display()
        );
    }
}

fn lock_is_stale(path: &Path, stale_age: Duration) -> bool {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .is_ok_and(|mtime| {
            SystemTime::now()
                .duration_since(mtime)
                .unwrap_or(Duration::ZERO)
                >= stale_age
        })
}

/// Options for key generation
#[derive(Debug, Clone)]
pub struct GenerateOptions<'a> {
    /// Path to write the secret key file
    secret_key_file: &'a Path,
    /// Path to write the public key file
    public_key_file: &'a Path,
    /// Comment for the key files
    comment: Option<&'a str>,
    /// Key algorithm (default: SLH-DSA, as in C minisign 2.x)
    algorithm: KeyAlgorithm,
    /// Whether to overwrite existing files
    overwrite: OverwritePolicy,
    /// Whether to encrypt the secret key with a password
    encryption: EncryptionMode,
    /// Force weak KDF parameters for testing (DEBUG ONLY, must be false in release)
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    force_weak_kdf: bool,
}

impl<'a> GenerateOptions<'a> {
    #[must_use]
    pub const fn builder(secret_key_file: &'a Path, public_key_file: &'a Path) -> Self {
        Self {
            secret_key_file,
            public_key_file,
            comment: None,
            algorithm: KeyAlgorithm::SlhDsa,
            overwrite: OverwritePolicy::Preserve,
            encryption: EncryptionMode::Protected,
            force_weak_kdf: false,
        }
    }

    #[must_use]
    pub const fn build(self) -> Self {
        self
    }

    #[must_use]
    pub const fn comment(mut self, comment: &'a str) -> Self {
        self.comment = Some(comment);
        self
    }

    #[must_use]
    pub const fn algorithm(mut self, algorithm: KeyAlgorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    #[must_use]
    pub const fn force(mut self, force: bool) -> Self {
        self.overwrite = if force {
            OverwritePolicy::Overwrite
        } else {
            OverwritePolicy::Preserve
        };
        self
    }

    #[must_use]
    pub const fn no_password(mut self, no_password: bool) -> Self {
        self.encryption = if no_password {
            EncryptionMode::Unprotected
        } else {
            EncryptionMode::Protected
        };
        self
    }

    /// Has no effect. scrypt aborts the process on allocation failure, so no
    /// reduced-parameter fallback can run.
    #[deprecated(note = "KDF fallback cannot run; this option has no effect")]
    #[must_use]
    pub const fn allow_kdf_fallback(self, _allow: bool) -> Self {
        self
    }

    /// Force weak KDF parameters for testing (DEBUG ONLY)
    ///
    /// # Panics
    ///
    /// Panics if `force` is `true` in a release build.
    #[must_use]
    pub const fn force_weak_kdf(mut self, force: bool) -> Self {
        #[cfg(not(debug_assertions))]
        assert!(!force, "force_weak_kdf must be false in release builds");
        self.force_weak_kdf = force;
        self
    }
}

/// Result of key generation
#[derive(Debug, Clone)]
pub struct GenerateResult {
    /// Path where the secret key was written
    secret_key_file: PathBuf,
    /// Path where the public key was written
    public_key_file: PathBuf,
    /// The keynum in hexadecimal format
    keynum_hex: String,
    /// The keynum in PGP Word List format (human-readable)
    keynum_words: String,
    /// The full public key in base64 format (for -P flag)
    public_key_base64: String,
    /// Credential store lookup key (for --save-password)
    credential_id: String,
    /// Always `false`: scrypt aborts the process on allocation failure, so no
    /// reduced-parameter fallback can run.
    #[deprecated(note = "KDF fallback cannot run; always false")]
    pub kdf_fallback_used: bool,
}

impl GenerateResult {
    #[must_use]
    pub fn secret_key_file(&self) -> &Path {
        &self.secret_key_file
    }

    #[must_use]
    pub fn public_key_file(&self) -> &Path {
        &self.public_key_file
    }

    #[must_use]
    pub fn keynum_hex(&self) -> &str {
        &self.keynum_hex
    }

    #[must_use]
    pub fn keynum_words(&self) -> &str {
        &self.keynum_words
    }

    /// Full public key in base64 (for `-P` flag)
    #[must_use]
    pub fn public_key_base64(&self) -> &str {
        &self.public_key_base64
    }

    #[must_use]
    pub fn credential_id(&self) -> &str {
        &self.credential_id
    }
}

/// Generate a new keypair
///
/// # Arguments
///
/// * `options` - Generation options including file paths and encryption settings
/// * `password` - Password to encrypt the secret key (required unless `no_password` is true)
///
/// # Returns
///
/// A `GenerateResult` containing the paths and keynum
///
/// # Examples
///
/// ```no_run
/// use minisign::ops::{generate, GenerateOptions};
/// use std::path::Path;
///
/// let secret_key_path = Path::new("~/.minisign/minisign.key");
/// let public_key_path = Path::new("~/.minisign/minisign.pub");
/// let password = Some(b"my_secure_password".as_ref());
///
/// let options = GenerateOptions::builder(secret_key_path, public_key_path)
///     .build();
///
/// let result = generate(&options, password)?;
/// println!("Key pair generated successfully");
/// println!("Secret key: {}", result.secret_key_file().display());
/// println!("Public key: {}", result.public_key_file().display());
/// # Ok::<(), minisign::Error>(())
/// ```
///
/// # Errors
///
/// Returns an error if:
/// - Files already exist (unless force is true)
/// - Password is required but not provided
/// - File I/O operations fail
/// - Parent directories cannot be created
///
/// # Panics
///
/// Will not panic. The function uses `?` operator for all fallible operations.
pub fn generate(options: &GenerateOptions<'_>, password: Option<&[u8]>) -> Result<GenerateResult> {
    generate_with_log_n(options, password, SCRYPT_LOG_N)
}

/// Internal implementation of generate with custom scrypt `log_n` parameter
///
/// This allows both the production function and tests to share the same logic
/// while using different scrypt parameters.
///
/// # Errors
///
/// Returns an error if:
/// - Password is required but not provided
/// - RNG fails to generate random values
/// - File I/O operations fail
/// - Parent directories cannot be created
/// - Files already exist (unless force is true)
///
/// # Note
///
/// This function is public for unit testing purposes but is not part of the stable API.
pub fn generate_with_log_n(
    options: &GenerateOptions,
    password: Option<&[u8]>,
    log_n: u8,
) -> Result<GenerateResult> {
    // Ensure password is provided if encryption is requested
    if options.encryption == EncryptionMode::Protected && password.is_none() {
        return Err(Error::PasswordRequired);
    }

    // Validate the comment and output paths before key generation, KDF work, or any
    // filesystem change
    if let Some(comment) = options.comment {
        validate_key_comment(comment)?;
    }
    reject_output_alias(options.public_key_file, &[options.secret_key_file])?;

    // Generate the keypair
    let algorithm = options.algorithm;
    let (secret_key, public_key, keynum) = generate_keypair_for(algorithm)?;

    // Create the secret key structure
    let seckey = if options.encryption == EncryptionMode::Unprotected {
        SeckeyStruct::new_unencrypted_for(algorithm, keynum, &secret_key)
    } else {
        use rand_core::{OsRng, RngCore};

        let pwd = password.ok_or(Error::PasswordRequired)?;

        // Generate random salt (cryptographically secure)
        let mut kdf_salt = [0u8; 32];
        OsRng.fill_bytes(&mut kdf_salt);

        // Calculate KDF parameters using libsodium formula
        let (kdf_opslimit, kdf_memlimit) = calculate_kdf_params(log_n, options.force_weak_kdf)?;

        SeckeyStruct::new_encrypted_for(
            algorithm,
            keynum,
            &secret_key,
            pwd,
            kdf_salt,
            kdf_opslimit,
            kdf_memlimit,
        )?
    };

    // Create the public key structure
    let pubkey = PubkeyStruct::with_algorithm(algorithm, keynum, public_key);

    // Capture credential ID for credential store
    let credential_id = seckey.credential_id();

    // Generate key ID display formats
    let keynum_hex = keynum.to_key_id();
    let keynum_words = crate::wordlist::keynum_to_words(&keynum);
    let default_comment = default_public_key_comment(algorithm, &keynum);
    let comment = options.comment.unwrap_or(&default_comment);

    // Ensure parent directories exist
    ensure_secret_key_directory(options.secret_key_file)?;
    ensure_parent_directory(options.public_key_file)?;

    // Write the secret key file with appropriate comment
    let seckey_comment =
        default_secret_key_comment(algorithm, options.encryption == EncryptionMode::Protected);
    let force = options.overwrite == OverwritePolicy::Overwrite;

    // Windows has no atomic rename + O_NOFOLLOW equivalent implemented yet.
    // Truncate-then-write risks key corruption on crash; refuse until properly implemented.
    #[cfg(not(unix))]
    if force && options.secret_key_file.exists() {
        return Err(Error::Other(
            "Overwriting an existing secret key (--force) is not yet supported on Windows. \
             Delete the key file manually and retry without --force."
                .into(),
        ));
    }

    let seckey_contents = seckey.to_file_contents(seckey_comment)?;
    let pubkey_contents = pubkey.to_file_contents(comment)?;
    if force {
        write_keypair_files_with_overwrite(
            options.secret_key_file,
            options.public_key_file,
            &seckey_contents,
            &pubkey_contents,
        )?;
    } else {
        write_keypair_files_create_new(
            options.secret_key_file,
            options.public_key_file,
            &seckey_contents,
            &pubkey_contents,
        )?;
    }

    // Encode the public key for command-line usage
    let public_key_base64 = encode_base64(pubkey.to_bytes());

    #[allow(deprecated)]
    Ok(GenerateResult {
        secret_key_file: options.secret_key_file.to_path_buf(),
        public_key_file: options.public_key_file.to_path_buf(),
        keynum_hex,
        keynum_words,
        public_key_base64,
        credential_id,
        kdf_fallback_used: false,
    })
}

/// Ensure the parent directory exists
///
/// # Errors
///
/// Returns an error if the directory cannot be created.
///
/// # Note
///
/// This function is public for unit testing purposes but is not part of the stable API.
pub fn ensure_parent_directory(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.exists()) {
        std::fs::create_dir_all(parent).map_err(|e| Error::file_write(parent, e))?;
    }
    Ok(())
}

/// Ensure the secret key's parent directory exists. Directories this call
/// creates are owner-only (`0700` on Unix); existing ones keep their mode.
///
/// # Errors
///
/// Returns an error if the directory cannot be created.
pub fn ensure_secret_key_directory(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.exists()) {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(SECRET_KEY_DIR_MODE);
        }
        builder
            .create(parent)
            .map_err(|e| Error::file_write(parent, e))?;
    }
    Ok(())
}

fn write_temp_file(path: &Path, contents: &[u8], unix_mode: Option<u32>) -> Result<PathBuf> {
    let tmp_path = sibling_temp_path(path, "tmp");
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    configure_write_options(&mut options, unix_mode);

    let mut file = options
        .open(&tmp_path)
        .map_err(|e| Error::file_write(&tmp_path, e))?;
    file.write_all(contents)
        .map_err(|e| Error::file_write(&tmp_path, e))?;
    file.sync_all()
        .map_err(|e| Error::file_write(&tmp_path, e))?;
    Ok(tmp_path)
}

fn sibling_temp_path(path: &Path, suffix: &str) -> PathBuf {
    let dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut nonce_bytes = [0u8; 8];
    rand_core::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = u64::from_le_bytes(nonce_bytes);
    let name = path
        .file_name()
        .map_or_else(|| std::ffi::OsString::from("key"), ToOwned::to_owned);
    let name = name.to_string_lossy();
    dir.join(format!(".{name}.{nonce:016x}.{suffix}"))
}

cfg_select! {
    debug_assertions => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum TestCommitFailure {
            BeforePublicRename,
            BeforeSecretRename,
            /// Another process writes the secret key path, then the public link fails.
            ConcurrentSecretWriter,
            /// The filesystem does not support hard links.
            LinksUnsupported,
            /// Another process replaces the published public key, then the secret link fails.
            PublicReplacedAfterPublish,
        }

        thread_local! {
            static TEST_COMMIT_FAILURE: std::cell::Cell<Option<TestCommitFailure>> = const {
                std::cell::Cell::new(None)
            };

            static TEST_FORCE_OVERWRITE_LOCK_TIMEOUT: std::cell::Cell<Option<Duration>> = const {
                std::cell::Cell::new(None)
            };
        }


        pub struct GenerateCommitFailureGuard;

        impl Drop for GenerateCommitFailureGuard {
            fn drop(&mut self) {
                TEST_COMMIT_FAILURE.with(|slot| slot.set(None));
            }
        }

        pub struct ForceOverwriteLockTimeoutGuard;

        impl Drop for ForceOverwriteLockTimeoutGuard {
            fn drop(&mut self) {
                TEST_FORCE_OVERWRITE_LOCK_TIMEOUT.with(|slot| slot.set(None));
            }
        }

        #[must_use]
        pub fn set_force_overwrite_lock_timeout_for_tests(
            timeout: Duration,
        ) -> ForceOverwriteLockTimeoutGuard {
            TEST_FORCE_OVERWRITE_LOCK_TIMEOUT.with(|slot| slot.set(Some(timeout)));
            ForceOverwriteLockTimeoutGuard
        }

        #[must_use]
        pub fn inject_commit_failure_before_public_rename() -> GenerateCommitFailureGuard {
            TEST_COMMIT_FAILURE.with(|slot| slot.set(Some(TestCommitFailure::BeforePublicRename)));
            GenerateCommitFailureGuard
        }

        #[must_use]
        pub fn inject_commit_failure_before_secret_rename() -> GenerateCommitFailureGuard {
            TEST_COMMIT_FAILURE.with(|slot| slot.set(Some(TestCommitFailure::BeforeSecretRename)));
            GenerateCommitFailureGuard
        }

        #[must_use]
        pub fn inject_concurrent_secret_writer_before_commit() -> GenerateCommitFailureGuard {
            TEST_COMMIT_FAILURE.with(|slot| slot.set(Some(TestCommitFailure::ConcurrentSecretWriter)));
            GenerateCommitFailureGuard
        }

        #[must_use]
        pub fn inject_hard_links_unsupported() -> GenerateCommitFailureGuard {
            TEST_COMMIT_FAILURE.with(|slot| slot.set(Some(TestCommitFailure::LinksUnsupported)));
            GenerateCommitFailureGuard
        }

        #[must_use]
        pub fn inject_public_replaced_after_publish() -> GenerateCommitFailureGuard {
            TEST_COMMIT_FAILURE.with(|slot| slot.set(Some(TestCommitFailure::PublicReplacedAfterPublish)));
            GenerateCommitFailureGuard
        }

        /// Content that the concurrent-writer test hooks write.
        pub const CONCURRENT_WRITER_CONTENT: &[u8] = b"concurrent writer";

        fn test_commit_failure() -> Option<TestCommitFailure> {
            TEST_COMMIT_FAILURE.with(std::cell::Cell::get)
        }

        fn force_overwrite_lock_timeout() -> Duration {
            TEST_FORCE_OVERWRITE_LOCK_TIMEOUT
                .with(std::cell::Cell::get)
                .unwrap_or(FORCE_OVERWRITE_LOCK_TIMEOUT)
        }
    }
    _ => {
        const fn force_overwrite_lock_timeout() -> Duration {
            FORCE_OVERWRITE_LOCK_TIMEOUT
        }
    }
}

fn write_keypair_files_create_new(
    secret_path: &Path,
    public_path: &Path,
    secret_contents: &str,
    public_contents: &str,
) -> Result<()> {
    // These checks are user-facing diagnostics only. The load-bearing
    // no-overwrite guarantee comes from `hard_link` failing if the destination
    // appears between this check and the commit point.
    if secret_path.exists() {
        return Err(Error::FileExists(secret_path.into()));
    }
    if public_path.exists() {
        return Err(Error::FileExists(public_path.into()));
    }

    let secret_tmp = write_temp_file(secret_path, secret_contents.as_bytes(), Some(0o600))?;

    let public_tmp = match write_temp_file(public_path, public_contents.as_bytes(), None) {
        Ok(path) => path,
        Err(e) => {
            warn_cleanup_failure(&secret_tmp, std::fs::remove_file(&secret_tmp));
            return Err(e);
        }
    };

    if let Err(e) = std::fs::hard_link(&secret_tmp, secret_path) {
        warn_cleanup_failure(&secret_tmp, std::fs::remove_file(&secret_tmp));
        warn_cleanup_failure(&public_tmp, std::fs::remove_file(&public_tmp));
        return Err(Error::file_write(secret_path, e));
    }
    if let Err(e) = sync_parent_directory(secret_path) {
        warn_cleanup_failure(secret_path, std::fs::remove_file(secret_path));
        warn_cleanup_failure(&secret_tmp, std::fs::remove_file(&secret_tmp));
        warn_cleanup_failure(&public_tmp, std::fs::remove_file(&public_tmp));
        return Err(e);
    }

    if let Err(e) = std::fs::hard_link(&public_tmp, public_path) {
        warn_cleanup_failure(secret_path, std::fs::remove_file(secret_path));
        warn_cleanup_failure(&secret_tmp, std::fs::remove_file(&secret_tmp));
        warn_cleanup_failure(&public_tmp, std::fs::remove_file(&public_tmp));
        return Err(Error::file_write(public_path, e));
    }
    if let Err(e) = sync_parent_directory(public_path) {
        warn_cleanup_failure(public_path, std::fs::remove_file(public_path));
        warn_cleanup_failure(secret_path, std::fs::remove_file(secret_path));
        warn_cleanup_failure(&secret_tmp, std::fs::remove_file(&secret_tmp));
        warn_cleanup_failure(&public_tmp, std::fs::remove_file(&public_tmp));
        return Err(e);
    }

    warn_cleanup_failure(&secret_tmp, std::fs::remove_file(&secret_tmp));
    warn_cleanup_failure(&public_tmp, std::fs::remove_file(&public_tmp));
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn write_keypair_files_with_overwrite(
    secret_path: &Path,
    public_path: &Path,
    secret_contents: &str,
    public_contents: &str,
) -> Result<()> {
    #[cfg(not(unix))]
    if secret_path.exists() {
        return Err(Error::Other(
            "Overwriting an existing secret key (--force) is not yet supported on Windows. \
             Delete the key file manually and retry without --force."
                .into(),
        ));
    }

    for path in [secret_path, public_path] {
        if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
            return Err(Error::file_write(
                path,
                std::io::Error::new(
                    std::io::ErrorKind::IsADirectory,
                    "destination is a directory",
                ),
            ));
        }
    }

    let _lock = acquire_force_overwrite_lock(secret_path)?;

    let secret_tmp = write_temp_file(secret_path, secret_contents.as_bytes(), Some(0o600))?;

    let public_tmp = match write_temp_file(public_path, public_contents.as_bytes(), None) {
        Ok(path) => path,
        Err(e) => {
            warn_cleanup_failure(&secret_tmp, std::fs::remove_file(&secret_tmp));
            return Err(e);
        }
    };

    let probed = probe_hard_link(&secret_tmp, secret_path)
        .and_then(|()| probe_hard_link(&public_tmp, public_path));
    if let Err(e) = probed {
        warn_cleanup_failure(&secret_tmp, std::fs::remove_file(&secret_tmp));
        warn_cleanup_failure(&public_tmp, std::fs::remove_file(&public_tmp));
        return Err(e);
    }

    let secret_backup = if secret_path.exists() {
        let backup = sibling_temp_path(secret_path, "bak");
        if let Err(e) = std::fs::rename(secret_path, &backup) {
            warn_cleanup_failure(&secret_tmp, std::fs::remove_file(&secret_tmp));
            warn_cleanup_failure(&public_tmp, std::fs::remove_file(&public_tmp));
            return Err(Error::file_write(secret_path, e));
        }
        if let Err(e) = sync_parent_directory(secret_path) {
            warn_cleanup_failure(&secret_tmp, std::fs::remove_file(&secret_tmp));
            warn_cleanup_failure(&public_tmp, std::fs::remove_file(&public_tmp));
            restore_backup(&backup, secret_path);
            return Err(e);
        }
        Some(backup)
    } else {
        None
    };

    let public_backup = if public_path.exists() {
        let backup = sibling_temp_path(public_path, "bak");
        if let Err(e) = std::fs::rename(public_path, &backup) {
            warn_cleanup_failure(&secret_tmp, std::fs::remove_file(&secret_tmp));
            warn_cleanup_failure(&public_tmp, std::fs::remove_file(&public_tmp));
            if let Some(sb) = secret_backup.as_ref() {
                restore_backup(sb, secret_path);
            }
            return Err(Error::file_write(public_path, e));
        }
        if let Err(e) = sync_parent_directory(public_path) {
            warn_cleanup_failure(&secret_tmp, std::fs::remove_file(&secret_tmp));
            warn_cleanup_failure(&public_tmp, std::fs::remove_file(&public_tmp));
            restore_backup(&backup, public_path);
            if let Some(sb) = secret_backup.as_ref() {
                restore_backup(sb, secret_path);
            }
            return Err(e);
        }
        Some(backup)
    } else {
        None
    };

    let committed = commit_keypair_files(secret_path, public_path, &secret_tmp, &public_tmp);
    if let Err(e) = &committed {
        rollback_keypair_commit(
            &KeypairFiles {
                secret_path,
                public_path,
                secret_tmp: &secret_tmp,
                public_tmp: &public_tmp,
            },
            secret_backup.as_deref(),
            public_backup.as_deref(),
            e.stage,
        );
    }
    warn_cleanup_failure(&secret_tmp, std::fs::remove_file(&secret_tmp));
    warn_cleanup_failure(&public_tmp, std::fs::remove_file(&public_tmp));
    match committed {
        Ok(()) => {
            if let Some(backup) = secret_backup {
                warn_cleanup_failure(&backup, std::fs::remove_file(&backup));
            }
            if let Some(backup) = public_backup {
                warn_cleanup_failure(&backup, std::fs::remove_file(&backup));
            }
            Ok(())
        }
        Err(e) => Err(e.source),
    }
}

fn acquire_force_overwrite_lock(secret_path: &Path) -> Result<ForceOverwriteLockGuard> {
    let lock_path = secret_path.with_file_name(format!(
        ".{}.force.lock",
        secret_path
            .file_name()
            .map_or_else(|| std::ffi::OsString::from("key"), ToOwned::to_owned)
            .to_string_lossy()
    ));

    let started_at = Instant::now();
    loop {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(_) => return Ok(ForceOverwriteLockGuard { lock_path }),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let stale_age = 2 * force_overwrite_lock_timeout();
                if lock_is_stale(&lock_path, stale_age) {
                    eprintln!(
                        "Warning: removing stale force-overwrite lock '{}' (older than {}s); \
                         if another --force is running concurrently this may cause conflicts",
                        lock_path.display(),
                        stale_age.as_secs()
                    );
                    if std::fs::remove_file(&lock_path).is_ok() {
                        continue;
                    }
                }
                if started_at.elapsed() >= force_overwrite_lock_timeout() {
                    return Err(Error::Other(format!(
                        "Timed out waiting for force-overwrite lock: {}",
                        lock_path.display()
                    )));
                }
                sleep(FORCE_OVERWRITE_LOCK_POLL_INTERVAL);
            }
            Err(e) => return Err(Error::file_write(&lock_path, e)),
        }
    }
}

struct ForceOverwriteLockGuard {
    lock_path: PathBuf,
}

impl Drop for ForceOverwriteLockGuard {
    fn drop(&mut self) {
        warn_cleanup_failure(&self.lock_path, std::fs::remove_file(&self.lock_path));
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KeypairCommitStage {
    Started,
    PublicLinked,
    SecretLinked,
}

#[derive(Debug)]
struct CommitKeypairFilesError {
    source: Error,
    stage: KeypairCommitStage,
}

impl CommitKeypairFilesError {
    const fn new(source: Error, stage: KeypairCommitStage) -> Self {
        Self { source, stage }
    }
}

/// Move a backup back to `path` without replacing an entry that another writer made.
///
/// On failure the backup stays where it is, and the message names it for recovery.
fn restore_backup(backup: &Path, path: &Path) {
    match link_file(backup, path) {
        Ok(()) => warn_cleanup_failure(backup, std::fs::remove_file(backup)),
        Err(e) => eprintln!(
            "CRITICAL: rollback failed — could not restore '{}' from backup '{}': {e}; recover manually",
            path.display(),
            backup.display()
        ),
    }
}

/// The destination and staged paths of one key pair.
struct KeypairFiles<'a> {
    secret_path: &'a Path,
    public_path: &'a Path,
    secret_tmp: &'a Path,
    public_tmp: &'a Path,
}

fn rollback_keypair_commit(
    files: &KeypairFiles<'_>,
    secret_backup: Option<&Path>,
    public_backup: Option<&Path>,
    stage: KeypairCommitStage,
) {
    if stage == KeypairCommitStage::SecretLinked {
        remove_published(files.secret_path, files.secret_tmp);
    }
    if matches!(
        stage,
        KeypairCommitStage::PublicLinked | KeypairCommitStage::SecretLinked
    ) {
        remove_published(files.public_path, files.public_tmp);
    }
    if let Some(backup) = secret_backup {
        restore_backup(backup, files.secret_path);
    }
    if let Some(backup) = public_backup {
        restore_backup(backup, files.public_path);
    }
}

/// Remove `path` only while it is still the file that was published from `staged`.
///
/// A path that another writer replaced stays. On Unix, an interval remains between
/// the inode check and the removal, because POSIX has no unlink that is conditional
/// on the inode. Where the identity cannot be checked, the path stays.
fn remove_published(path: &Path, staged: &Path) {
    match file_identity(path, staged) {
        FileIdentity::Same => {
            if let Err(e) = std::fs::remove_file(path) {
                eprintln!(
                    "CRITICAL: could not remove partially-written key '{}': {e}; delete manually",
                    path.display()
                );
            }
        }
        FileIdentity::Different => eprintln!(
            "Warning: '{}' was replaced by another writer during rollback; it is kept",
            path.display()
        ),
        FileIdentity::Unknown => eprintln!(
            "CRITICAL: could not confirm that '{}' is the partially-written key; \
             it is kept, examine it and recover manually",
            path.display()
        ),
    }
}

/// Whether two paths name the same file.
enum FileIdentity {
    #[cfg_attr(not(unix), allow(dead_code))]
    Same,
    #[cfg_attr(not(unix), allow(dead_code))]
    Different,
    /// The platform gives no way to compare file identity.
    #[cfg_attr(unix, allow(dead_code))]
    Unknown,
}

cfg_select! {
    unix => {
        fn file_identity(a: &Path, b: &Path) -> FileIdentity {
            use std::os::unix::fs::MetadataExt;
            match (std::fs::symlink_metadata(a), std::fs::symlink_metadata(b)) {
                (Ok(a), Ok(b)) if a.dev() == b.dev() && a.ino() == b.ino() => FileIdentity::Same,
                _ => FileIdentity::Different,
            }
        }
    }
    _ => {
        /// Windows has no stable file identity in std.
        fn file_identity(_a: &Path, _b: &Path) -> FileIdentity {
            FileIdentity::Unknown
        }
    }
}

/// Make sure that the directory of `destination` supports hard links, before any
/// existing key moves to a backup.
fn probe_hard_link(staged: &Path, destination: &Path) -> Result<()> {
    let probe = sibling_temp_path(destination, "probe");
    link_file(staged, &probe).map_err(|e| Error::file_write(destination, e))?;
    warn_cleanup_failure(&probe, std::fs::remove_file(&probe));
    Ok(())
}

/// Create `destination` as a hard link to `source`. The call fails if `destination` exists.
fn link_file(source: &Path, destination: &Path) -> std::io::Result<()> {
    #[cfg(debug_assertions)]
    if test_commit_failure() == Some(TestCommitFailure::LinksUnsupported) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "injected: hard links unsupported",
        ));
    }
    std::fs::hard_link(source, destination)
}

/// Publish the staged files with `link(2)`, which never replaces a directory entry.
///
/// The destinations are absent after the backup step. A failed link therefore means
/// a concurrent writer, or two destination names for one entry on a case-insensitive
/// filesystem.
fn commit_keypair_files(
    secret_path: &Path,
    public_path: &Path,
    secret_tmp: &Path,
    public_tmp: &Path,
) -> std::result::Result<(), CommitKeypairFilesError> {
    #[cfg(debug_assertions)]
    if let Some(value) = test_commit_failure()
        && value == TestCommitFailure::BeforePublicRename
    {
        return Err(CommitKeypairFilesError::new(
            Error::Other("injected public key commit failure".into()),
            KeypairCommitStage::Started,
        ));
    }
    #[cfg(debug_assertions)]
    if test_commit_failure() == Some(TestCommitFailure::ConcurrentSecretWriter) {
        std::fs::write(secret_path, CONCURRENT_WRITER_CONTENT).map_err(|e| {
            CommitKeypairFilesError::new(
                Error::file_write(secret_path, e),
                KeypairCommitStage::Started,
            )
        })?;
        return Err(CommitKeypairFilesError::new(
            Error::Other("injected public key commit failure".into()),
            KeypairCommitStage::Started,
        ));
    }

    link_file(public_tmp, public_path).map_err(|e| {
        CommitKeypairFilesError::new(
            Error::file_write(public_path, e),
            KeypairCommitStage::Started,
        )
    })?;
    sync_parent_directory(public_path)
        .map_err(|e| CommitKeypairFilesError::new(e, KeypairCommitStage::PublicLinked))?;

    #[cfg(debug_assertions)]
    if test_commit_failure() == Some(TestCommitFailure::PublicReplacedAfterPublish) {
        let replacement = sibling_temp_path(public_path, "tmp");
        std::fs::write(&replacement, CONCURRENT_WRITER_CONTENT)
            .and_then(|()| std::fs::rename(&replacement, public_path))
            .map_err(|e| {
                CommitKeypairFilesError::new(
                    Error::file_write(public_path, e),
                    KeypairCommitStage::PublicLinked,
                )
            })?;
        return Err(CommitKeypairFilesError::new(
            Error::Other("injected secret key commit failure".into()),
            KeypairCommitStage::PublicLinked,
        ));
    }

    #[cfg(debug_assertions)]
    if let Some(value) = test_commit_failure()
        && value == TestCommitFailure::BeforeSecretRename
    {
        return Err(CommitKeypairFilesError::new(
            Error::Other("injected secret key commit failure".into()),
            KeypairCommitStage::PublicLinked,
        ));
    }

    link_file(secret_tmp, secret_path).map_err(|e| {
        CommitKeypairFilesError::new(
            Error::file_write(secret_path, e),
            KeypairCommitStage::PublicLinked,
        )
    })?;
    sync_parent_directory(secret_path)
        .map_err(|e| CommitKeypairFilesError::new(e, KeypairCommitStage::SecretLinked))?;

    Ok(())
}
