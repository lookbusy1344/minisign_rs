//! Signature creation operations
//!
//! This module implements the core signing logic for minisign.

use super::file_utils::{
    load_secret_key, read_message_file, reject_output_alias, sanitised_path_display,
};
use crate::{
    Result,
    crypto::{
        KeyAlgorithm, KeyNum, PublicKey, SecretKey, blake2b_512_stream, sha256_stream,
        sign as crypto_sign, verify as crypto_verify,
    },
    errors::Error,
    keys::{PubkeyStruct, SeckeyStruct},
    signature::{SigStruct, SignatureBox, SignatureFile, SlhDsaSignatureBox},
    validation::{validate_trusted_comment_input, validate_untrusted_comment_input},
};
use ed25519_dalek::SigningKey;
#[cfg(feature = "parallel")]
use rayon::prelude::*;
use std::path::{Path, PathBuf};

/// Default untrusted comment for Ed25519 signatures
const DEFAULT_UNTRUSTED_COMMENT: &str = "signature from minisign secret key";

/// Default untrusted comment for SLH-DSA signatures
const DEFAULT_UNTRUSTED_COMMENT_SLHDSA: &str = "signature from minisign2 secret key";

/// Error text when legacy signing meets an SLH-DSA key, as in C minisign
const LEGACY_NEEDS_ED25519: &str = "-E and -l require an Ed25519 key, but this is an SLH-DSA key";

/// Options for signing files
#[derive(Debug, Clone)]
pub struct SignOptions<'a> {
    /// Path to the secret key file
    secret_key_file: &'a Path,
    /// Path to the message file
    message_file: &'a Path,
    /// Path to output signature file (optional, defaults to `message_file.minisig2` for
    /// SLH-DSA keys and `message_file.minisig` for Ed25519 keys)
    signature_file: Option<&'a Path>,
    /// Use prehashed mode (hash the message with Blake2b-512 before signing). Legacy
    /// (non-prehashed) mode needs an Ed25519 key. SLH-DSA signatures always hash.
    prehashed: bool,
    /// Trusted comment to include in the signature
    trusted_comment: Option<&'a str>,
    /// Untrusted comment to include in the signature
    untrusted_comment: Option<&'a str>,
    /// Force overwrite existing signature file
    force: bool,
    /// Suppress informational output
    quiet: bool,
    /// Public key that must verify the new signatures (`-p` or `-P`)
    public_key: Option<&'a PubkeyStruct>,
}

impl<'a> SignOptions<'a> {
    /// # Example
    ///
    /// ```
    /// # use minisign::ops::sign::SignOptions;
    /// # use std::path::Path;
    /// let options = SignOptions::builder(
    ///     Path::new("secret.key"),
    ///     Path::new("message.txt")
    /// )
    /// .prehashed(true)
    /// .trusted_comment("timestamp:12345")
    /// .force(true);
    /// ```
    #[must_use]
    pub const fn builder(secret_key_file: &'a Path, message_file: &'a Path) -> Self {
        Self {
            secret_key_file,
            message_file,
            signature_file: None,
            prehashed: true, // Default matches C minisign: prehashed mode
            trusted_comment: None,
            untrusted_comment: None,
            force: false,
            quiet: false,
            public_key: None,
        }
    }

    #[must_use]
    pub const fn build(self) -> Self {
        self
    }

    #[must_use]
    pub const fn signature_file(mut self, path: &'a Path) -> Self {
        self.signature_file = Some(path);
        self
    }

    /// Default: `true` (matches C minisign behavior)
    #[must_use]
    pub const fn prehashed(mut self, prehashed: bool) -> Self {
        self.prehashed = prehashed;
        self
    }

    #[must_use]
    pub const fn trusted_comment(mut self, comment: &'a str) -> Self {
        self.trusted_comment = Some(comment);
        self
    }

    #[must_use]
    pub const fn untrusted_comment(mut self, comment: &'a str) -> Self {
        self.untrusted_comment = Some(comment);
        self
    }

    #[must_use]
    pub const fn force(mut self, force: bool) -> Self {
        self.force = force;
        self
    }

    #[must_use]
    pub const fn quiet(mut self, quiet: bool) -> Self {
        self.quiet = quiet;
        self
    }

    /// Refuse to sign unless `public_key` verifies the signatures, as C minisign
    /// does with `-S -p`.
    #[must_use]
    pub const fn public_key(mut self, public_key: &'a PubkeyStruct) -> Self {
        self.public_key = Some(public_key);
        self
    }

    #[must_use]
    pub const fn secret_key_file(&self) -> &Path {
        self.secret_key_file
    }

    #[must_use]
    pub const fn message_file(&self) -> &Path {
        self.message_file
    }
}

/// Result of signing operation
#[derive(Debug, Clone)]
pub struct SignResult {
    /// Path where the signature was written
    signature_file: PathBuf,
    /// The trusted comment used
    trusted_comment: String,
    /// Key ID in base64 format
    key_id: String,
    /// Key ID in PGP Word List format (human-readable)
    key_id_words: String,
}

impl SignResult {
    #[must_use]
    pub fn signature_file(&self) -> &Path {
        &self.signature_file
    }

    #[must_use]
    pub fn trusted_comment(&self) -> &str {
        &self.trusted_comment
    }

    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    #[must_use]
    pub fn key_id_words(&self) -> &str {
        &self.key_id_words
    }
}

/// Result of a single file signing operation (for batch processing)
#[derive(Debug)]
pub struct FileSignResult {
    /// Path to the file that was signed
    pub file: PathBuf,
    /// Result of the signing operation
    pub result: Result<SignResult>,
}

/// Load and decrypt a secret key from a file
///
/// Handles both encrypted and unencrypted keys. For encrypted keys, the weak
/// KDF warning is emitted by `decrypt()` if applicable.
fn load_and_decrypt_key(options: &SignOptions<'_>, password: Option<&[u8]>) -> Result<UnlockedKey> {
    let seckey = load_secret_key(options.secret_key_file())?;
    UnlockedKey::unlock(&seckey, password, options)
}

/// A decrypted secret key with its key number and algorithm
struct UnlockedKey {
    secret_key: SecretKey,
    keynum: KeyNum,
    algorithm: KeyAlgorithm,
}

impl UnlockedKey {
    /// Check the signing mode, decrypt the key, then check it against the public
    /// key of the options.
    fn unlock(
        seckey: &SeckeyStruct,
        password: Option<&[u8]>,
        options: &SignOptions<'_>,
    ) -> Result<Self> {
        check_signing_mode(seckey.algorithm(), options)?;
        let (secret_key, keynum) = seckey.extract_key(password)?;
        let key = Self {
            secret_key,
            keynum,
            algorithm: seckey.algorithm(),
        };
        key.check_public_key(options.public_key)?;
        Ok(key)
    }

    /// A public key verifies this key's signatures only when its key number and
    /// key bytes match the key derived from the secret key.
    fn check_public_key(&self, public_key: Option<&PubkeyStruct>) -> Result<()> {
        let Some(public_key) = public_key else {
            return Ok(());
        };
        let derived = match self.algorithm {
            KeyAlgorithm::Ed25519 => {
                crate::ops::recreate::extract_public_key_from_secret(&self.secret_key)?
            }
            KeyAlgorithm::SlhDsa => crate::crypto::slhdsa_public_key(&self.secret_key)?,
        };
        if *public_key.keynum() != self.keynum || *public_key.public_key() != derived {
            return Err(Error::PublicKeyMismatch);
        }
        Ok(())
    }
}

/// Reject, before any key use, legacy (non-prehashed) signing with an SLH-DSA key
/// and a public key of another algorithm.
fn check_signing_mode(algorithm: KeyAlgorithm, options: &SignOptions<'_>) -> Result<()> {
    if algorithm == KeyAlgorithm::SlhDsa && !options.prehashed {
        return Err(Error::Usage(LEGACY_NEEDS_ED25519.to_string()));
    }
    if options
        .public_key
        .is_some_and(|public_key| public_key.algorithm() != algorithm)
    {
        return Err(Error::PublicKeyMismatch);
    }
    Ok(())
}

/// Resolve the explicit signature path or append the algorithm's suffix without losing
/// non-UTF8 bytes.
fn signature_path(
    message_file: &Path,
    options: &SignOptions<'_>,
    algorithm: KeyAlgorithm,
) -> PathBuf {
    options.signature_file.map_or_else(
        || {
            let mut path = message_file.as_os_str().to_os_string();
            path.push(crate::cli::signature_suffix(algorithm));
            PathBuf::from(path)
        },
        Path::to_path_buf,
    )
}

/// Sign a single file with an already-loaded secret key.
fn sign_file_with_key(
    message_file: &Path,
    key: &UnlockedKey,
    options: &SignOptions<'_>,
) -> Result<SignResult> {
    check_signing_mode(key.algorithm, options)?;
    let sig_file_path = signature_path(message_file, options, key.algorithm);

    reject_output_alias(&sig_file_path, &[message_file, options.secret_key_file])?;

    let signature = match key.algorithm {
        KeyAlgorithm::Ed25519 => SignatureFile::Ed25519(create_signature(
            &key.secret_key,
            key.keynum,
            message_file,
            options.prehashed,
            options.trusted_comment,
            options.untrusted_comment,
        )?),
        KeyAlgorithm::SlhDsa => SignatureFile::SlhDsa(create_slhdsa_signature(
            &key.secret_key,
            key.keynum,
            message_file,
            options.trusted_comment,
            options.untrusted_comment,
        )?),
    };

    write_signature_file(&sig_file_path, &signature.to_file_contents(), options.force)?;

    let key_id = key.keynum.to_key_id();
    let key_id_words = crate::wordlist::keynum_to_words(&key.keynum);
    let trusted_comment = signature.trusted_comment().to_string();

    Ok(SignResult {
        signature_file: sig_file_path,
        trusted_comment,
        key_id,
        key_id_words,
    })
}

/// Sign a single file with a secret key
///
/// # Arguments
///
/// * `message_file` - Path to the message file
/// * `options` - Signing options (all fields except `message_file` are used)
/// * `password` - Password to decrypt the secret key (if encrypted)
///
/// # Returns
///
/// A `SignResult` containing the signature file path and trusted comment
///
/// # Errors
///
/// Returns an error if:
/// - The secret key cannot be loaded or decrypted
/// - The message file cannot be read
/// - The signature file already exists (unless force is true)
/// - File I/O operations fail
pub fn sign_single_file(
    message_file: &Path,
    options: &SignOptions<'_>,
    password: Option<&[u8]>,
) -> Result<SignResult> {
    let key = load_and_decrypt_key(options, password)?;
    sign_file_with_key(message_file, &key, options)
}

/// Sign a file with a pre-loaded secret key
///
/// This variant accepts a pre-loaded `SeckeyStruct` to avoid redundant file I/O
/// when the key is already loaded (e.g., for credential store lookups).
///
/// # Arguments
///
/// * `message_file` - Path to the message file to sign
/// * `seckey` - Pre-loaded secret key structure
/// * `options` - Signing options (signature file, comments, prehashed mode, etc.)
/// * `password` - Password to decrypt the secret key (if encrypted)
///
/// # Returns
///
/// A `SignResult` containing the signature file path and trusted comment
///
/// # Errors
///
/// Returns an error if:
/// - The secret key cannot be decrypted (wrong password or corrupted)
/// - The message file cannot be read
/// - The signature file already exists (unless force is true)
/// - File I/O operations fail
pub fn sign_with_key(
    message_file: &Path,
    seckey: &SeckeyStruct,
    options: &SignOptions<'_>,
    password: Option<&[u8]>,
) -> Result<SignResult> {
    let key = UnlockedKey::unlock(seckey, password, options)?;
    sign_file_with_key(message_file, &key, options)
}

/// Sign a file with a secret key (backwards compatibility wrapper)
///
/// # Arguments
///
/// * `options` - Signing options including key, message, and comment settings
/// * `password` - Password to decrypt the secret key (if encrypted)
///
/// # Returns
///
/// A `SignResult` containing the signature file path and trusted comment
///
/// # Examples
///
/// ```no_run
/// use minisign::ops::{sign, SignOptions};
/// use std::path::Path;
///
/// let secret_key_path = Path::new("~/.minisign/minisign.key");
/// let message_file = Path::new("file.txt");
/// let password = Some(b"my_password".as_ref());
///
/// let options = SignOptions::builder(secret_key_path, message_file)
///     .prehashed(true)
///     .build();
///
/// let result = sign(&options, password)?;
/// println!("File signed: {}", result.signature_file().display());
/// # Ok::<(), minisign::Error>(())
/// ```
///
/// # Errors
///
/// Returns an error if:
/// - The secret key cannot be loaded or decrypted
/// - The message file cannot be read
/// - The signature file already exists (unless force is true)
/// - File I/O operations fail
pub fn sign(options: &SignOptions<'_>, password: Option<&[u8]>) -> Result<SignResult> {
    sign_single_file(options.message_file(), options, password)
}

cfg_select! {
    feature = "parallel" => {
        fn collect_sign_results(
            files: Vec<PathBuf>,
            key: &UnlockedKey,
            options: &SignOptions<'_>,
            sequential: bool,
        ) -> Vec<FileSignResult> {
            // Legacy (non-prehashed) mode buffers the full file into memory (up to 1 GB each).
            // Running N workers in parallel risks N × 1 GB peak RSS. Force sequential to bound
            // memory use to a single in-flight buffer.
            if sequential || !options.prehashed {
                files
                    .into_iter()
                    .map(|file| {
                        let result = sign_file_with_key(&file, key, options);
                        report_file_result(&file, &result, options);
                        FileSignResult { file, result }
                    })
                    .collect()
            } else {
                files
                    .into_par_iter()
                    .map(|file| {
                        let result = sign_file_with_key(&file, key, options);
                        report_file_result(&file, &result, options);
                        FileSignResult { file, result }
                    })
                    .collect()
            }
        }
    }
    _ => {
        fn collect_sign_results(
            files: Vec<PathBuf>,
            key: &UnlockedKey,
            options: &SignOptions<'_>,
            _sequential: bool,
        ) -> Vec<FileSignResult> {
            files
                .into_iter()
                .map(|file| {
                    let result = sign_file_with_key(&file, key, options);
                    report_file_result(&file, &result, options);
                    FileSignResult { file, result }
                })
                .collect()
        }
    }
}

/// Sign multiple files (parallel or sequential)
///
/// # Arguments
///
/// * `files` - Vector of file paths to sign
/// * `options` - Signing options (`message_file` field is ignored)
/// * `password` - Password to decrypt the secret key (if encrypted)
/// * `sequential` - If true, process files sequentially; if false, use parallel execution
///
/// # Returns
///
/// * `Ok(())` if all files signed successfully
/// * `Err(PartialFailure)` if some (but not all) files failed
/// * `Err(TotalFailure)` if all files failed
///
/// # Errors
///
/// Returns `PartialFailure` if some files failed, or `TotalFailure` if all files failed.
/// Individual file errors are reported to stderr during execution.
pub fn sign_multiple_files(
    files: &[PathBuf],
    options: &SignOptions<'_>,
    password: Option<&[u8]>,
    sequential: bool,
) -> Result<()> {
    let seckey = load_secret_key(options.secret_key_file())?;
    sign_multiple_files_with_key(files, &seckey, options, password, sequential)
}

/// Sign multiple files with a pre-loaded secret key (parallel or sequential)
///
/// Signs with `seckey` and never reads `options.secret_key_file()`; that path
/// only guards against a signature overwriting the key file.
///
/// # Errors
///
/// As [`sign_multiple_files`].
pub fn sign_multiple_files_with_key(
    files: &[PathBuf],
    seckey: &SeckeyStruct,
    options: &SignOptions<'_>,
    password: Option<&[u8]>,
    sequential: bool,
) -> Result<()> {
    // Deduplicate files to prevent race conditions when signing the same file multiple times.
    // Canonicalize to catch ./foo vs foo aliases; fail immediately if a file does not exist.
    let mut seen = std::collections::HashSet::new();
    let mut deduped_files = Vec::new();

    for file in files {
        let canonical = file.canonicalize().map_err(|e| Error::file_read(file, e))?;
        if seen.insert(canonical) {
            deduped_files.push(file.clone());
        }
    }

    let files = deduped_files;

    if files.len() > 1 && options.signature_file.is_some() {
        return Err(Error::Usage(
            "Custom signature file (-x) not supported with multiple message files".into(),
        ));
    }

    // Validate the entire batch before any write: one message's default signature
    // path may name another message, including through a resolved pathname alias.
    check_signing_mode(seckey.algorithm(), options)?;
    let mut protected_inputs: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
    protected_inputs.push(options.secret_key_file());
    for file in &files {
        reject_output_alias(
            &signature_path(file, options, seckey.algorithm()),
            &protected_inputs,
        )?;
    }

    // Fast path for single file
    if files.len() == 1 {
        let result = sign_with_key(&files[0], seckey, options, password)?;
        report_file_result(&files[0], &Ok(result), options);
        return Ok(());
    }

    // Decrypt once — avoids N-1 redundant scrypt derivations
    let key = UnlockedKey::unlock(seckey, password, options)?;

    // Show key ID once at the top (like verification does)
    if !options.quiet {
        let key_id = key.keynum.to_key_id();
        let key_id_words = crate::wordlist::keynum_to_words(&key.keynum);
        println!("Signing with key: {key_id} ({key_id_words})");
    }

    // Multi-file path: sign all files with the already-loaded key.
    let results = collect_sign_results(files, &key, options, sequential);

    print_summary(&results, options)
}

/// Report the result of signing a single file (called for each file)
fn report_file_result(file: &Path, result: &Result<SignResult>, options: &SignOptions<'_>) {
    match result {
        Ok(sign_result) => {
            if !options.quiet {
                println!(
                    "Signed: {} → {}",
                    sanitised_path_display(file),
                    sanitised_path_display(sign_result.signature_file())
                );
            }
        }
        Err(e) => {
            // Always show errors, even in quiet mode
            eprintln!("Failed: {} ({})", sanitised_path_display(file), e);
        }
    }
}

/// Format the batch-signing summary as a string.
///
/// Returns `None` when all files succeeded. When failures exist, returns a string
/// with counts and the filenames of failed files — but not per-file error details,
/// which are reported in real-time by `report_file_result`.
#[must_use]
pub fn format_batch_summary(results: &[FileSignResult]) -> Option<String> {
    let failures: Vec<_> = results
        .iter()
        .filter_map(|r| r.result.as_ref().err().map(|_| &r.file))
        .collect();

    if failures.is_empty() {
        return None;
    }

    let success_count = results.len() - failures.len();
    let mut out = format!(
        "\nSummary: {} signed, {} failed\nFailed files:\n",
        success_count,
        failures.len()
    );
    for file in failures {
        use std::fmt::Write as _;
        let _ = writeln!(out, "  - {}", sanitised_path_display(file));
    }
    Some(out)
}

/// Print summary of batch signing operation
fn print_summary(results: &[FileSignResult], _options: &SignOptions<'_>) -> Result<()> {
    let Some(summary) = format_batch_summary(results) else {
        return Ok(());
    };
    // Always show the failure summary even in quiet mode.
    // Individual per-file errors are reported by report_file_result (also always shown).
    // Suppressing the summary in quiet mode would leave users without a machine-readable
    // failure list when running unattended batch operations.
    eprint!("{summary}");
    if results.iter().all(|r| r.result.is_err()) {
        Err(Error::TotalFailure)
    } else {
        Err(Error::PartialFailure)
    }
}

/// Create a signature for a message
///
/// # Errors
///
/// Returns an error if:
/// - File cannot be read
/// - File size exceeds limit (non-prehashed mode)
/// - Signing operation fails
/// - Comment validation fails
///
/// # Note
///
/// This function is public for unit testing purposes but is not part of the stable API.
pub fn create_signature(
    secret_key: &SecretKey,
    keynum: crate::crypto::KeyNum,
    message_file: &Path,
    prehashed: bool,
    trusted_comment: Option<&str>,
    untrusted_comment: Option<&str>,
) -> Result<SignatureBox> {
    // M6: Validate comments BEFORE any file I/O or crypto operations
    // This ensures we fail fast on invalid input without wasting resources

    // Generate trusted comment if not provided
    let trusted_comment = match trusted_comment {
        Some(c) => String::from(c),
        None => generate_default_trusted_comment(message_file, prehashed)?,
    };

    // Generate untrusted comment if not provided
    let untrusted_comment =
        untrusted_comment.map_or_else(|| DEFAULT_UNTRUSTED_COMMENT.to_string(), String::from);

    // Validate comments for printability, carriage returns, and length (matches C implementation behavior)
    // Both untrusted and trusted comments now use fatal errors for consistency
    validate_untrusted_comment_input(&untrusted_comment)?;

    validate_trusted_comment_input(&trusted_comment)?;

    // Now that validation is complete, proceed with file I/O and crypto operations

    // Determine what data to sign.
    // Avoid heap allocation on the prehash path: blake2b_512_stream returns [u8; 64]
    // (stack-allocated), so we hold both possible backing stores as separate bindings and
    // coerce whichever one is initialised into a &[u8] slice.
    let hash_buf;
    let file_buf;
    let data_to_sign: &[u8] = if prehashed {
        // Open file and stream hash
        let file =
            std::fs::File::open(message_file).map_err(|e| Error::file_read(message_file, e))?;
        hash_buf = blake2b_512_stream(file)?;
        &hash_buf
    } else {
        file_buf = read_message_file(message_file)?;
        &file_buf
    };

    // Sign the message
    let signature = crypto_sign(secret_key, data_to_sign)?;

    // Create the SigStruct
    let sig_struct = SigStruct::new(keynum, signature, prehashed);

    // Create global signature (signs: signature_bytes || trusted_comment)
    let global_sig_data = create_global_signature_data(&sig_struct, &trusted_comment);
    let global_signature = crypto_sign(secret_key, &global_sig_data)?;

    // M4: Post-sign self-verification (parity with C minisign, which re-verifies before writing).
    // Derives the public key from the scalar — never trusts stored bytes (H4).
    // Catches bugs in the crypto wrapper layer before the .minisig is serialised.
    let derived_pk = {
        let signing_key = SigningKey::from_keypair_bytes(secret_key.as_bytes())
            .map_err(|e| Error::InvalidSecretKey(format!("key inconsistency detected: {e}")))?;
        PublicKey::from_bytes(signing_key.verifying_key().to_bytes())
    };
    crypto_verify(&derived_pk, data_to_sign, sig_struct.signature()).map_err(|_| {
        Error::other(
            "post-sign self-verification failed for message signature; signing key may be corrupt",
        )
    })?;
    crypto_verify(&derived_pk, &global_sig_data, &global_signature).map_err(|_| {
        Error::other(
            "post-sign self-verification failed for global signature; signing key may be corrupt",
        )
    })?;

    SignatureBox::new(
        untrusted_comment,
        sig_struct,
        trusted_comment,
        global_signature,
    )
}

/// Create an SLH-DSA signature for a message
///
/// The signature covers `SHA-256(file) || trusted_comment`. The default trusted
/// comment ends with `\thashed`, as for prehashed Ed25519 signatures.
///
/// # Errors
///
/// Returns an error if a comment is not valid, the file cannot be read, or
/// signing fails.
///
/// # Note
///
/// This function is public for unit testing purposes but is not part of the stable API.
pub fn create_slhdsa_signature(
    secret_key: &SecretKey,
    keynum: KeyNum,
    message_file: &Path,
    trusted_comment: Option<&str>,
    untrusted_comment: Option<&str>,
) -> Result<SlhDsaSignatureBox> {
    let trusted_comment = match trusted_comment {
        Some(c) => String::from(c),
        None => generate_default_trusted_comment(message_file, true)?,
    };
    let untrusted_comment = untrusted_comment.unwrap_or(DEFAULT_UNTRUSTED_COMMENT_SLHDSA);

    validate_untrusted_comment_input(untrusted_comment)?;
    validate_trusted_comment_input(&trusted_comment)?;

    let file = std::fs::File::open(message_file).map_err(|e| Error::file_read(message_file, e))?;
    let file_hash = sha256_stream(file)?;
    SlhDsaSignatureBox::create(
        secret_key,
        keynum,
        &file_hash,
        untrusted_comment,
        &trusted_comment,
    )
}

/// Create the data that the global signature signs
///
/// # Note
///
/// This function is public for unit testing purposes but is not part of the stable API.
#[must_use]
pub fn create_global_signature_data(sig_struct: &SigStruct, trusted_comment: &str) -> Vec<u8> {
    let capacity = sig_struct.signature().as_bytes().len() + trusted_comment.len();
    let mut data = Vec::with_capacity(capacity);
    data.extend_from_slice(sig_struct.signature().as_bytes());
    data.extend_from_slice(trusted_comment.as_bytes());
    data
}

/// Earliest timestamp considered sane (2020-01-01 00:00:00 UTC).
/// Systems with clocks before this date are misconfigured; signing is refused.
const TIMESTAMP_SANITY_FLOOR: u64 = 1_577_836_800;

/// Generate a default trusted comment with timestamp, matching the C minisign format.
///
/// Output: `timestamp:<secs>\tfile:<basename>` with `\thashed` appended for prehashed mode.
///
/// # Errors
///
/// Returns an error if the system clock is before the UNIX epoch or before 2020-01-01.
///
/// # Note
///
/// This function is public for unit testing purposes but is not part of the stable API.
pub fn generate_default_trusted_comment(message_file: &Path, prehashed: bool) -> Result<String> {
    use std::time::{SystemTime, UNIX_EPOCH};

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::other("system clock is before the UNIX epoch; refusing to sign"))?
        .as_secs();

    if timestamp < TIMESTAMP_SANITY_FLOOR {
        return Err(Error::other(format!(
            "system clock reports {timestamp} seconds since epoch, which is before 2020-01-01; \
             refusing to sign with a bogus timestamp"
        )));
    }

    let basename = message_file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();

    if prehashed {
        Ok(format!("timestamp:{timestamp}\tfile:{basename}\thashed"))
    } else {
        Ok(format!("timestamp:{timestamp}\tfile:{basename}"))
    }
}

pub use super::file_utils::write_signature_file;
