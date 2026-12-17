//! Error types for minisign operations

use std::io;
use std::path::PathBuf;
use thiserror::Error;

/// Result type alias using our Error type
pub type Result<T> = std::result::Result<T, Error>;

/// Minisign error types
#[derive(Error, Debug)]
pub enum Error {
    // I/O errors
    #[error("failed to read file {path:?}: {source}")]
    FileRead { path: PathBuf, source: io::Error },

    #[error("failed to write file {path:?}: {source}")]
    FileWrite { path: PathBuf, source: io::Error },

    #[error("file not found: {0:?}")]
    FileNotFound(PathBuf),

    #[error("file already exists: {0:?}")]
    FileExists(PathBuf),

    #[error("output file {output:?} names the same file as {other:?}")]
    OutputAlias { output: PathBuf, other: PathBuf },

    #[error("refusing to replace symlink {0:?}")]
    OutputIsSymlink(PathBuf),

    // Parsing errors
    #[error("invalid base64: {0}")]
    InvalidBase64(#[from] base64::DecodeError),

    #[error("invalid key format: {0}")]
    InvalidKeyFormat(String),

    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),

    #[error("invalid secret key: {0}")]
    InvalidSecretKey(String),

    #[error("invalid signature format: {0}")]
    InvalidSignatureFormat(String),

    #[error("invalid file format: expected {expected}, found {found}")]
    InvalidFileFormat { expected: String, found: String },

    #[error("missing field: {0}")]
    MissingField(String),

    #[error("invalid UTF-8 in {context}: {source}")]
    InvalidUtf8 {
        context: String,
        source: std::str::Utf8Error,
    },

    // Cryptographic errors
    #[error("signature verification failed")]
    VerificationFailed,

    #[error("invalid signature")]
    InvalidSignature,

    #[error("Legacy (non-prehashed) signature found")]
    LegacySignatureRejected,

    #[error("key mismatch: signature keyid {sig_keynum}")]
    KeyMismatch { sig_keynum: String },

    #[error("checksum verification failed")]
    ChecksumFailed,

    /// A key or signature names an algorithm other than Ed25519 or SLH-DSA.
    #[error("unsupported signature algorithm: {0}")]
    UnsupportedAlgorithm(String),

    /// The signature and the public key use different algorithms.
    #[error("{signature_file} is an {signature} signature, but the public key is an {key} key")]
    AlgorithmMismatch {
        signature_file: String,
        signature: crate::crypto::KeyAlgorithm,
        key: crate::crypto::KeyAlgorithm,
    },

    /// The public key given for signing does not verify the new signature.
    #[error("verification would fail with the given public key")]
    PublicKeyMismatch,

    /// The scrypt parameters of an encrypted secret key cannot be valid.
    #[error("the secret key can't be decrypted - the file may be damaged")]
    KdfParametersDamaged,

    /// The checksum of an unencrypted SLH-DSA secret key does not match its contents.
    #[error("the secret key is damaged")]
    SecretKeyDamaged,

    // Credential store errors
    #[error("credential store operation failed: {0}")]
    CredentialStoreError(String),

    // Key derivation errors
    /// Invalid KDF setup or a `scrypt()` error (invalid output length or parameters).
    #[error("key derivation failed: {0}")]
    KdfError(String),

    /// Not produced. scrypt allocates with `vec!`, so allocation failure aborts the process
    /// instead of returning an error. Retained for API compatibility.
    #[error("key derivation failed (insufficient memory): {0}")]
    KdfMemoryError(String),

    /// A key file requests more scrypt memory than the decryption budget allows.
    #[error(
        "key file requests {memlimit} bytes of scrypt memory, which exceeds the supported maximum of {max} bytes"
    )]
    KdfOverBudget { memlimit: u64, max: u64 },

    #[error("random number generator failed: {0}")]
    RngError(String),

    #[error("password required but not provided")]
    PasswordRequired,

    #[error("scrypt parameter out of range: {0}")]
    ScryptParamError(String),

    // User input errors
    #[error("Passwords don't match")]
    PasswordMismatch,

    #[error("invalid path: {0:?}")]
    InvalidPath(PathBuf),

    #[error("missing required argument: {0}")]
    MissingArgument(String),

    #[error("invalid comment: {0}")]
    InvalidComment(String),

    // CLI usage errors
    #[error("usage: {0}")]
    Usage(String),

    // I/O errors (general)
    #[error("I/O error: {0}")]
    Io(String),

    #[error("interrupted")]
    Interrupted,

    // Multi-file batch operation errors
    // Error message provides high-level context; detailed per-file errors are printed by the caller
    #[error("Some files in batch operation failed")]
    PartialFailure,

    #[error("All files in batch operation failed")]
    TotalFailure,

    // Generic errors
    #[error("{0}")]
    Other(String),
}

impl Error {
    /// Create a file read error
    pub fn file_read(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::FileRead {
            path: path.into(),
            source,
        }
    }

    /// Create a file write error
    pub fn file_write(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::FileWrite {
            path: path.into(),
            source,
        }
    }

    /// Create a generic error from a string
    pub fn other(msg: impl Into<String>) -> Self {
        Self::Other(msg.into())
    }
}
