//! Signature structures for minisign
//!
//! This module implements the binary formats for signatures
//! as defined in the minisign specification.

use crate::Result;
use crate::crypto::{
    KEYNUM_BYTES, KeyAlgorithm, KeyNum, PublicKey, SHA256_BYTES, SIGNATURE_BYTES,
    SLHDSA_SIGNATURE_BYTES, SecretKey, Signature, SlhDsaSignature, sign, slhdsa_sign,
    slhdsa_verify, verify,
};
use crate::errors::Error;
use crate::formats::{decode_base64, encode_base64};
use crate::validation::{validate_comment, validate_untrusted_comment};

/// Size of the Ed25519 signature structure in bytes
pub const SIG_STRUCT_SIZE: usize = 2 + KEYNUM_BYTES + SIGNATURE_BYTES; // 74 bytes

/// Size of the SLH-DSA signature structure in bytes (`SIG_SLHDSA_TOTALBYTES`)
pub const SLHDSA_SIG_STRUCT_SIZE: usize = 2 + KEYNUM_BYTES + SLHDSA_SIGNATURE_BYTES; // 7866 bytes

const UNTRUSTED_COMMENT_PREFIX: &str = "untrusted comment: ";
const TRUSTED_COMMENT_PREFIX: &str = "trusted comment: ";

/// Maximum length for untrusted comments (matches C implementation)
pub const COMMENTMAXBYTES: usize = 1024;

/// Maximum length for trusted comments (matches C implementation)
pub const TRUSTEDCOMMENTMAXBYTES: usize = 8192;

/// Size of "untrusted comment: " prefix in C (includes null terminator)
pub const COMMENT_PREFIX_SIZE: usize = 20;

/// Size of "trusted comment: " prefix in C (includes null terminator)
pub const TRUSTED_COMMENT_PREFIX_SIZE: usize = 18;

/// Signature algorithm identifier for normal mode
const SIG_ALG_NORMAL: &[u8; 2] = b"Ed";

/// Signature algorithm identifier for prehashed mode
const SIG_ALG_PREHASHED: &[u8; 2] = b"ED";

/// Signature algorithm type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// Normal signature ("Ed")
    Normal,
    /// Prehashed signature ("ED")
    Prehashed,
    /// SLH-DSA signature over SHA-256 of the file and the trusted comment ("SL")
    SlhDsa,
}

// Signature structure byte offsets
const SIG_ALG_OFFSET: usize = 0;
const SIG_ALG_SIZE: usize = 2;
const SIG_KEYNUM_OFFSET: usize = 2;
const SIG_KEYNUM_SIZE: usize = KEYNUM_BYTES;
const SIG_SIGNATURE_OFFSET: usize = 10;
const SIG_SIGNATURE_SIZE: usize = SIGNATURE_BYTES;

/// Signature file structure (74 bytes)
///
/// Binary layout:
/// - 0-1: `sig_alg` ("Ed" for normal, "ED" for prehashed)
/// - 2-9: keynum (8 bytes)
/// - 10-73: `signature` (64 bytes)
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SigStruct {
    prehashed: bool,
    keynum: KeyNum,
    signature: Signature,
}

impl SigStruct {
    /// Create a new signature structure
    ///
    /// # Arguments
    ///
    /// * `keynum` - The 8-byte key number identifier (must match the signing key)
    /// * `signature` - The 64-byte Ed25519 signature
    /// * `prehashed` - Whether this signature is for a prehashed message (Blake2b-512)
    ///
    /// # Returns
    ///
    /// A `SigStruct` containing the signature metadata and signature bytes
    ///
    /// # Prehashed Mode
    ///
    /// When `prehashed=true`, the signature is computed over the Blake2b-512 hash of the
    /// file content rather than the raw content. This is useful for large files to avoid
    /// loading them entirely into memory, though it reduces security slightly as the
    /// signature doesn't directly authenticate the file content.
    ///
    /// # Examples
    ///
    /// ```
    /// use minisign::signature::SigStruct;
    /// use minisign::crypto::{sign, generate_keypair};
    ///
    /// let (secret_key, _public_key, keynum) = generate_keypair().unwrap();
    /// let message = b"Hello, world!";
    /// let signature = sign(&secret_key, message).unwrap();
    /// let sig_struct = SigStruct::new(keynum, signature, false);
    /// ```
    #[must_use]
    pub const fn new(keynum: KeyNum, signature: Signature, prehashed: bool) -> Self {
        Self {
            prehashed,
            keynum,
            signature,
        }
    }

    #[must_use]
    pub const fn is_prehashed(&self) -> bool {
        self.prehashed
    }

    #[must_use]
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        if self.prehashed {
            SignatureAlgorithm::Prehashed
        } else {
            SignatureAlgorithm::Normal
        }
    }

    #[must_use]
    pub const fn keynum(&self) -> &KeyNum {
        &self.keynum
    }

    #[must_use]
    pub const fn signature(&self) -> &Signature {
        &self.signature
    }

    /// Serialize to bytes
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SIG_STRUCT_SIZE] {
        let mut bytes = [0u8; SIG_STRUCT_SIZE];
        let sig_alg_end = SIG_ALG_OFFSET + SIG_ALG_SIZE;
        let keynum_end = SIG_KEYNUM_OFFSET + SIG_KEYNUM_SIZE;
        let signature_end = SIG_SIGNATURE_OFFSET + SIG_SIGNATURE_SIZE;

        let sig_alg = if self.prehashed {
            SIG_ALG_PREHASHED
        } else {
            SIG_ALG_NORMAL
        };

        bytes[SIG_ALG_OFFSET..sig_alg_end].copy_from_slice(sig_alg);
        bytes[SIG_KEYNUM_OFFSET..keynum_end].copy_from_slice(self.keynum.as_bytes());
        bytes[SIG_SIGNATURE_OFFSET..signature_end].copy_from_slice(self.signature.as_bytes());
        bytes
    }

    /// Parse from bytes
    ///
    /// # Errors
    ///
    /// Returns `Error::InvalidSignatureFormat` if:
    /// - Input is not exactly 74 bytes
    /// - Signature algorithm is not "Ed" or "ED"
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SIG_STRUCT_SIZE {
            return Err(Error::InvalidSignatureFormat(format!(
                "expected {} bytes, got {}",
                SIG_STRUCT_SIZE,
                bytes.len()
            )));
        }

        let sig_alg_end = SIG_ALG_OFFSET + SIG_ALG_SIZE;
        let keynum_end = SIG_KEYNUM_OFFSET + SIG_KEYNUM_SIZE;
        let signature_end = SIG_SIGNATURE_OFFSET + SIG_SIGNATURE_SIZE;

        // Verify signature algorithm
        let sig_alg = &bytes[SIG_ALG_OFFSET..sig_alg_end];
        let prehashed = if sig_alg == SIG_ALG_NORMAL {
            false
        } else if sig_alg == SIG_ALG_PREHASHED {
            true
        } else {
            return Err(Error::InvalidSignatureFormat(format!(
                "invalid signature algorithm: expected 'Ed' or 'ED', got '{}'",
                sig_alg.escape_ascii()
            )));
        };

        let mut keynum_bytes = [0u8; KEYNUM_BYTES];
        keynum_bytes.copy_from_slice(&bytes[SIG_KEYNUM_OFFSET..keynum_end]);
        let keynum = KeyNum::from_bytes(keynum_bytes);

        let mut signature_bytes = [0u8; SIGNATURE_BYTES];
        signature_bytes.copy_from_slice(&bytes[SIG_SIGNATURE_OFFSET..signature_end]);
        let signature = Signature::from_bytes(signature_bytes);

        Ok(Self {
            prehashed,
            keynum,
            signature,
        })
    }
}

impl std::fmt::Debug for SigStruct {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigStruct")
            .field("prehashed", &self.prehashed)
            .field("keynum", &self.keynum)
            .field("signature", &"[...]")
            .finish()
    }
}

/// Complete signature file structure
///
/// File format:
/// ```text
/// untrusted comment: <freely modifiable>
/// <base64-encoded SigStruct>
/// trusted comment: <cryptographically bound comment>
/// <base64-encoded global signature>
/// ```
///
/// The global signature signs: `SigStruct.signature || trusted_comment_text`
#[derive(Clone, PartialEq, Eq)]
pub struct SignatureBox {
    untrusted_comment: String,
    sig_struct: SigStruct,
    trusted_comment: String,
    global_signature: Signature,
}

fn validate_trusted_comment(trusted: &str) -> Result<()> {
    validate_comment(trusted)?;
    if trusted.len() >= TRUSTEDCOMMENTMAXBYTES - TRUSTED_COMMENT_PREFIX_SIZE {
        return Err(Error::InvalidComment(format!(
            "trusted comment exceeds maximum length of {} bytes",
            TRUSTEDCOMMENTMAXBYTES - TRUSTED_COMMENT_PREFIX_SIZE - 1
        )));
    }
    Ok(())
}

/// Validate both comments for printability and C-compatible length limits.
///
/// Used by constructors that have both comments available before any other
/// parsing (`new`, `with_global_signature`). `from_file_contents` calls the
/// two halves individually so it can validate each comment as soon as it is
/// parsed, preserving the original error-reporting order.
fn validate_comments(untrusted: &str, trusted: &str) -> Result<()> {
    validate_untrusted_comment(untrusted)?;
    validate_trusted_comment(trusted)
}

impl SignatureBox {
    /// Create a new signature box
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Comments contain unprintable characters or embedded newlines
    /// - Comments exceed maximum length limits
    pub fn new(
        untrusted_comment: String,
        sig_struct: SigStruct,
        trusted_comment: String,
        global_signature: Signature,
    ) -> Result<Self> {
        validate_comments(&untrusted_comment, &trusted_comment)?;

        Ok(Self {
            untrusted_comment,
            sig_struct,
            trusted_comment,
            global_signature,
        })
    }

    #[must_use]
    pub fn untrusted_comment(&self) -> &str {
        &self.untrusted_comment
    }

    /// Consume the box, returning `(untrusted_comment, sig_struct, trusted_comment, global_signature)`.
    #[must_use]
    pub fn into_parts(self) -> (String, SigStruct, String, Signature) {
        (
            self.untrusted_comment,
            self.sig_struct,
            self.trusted_comment,
            self.global_signature,
        )
    }

    #[must_use]
    pub const fn sig_struct(&self) -> &SigStruct {
        &self.sig_struct
    }

    #[must_use]
    pub fn trusted_comment(&self) -> &str {
        &self.trusted_comment
    }

    #[must_use]
    pub const fn global_signature(&self) -> &Signature {
        &self.global_signature
    }

    /// Parse from signature file contents
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - File doesn't have exactly 4 lines
    /// - Base64 decoding fails
    /// - `SigStruct` parsing fails
    pub fn from_file_contents(contents: &str) -> Result<Self> {
        let lines: Vec<&str> = contents.lines().collect();
        if lines.len() != 4 {
            return Err(Error::InvalidSignatureFormat(format!(
                "expected 4 lines, got {}",
                lines.len()
            )));
        }

        // Line 1: untrusted comment — prefix is required, matching C minisign behaviour
        let untrusted_comment = lines[0]
            .strip_prefix("untrusted comment: ")
            .ok_or_else(|| {
                Error::InvalidSignatureFormat(
                    "untrusted comment must start with \"untrusted comment: \"".to_string(),
                )
            })?
            .to_string();

        validate_untrusted_comment(&untrusted_comment)?;

        // Line 2: base64-encoded SigStruct
        let sig_struct_bytes = decode_base64(lines[1])?;
        let sig_struct = SigStruct::from_bytes(&sig_struct_bytes)?;

        // Line 3: trusted comment (must have prefix for C compatibility)
        let trusted_comment = lines[2]
            .strip_prefix("trusted comment: ")
            .ok_or_else(|| {
                Error::InvalidSignatureFormat(
                    "trusted comment must start with \"trusted comment: \"".to_string(),
                )
            })?
            .to_string();

        validate_trusted_comment(&trusted_comment)?;

        // Line 4: base64-encoded global signature
        let global_sig_bytes = decode_base64(lines[3])?;
        if global_sig_bytes.len() != SIGNATURE_BYTES {
            return Err(Error::InvalidSignatureFormat(format!(
                "global signature must be {} bytes, got {}",
                SIGNATURE_BYTES,
                global_sig_bytes.len()
            )));
        }

        let mut sig_bytes = [0u8; SIGNATURE_BYTES];
        sig_bytes.copy_from_slice(&global_sig_bytes);
        let global_signature = Signature::from_bytes(sig_bytes);

        Ok(Self {
            untrusted_comment,
            sig_struct,
            trusted_comment,
            global_signature,
        })
    }

    /// Serialize to signature file format
    #[must_use]
    pub fn to_file_contents(&self) -> String {
        let sig_struct_base64 = encode_base64(self.sig_struct.to_bytes());
        let global_sig_base64 = encode_base64(*self.global_signature.as_bytes());

        format!(
            "untrusted comment: {}\n{}\ntrusted comment: {}\n{}\n",
            self.untrusted_comment, sig_struct_base64, self.trusted_comment, global_sig_base64
        )
    }

    /// Verify the global signature
    ///
    /// The global signature signs: `SigStruct.signature || trusted_comment_text`
    ///
    /// # Errors
    ///
    /// Returns `Error::VerificationFailed` if the global signature is invalid
    pub fn verify_global_signature(&self, public_key: &PublicKey) -> Result<()> {
        // Build the data that was signed: signature bytes + trusted comment
        let capacity = self.sig_struct.signature().as_bytes().len() + self.trusted_comment.len();
        let mut data = Vec::with_capacity(capacity);
        data.extend_from_slice(self.sig_struct.signature().as_bytes());
        data.extend_from_slice(self.trusted_comment.as_bytes());

        verify(public_key, &data, &self.global_signature)
    }

    /// Create a signature box with a new global signature
    ///
    /// Signs: `SigStruct.signature || trusted_comment_text`
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Comments contain unprintable characters or embedded newlines
    /// - Comments exceed maximum length limits
    /// - Signing fails
    pub fn with_global_signature(
        untrusted_comment: String,
        sig_struct: SigStruct,
        trusted_comment: String,
        secret_key: &SecretKey,
    ) -> Result<Self> {
        validate_comments(&untrusted_comment, &trusted_comment)?;

        // Build the data to sign: signature bytes + trusted comment
        let capacity = sig_struct.signature().as_bytes().len() + trusted_comment.len();
        let mut data = Vec::with_capacity(capacity);
        data.extend_from_slice(sig_struct.signature().as_bytes());
        data.extend_from_slice(trusted_comment.as_bytes());

        let global_signature = sign(secret_key, &data)?;

        Ok(Self {
            untrusted_comment,
            sig_struct,
            trusted_comment,
            global_signature,
        })
    }
}

impl std::fmt::Debug for SignatureBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignatureBox")
            .field("untrusted_comment", &self.untrusted_comment)
            .field("sig_struct", &self.sig_struct)
            .field("trusted_comment", &self.trusted_comment)
            .field("global_signature", &"[...]")
            .finish()
    }
}

/// SLH-DSA signature file
///
/// File format:
/// ```text
/// untrusted comment: <freely modifiable>
/// <base64-encoded sig_alg "SL" || keynum || 7856-byte signature>
/// trusted comment: <cryptographically bound comment>
/// ```
///
/// The signature covers `SHA-256(file) || trusted_comment_text` with context
/// `"minisign"`. The file has no global signature line.
#[derive(Clone, PartialEq, Eq)]
pub struct SlhDsaSignatureBox {
    untrusted_comment: String,
    keynum: KeyNum,
    signature: SlhDsaSignature,
    trusted_comment: String,
}

/// The message that an SLH-DSA signature covers: `SHA-256(file) || trusted_comment`.
fn slhdsa_signed_message(file_hash: &[u8; SHA256_BYTES], trusted_comment: &str) -> Vec<u8> {
    let mut message = Vec::with_capacity(SHA256_BYTES + trusted_comment.len());
    message.extend_from_slice(file_hash);
    message.extend_from_slice(trusted_comment.as_bytes());
    message
}

impl SlhDsaSignatureBox {
    /// Sign the SHA-256 hash of a file and the trusted comment
    ///
    /// # Errors
    ///
    /// Returns an error if a comment is not valid, or if signing fails.
    pub fn create(
        secret_key: &SecretKey,
        keynum: KeyNum,
        file_hash: &[u8; SHA256_BYTES],
        untrusted_comment: &str,
        trusted_comment: &str,
    ) -> Result<Self> {
        validate_comments(untrusted_comment, trusted_comment)?;
        let signature = slhdsa_sign(
            secret_key,
            &slhdsa_signed_message(file_hash, trusted_comment),
        )?;
        Ok(Self {
            untrusted_comment: untrusted_comment.to_string(),
            keynum,
            signature,
            trusted_comment: trusted_comment.to_string(),
        })
    }

    /// Parse from signature file contents
    ///
    /// # Errors
    ///
    /// Returns `Error::InvalidSignatureFormat` if the file does not have exactly
    /// 3 lines, a prefix is missing, or the signature structure is not a
    /// 7866-byte `"SL"` structure. Returns `Error::InvalidComment` for an invalid
    /// comment.
    pub fn from_file_contents(contents: &str) -> Result<Self> {
        let lines: Vec<&str> = contents.lines().collect();
        let [untrusted_line, sig_line, trusted_line] = lines[..] else {
            return Err(Error::InvalidSignatureFormat(format!(
                "SLH-DSA signature file must have 3 lines, got {}",
                lines.len()
            )));
        };

        let untrusted_comment = untrusted_line
            .strip_prefix(UNTRUSTED_COMMENT_PREFIX)
            .ok_or_else(|| {
                Error::InvalidSignatureFormat(
                    "untrusted comment must start with \"untrusted comment: \"".to_string(),
                )
            })?;
        validate_untrusted_comment(untrusted_comment)?;

        let bytes = decode_base64(sig_line)?;
        if bytes.len() != SLHDSA_SIG_STRUCT_SIZE {
            return Err(Error::InvalidSignatureFormat(format!(
                "the signature is truncated or damaged: expected {SLHDSA_SIG_STRUCT_SIZE} bytes, got {}",
                bytes.len()
            )));
        }
        let (sig_alg, rest) = bytes.split_at(SIG_ALG_SIZE);
        if sig_alg != KeyAlgorithm::SlhDsa.id() {
            return Err(Error::InvalidSignatureFormat(format!(
                "invalid signature algorithm: expected 'SL', got '{}'",
                sig_alg.escape_ascii()
            )));
        }
        let (keynum_bytes, signature_bytes) = rest.split_at(KEYNUM_BYTES);
        let mut keynum = [0u8; KEYNUM_BYTES];
        keynum.copy_from_slice(keynum_bytes);

        let trusted_comment = trusted_line
            .strip_prefix(TRUSTED_COMMENT_PREFIX)
            .ok_or_else(|| {
                Error::InvalidSignatureFormat(
                    "trusted comment must start with \"trusted comment: \"".to_string(),
                )
            })?;
        validate_trusted_comment(trusted_comment)?;

        Ok(Self {
            untrusted_comment: untrusted_comment.to_string(),
            keynum: KeyNum::from_bytes(keynum),
            signature: SlhDsaSignature::from_slice(signature_bytes)?,
            trusted_comment: trusted_comment.to_string(),
        })
    }

    /// Serialize to signature file format
    #[must_use]
    pub fn to_file_contents(&self) -> String {
        let mut bytes = Vec::with_capacity(SLHDSA_SIG_STRUCT_SIZE);
        bytes.extend_from_slice(KeyAlgorithm::SlhDsa.id());
        bytes.extend_from_slice(self.keynum.as_bytes());
        bytes.extend_from_slice(self.signature.as_bytes());
        format!(
            "{UNTRUSTED_COMMENT_PREFIX}{}\n{}\n{TRUSTED_COMMENT_PREFIX}{}\n",
            self.untrusted_comment,
            encode_base64(&bytes),
            self.trusted_comment
        )
    }

    /// Verify the signature over the file hash and the trusted comment
    ///
    /// # Errors
    ///
    /// Returns `Error::VerificationFailed` if the signature is invalid.
    pub fn verify(&self, public_key: &PublicKey, file_hash: &[u8; SHA256_BYTES]) -> Result<()> {
        slhdsa_verify(
            public_key,
            &slhdsa_signed_message(file_hash, &self.trusted_comment),
            &self.signature,
        )
    }

    #[must_use]
    pub fn untrusted_comment(&self) -> &str {
        &self.untrusted_comment
    }

    #[must_use]
    pub fn trusted_comment(&self) -> &str {
        &self.trusted_comment
    }

    #[must_use]
    pub const fn keynum(&self) -> &KeyNum {
        &self.keynum
    }

    /// Consume the box, returning `(untrusted_comment, trusted_comment)`.
    #[must_use]
    pub fn into_comments(self) -> (String, String) {
        (self.untrusted_comment, self.trusted_comment)
    }
}

impl std::fmt::Debug for SlhDsaSignatureBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlhDsaSignatureBox")
            .field("untrusted_comment", &self.untrusted_comment)
            .field("keynum", &self.keynum)
            .field("trusted_comment", &self.trusted_comment)
            .field("signature", &"[...]")
            .finish()
    }
}

/// A signature file of either algorithm
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureFile {
    /// Ed25519 signature (`"Ed"` or `"ED"`), 4 lines
    Ed25519(SignatureBox),
    /// SLH-DSA signature (`"SL"`), 3 lines
    SlhDsa(SlhDsaSignatureBox),
}

impl SignatureFile {
    /// Parse a signature file, choosing the format from the `sig_alg` field
    ///
    /// # Errors
    ///
    /// Returns the errors of [`SignatureBox::from_file_contents`] or
    /// [`SlhDsaSignatureBox::from_file_contents`].
    pub fn from_file_contents(contents: &str) -> Result<Self> {
        let is_slhdsa = contents
            .lines()
            .nth(1)
            .and_then(|line| decode_base64(line).ok())
            .is_some_and(|bytes| bytes.get(..SIG_ALG_SIZE) == Some(KeyAlgorithm::SlhDsa.id()));
        if is_slhdsa {
            SlhDsaSignatureBox::from_file_contents(contents).map(Self::SlhDsa)
        } else {
            SignatureBox::from_file_contents(contents).map(Self::Ed25519)
        }
    }

    /// The algorithm of the key that made this signature
    #[must_use]
    pub const fn key_algorithm(&self) -> KeyAlgorithm {
        match self {
            Self::Ed25519(_) => KeyAlgorithm::Ed25519,
            Self::SlhDsa(_) => KeyAlgorithm::SlhDsa,
        }
    }

    /// The signature format
    #[must_use]
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::Ed25519(sig_box) => sig_box.sig_struct().algorithm(),
            Self::SlhDsa(_) => SignatureAlgorithm::SlhDsa,
        }
    }

    #[must_use]
    pub const fn keynum(&self) -> &KeyNum {
        match self {
            Self::Ed25519(sig_box) => sig_box.sig_struct().keynum(),
            Self::SlhDsa(sig_box) => sig_box.keynum(),
        }
    }

    #[must_use]
    pub fn trusted_comment(&self) -> &str {
        match self {
            Self::Ed25519(sig_box) => sig_box.trusted_comment(),
            Self::SlhDsa(sig_box) => sig_box.trusted_comment(),
        }
    }

    #[must_use]
    pub fn untrusted_comment(&self) -> &str {
        match self {
            Self::Ed25519(sig_box) => sig_box.untrusted_comment(),
            Self::SlhDsa(sig_box) => sig_box.untrusted_comment(),
        }
    }

    /// Serialize to signature file format
    #[must_use]
    pub fn to_file_contents(&self) -> String {
        match self {
            Self::Ed25519(sig_box) => sig_box.to_file_contents(),
            Self::SlhDsa(sig_box) => sig_box.to_file_contents(),
        }
    }
}
