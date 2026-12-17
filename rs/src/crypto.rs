//! Cryptographic primitives for minisign
//!
//! This module provides wrappers around `RustCrypto` implementations that match
//! the behavior of libsodium (used by C minisign).

use crate::errors::{Error, Result};
use blake2::digest::consts::U32;
use blake2::{Blake2b, Blake2b512, Digest};
use ed25519_dalek::{Signature as DalekSignature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use scrypt::{Params as ScryptParams, scrypt};
use std::io::Read;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

// dalek wipes `SigningKey` and its expanded signing state only with its `zeroize`
// feature. Fail the build if the dependency graph loses that feature.
const _: () = {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<SigningKey>();
};

// Constants from the minisign specification
pub const SIGNATURE_BYTES: usize = 64;
pub const PUBLIC_KEY_BYTES: usize = 32;
pub const SECRET_KEY_BYTES: usize = 64;
pub const KEYNUM_BYTES: usize = 8;
pub const KDF_SALT_BYTES: usize = 32;
pub const CHECKSUM_BYTES: usize = 32;

// Scrypt parameters matching libsodium SENSITIVE level
// N = 2^20 = 1,048,576
pub const SCRYPT_LOG_N: u8 = 20;
pub const SCRYPT_R: u32 = 8;
pub const SCRYPT_P: u32 = 1;

// Libsodium formula constants for converting between (N, r, p) and (opslimit, memlimit)
// These multipliers match libsodium's crypto_pwhash_scryptsalsa208sha256 implementation
pub const LIBSODIUM_OPSLIMIT_MULTIPLIER: u64 = 4;
pub const LIBSODIUM_MEMLIMIT_MULTIPLIER: u64 = 128;

// Minimum scrypt parameters (matching libsodium minimums)
pub const SCRYPT_OPSLIMIT_MIN: u64 = 32_768; // 2^15
pub const SCRYPT_MEMLIMIT_MIN: u64 = 16_777_216; // 16 MB

/// Maximum scrypt memory (`memlimit`, bytes) accepted when decrypting a key file.
///
/// Equal to the production parameters (N = 2^20, r = 8, 1 GiB), which is libsodium's
/// SENSITIVE limit used by C minisign. Key files carry their own KDF parameters, so a
/// crafted file could otherwise request any amount. `scrypt` allocates its working
/// memory with `vec!`, and allocation failure aborts the process, so the limit is
/// enforced before any KDF call. The limit bounds the request; it does not
/// guarantee that a 1 GiB allocation succeeds on a constrained host.
pub const MAX_KDF_MEMLIMIT: u64 = crate::constants::PRODUCTION_MEMLIMIT;

/// Smallest scrypt `memlimit` that an encrypted key can store. C minisign refuses a
/// key with a smaller value as damaged, before it asks for a password.
pub const MIN_KDF_MEMLIMIT: u64 = 1024;

/// Reject a stored `memlimit` below [`MIN_KDF_MEMLIMIT`] or above [`MAX_KDF_MEMLIMIT`].
///
/// # Errors
///
/// Returns `Error::KdfParametersDamaged` if `memlimit` is below the minimum, and
/// `Error::KdfOverBudget` if `memlimit` exceeds the budget.
pub const fn check_kdf_budget(memlimit: u64) -> Result<()> {
    if memlimit < MIN_KDF_MEMLIMIT {
        return Err(Error::KdfParametersDamaged);
    }
    if memlimit > MAX_KDF_MEMLIMIT {
        return Err(Error::KdfOverBudget {
            memlimit,
            max: MAX_KDF_MEMLIMIT,
        });
    }
    Ok(())
}

/// Buffer size for streaming hash operations (64 KB)
///
/// 64 KB aligns with typical OS readahead and page-cache granularity,
/// reducing syscall overhead when streaming large files through Blake2b.
const STREAM_BUFFER_SIZE: usize = 65536;

/// Signature algorithm of a key pair, stored as the 2-byte `sig_alg` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Zeroize)]
pub enum KeyAlgorithm {
    /// Ed25519 (`"Ed"`)
    Ed25519,
    /// SLH-DSA-SHA2-128s, FIPS 205 (`"SL"`)
    SlhDsa,
}

impl KeyAlgorithm {
    /// The 2-byte identifier in key and signature files
    #[must_use]
    pub const fn id(self) -> &'static [u8; 2] {
        match self {
            Self::Ed25519 => b"Ed",
            Self::SlhDsa => b"SL",
        }
    }

    /// Parse a key `sig_alg` field
    ///
    /// # Errors
    ///
    /// Returns `Error::UnsupportedAlgorithm` for any identifier other than `"Ed"` or `"SL"`.
    pub fn from_id(id: &[u8]) -> Result<Self> {
        match id {
            b"Ed" => Ok(Self::Ed25519),
            b"SL" => Ok(Self::SlhDsa),
            other => Err(Error::UnsupportedAlgorithm(format!(
                "'{}'",
                other.escape_ascii()
            ))),
        }
    }
}

impl std::fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Ed25519 => "Ed25519",
            Self::SlhDsa => "SLH-DSA",
        })
    }
}

/// SLH-DSA-SHA2-128s signature size (`slhdsa_BYTES`)
pub const SLHDSA_SIGNATURE_BYTES: usize = 7856;

/// Context string that C minisign binds into every SLH-DSA signature
pub const SLHDSA_CONTEXT: &[u8] = b"minisign";

/// Size of the random value that hedges each SLH-DSA signature (`slhdsa_RNDBYTES`)
const SLHDSA_RND_BYTES: usize = 16;

/// Size of each of the three key generation seeds (`SLHDSA_N`)
const SLHDSA_N: usize = 16;

/// SHA-256 digest size
pub const SHA256_BYTES: usize = 32;

type SlhDsaParams = slh_dsa::Sha2_128s;

/// SLH-DSA-SHA2-128s signature (7856 bytes)
#[derive(Clone, PartialEq, Eq)]
pub struct SlhDsaSignature(Box<[u8; SLHDSA_SIGNATURE_BYTES]>);

impl SlhDsaSignature {
    /// Copy a signature from a slice
    ///
    /// # Errors
    ///
    /// Returns `Error::InvalidSignatureFormat` if the slice is not 7856 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let array: [u8; SLHDSA_SIGNATURE_BYTES] = bytes.try_into().map_err(|_| {
            Error::InvalidSignatureFormat(format!(
                "SLH-DSA signature must be {SLHDSA_SIGNATURE_BYTES} bytes, got {}",
                bytes.len()
            ))
        })?;
        Ok(Self(Box::new(array)))
    }

    /// Get a reference to the signature bytes
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SLHDSA_SIGNATURE_BYTES] {
        &self.0
    }
}

impl std::fmt::Debug for SlhDsaSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SlhDsaSignature({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// Ed25519 or SLH-DSA secret key (64 bytes) with automatic zeroization
///
/// An SLH-DSA key holds `SK.seed || SK.prf || PK.seed || PK.root` (FIPS 205).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; SECRET_KEY_BYTES]);

impl SecretKey {
    /// Create a new secret key from bytes
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SECRET_KEY_BYTES]) -> Self {
        Self(bytes)
    }

    /// Get a reference to the secret key bytes
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SECRET_KEY_BYTES] {
        &self.0
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// Ed25519 public key (32 bytes)
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey([u8; PUBLIC_KEY_BYTES]);

impl PublicKey {
    /// Create a new public key from bytes
    #[must_use]
    pub const fn from_bytes(bytes: [u8; PUBLIC_KEY_BYTES]) -> Self {
        Self(bytes)
    }

    /// Get a reference to the public key bytes
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.0
    }
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Show first 4 bytes for better debugging (public keys are not sensitive)
        write!(
            f,
            "PublicKey({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// Ed25519 signature (64 bytes)
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature([u8; SIGNATURE_BYTES]);

impl Signature {
    /// Create a new signature from bytes
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SIGNATURE_BYTES]) -> Self {
        Self(bytes)
    }

    /// Get a reference to the signature bytes
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SIGNATURE_BYTES] {
        &self.0
    }
}

impl std::fmt::Debug for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Show first 4 bytes for better debugging (signatures are not sensitive)
        write!(
            f,
            "Signature({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// Key number / identifier (8 bytes)
///
/// # Security Note
///
/// `KeyNum` implements both `PartialEq` (standard comparison) and `ConstantTimeEq`
/// (constant-time comparison via the `subtle` crate). While keynums appear in
/// plaintext in signature files and are not secret, the verification path uses
/// constant-time comparison to prevent potential timing side-channels during
/// signature validation.
#[derive(Clone, Copy, PartialEq, Eq, Zeroize)]
pub struct KeyNum([u8; KEYNUM_BYTES]);

// H5: Implement ConstantTimeEq for KeyNum to enable constant-time comparison
// in the verification path, preventing timing side-channels
impl ConstantTimeEq for KeyNum {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl KeyNum {
    /// Create a new key number from bytes
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEYNUM_BYTES]) -> Self {
        Self(bytes)
    }

    /// Generate a random key number
    ///
    /// # Errors
    ///
    /// Returns an error if the system random number generator fails
    pub fn generate() -> Result<Self> {
        use rand_core::RngCore;

        let mut bytes = [0u8; KEYNUM_BYTES];
        OsRng.fill_bytes(&mut bytes);
        Ok(Self(bytes))
    }

    /// Get a reference to the key number bytes
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEYNUM_BYTES] {
        &self.0
    }

    /// Convert to hexadecimal string for display
    #[must_use]
    pub fn to_hex(&self) -> String {
        use std::fmt::Write;
        self.0.iter().fold(String::new(), |mut output, b| {
            let _ = write!(output, "{b:02X}");
            output
        })
    }

    /// Convert to hexadecimal key ID string (matches C minisign format)
    ///
    /// Formats the keynum as a 16-character uppercase hexadecimal string
    /// by interpreting the 8 bytes as a little-endian u64, matching the
    /// C minisign implementation's `le64_load()` + `%016PRIX64` format.
    ///
    /// # Panics
    ///
    /// Never panics - `KeyNum` is always exactly 8 bytes by construction.
    #[must_use]
    pub fn to_key_id(&self) -> String {
        let value = u64::from_le_bytes(self.0);
        format!("{value:016X}")
    }
}

impl std::fmt::Debug for KeyNum {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyNum({})", self.to_hex())
    }
}

/// Generate an Ed25519 keypair with a random key number
///
/// # Returns
///
/// A tuple of (`secret_key`, `public_key`, `keynum`)
///
/// # Errors
///
/// Returns an error if the random number generator fails
pub fn generate_keypair() -> Result<(SecretKey, PublicKey, KeyNum)> {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();

    // Copy the keypair bytes into the zeroizing key in place; the dalek temporary is
    // guarded so it is wiped on drop rather than passed by value.
    let keypair_bytes = Zeroizing::new(signing_key.to_keypair_bytes());
    let mut secret_key = SecretKey([0u8; SECRET_KEY_BYTES]);
    secret_key.0.copy_from_slice(&*keypair_bytes);
    let public_key = PublicKey::from_bytes(verifying_key.to_bytes());
    let keynum = KeyNum::generate()?;

    Ok((secret_key, public_key, keynum))
}

/// Generate a key pair of the given algorithm with a random key number
///
/// # Errors
///
/// Returns an error if the random number generator fails
pub fn generate_keypair_for(algorithm: KeyAlgorithm) -> Result<(SecretKey, PublicKey, KeyNum)> {
    match algorithm {
        KeyAlgorithm::Ed25519 => generate_keypair(),
        KeyAlgorithm::SlhDsa => generate_slhdsa_keypair(),
    }
}

/// Generate an SLH-DSA key pair from 48 random seed bytes, as `slhdsa_seed_keypair` does.
fn generate_slhdsa_keypair() -> Result<(SecretKey, PublicKey, KeyNum)> {
    use rand_core::RngCore;

    let mut seed = Zeroizing::new([0u8; 3 * SLHDSA_N]);
    OsRng.fill_bytes(&mut *seed);
    let signing_key = slh_dsa::SigningKey::<SlhDsaParams>::slh_keygen_internal(
        &seed[..SLHDSA_N],
        &seed[SLHDSA_N..2 * SLHDSA_N],
        &seed[2 * SLHDSA_N..],
    );
    let secret_key = slhdsa_secret_key_from(&signing_key);
    let public_key = slhdsa_public_key_from(&signing_key);
    Ok((secret_key, public_key, KeyNum::generate()?))
}

fn slhdsa_secret_key_from(signing_key: &slh_dsa::SigningKey<SlhDsaParams>) -> SecretKey {
    let bytes = Zeroizing::new(signing_key.to_bytes());
    let mut secret_key = SecretKey([0u8; SECRET_KEY_BYTES]);
    secret_key.0.copy_from_slice(&bytes);
    secret_key
}

fn slhdsa_public_key_from(signing_key: &slh_dsa::SigningKey<SlhDsaParams>) -> PublicKey {
    let mut public_key = [0u8; PUBLIC_KEY_BYTES];
    public_key.copy_from_slice(&signing_key.as_ref().to_bytes());
    PublicKey(public_key)
}

/// Rebuild an SLH-DSA signing key from its seeds and check the stored public key.
///
/// The seeds determine `PK.root`. A key whose stored root differs is damaged or
/// tampered, and is rejected.
fn slhdsa_signing_key(secret_key: &SecretKey) -> Result<slh_dsa::SigningKey<SlhDsaParams>> {
    let bytes = secret_key.as_bytes();
    let signing_key = slh_dsa::SigningKey::<SlhDsaParams>::slh_keygen_internal(
        &bytes[..SLHDSA_N],
        &bytes[SLHDSA_N..2 * SLHDSA_N],
        &bytes[2 * SLHDSA_N..3 * SLHDSA_N],
    );
    let stored_public_key = &bytes[2 * SLHDSA_N..];
    if bool::from(
        signing_key
            .as_ref()
            .to_bytes()
            .as_slice()
            .ct_eq(stored_public_key),
    ) {
        Ok(signing_key)
    } else {
        Err(Error::InvalidSecretKey(
            "SLH-DSA public key does not match the secret seeds".to_string(),
        ))
    }
}

/// Derive the public key of an SLH-DSA secret key, checking its consistency
///
/// # Errors
///
/// Returns `Error::InvalidSecretKey` if the stored public key does not match the seeds.
pub fn slhdsa_public_key(secret_key: &SecretKey) -> Result<PublicKey> {
    Ok(slhdsa_public_key_from(&slhdsa_signing_key(secret_key)?))
}

/// Sign a message with SLH-DSA, context `"minisign"` and 16 random bytes
///
/// Matches `slhdsa_sign_detached_ctx`. The signature is verified before it is
/// returned, so a fault during signing does not produce a bad signature.
///
/// # Errors
///
/// Returns `Error::InvalidSecretKey` if the key is inconsistent, or `Error::Other`
/// if the new signature does not verify.
pub fn slhdsa_sign(secret_key: &SecretKey, message: &[u8]) -> Result<SlhDsaSignature> {
    use rand_core::RngCore;

    let signing_key = slhdsa_signing_key(secret_key)?;
    let mut rnd = Zeroizing::new([0u8; SLHDSA_RND_BYTES]);
    OsRng.fill_bytes(&mut *rnd);
    let signature = signing_key
        .try_sign_with_context(message, SLHDSA_CONTEXT, Some(&rnd[..]))
        .map_err(|_| Error::other("unable to compute an SLH-DSA signature"))?;
    let signature = SlhDsaSignature::from_slice(&signature.to_bytes())?;
    slhdsa_verify(&slhdsa_public_key_from(&signing_key), message, &signature)
        .map_err(|_| Error::other("SLH-DSA self-verification failed; refusing the signature"))?;
    Ok(signature)
}

/// Verify an SLH-DSA signature with context `"minisign"`
///
/// # Errors
///
/// Returns `Error::VerificationFailed` if the signature is invalid.
pub fn slhdsa_verify(
    public_key: &PublicKey,
    message: &[u8],
    signature: &SlhDsaSignature,
) -> Result<()> {
    let verifying_key = slh_dsa::VerifyingKey::<SlhDsaParams>::try_from(&public_key.as_bytes()[..])
        .map_err(|_| Error::InvalidPublicKey("not a valid SLH-DSA public key".to_string()))?;
    let signature = slh_dsa::Signature::<SlhDsaParams>::try_from(&signature.as_bytes()[..])
        .map_err(|_| Error::VerificationFailed)?;
    verifying_key
        .try_verify_with_context(message, SLHDSA_CONTEXT, &signature)
        .map_err(|_| Error::VerificationFailed)
}

/// Compute SHA-256 from a reader (streaming)
///
/// SLH-DSA signatures cover `SHA-256(file) || trusted_comment`.
///
/// # Errors
///
/// Returns an error if reading from the input fails
pub fn sha256_stream(mut reader: impl Read) -> Result<[u8; SHA256_BYTES]> {
    use sha2::{Digest as _, Sha256};

    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; STREAM_BUFFER_SIZE].into_boxed_slice();
    loop {
        let n = reader
            .read(&mut buffer)
            .map_err(|e| Error::Io(format!("failed to read data for hashing: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Ok(hasher.finalize().into())
}

/// Sign a message with a secret key
///
/// # Arguments
///
/// * `secret_key` - The Ed25519 secret key (64 bytes)
/// * `message` - The message to sign
///
/// # Returns
///
/// A 64-byte Ed25519 signature
///
/// # Errors
///
/// Returns `Error::InvalidSecretKey` if the key is malformed
pub fn sign(secret_key: &SecretKey, message: &[u8]) -> Result<Signature> {
    let signing_key = SigningKey::from_keypair_bytes(secret_key.as_bytes())
        .map_err(|e| Error::InvalidSecretKey(e.to_string()))?;
    let signature = signing_key.sign(message);
    Ok(Signature::from_bytes(signature.to_bytes()))
}

/// Verify an Ed25519 signature
///
/// # Arguments
///
/// * `public_key` - The Ed25519 public key (32 bytes)
/// * `message` - The message that was signed
/// * `signature` - The signature to verify
///
/// # Returns
///
/// `Ok(())` if the signature is valid
///
/// # Errors
///
/// Returns `Error::InvalidPublicKey` if the public key is not a valid curve point
/// or has small order, and `Error::VerificationFailed` if the signature is invalid
/// or malformed.
///
/// Verification uses dalek's strict mode, which rejects small-order public keys and
/// small-order `R`, matching libsodium as used by C minisign.
pub fn verify(public_key: &PublicKey, message: &[u8], signature: &Signature) -> Result<()> {
    let verifying_key = VerifyingKey::from_bytes(public_key.as_bytes())
        .map_err(|_| Error::InvalidPublicKey("not a valid Ed25519 point".to_string()))?;
    if verifying_key.is_weak() {
        return Err(Error::InvalidPublicKey(
            "small-order Ed25519 point".to_string(),
        ));
    }

    let sig = DalekSignature::from_bytes(signature.as_bytes());

    verifying_key
        .verify_strict(message, &sig)
        .map_err(|_| Error::VerificationFailed)
}

/// Compute Blake2b-256 hash (32 bytes)
///
/// Used for checksums in minisign
///
/// # Arguments
///
/// * `data` - The data to hash
///
/// # Returns
///
/// A 32-byte hash
#[must_use]
pub fn blake2b_256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute Blake2b-512 hash (64 bytes)
///
/// Used for global signatures in minisign
///
/// # Arguments
///
/// * `data` - The data to hash
///
/// # Returns
///
/// A 64-byte hash
#[must_use]
pub fn blake2b_512(data: &[u8]) -> [u8; 64] {
    let mut hasher = Blake2b512::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute Blake2b-512 hash from a reader (streaming)
///
/// Used for hashing large files without loading them entirely into memory
///
/// # Arguments
///
/// * `reader` - The data source to hash
///
/// # Returns
///
/// A 64-byte hash
///
/// # Errors
///
/// Returns an error if reading from the input fails
pub fn blake2b_512_stream(mut reader: impl Read) -> Result<[u8; 64]> {
    let mut hasher = Blake2b512::new();
    let mut buffer = vec![0u8; STREAM_BUFFER_SIZE].into_boxed_slice();

    loop {
        let n = reader
            .read(&mut buffer)
            .map_err(|e| Error::Io(format!("failed to read data for hashing: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }

    Ok(hasher.finalize().into())
}

/// Calculate scrypt KDF parameters from `log_n` value
///
/// Converts a scrypt N parameter (expressed as log2(N)) into libsodium-compatible
/// opslimit and memlimit values using the standard formulas:
/// - opslimit = `LIBSODIUM_OPSLIMIT_MULTIPLIER` * N * r
/// - memlimit = `LIBSODIUM_MEMLIMIT_MULTIPLIER` * N * r
///
/// # Arguments
///
/// * `log_n` - The log2 of the scrypt N parameter
/// * `force_weak_kdf` - If true, use weaker parameters for testing (debug builds only)
///
/// # Returns
///
/// A tuple of (opslimit, memlimit) for use with scrypt
///
/// # Debug Mode
///
/// When compiled with debug assertions and `force_weak_kdf` is true, returns
/// deliberately weakened parameters (N=2^17) for faster testing. This prints
/// a warning to stderr.
///
/// # Errors
///
/// Returns `Error::ScryptParamError` if:
/// - `log_n >= 64` (would cause undefined behavior in bit shift)
/// - Arithmetic overflow occurs during parameter calculation
///
/// # Errors
///
/// Returns `ScryptParamError` if `force_weak_kdf` is true in release builds.
pub fn calculate_kdf_params(log_n: u8, force_weak_kdf: bool) -> Result<(u64, u64)> {
    if force_weak_kdf {
        cfg_select! {
            debug_assertions => {
                // DEBUG ONLY: Force weak parameters (N=2^17, 8x weaker than production)
                eprintln!("\n*** DEBUG WARNING: INTENTIONALLY INSECURE KEY ***");
                eprintln!("--force-weak-kdf creates keys that are 8x easier to brute-force.");
                eprintln!("NEVER use in production. For testing purposes only.\n");
                return Ok((4_194_304_u64, 134_217_728_u64)); // N=2^17, r=8
            }
            _ => {
                return Err(Error::ScryptParamError(
                    "force_weak_kdf is not permitted in release builds".to_string(),
                ));
            }
        }
    }

    // M1: Bounds check to prevent undefined behavior
    // 1u64 << log_n requires log_n < 64
    if log_n >= 64 {
        return Err(Error::ScryptParamError(format!(
            "log_n must be < 64, got {log_n}"
        )));
    }

    let n = 1u64 << log_n;
    let r = u64::from(SCRYPT_R);

    // M1: Use checked arithmetic to prevent silent overflow
    let opslimit = LIBSODIUM_OPSLIMIT_MULTIPLIER
        .checked_mul(n)
        .and_then(|v| v.checked_mul(r))
        .ok_or_else(|| {
            Error::ScryptParamError(format!("overflow calculating opslimit for log_n={log_n}"))
        })?;

    let memlimit = LIBSODIUM_MEMLIMIT_MULTIPLIER
        .checked_mul(n)
        .and_then(|v| v.checked_mul(r))
        .ok_or_else(|| {
            Error::ScryptParamError(format!("overflow calculating memlimit for log_n={log_n}"))
        })?;

    Ok((opslimit, memlimit))
}

/// Convert libsodium-style opslimit/memlimit to scrypt parameters (`log_n`, r, p)
///
/// minisign stores scrypt work factors as raw `opslimit` and `memlimit` values.
/// Rust needs to recover the canonical `(log_n, r, p)` tuple from those values,
/// but only exact minisign-compatible encodings are accepted here.
///
/// Expected relationships:
/// - `opslimit = LIBSODIUM_OPSLIMIT_MULTIPLIER * N * r`
/// - `memlimit = LIBSODIUM_MEMLIMIT_MULTIPLIER * N * r`
///
/// The accepted form is the standard minisign shape:
/// - `r = SCRYPT_R`
/// - `p = SCRYPT_P`
/// - `N` must be a power of two
///
/// # Errors
///
/// Applies [`decode_kdf_params`] and then the decryption budget
/// ([`check_kdf_budget`]). Use this before running the KDF.
///
/// # Errors
///
/// Returns the errors of [`decode_kdf_params`], or `Error::KdfOverBudget` if
/// `memlimit` exceeds [`MAX_KDF_MEMLIMIT`].
pub fn opslimit_memlimit_to_params(opslimit: u64, memlimit: u64) -> Result<(u8, u32, u32)> {
    let params = decode_kdf_params(opslimit, memlimit)?;
    check_kdf_budget(memlimit)?;
    Ok(params)
}

/// Decode stored opslimit/memlimit into scrypt parameters (`log_n`, r, p) without
/// applying the decryption budget.
///
/// Checks the exact minisign encoding and arithmetic bounds only, and allocates no
/// KDF memory. Used to describe over-budget keys; do not pass the result to the KDF
/// without [`check_kdf_budget`].
///
/// # Errors
///
/// Returns `Error::ScryptParamError` if the stored limits are not an exact
/// minisign-compatible pair, if `N` is zero or not a power of two, or if
/// arithmetic overflows.
pub fn decode_kdf_params(opslimit: u64, memlimit: u64) -> Result<(u8, u32, u32)> {
    let r = SCRYPT_R;
    let p = SCRYPT_P;

    // N = memlimit / (LIBSODIUM_MEMLIMIT_MULTIPLIER * r)
    let divisor = LIBSODIUM_MEMLIMIT_MULTIPLIER
        .checked_mul(u64::from(r))
        .ok_or_else(|| Error::ScryptParamError("overflow calculating divisor".into()))?;

    if !memlimit.is_multiple_of(divisor) {
        return Err(Error::ScryptParamError(format!(
            "memlimit {memlimit} is not an exact minisign KDF encoding"
        )));
    }

    let n = memlimit / divisor;

    if n == 0 {
        return Err(Error::ScryptParamError("N cannot be zero".into()));
    }

    if !n.is_power_of_two() {
        return Err(Error::ScryptParamError(format!(
            "memlimit-derived N {n} is not a power of two"
        )));
    }

    let log_n = u8::try_from(n.trailing_zeros())
        .map_err(|_| Error::ScryptParamError("log_n out of valid range".into()))?;

    let opslimit_divisor = LIBSODIUM_OPSLIMIT_MULTIPLIER
        .checked_mul(n)
        .ok_or_else(|| Error::ScryptParamError("overflow calculating derived r".into()))?;

    if !opslimit.is_multiple_of(opslimit_divisor) {
        return Err(Error::ScryptParamError(format!(
            "opslimit {opslimit} is not an exact minisign KDF encoding"
        )));
    }

    let derived_r = opslimit / opslimit_divisor;
    if derived_r == 0 {
        return Err(Error::ScryptParamError("derived r cannot be zero".into()));
    }

    let derived_r = u32::try_from(derived_r)
        .map_err(|_| Error::ScryptParamError("derived r exceeds supported scrypt limits".into()))?;

    ScryptParams::new(log_n, derived_r, p, 64)
        .map_err(|e| Error::ScryptParamError(format!("invalid scrypt parameters: {e}")))?;

    if derived_r != r {
        return Err(Error::ScryptParamError(format!(
            "unsupported non-standard scrypt parameter pair: r={derived_r}"
        )));
    }

    Ok((log_n, r, p))
}

/// Maximum output length for KDF operations (1 KB)
///
/// This prevents resource exhaustion from excessively large KDF output requests.
/// Current legitimate uses require at most 104 bytes (`ENCRYPTED_BLOB_SIZE`).
const MAX_KDF_OUTPUT_LEN: usize = 1024;

/// Derive a key from a password using Scrypt with custom parameters
///
/// # Arguments
///
/// * `password` - The password to derive from
/// * `salt` - The salt (should be 32 bytes)
/// * `log_n` - The log2 of the work factor N (e.g., 20 for N=1,048,576)
/// * `r` - Block size parameter
/// * `p` - Parallelization parameter
/// * `output_len` - The desired output length in bytes (max 1024)
///
/// # Returns
///
/// The derived key wrapped in `Zeroizing` for automatic memory cleanup
///
/// # Errors
///
/// Returns `Error::KdfError` if `output_len` exceeds `MAX_KDF_OUTPUT_LEN` (1024 bytes), if
/// `ScryptParams::new` rejects the parameters, or if `scrypt()` rejects the output length.
/// Allocation failure inside `scrypt()` aborts the process; it is not reported as an error.
pub fn derive_key_with_params(
    password: &[u8],
    salt: &[u8],
    log_n: u8,
    r: u32,
    p: u32,
    output_len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if output_len > MAX_KDF_OUTPUT_LEN {
        return Err(Error::KdfError(format!(
            "output length {output_len} exceeds maximum {MAX_KDF_OUTPUT_LEN} bytes"
        )));
    }

    let mut output = Zeroizing::new(vec![0u8; output_len]);

    // The scrypt Params::new() has a max len of 64 bytes, but the low-level scrypt()
    // function can produce any length output. We use a nominal len for Params (capped at 64),
    // but pass the full output_len buffer to scrypt(), which determines the actual output size.
    let params_len = output_len.min(64);
    let params = ScryptParams::new(log_n, r, p, params_len)
        .map_err(|e| Error::KdfError(format!("invalid scrypt parameters: {e}")))?;

    // scrypt()'s only error is InvalidOutputLen, for empty or astronomically large output
    // buffers. Its working memory is allocated with vec!, so allocation failure aborts.
    scrypt(password, salt, &params, &mut output)
        .map_err(|e| Error::KdfError(format!("scrypt failed: {e}")))?;

    // Verified against scrypt-0.11.0: the low-level scrypt() uses output.len() directly,
    // ignoring Params.len. If a future upgrade honours Params.len instead, bytes[64..] will
    // remain zero — XOR-ing zeros exposes plaintext from the encrypted key blob on disk.
    // This runtime guard catches that before any corrupted key is written.
    if output_len > 64 && output[64..].iter().all(|&b| b == 0) {
        return Err(Error::KdfError(
            "scrypt produced truncated output: bytes beyond index 64 are all zero; \
             the scrypt crate may now honour Params.len — pin or migrate to two-round derivation"
                .into(),
        ));
    }

    Ok(output)
}

/// Derive a key from a password using Scrypt with libsodium SENSITIVE parameters
///
/// Matches libsodium's SENSITIVE level parameters:
/// - N = 2^20 (1,048,576)
/// - r = 8
/// - p = 1
///
/// # Arguments
///
/// * `password` - The password to derive from
/// * `salt` - The salt (should be 32 bytes)
/// * `output_len` - The desired output length in bytes
///
/// # Returns
///
/// The derived key wrapped in `Zeroizing` for automatic memory cleanup
///
/// # Errors
///
/// Returns `Error::KdfError` if key derivation fails
pub fn derive_key(password: &[u8], salt: &[u8], output_len: usize) -> Result<Zeroizing<Vec<u8>>> {
    derive_key_with_params(password, salt, SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P, output_len)
}
