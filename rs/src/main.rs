#![forbid(unsafe_code)]
use minisign::ops::file_utils::{MAX_PASSWORD_FILE_BYTES, load_secret_key, sanitised_path_display};
use minisign::ops::sign::sign_multiple_files_with_key;
use minisign::ops::verify::{load_public_key, verify_multiple_files_with_key, verify_with_key};
use minisign::{
    Error, Result,
    cli::{Action, Cli},
    credential_store::CredentialStatus,
    crypto::KeyAlgorithm,
    keys::{PubkeyStruct, SeckeyStruct},
    ops::{
        ChangeOptions, GenerateOptions, InspectOptions, InspectResult, KeyType, PublicKeySource,
        RecreateOptions, SecurityLevel, SignOptions, SignatureInspectResult, VerifyOptions,
        change_with_key, generate, inspect, inspect_base64, inspect_private_with_key,
        inspect_signature, recreate_with_key, sign_with_key,
    },
};
use std::fs::File;
use std::io::IsTerminal;
use std::io::{self, Read, Write};
use std::ops::ControlFlow;
use std::process;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Minimum number of characters recommended for a new password.
///
/// Passwords shorter than this generate a warning during interactive key
/// generation and password-change operations. The scrypt parameters are strong,
/// but a very short password drastically reduces the effective security.
const MIN_RECOMMENDED_PASSWORD_LEN: usize = 8;

/// Exit code of a signature that does not verify or a key file that exists, as in
/// C minisign. Batch operations with failed files also use it.
const VERIFICATION_FAILED_EXIT_CODE: i32 = 1;

/// Exit code of all other errors, as in C minisign
const ERROR_EXIT_CODE: i32 = 2;

/// Exit code after SIGINT, 128 + signal number 2
const INTERRUPTED_EXIT_CODE: i32 = 130;

/// Error text when -E or -l meets an SLH-DSA key, as in C minisign
const ED25519_KEY_REQUIRED: &str = "-E and -l require an Ed25519 key, but this is an SLH-DSA key";

/// Resolve the secret key for an operation on an existing key: `-s`, or the
/// default key that `-E` selects.
fn resolve_secret_key(cli: &Cli, ed25519: bool) -> Result<std::path::PathBuf> {
    cli.secret_key_file
        .clone()
        .map_or_else(|| Cli::select_default_secret_key(ed25519), Ok)
}

/// Reject an SLH-DSA key when the command asks for an Ed25519 key.
fn require_ed25519_if(ed25519: bool, seckey: &SeckeyStruct) -> Result<()> {
    if ed25519 && seckey.algorithm() == KeyAlgorithm::SlhDsa {
        return Err(Error::Usage(ED25519_KEY_REQUIRED.into()));
    }
    Ok(())
}

fn main() {
    let result = run();
    match result {
        Ok(exit_code) => process::exit(exit_code),
        Err(e) => {
            eprintln!("{e}");
            let exit_code = match e {
                Error::Interrupted => INTERRUPTED_EXIT_CODE,
                // C exits with 1 when a signature does not verify or a key file exists
                Error::VerificationFailed
                | Error::LegacySignatureRejected
                | Error::AlgorithmMismatch { .. }
                | Error::KeyMismatch { .. }
                | Error::FileExists(_)
                | Error::PartialFailure
                | Error::TotalFailure => VERIFICATION_FAILED_EXIT_CODE,
                // C exits with 2 for all other errors
                _ => ERROR_EXIT_CODE,
            };
            process::exit(exit_code);
        }
    }
}

fn run() -> Result<i32> {
    let cli = Cli::parse()?;

    if cli.allow_kdf_fallback {
        eprintln!(
            "Warning: --allow-kdf-fallback is deprecated and has no effect: \
             scrypt cannot recover from a failed memory allocation."
        );
    }

    // Determine which action to perform
    let action = cli
        .action()
        .ok_or_else(|| Error::Usage("No action specified. Use -G, -S, -V, -R, -K, or -I".into()))?;

    if matches!(action, Action::Generate | Action::Recreate)
        && let Some(comment) = cli.untrusted_comment.as_deref()
    {
        minisign::validation::validate_key_comment(comment)?;
    }

    match action {
        Action::Generate => handle_generate(&cli),
        Action::Sign => handle_sign(&cli),
        Action::Verify => handle_verify(&cli),
        Action::Recreate => handle_recreate(&cli),
        Action::Change => handle_change(&cli),
        Action::Inspect => handle_inspect(&cli),
    }
}

fn handle_generate(cli: &Cli) -> Result<i32> {
    let algorithm = if cli.ed25519 {
        KeyAlgorithm::Ed25519
    } else {
        KeyAlgorithm::SlhDsa
    };

    // Get secret key path (use default if not specified)
    let default_secret_key = Cli::default_secret_key_path_for(algorithm)?;
    let secret_key_file = cli.secret_key_file.as_ref().unwrap_or(&default_secret_key);

    // Get public key path (use default if not specified)
    let default_public_key = Cli::default_public_key_path_for(algorithm);
    let public_key_file = cli.public_key_file.as_ref().unwrap_or(&default_public_key);

    // Get comment
    let comment = cli.untrusted_comment.as_deref();

    // Fail fast if output files exist (before expensive password prompt + scrypt)
    if !cli.force {
        if secret_key_file.exists() {
            return Err(Error::FileExists(secret_key_file.into()));
        }
        if public_key_file.exists() {
            return Err(Error::FileExists(public_key_file.into()));
        }
    }

    // Get password with confirmation (unless -W was specified)
    let password = if cli.no_password {
        None
    } else {
        Some(prompt_password_with_confirmation(
            cli.password_file.as_deref(),
        )?)
    };

    let mut builder = GenerateOptions::builder(secret_key_file, public_key_file)
        .algorithm(algorithm)
        .force(cli.force)
        .no_password(cli.no_password)
        .force_weak_kdf(resolve_force_weak_kdf(cli));

    if let Some(comment) = comment {
        builder = builder.comment(comment);
    }

    let options = builder.build();

    // Display working message for slow key generation
    if !cli.quiet {
        eprint!("Working...");
        io::stderr()
            .flush()
            .map_err(|e| Error::Io(format!("Failed to flush stderr: {e}")))?;
    }

    let result = generate(&options, password.as_ref().map(|p| p.as_bytes()))?;

    // Clear working message
    if !cli.quiet {
        eprint!("\r\x1b[K");
        io::stderr()
            .flush()
            .map_err(|e| Error::Io(format!("Failed to flush stderr: {e}")))?;
    }

    // Save password to credential store if requested
    save_password_to_credential_store(
        result.credential_id(),
        password.as_ref(),
        cli.save_password,
        cli.quiet,
        Some("The key was still created successfully."),
    );

    if !cli.quiet {
        println!(
            "Key ID: {} ({})",
            result.keynum_hex(),
            result.keynum_words()
        );
        println!(
            "The secret key was saved as {} - Keep it secret!",
            sanitised_path_display(result.secret_key_file())
        );
        println!(
            "The public key was saved as {} - That one can be public.",
            sanitised_path_display(result.public_key_file())
        );
        println!();
        println!("Files signed using this key pair can be verified with the following command:");
        println!();
        println!("minisign_rs -Vm <file> -P {}", result.public_key_base64());
        if algorithm == KeyAlgorithm::SlhDsa {
            println!();
            println!("minisign 0.12 and earlier can't verify signatures made with this key pair.");
            if cli.secret_key_file.is_none() {
                println!(
                    "If you also have an Ed25519 key (minisign.key), you can still use it with -E."
                );
                println!("Without -E, minisign2.key is used by default.");
            }
        }
    }

    Ok(0)
}

/// Get password for a key: check credential store first, then prompt
fn get_password_with_credential_store(
    key_id: &str,
    prompt: &str,
    quiet: bool,
    password_file: Option<&std::path::Path>,
) -> Result<Zeroizing<String>> {
    // An explicit --password-file bypasses the credential store entirely.
    if password_file.is_some() {
        return prompt_password(prompt, password_file);
    }
    match minisign::credential_store::get_password(key_id)? {
        Some(saved_pwd) => {
            if !quiet {
                eprintln!("Using saved password from credential store");
            }
            Ok(saved_pwd)
        }
        None => prompt_password(prompt, None),
    }
}

/// Save password to credential store if requested
///
/// # Arguments
///
/// * `extra_context_on_error` - Optional message to print after credential store save failure
fn save_password_to_credential_store(
    key_id: &str,
    password: Option<&Zeroizing<String>>,
    save_password: bool,
    quiet: bool,
    extra_context_on_error: Option<&str>,
) {
    if save_password {
        if let Some(pwd) = password {
            match minisign::credential_store::save_password(key_id, pwd) {
                Ok(()) => {
                    // Verify the round-trip: some backends silently drop secrets
                    // larger than their internal limits.
                    match minisign::credential_store::get_password(key_id) {
                        Ok(Some(retrieved))
                            if retrieved.as_bytes().ct_eq(pwd.as_bytes()).into() =>
                        {
                            if !quiet {
                                eprintln!("Password saved to OS credential store");
                            }
                        }
                        Ok(Some(_)) => {
                            eprintln!(
                                "Error: credential store save appeared to succeed but the retrieved password does not match; your password was NOT persisted."
                            );
                            if let Some(msg) = extra_context_on_error {
                                eprintln!("{msg}");
                            }
                        }
                        Ok(None) => {
                            eprintln!(
                                "Error: credential store save appeared to succeed but the entry cannot be retrieved; your password was NOT persisted."
                            );
                            if let Some(msg) = extra_context_on_error {
                                eprintln!("{msg}");
                            }
                        }
                        Err(e) => {
                            eprintln!(
                                "Error: credential store save appeared to succeed but verification failed: {e}; your password may NOT have been persisted."
                            );
                            if let Some(msg) = extra_context_on_error {
                                eprintln!("{msg}");
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Warning: Failed to save password to credential store: {e}");
                    if let Some(msg) = extra_context_on_error {
                        eprintln!("{msg}");
                    }
                }
            }
        } else {
            eprintln!("Warning: --save-password ignored (key has no password)");
        }
    }
}

/// Remove a saved credential and print feedback, unless `quiet` is set.
fn forget_password_with_feedback(credential_id: &str, quiet: bool) -> Result<()> {
    minisign::credential_store::forget_password(credential_id)
        .map_err(|e| Error::CredentialStoreError(format!("Failed to remove password: {e}")))?;
    if !quiet {
        println!("Password removed from credential store");
    }
    Ok(())
}

fn handle_sign(cli: &Cli) -> Result<i32> {
    let message_files = cli.all_message_files();

    // Validate required arguments
    if message_files.is_empty() {
        return Err(Error::Usage(
            "Message file (-m) is required for signing".into(),
        ));
    }

    // Check for conflicting flags: -H (prehashed) and -l (legacy) are mutually exclusive
    if cli.prehashed && cli.legacy {
        return Err(Error::Usage(
            "Cannot use both --prehashed (-H) and --legacy (-l) flags together".into(),
        ));
    }

    // Determine prehashed mode:
    // - Default: true (prehashed mode, matches C minisign)
    // - With -H: true (explicit prehashed)
    // - With -l: false (legacy mode)
    let prehashed = cli.prehashed || !cli.legacy;

    // Legacy signatures need an Ed25519 key, so -l selects the Ed25519 default key
    let ed25519 = cli.ed25519 || cli.legacy;
    let secret_key_file = &resolve_secret_key(cli, ed25519)?;

    // Load secret key to get credential ID for credential store lookup
    let seckey = load_secret_key(secret_key_file)?;
    require_ed25519_if(ed25519, &seckey)?;
    seckey.check_kdf_budget()?;
    let credential_id = seckey.credential_id();

    // -p or -P: the signatures must verify with this public key. C compares the
    // algorithms before it unlocks the secret key.
    let public_key = sign_public_key(cli)?;
    if public_key
        .as_ref()
        .is_some_and(|pk| pk.algorithm() != seckey.algorithm())
    {
        return Err(Error::PublicKeyMismatch);
    }

    // Try to get password from credential store first, then prompt if needed
    let password = if cli.no_password {
        None
    } else {
        Some(get_password_with_credential_store(
            &credential_id,
            "Password: ",
            cli.quiet,
            cli.password_file.as_deref(),
        )?)
    };

    // Display working message for signing operation
    if !cli.quiet {
        eprintln!("Working...");
    }

    let setup = SignSetup {
        secret_key_file,
        seckey: &seckey,
        public_key: public_key.as_ref(),
        credential_id: &credential_id,
        prehashed,
    };
    if message_files.len() == 1 {
        handle_sign_single(cli, &message_files[0], &setup, password.as_ref())?;
    } else {
        handle_sign_multiple(cli, message_files.as_ref(), &setup, password.as_ref())?;
    }

    if cli.forget_password {
        forget_password_with_feedback(&credential_id, cli.quiet)?;
    }

    Ok(0)
}

/// Load the public key that `-S` checks its signatures against, if `-p` or `-P` names one.
fn sign_public_key(cli: &Cli) -> Result<Option<PubkeyStruct>> {
    let source = match (&cli.public_key_file, &cli.public_key_base64) {
        (Some(file), _) => PublicKeySource::File(file),
        (None, Some(base64)) => PublicKeySource::Base64(base64),
        (None, None) => return Ok(None),
    };
    load_public_key(&source).map(Some)
}

/// The loaded key material and mode for one `-S` command
struct SignSetup<'a> {
    secret_key_file: &'a std::path::Path,
    seckey: &'a SeckeyStruct,
    public_key: Option<&'a PubkeyStruct>,
    credential_id: &'a str,
    prehashed: bool,
}

/// Apply common CLI flags to a `SignOptions` builder chain
fn apply_sign_options<'a>(
    mut builder: SignOptions<'a>,
    cli: &'a Cli,
    setup: &SignSetup<'a>,
) -> SignOptions<'a> {
    if let Some(comment) = cli.trusted_comment.as_deref() {
        builder = builder.trusted_comment(comment);
    }
    if let Some(comment) = cli.untrusted_comment.as_deref() {
        builder = builder.untrusted_comment(comment);
    }
    if let Some(public_key) = setup.public_key {
        builder = builder.public_key(public_key);
    }
    builder
        .prehashed(setup.prehashed)
        .force(cli.force)
        .quiet(cli.quiet)
}

/// Handle signing a single file
fn handle_sign_single(
    cli: &Cli,
    message_file: &std::path::Path,
    setup: &SignSetup<'_>,
    password: Option<&Zeroizing<String>>,
) -> Result<()> {
    let default_signature =
        Cli::default_signature_path_for(message_file, setup.seckey.algorithm())?;
    let signature_file = cli.signature_file.as_ref().unwrap_or(&default_signature);

    let options = apply_sign_options(
        SignOptions::builder(setup.secret_key_file, message_file).signature_file(signature_file),
        cli,
        setup,
    )
    .build();

    // Use sign_with_key to avoid redundant file load
    let result = sign_with_key(
        message_file,
        setup.seckey,
        &options,
        password.map(|p| p.as_bytes()),
    )?;

    save_password_to_credential_store(
        setup.credential_id,
        password,
        cli.save_password,
        cli.quiet,
        None,
    );

    if !cli.quiet {
        println!(
            "Signing with key: {} ({})",
            result.key_id(),
            result.key_id_words()
        );
        println!(
            "Signature written to {}",
            sanitised_path_display(result.signature_file())
        );
    }

    Ok(())
}

/// Handle signing multiple files
fn handle_sign_multiple(
    cli: &Cli,
    message_files: &[std::path::PathBuf],
    setup: &SignSetup<'_>,
    password: Option<&Zeroizing<String>>,
) -> Result<()> {
    if cli.signature_file.is_some() {
        return Err(Error::Usage(
            "Custom signature file (-x) not supported with multiple message files".into(),
        ));
    }

    let options = apply_sign_options(
        SignOptions::builder(setup.secret_key_file, std::path::Path::new("")),
        cli,
        setup,
    )
    .build();

    sign_multiple_files_with_key(
        message_files,
        setup.seckey,
        &options,
        password.map(|p| p.as_bytes()),
        #[cfg(feature = "parallel")]
        cli.sequential,
        #[cfg(not(feature = "parallel"))]
        true,
    )?;

    save_password_to_credential_store(
        setup.credential_id,
        password,
        cli.save_password,
        cli.quiet,
        None,
    );

    Ok(())
}

fn handle_verify(cli: &Cli) -> Result<i32> {
    let message_files = cli.all_message_files();

    // Validate required arguments
    if message_files.is_empty() {
        return Err(Error::Usage(
            "Message file (-m) is required for verification".into(),
        ));
    }

    // Verification never decrypts a key, so --password-file has no effect.
    if cli.password_file.is_some() {
        return Err(Error::Usage(
            "--password-file is not applicable to verify operations".into(),
        ));
    }

    // Get public key source: -p, -P, or ./minisign2.pub or ./minisign.pub
    let default_pk = Cli::select_default_public_key();
    let public_key = if let Some(ref pk_file) = cli.public_key_file {
        PublicKeySource::File(pk_file.as_path())
    } else if let Some(ref pk_base64) = cli.public_key_base64 {
        PublicKeySource::Base64(pk_base64)
    } else if let Some(ref default_pk) = default_pk {
        // The current directory may come from the same source as the message.
        if !cli.quiet {
            eprintln!(
                "Warning: no public key given (-p or -P); using {} \
                 from the current directory",
                sanitised_path_display(default_pk)
            );
        }
        PublicKeySource::File(default_pk)
    } else {
        return Err(Error::Usage(
            "Public key is required for verification. Use -p <file> or -P <key>".into(),
        ));
    };
    // Parse the key once so the signature suffix and the verification use the same key.
    let pubkey = load_public_key(&public_key)?;
    let key_algorithm = pubkey.algorithm();
    let hint_ed25519 = ed25519_hint_applies(cli, default_pk.as_deref());

    if message_files.len() == 1 {
        // Single file path - preserve original behavior and output format
        let message_file = &message_files[0];

        // Get signature file path
        let default_signature = Cli::default_signature_path_for(message_file, key_algorithm)?;
        let signature_file = cli.signature_file.as_ref().unwrap_or(&default_signature);
        if cli.signature_file.is_none() && hint_ed25519 {
            hint_ed25519_signature(message_file, &default_signature)?;
        }

        let options = VerifyOptions::builder(public_key, signature_file, message_file)
            .output(cli.output)
            .quiet(cli.quiet)
            .force_prehashed(cli.prehashed)
            .build();

        let mut result = match verify_single(&pubkey, &options, cli.quiet, hint_ed25519)? {
            ControlFlow::Continue(result) => result,
            ControlFlow::Break(exit_code) => return Ok(exit_code),
        };

        // Handle output modes
        if cli.output {
            // -o: emit the content captured during verification — not a second read from disk.
            if let Some(source) = result.take_message_output() {
                source
                    .write_to(&mut io::stdout())
                    .map_err(|e| Error::Io(format!("failed to write to stdout: {e}")))?;
            }
        } else if cli.pretty_quiet {
            // -Q: Only show trusted comment
            println!("{}", result.trusted_comment());
        } else if !cli.quiet {
            // Normal output
            println!(
                "Verified with key: {} ({})",
                result.key_id(),
                result.key_id_words()
            );
            println!("Signature and comment signature verified");
            println!("Trusted comment: {}", result.trusted_comment());
        }
    } else {
        // Multiple files path - use multi-file API
        if cli.signature_file.is_some() {
            return Err(Error::Usage(
                "Custom signature file (-x) not supported with multiple message files".into(),
            ));
        }

        if cli.output {
            return Err(Error::Usage(
                "Output flag (-o) not supported with multiple message files".into(),
            ));
        }

        let options = VerifyOptions::builder(
            public_key,
            std::path::Path::new(""),
            std::path::Path::new(""),
        )
        .output(cli.output)
        .quiet(cli.quiet)
        .force_prehashed(cli.prehashed)
        .build();

        verify_multiple_files_with_key(
            message_files.into_owned(),
            &pubkey,
            &options,
            #[cfg(feature = "parallel")]
            cli.sequential,
            #[cfg(not(feature = "parallel"))]
            true,
        )?;
    }

    Ok(0)
}

/// As in C, hint at ./minisign.pub only when the default chose ./minisign2.pub and
/// ./minisign.pub exists.
fn ed25519_hint_applies(cli: &Cli, default_pk: Option<&std::path::Path>) -> bool {
    !cli.quiet
        && cli.public_key_file.is_none()
        && cli.public_key_base64.is_none()
        && default_pk == Some(Cli::default_public_key_path_for(KeyAlgorithm::SlhDsa).as_path())
        && Cli::default_public_key_path_for(KeyAlgorithm::Ed25519).exists()
}

/// Verify one file. A signature that does not verify gives `Break` with the exit
/// code after C's messages: none in quiet mode, and a hint at ./minisign.pub when
/// the default SLH-DSA public key meets an Ed25519 signature.
fn verify_single(
    pubkey: &PubkeyStruct,
    options: &VerifyOptions<'_>,
    quiet: bool,
    hint_ed25519: bool,
) -> Result<ControlFlow<i32, minisign::ops::VerifyResult>> {
    match verify_with_key(pubkey, options) {
        Err(
            Error::VerificationFailed
            | Error::LegacySignatureRejected
            | Error::AlgorithmMismatch { .. },
        ) if quiet => Ok(ControlFlow::Break(VERIFICATION_FAILED_EXIT_CODE)),
        Err(
            e @ Error::AlgorithmMismatch {
                signature: KeyAlgorithm::Ed25519,
                ..
            },
        ) if hint_ed25519 => {
            eprintln!("{e}");
            eprintln!("Try again with -p minisign.pub");
            Ok(ControlFlow::Break(VERIFICATION_FAILED_EXIT_CODE))
        }
        result => result.map(ControlFlow::Continue),
    }
}

/// Name the Ed25519 public key when the default SLH-DSA key has no signature to
/// check but an Ed25519 signature exists, as C minisign does.
fn hint_ed25519_signature(
    message_file: &std::path::Path,
    default_signature: &std::path::Path,
) -> Result<()> {
    let ed25519_signature = Cli::default_signature_path_for(message_file, KeyAlgorithm::Ed25519)?;
    if !default_signature.exists() && ed25519_signature.exists() {
        eprintln!(
            "To verify {}'s Ed25519 signature, add -p minisign.pub",
            sanitised_path_display(message_file)
        );
    }
    Ok(())
}

fn handle_recreate(cli: &Cli) -> Result<i32> {
    // Reject -W flag for recreate operation
    // -W is documented as "generate and change only" in cli.rs
    if cli.no_password {
        return Err(Error::Usage(
            "-W (--no-password) is not supported for recreate operation. \
             Use -K (--change-password) with -W to remove password first."
                .into(),
        ));
    }

    // Get secret key path
    let secret_key_file = &resolve_secret_key(cli, cli.ed25519)?;

    // Load the key to check if it's encrypted
    let seckey = load_secret_key(secret_key_file)?;
    require_ed25519_if(cli.ed25519, &seckey)?;
    seckey.check_kdf_budget()?;

    // Get public key path: the default name follows the key algorithm
    let default_public_key = Cli::default_public_key_path_for(seckey.algorithm());
    let public_key_file = cli.public_key_file.as_ref().unwrap_or(&default_public_key);
    let credential_id = seckey.credential_id();

    // Get password: check credential store first, then prompt if needed
    let password = if seckey.is_encrypted() {
        Some(get_password_with_credential_store(
            &credential_id,
            "Password: ",
            cli.quiet,
            cli.password_file.as_deref(),
        )?)
    } else {
        None
    };

    let options = RecreateOptions::new(
        secret_key_file,
        public_key_file,
        cli.untrusted_comment.as_deref(),
        cli.force,
    );

    let result = recreate_with_key(&seckey, &options, password.as_ref().map(|p| p.as_bytes()))?;

    if !cli.quiet {
        println!(
            "Public key recreated as {}",
            sanitised_path_display(result.public_key_file())
        );
    }

    if cli.forget_password {
        forget_password_with_feedback(&credential_id, cli.quiet)?;
    }

    Ok(0)
}

fn handle_change(cli: &Cli) -> Result<i32> {
    // Get secret key path
    let secret_key_file = &resolve_secret_key(cli, cli.ed25519)?;

    // Load the key to get credential ID and check if it's encrypted
    let seckey = load_secret_key(secret_key_file)?;
    require_ed25519_if(cli.ed25519, &seckey)?;
    let old_credential_id = seckey.credential_id();

    // Handle --forget-password (standalone usage)
    if cli.forget_password {
        return forget_password_with_feedback(&old_credential_id, cli.quiet).map(|()| 0);
    }

    seckey.check_kdf_budget()?;

    // --password-file holds the current password only; the new one comes from
    // --new-password-file or the prompt.
    if cli.password_file.is_some() {
        if !seckey.is_encrypted() {
            return Err(Error::Usage(
                "the key is not encrypted, so -K takes no --password-file; \
                 use --new-password-file to set a password"
                    .into(),
            ));
        }
        if !cli.no_password && cli.new_password_file.is_none() {
            return Err(Error::Usage(
                "--password-file supplies the current password only; \
                 pass --new-password-file for the new password, or -W to remove it"
                    .into(),
            ));
        }
    }

    // Get current password: check credential store first, then prompt if needed
    let current_password = if seckey.is_encrypted() {
        Some(get_password_with_credential_store(
            &old_credential_id,
            "Current password: ",
            cli.quiet,
            cli.password_file.as_deref(),
        )?)
    } else {
        None
    };

    // Prompt for new password with confirmation based on -W flag
    // -W means "don't use a new password" (remove encryption)
    let new_password = if cli.no_password {
        None
    } else {
        Some(prompt_password_with_confirmation(
            cli.new_password_file.as_deref(),
        )?)
    };

    debug_assert!(
        !cli.no_password || new_password.is_none(),
        "no_password flag set but new_password is Some — logic invariant violated"
    );
    let options = ChangeOptions::builder(secret_key_file)
        .remove_password(cli.no_password)
        .force_weak_kdf(resolve_force_weak_kdf(cli))
        .build();

    let result = change_with_key(
        &options,
        &seckey,
        current_password.as_ref().map(|p| p.as_bytes()),
        new_password.as_ref().map(|p| p.as_bytes()),
    )?;

    // Delete old credential entry if password changed (credential_id changes with new password)
    if seckey.is_encrypted() && old_credential_id != result.credential_id() {
        let _ = minisign::credential_store::forget_password(&old_credential_id);
    }

    save_password_to_credential_store(
        result.credential_id(),
        new_password.as_ref(),
        cli.save_password,
        cli.quiet,
        None,
    );

    if !cli.quiet {
        println!(
            "Password changed for {}",
            sanitised_path_display(result.secret_key_file())
        );
    }

    Ok(0)
}

/// Display the signature inspection result
fn display_signature_inspect_result(result: &SignatureInspectResult) {
    use minisign::signature::SignatureAlgorithm;

    println!("Signature Information:");
    println!("├─ Key ID: {}", result.key_id());
    println!("├─ Key ID (words): {}", result.key_id_words());

    let algorithm_desc = match result.algorithm() {
        SignatureAlgorithm::Normal => "Normal (Ed25519)",
        SignatureAlgorithm::Prehashed => "Prehashed (Blake2b-512)",
        SignatureAlgorithm::SlhDsa => "SLH-DSA (SHA-256 and trusted comment)",
    };
    println!("└─ Algorithm: {algorithm_desc}");
}

fn format_credential_status(status: &CredentialStatus) -> &'static str {
    match status {
        CredentialStatus::Saved => "Yes",
        CredentialStatus::NotSaved => "No",
        CredentialStatus::Unavailable(_) => "Unknown (credential store unavailable)",
    }
}

/// Display the inspection result.
///
/// `key_id_known` must be `true` when the key ID has been resolved (i.e. the
/// key is unencrypted or has been decrypted by the caller). When `false` and
/// the key type is `SecretEncrypted`, the display shows a placeholder instead
/// of the raw (zeroed) keynum bytes.
fn display_inspect_result(result: &InspectResult, key_id_known: bool) {
    // Display security level prominently first (for secret keys)
    if let Some(security_level) = result.security_level() {
        match security_level {
            SecurityLevel::High => println!("Security Level: HIGH [OK]\n"),
            SecurityLevel::Medium => println!("Security Level: MEDIUM [WARNING]\n"),
            SecurityLevel::Low => println!("Security Level: LOW [CRITICAL]\n"),
            SecurityLevel::None => println!("Security Level: NONE (UNENCRYPTED) [WARNING]\n"),
            SecurityLevel::Unsupported => {
                println!("Security Level: UNSUPPORTED (exceeds KDF memory budget) [ERROR]\n");
            }
        }
    }

    // Display key information
    println!("Key Information:");
    println!("├─ Algorithm: {}", result.algorithm());

    // For encrypted secret keys whose password has not been supplied, the key
    // ID is unknown (the stored keynum bytes are zeroed, not the real keynum).
    if result.key_type() == KeyType::SecretEncrypted && !key_id_known {
        println!("├─ Key ID: [encrypted - password required]");
        println!("├─ Key ID (words): [encrypted]");
    } else {
        println!("├─ Key ID: {}", result.key_id());
        println!("├─ Key ID (words): {}", result.key_id_words());
    }

    // Display credential ID for secret keys
    if let Some(credential_id) = result.credential_id() {
        println!("├─ Credential ID: {credential_id}");
    }

    match result.key_type() {
        KeyType::SecretEncrypted => {
            println!("├─ Encrypted: Yes");
            println!("├─ KDF Algorithm: Scrypt");
            println!(
                "├─ Password saved: {}",
                format_credential_status(result.password_saved())
            );

            if let Some(kdf) = result.kdf_info() {
                println!("└─ KDF Parameters:");
                println!(
                    "   ├─ opslimit: {} (N=2^{}, r={}, p={})",
                    kdf.opslimit(),
                    kdf.log_n(),
                    kdf.r(),
                    kdf.p()
                );
                println!(
                    "   ├─ memlimit: {} ({} MB)",
                    kdf.memlimit(),
                    kdf.memlimit() / 1_048_576
                );

                if result.security_level() == Some(SecurityLevel::Unsupported) {
                    println!(
                        "   └─ Creation: Exceeds the supported KDF memory budget; this key cannot be decrypted"
                    );
                } else if kdf.is_fallback() {
                    println!("   ├─ Creation: Fallback (reduced parameters)");
                    if let Some(multiplier) = kdf.weakness_multiplier() {
                        println!(
                            "   └─ Brute-force resistance: {multiplier}x weaker than production strength"
                        );
                    }
                } else {
                    println!("   └─ Creation: Normal (production parameters)");
                }

                // Add recommendation for weak keys
                if result.security_level() == Some(SecurityLevel::Low) {
                    println!();
                    println!(
                        "*** RECOMMENDATION: Regenerate this key on a system with >=2GB RAM for full security."
                    );
                }
            }
        }
        KeyType::SecretUnencrypted => {
            println!("├─ Encrypted: No");
            println!(
                "└─ Password saved: {}",
                format_credential_status(result.password_saved())
            );
            println!();
            println!("*** WARNING: This key is stored in plaintext.");
            println!("   Anyone with file access can use it without a password.");
        }
        KeyType::Public => {
            println!("└─ Type: {} Public Key", result.algorithm());
        }
    }
}

fn build_inspect_options(path: &std::path::Path, no_decrypt: bool) -> InspectOptions<'_> {
    let opts = InspectOptions::new(path);
    if no_decrypt {
        opts.skip_credential_store_check()
    } else {
        opts
    }
}

fn handle_inspect(cli: &Cli) -> Result<i32> {
    // Check if we're inspecting a signature file
    if let Some(ref sig_file) = cli.signature_file {
        let result = inspect_signature(sig_file)?;

        println!("Inspecting: {}\n", sanitised_path_display(sig_file));
        display_signature_inspect_result(&result);
        return Ok(0);
    }

    // Determine the source key file path first (before any credential store access)
    // Priority: -s (secret key), -p (public key file), -P (public key base64), then default secret key
    let default_secret_key = Cli::select_default_secret_key(false)?;
    let key_file_path: Option<&std::path::Path> = if cli.secret_key_file.is_some() {
        cli.secret_key_file.as_deref()
    } else if cli.public_key_file.is_some() {
        cli.public_key_file.as_deref()
    } else if cli.public_key_base64.is_none() {
        Some(default_secret_key.as_path())
    } else {
        None
    };

    // Handle --forget-password before calling inspect() to avoid a spurious
    // credential store read (which triggers a macOS Keychain prompt on its own).
    if cli.forget_password
        && let Some(path) = key_file_path
    {
        let seckey = load_secret_key(path)?;
        let credential_id = seckey.credential_id();
        return forget_password_with_feedback(&credential_id, cli.quiet).map(|()| 0);
    }

    let (mut result, source_description, key_file_path) =
        if let Some(ref sk_file) = cli.secret_key_file {
            let options = build_inspect_options(sk_file.as_path(), cli.no_decrypt);
            (
                inspect(&options)?,
                format!("Inspecting: {}", sanitised_path_display(sk_file)),
                Some(sk_file.as_path()),
            )
        } else if let Some(ref pk_file) = cli.public_key_file {
            let options = build_inspect_options(pk_file.as_path(), cli.no_decrypt);
            (
                inspect(&options)?,
                format!("Inspecting: {}", sanitised_path_display(pk_file)),
                Some(pk_file.as_path()),
            )
        } else if let Some(ref pk_base64) = cli.public_key_base64 {
            // Inspect public key from base64 string
            (
                inspect_base64(pk_base64)?,
                "Inspecting: public key from command line (-P)".to_string(),
                None,
            )
        } else {
            // Default to secret key path
            let options = build_inspect_options(&default_secret_key, cli.no_decrypt);
            (
                inspect(&options)?,
                format!(
                    "Inspecting: {} (default)",
                    sanitised_path_display(&default_secret_key)
                ),
                Some(default_secret_key.as_path()),
            )
        };

    // Smart decryption: If key is encrypted and --no-decrypt is not set, get password and decrypt.
    // key_type == SecretEncrypted is the authoritative encrypted check; no need to compare keynum
    // bytes against ENCRYPTED_KEYNUM_PLACEHOLDER (which are zeroed by coincidence, not design).
    let mut decrypted = false;
    if result.key_type() == KeyType::SecretEncrypted
        && !cli.no_decrypt
        && let Some(path) = key_file_path
    {
        // Load secret key to get credential ID for credential store lookup
        let seckey = load_secret_key(path)?;
        seckey.check_kdf_budget()?;
        let credential_id = seckey.credential_id();

        // Try credential store first, then prompt if needed
        let password = get_password_with_credential_store(
            &credential_id,
            "Password: ",
            cli.quiet,
            cli.password_file.as_deref(),
        )?;

        result = inspect_private_with_key(&seckey, password.as_bytes())?;
        decrypted = true;

        // Save password to credential store if requested
        save_password_to_credential_store(
            &credential_id,
            Some(&password),
            cli.save_password,
            cli.quiet,
            None,
        );
    }

    // Display the source
    if decrypted {
        println!("{source_description} (decrypted)\n");
    } else {
        println!("{source_description}\n");
    }

    display_inspect_result(
        &result,
        decrypted || result.key_type() != KeyType::SecretEncrypted,
    );

    Ok(0)
}

/// Check if stdin is a terminal (interactive mode)
fn is_interactive() -> bool {
    io::stdin().is_terminal()
}

/// Resolve `--force-weak-kdf` flag, gated to debug builds only.
///
/// In release builds this always returns `false`, preventing accidental use
/// of weak KDF parameters in production.
fn resolve_force_weak_kdf(cli: &Cli) -> bool {
    cfg!(debug_assertions) && cli.force_weak_kdf
}

/// Open a password file for reading without blocking on special files.
///
/// On Unix, `O_NONBLOCK` makes opening a FIFO return at once instead of waiting for a
/// writer, so the caller's regular-file check on the handle runs. It does not affect
/// reads from a regular file. Symlinks are followed: container secret mounts present
/// password files as symlinks.
fn open_password_file(path: &std::path::Path) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    options.open(path)
}

/// Prompt for password using rpassword or read from file
///
/// Returns a `Zeroizing<String>` that automatically clears the password from memory when dropped.
fn prompt_password(
    prompt: &str,
    password_file: Option<&std::path::Path>,
) -> Result<Zeroizing<String>> {
    // If password file is provided, read from it
    if let Some(path) = password_file {
        eprintln!(
            "Warning: --password-file is insecure and should only be used for testing purposes."
        );
        // Open once; derive metadata from the fd to avoid TOCTOU races.
        let file = open_password_file(path)
            .map_err(|e| Error::Io(format!("Failed to open password file: {e}")))?;
        let metadata = file
            .metadata()
            .map_err(|e| Error::Io(format!("Failed to stat password file: {e}")))?;
        if !metadata.is_file() {
            return Err(Error::Io(format!(
                "Password file '{}' is not a regular file",
                sanitised_path_display(path)
            )));
        }
        let size = metadata.len();
        if size > MAX_PASSWORD_FILE_BYTES {
            return Err(Error::Io(format!(
                "Password file too large: {size} bytes exceeds maximum {MAX_PASSWORD_FILE_BYTES} bytes"
            )));
        }
        // Pre-allocate the exact capacity so read_to_end cannot reallocate,
        // which would orphan an unzeroed buffer that Zeroizing cannot wipe.
        let max = usize::try_from(MAX_PASSWORD_FILE_BYTES)
            .map_err(|e| Error::Io(format!("MAX_PASSWORD_FILE_BYTES overflow: {e}")))?;
        let mut buf = Zeroizing::new(Vec::with_capacity(max + 1));
        file.take(MAX_PASSWORD_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| Error::Io(format!("Failed to read password file: {e}")))?;
        if buf.len() > max {
            return Err(Error::Io(format!(
                "Password file too large: exceeds maximum {MAX_PASSWORD_FILE_BYTES} bytes"
            )));
        }
        let text = std::str::from_utf8(&buf)
            .map_err(|_| Error::Io("Password file contains invalid UTF-8".into()))?;
        // Strip one line ending (`\n` or `\r\n`). Other whitespace belongs to the
        // password, as it does at the interactive prompt.
        let password = text
            .strip_suffix('\n')
            .map_or(text, |line| line.strip_suffix('\r').unwrap_or(line));
        return Ok(Zeroizing::new(password.to_owned()));
    }

    // Check if we're in an interactive environment
    if !is_interactive() {
        return Err(Error::Usage(
            "Cannot prompt for password in non-interactive mode. Use -W flag to skip password or --password-file."
                .into(),
        ));
    }

    print!("{prompt}");
    io::stdout()
        .flush()
        .map_err(|e| Error::Io(format!("Failed to flush stdout: {e}")))?;

    rpassword::read_password().map(Zeroizing::new).map_err(|e| {
        if e.kind() == io::ErrorKind::Interrupted {
            Error::Interrupted
        } else {
            Error::Io(format!("Failed to read password: {e}"))
        }
    })
}

/// Prompt for password with confirmation (for key generation)
///
/// Prompts twice and validates that both entries match.
/// If reading from a password file, only prompts once (confirmation not needed for automation).
///
/// Returns a `Zeroizing<String>` that automatically clears the password from memory when dropped.
fn prompt_password_with_confirmation(
    password_file: Option<&std::path::Path>,
) -> Result<Zeroizing<String>> {
    // If reading from file, no confirmation needed
    if password_file.is_some() {
        return prompt_password("Password: ", password_file);
    }

    // Prompt twice for interactive input
    let password1 = prompt_password("Password: ", None)?;
    let password2 = prompt_password("Password (one more time): ", None)?;

    // Compare passwords (constant-time comparison to prevent timing attacks)
    let passwords_match: bool = password1.as_bytes().ct_eq(password2.as_bytes()).into();
    if !passwords_match {
        return Err(Error::PasswordMismatch);
    }

    if password1.len() < MIN_RECOMMENDED_PASSWORD_LEN {
        eprintln!(
            "Warning: short password. Consider using at least {MIN_RECOMMENDED_PASSWORD_LEN} characters."
        );
    }

    Ok(password1)
}
