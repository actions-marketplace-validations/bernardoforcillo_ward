//! Handler for `ward sbom verify`.

use std::process::ExitCode;

use ward_core::sbom::signature::{DETACHED_SUFFIX, verify_cyclonedx_payload, verify_detached};

use crate::cli::VerifyArgs;
use crate::commands::exit_with;

/// Execute `ward sbom verify`.
pub fn run(args: VerifyArgs) -> ExitCode {
    let payload = match std::fs::read_to_string(&args.file) {
        Ok(p) => p,
        Err(err) => {
            return exit_with(
                2,
                Some(&format!("cannot read '{}': {err}", args.file.display())),
            );
        }
    };
    let trusted = match args.public_key.as_deref().map(std::fs::read_to_string) {
        Some(Ok(pem)) => Some(pem),
        Some(Err(err)) => return exit_with(2, Some(&format!("cannot read public key: {err}"))),
        None => None,
    };
    // A `<file>.sig` companion means a detached signature (OpenVEX, CSAF, bundle manifest);
    // otherwise the signature is embedded in the CycloneDX document.
    let mut sig_path = args.file.as_os_str().to_owned();
    sig_path.push(DETACHED_SUFFIX);
    let verification = match std::fs::read_to_string(&sig_path) {
        Ok(sig) => verify_detached(payload.as_bytes(), &sig, trusted.as_deref()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            verify_cyclonedx_payload(&payload, trusted.as_deref())
        }
        Err(err) => return exit_with(2, Some(&format!("cannot read signature file: {err}"))),
    };
    match verification {
        Ok(v) if v.trusted => {
            println!(
                "OK: valid Ed25519 signature from the trusted key ({}).",
                v.public_key
            );
            ExitCode::SUCCESS
        }
        Ok(v) => {
            println!(
                "OK (integrity only): valid against the embedded key {}. Pass --public-key to confirm the signer.",
                v.public_key
            );
            ExitCode::SUCCESS
        }
        Err(err) => exit_with(1, Some(&err.to_string())),
    }
}
