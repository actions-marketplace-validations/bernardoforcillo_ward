//! Handler for `ward sbom verify`.

use std::process::ExitCode;

use ward_core::sbom::signature::verify_cyclonedx_payload;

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
    match verify_cyclonedx_payload(&payload, trusted.as_deref()) {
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
