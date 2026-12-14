//! Subcommand handlers and shared CLI helpers.

pub mod doctor;
pub mod kev;
pub mod report;
pub mod scan;
pub mod verify;

use std::process::ExitCode;

/// Print an optional error message to stderr and return the given exit code.
pub fn exit_with(code: u8, message: Option<&str>) -> ExitCode {
    if let Some(msg) = message {
        eprintln!("{msg}");
    }
    ExitCode::from(code)
}

/// Environment variable holding an Ed25519 PKCS#8 PEM private key (contents, not a path).
pub const SIGN_KEY_ENV: &str = "WARD_SBOM_SIGN_KEY";

/// Load the optional SBOM signing key from `--sbom-sign-key <PATH>` or `WARD_SBOM_SIGN_KEY`.
pub fn load_sign_key(path: Option<&std::path::Path>) -> Result<Option<String>, String> {
    if let Some(path) = path {
        return std::fs::read_to_string(path)
            .map(Some)
            .map_err(|e| format!("cannot read signing key '{}': {e}", path.display()));
    }
    Ok(std::env::var(SIGN_KEY_ENV)
        .ok()
        .filter(|v| !v.trim().is_empty()))
}

/// Whether `format` is a CycloneDX document that can carry a JSF signature.
pub fn is_signable(format: ward_core::models::OutputFormat) -> bool {
    use ward_core::models::OutputFormat;
    matches!(format, OutputFormat::Cyclonedx | OutputFormat::Vex)
}

/// Sign `payload` when a key is configured and the format supports it; otherwise pass it through.
pub fn sign_payload(
    payload: String,
    format: ward_core::models::OutputFormat,
    key: Option<&str>,
) -> Result<String, String> {
    match key {
        Some(pem) if is_signable(format) => {
            ward_core::sbom::signature::sign_cyclonedx_payload(&payload, pem)
                .map_err(|e| e.to_string())
        }
        _ => Ok(payload),
    }
}
