//! Evidence bundle: SBOM, VEX and advisory files written side by side with a hash manifest.
//!
//! CRA Annex VII expects the SBOM to be part of the technical documentation handed to market
//! surveillance authorities on request. The bundle packages one scan's outputs so they can be
//! archived together; it does not store or transmit anything.

use std::fs;
use std::path::Path;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::error::Result;

/// Name of the manifest file written next to the bundled documents.
pub const MANIFEST_NAME: &str = "manifest.json";

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Write `files` (name, content) into `dir` plus a `manifest.json` listing each file's SHA-256.
///
/// File names must be plain names (no path separators). Returns the manifest.
pub fn write_bundle(
    dir: &Path,
    target: &str,
    generated_at: &str,
    files: &[(String, Vec<u8>)],
) -> Result<Value> {
    fs::create_dir_all(dir)?;
    let mut entries = Vec::with_capacity(files.len());
    for (name, bytes) in files {
        if name.contains(['/', '\\']) || name == MANIFEST_NAME || name.starts_with('.') {
            return Err(crate::error::WardError::Config(format!(
                "invalid bundle file name '{name}'"
            )));
        }
        fs::write(dir.join(name), bytes)?;
        entries.push(json!({
            "name": name,
            "sha256": sha256_hex(bytes),
            "bytes": bytes.len(),
        }));
    }
    let manifest = json!({
        "generator": { "name": "ward", "version": env!("CARGO_PKG_VERSION") },
        "generated_at": generated_at,
        "target": target,
        "files": entries,
    });
    fs::write(
        dir.join(MANIFEST_NAME),
        serde_json::to_string_pretty(&manifest)?,
    )?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn bundle_writes_files_and_manifest_with_matching_hashes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let files = vec![
            ("sbom.cdx.json".to_string(), b"{\"a\":1}".to_vec()),
            ("vex.json".to_string(), b"{}".to_vec()),
        ];
        let manifest =
            write_bundle(dir.path(), ".", "2026-01-01T00:00:00Z", &files).expect("write");
        assert_eq!(manifest["files"].as_array().map(Vec::len), Some(2));
        let on_disk = fs::read(dir.path().join("sbom.cdx.json")).expect("read");
        assert_eq!(manifest["files"][0]["sha256"], sha256_hex(&on_disk));
        assert!(dir.path().join(MANIFEST_NAME).is_file());
    }

    #[test]
    fn path_traversal_names_are_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        for bad in ["../x.json", "a/b.json", "manifest.json", ".hidden"] {
            let files = vec![(bad.to_string(), vec![])];
            assert!(write_bundle(dir.path(), ".", "t", &files).is_err(), "{bad}");
        }
    }
}
