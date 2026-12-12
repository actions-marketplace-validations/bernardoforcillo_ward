//! Pure-Rust compiled binary dependency analyzer (Go `BuildInfo` and Rust `cargo-auditable`).

use std::collections::BTreeMap;
use std::io::Read;

use flate2::read::ZlibDecoder;
use serde_json::Value;

use crate::models::Component;
use crate::sbom::purl::normalize_purl;

/// Return `true` if `bytes` begins with ELF, PE, or Mach-O executable magic bytes.
pub fn is_executable_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let head = &bytes[..4];
    head == b"\x7fELF"
        || &bytes[..2] == b"MZ"
        || head == [0xFE, 0xED, 0xFA, 0xCE]
        || head == [0xFE, 0xED, 0xFA, 0xCF]
        || head == [0xCE, 0xFA, 0xED, 0xFE]
        || head == [0xCF, 0xFA, 0xED, 0xFE]
        || head == [0xCA, 0xFE, 0xBA, 0xBE]
}

fn valid_go_module_path(module: &str) -> bool {
    !module.is_empty()
        && module.contains('.')
        && module.contains('/')
        && module
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/' | b'-' | b'_' | b'~'))
}

fn valid_go_version(ver: &str) -> bool {
    ver.starts_with('v')
        && ver.len() >= 2
        && ver.as_bytes()[1].is_ascii_digit()
        && ver
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

/// Extract Go module dependencies embedded in compiled Go binaries (`runtime/debug.BuildInfo`).
pub fn extract_go_buildinfo(bytes: &[u8]) -> Vec<Component> {
    let mut out = Vec::new();
    let needle = b"dep\t";
    let mut pos = 0;

    while pos + needle.len() < bytes.len() {
        let Some(rel) = bytes[pos..].windows(needle.len()).position(|w| w == needle) else {
            break;
        };
        let start = pos + rel;
        let end = bytes[start..]
            .iter()
            .position(|&b| b == b'\n' || b == 0)
            .map(|e| start + e)
            .unwrap_or_else(|| (start + 256).min(bytes.len()));

        if let Ok(line) = std::str::from_utf8(&bytes[start..end]) {
            let mut parts = line.split('\t');
            if parts.next() == Some("dep") {
                if let (Some(module), Some(version)) = (parts.next(), parts.next()) {
                    if valid_go_module_path(module) && valid_go_version(version) {
                        let purl = normalize_purl(Some(&format!("pkg:golang/{module}@{version}")));
                        let skipped_reason = if purl.is_some() {
                            None
                        } else {
                            Some("invalid or missing PURL".to_string())
                        };
                        out.push(Component {
                            component_type: "library".to_string(),
                            bom_ref: purl.clone(),
                            name: module.to_string(),
                            version: Some(version.to_string()),
                            purl,
                            supplier: None,
                            licenses: Vec::new(),
                            hashes: BTreeMap::new(),
                            dependencies: Vec::new(),
                            properties: BTreeMap::new(),
                            skipped_reason,
                        });
                    }
                }
            }
        }
        pos = end.saturating_add(1);
    }

    out
}

fn parse_auditable_json(json_bytes: &[u8]) -> Vec<Component> {
    let Ok(Value::Object(root)) = serde_json::from_slice::<Value>(json_bytes) else {
        return Vec::new();
    };
    let Some(packages) = root.get("packages").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for pkg in packages {
        let (Some(name), Some(version)) = (
            pkg.get("name").and_then(Value::as_str),
            pkg.get("version").and_then(Value::as_str),
        ) else {
            continue;
        };
        if name.is_empty() || version.is_empty() {
            continue;
        }
        let purl = normalize_purl(Some(&format!("pkg:cargo/{name}@{version}")));
        let skipped_reason = if purl.is_some() {
            None
        } else {
            Some("invalid or missing PURL".to_string())
        };
        out.push(Component {
            component_type: "library".to_string(),
            bom_ref: purl.clone(),
            name: name.to_string(),
            version: Some(version.to_string()),
            purl,
            supplier: None,
            licenses: Vec::new(),
            hashes: BTreeMap::new(),
            dependencies: Vec::new(),
            properties: BTreeMap::new(),
            skipped_reason,
        });
    }
    out
}

/// Extract Rust crate dependencies from `cargo-auditable` JSON or zlib-compressed audit payloads.
pub fn extract_rust_auditable(bytes: &[u8]) -> Vec<Component> {
    // 1. Direct uncompressed `{"packages":[...` payload (e.g. fixtures or uncompressed sections).
    let marker = b"{\"packages\":[";
    if let Some(start) = bytes.windows(marker.len()).position(|w| w == marker) {
        let slice = &bytes[start..];
        let mut de = serde_json::Deserializer::from_slice(slice).into_iter::<Value>();
        if let Some(Ok(val)) = de.next() {
            if let Ok(raw) = serde_json::to_vec(&val) {
                let parsed = parse_auditable_json(&raw);
                if !parsed.is_empty() {
                    return parsed;
                }
            }
        }
    }

    // 2. Zlib-compressed `.dep-v0` section (standard `cargo-auditable` encoding).
    // Zlib headers typically start with 0x78 0x9C, 0x78 0xDA, or 0x78 0x01.
    for idx in 0..bytes.len().saturating_sub(8) {
        if bytes[idx] == 0x78 && matches!(bytes[idx + 1], 0x9C | 0xDA | 0x01) {
            let mut decoder = ZlibDecoder::new(&bytes[idx..]);
            let mut decoded = Vec::new();
            // Cap decompression to 4 MiB to prevent zip-bomb abuse on untrusted binaries.
            if decoder
                .by_ref()
                .take(4 * 1024 * 1024)
                .read_to_end(&mut decoded)
                .is_ok()
                && decoded.starts_with(marker)
            {
                let parsed = parse_auditable_json(&decoded);
                if !parsed.is_empty() {
                    return parsed;
                }
            }
        }
    }

    Vec::new()
}

/// Inspect a compiled binary (Go or Rust `cargo-auditable`) and return extracted components.
pub fn inspect_binary_bytes(bytes: &[u8]) -> Vec<Component> {
    let mut out = extract_go_buildinfo(bytes);
    out.extend(extract_rust_auditable(bytes));
    out
}
