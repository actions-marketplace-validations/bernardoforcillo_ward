//! Pure-Rust parser for Go `go.mod` and sibling `go.sum` SHA-256 hashes.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use crate::models::Component;
use crate::sbom::native::util::{decode_base64, encode_hex};
use crate::sbom::native::LockfileParser;
use crate::sbom::purl::normalize_purl;

/// Parses Go `go.mod` `require` directives into normalized Golang components.
#[derive(Debug, Default, Clone, Copy)]
pub struct GoModParser;

/// Parse a Go `go.sum` file into a `(module, version) -> SHA-256 hex` lookup map.
///
/// Prefers the module zip hash (`<mod> <ver> h1:<b64>`) over `/go.mod` hashes when both exist.
pub fn parse_go_sum(content: &str) -> HashMap<(String, String), String> {
    let mut hashes: HashMap<(String, String), String> = HashMap::new();
    for raw_line in content.lines() {
        let mut parts = raw_line.split_whitespace();
        let (Some(module), Some(ver_raw), Some(hash_raw)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Some(b64) = hash_raw.strip_prefix("h1:") else {
            continue;
        };
        let Some(bytes) = decode_base64(b64) else {
            continue;
        };
        let hex_hash = encode_hex(&bytes);
        if let Some(ver) = ver_raw.strip_suffix("/go.mod") {
            hashes
                .entry((module.to_string(), ver.to_string()))
                .or_insert(hex_hash);
        } else {
            hashes.insert((module.to_string(), ver_raw.to_string()), hex_hash);
        }
    }
    hashes
}

fn parse_require_entry(line: &str) -> Option<Component> {
    let cleaned = line.split("//").next().unwrap_or("").trim();
    let mut parts = cleaned.split_whitespace();
    let module = parts.next()?;
    let version = parts.next()?;
    if module.is_empty() || version.is_empty() {
        return None;
    }
    let purl = normalize_purl(Some(&format!("pkg:golang/{module}@{version}")));
    let skipped_reason = if purl.is_some() {
        None
    } else {
        Some("invalid or missing PURL".to_string())
    };
    Some(Component {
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
    })
}

impl LockfileParser for GoModParser {
    fn ecosystem(&self) -> &'static str {
        "golang"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("go.mod")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        let mut in_require_block = false;

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            if line.starts_with("require (") || line == "require(" {
                in_require_block = true;
                continue;
            }
            if in_require_block {
                if line == ")" {
                    in_require_block = false;
                    continue;
                }
                if let Some(comp) = parse_require_entry(line) {
                    out.push(comp);
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("require ") {
                if let Some(comp) = parse_require_entry(rest) {
                    out.push(comp);
                }
            }
        }
        out
    }
}
