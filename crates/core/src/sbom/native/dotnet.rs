//! Pure-Rust parser for .NET NuGet `packages.lock.json` with hashes and dependency graph.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use serde_json::Value;

use crate::models::Component;
use crate::sbom::native::util::push_unique;
use crate::sbom::native::LockfileParser;
use crate::sbom::purl::normalize_purl;

/// Parses .NET `packages.lock.json` into normalized NuGet components with dependency edges.
#[derive(Debug, Default, Clone, Copy)]
pub struct NugetLockParser;

impl LockfileParser for NugetLockParser {
    fn ecosystem(&self) -> &'static str {
        "nuget"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("packages.lock.json")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
            return Vec::new();
        };
        let Some(frameworks) = root.get("dependencies").and_then(Value::as_object) else {
            return Vec::new();
        };

        let mut parsed: Vec<(Component, Vec<String>)> = Vec::new();
        let mut name_to_ref: HashMap<String, String> = HashMap::new();

        for (_tfm, pkgs_val) in frameworks {
            let Some(pkgs) = pkgs_val.as_object() else {
                continue;
            };
            for (name, meta) in pkgs {
                let Some(version) = meta.get("resolved").and_then(Value::as_str) else {
                    continue;
                };
                if name.is_empty() || version.is_empty() {
                    continue;
                }
                let purl = normalize_purl(Some(&format!("pkg:nuget/{name}@{version}")));
                let mut hashes = BTreeMap::new();
                if let Some(hash) = meta.get("contentHash").and_then(Value::as_str) {
                    if let Some(bytes) = crate::sbom::native::util::decode_base64(hash) {
                        if !bytes.is_empty() {
                            hashes.insert(
                                "SHA-512".to_string(),
                                crate::sbom::native::util::encode_hex(&bytes),
                            );
                        }
                    }
                }
                let dep_names: Vec<String> = meta
                    .get("dependencies")
                    .and_then(Value::as_object)
                    .map(|m| m.keys().map(|k| k.to_ascii_lowercase()).collect())
                    .unwrap_or_default();
                let skipped_reason = if purl.is_some() {
                    None
                } else {
                    Some("invalid or missing PURL".to_string())
                };
                if let Some(ref p) = purl {
                    name_to_ref.insert(name.to_ascii_lowercase(), p.clone());
                }
                parsed.push((
                    Component {
                        component_type: "library".to_string(),
                        bom_ref: purl.clone(),
                        name: name.clone(),
                        version: Some(version.to_string()),
                        purl,
                        supplier: None,
                        licenses: Vec::new(),
                        hashes,
                        dependencies: Vec::new(),
                        properties: BTreeMap::new(),
                        skipped_reason,
                    },
                    dep_names,
                ));
            }
        }

        let mut out = Vec::with_capacity(parsed.len());
        for (mut comp, dep_names) in parsed {
            let self_ref = comp.bom_ref.clone().or_else(|| comp.purl.clone());
            for dep in dep_names {
                if let Some(target_ref) = name_to_ref.get(&dep) {
                    if self_ref.as_deref() != Some(target_ref.as_str()) {
                        push_unique(&mut comp.dependencies, target_ref.clone());
                    }
                }
            }
            out.push(comp);
        }
        out
    }
}
