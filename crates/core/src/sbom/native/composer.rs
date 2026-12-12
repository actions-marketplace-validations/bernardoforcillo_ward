//! Pure-Rust parser for PHP `composer.lock` with SHA-1 hashes, licenses, and `require` graph.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use serde_json::Value;

use crate::models::{Component, SbomEntity};
use crate::sbom::native::util::{normalize_vcs_url, push_unique, VCS_URL_PROP};
use crate::sbom::native::LockfileParser;
use crate::sbom::purl::normalize_purl;

/// Parses PHP `composer.lock` files into normalized Composer components with dependency edges.
#[derive(Debug, Default, Clone, Copy)]
pub struct ComposerLockParser;

impl LockfileParser for ComposerLockParser {
    fn ecosystem(&self) -> &'static str {
        "composer"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("composer.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
            return Vec::new();
        };
        let mut parsed: Vec<(Component, Vec<String>)> = Vec::new();
        let mut name_to_ref: HashMap<String, String> = HashMap::new();

        for key in ["packages", "packages-dev"] {
            let Some(items) = root.get(key).and_then(Value::as_array) else {
                continue;
            };
            for item in items {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let (Some(name), Some(version)) = (
                    obj.get("name").and_then(Value::as_str),
                    obj.get("version").and_then(Value::as_str),
                ) else {
                    continue;
                };
                let clean_ver = version.trim_start_matches(['v', 'V']);
                let purl = normalize_purl(Some(&format!("pkg:composer/{name}@{clean_ver}")));
                let mut hashes = BTreeMap::new();
                if let Some(shasum) = obj
                    .get("dist")
                    .and_then(|d| d.get("shasum"))
                    .and_then(Value::as_str)
                {
                    if !shasum.is_empty() {
                        hashes.insert("SHA-1".to_string(), shasum.to_string());
                    }
                }
                let licenses: Vec<String> = obj
                    .get("license")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(ToString::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let requires: Vec<String> = obj
                    .get("require")
                    .and_then(Value::as_object)
                    .map(|req| {
                        req.keys()
                            .filter(|k| {
                                let lower = k.to_ascii_lowercase();
                                lower != "php"
                                    && !lower.starts_with("ext-")
                                    && !lower.starts_with("lib-")
                                    && !lower.starts_with("composer-")
                            })
                            .map(|k| k.to_ascii_lowercase())
                            .collect()
                    })
                    .unwrap_or_default();
                let skipped_reason = if purl.is_some() {
                    None
                } else {
                    Some("invalid or missing PURL".to_string())
                };
                if let Some(ref p) = purl {
                    name_to_ref.insert(name.to_ascii_lowercase(), p.clone());
                }
                let supplier = obj
                    .get("authors")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(Value::as_object)
                    .and_then(|a| {
                        let a_name = a.get("name").and_then(Value::as_str)?.trim();
                        if a_name.is_empty() {
                            return None;
                        }
                        Some(SbomEntity {
                            name: a_name.to_string(),
                            email: a
                                .get("email")
                                .and_then(Value::as_str)
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty()),
                            url: a
                                .get("homepage")
                                .and_then(Value::as_str)
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty()),
                        })
                    });
                let mut properties = BTreeMap::new();
                if let Some(vcs) = obj
                    .get("source")
                    .and_then(|s| s.get("url"))
                    .and_then(Value::as_str)
                    .and_then(normalize_vcs_url)
                {
                    properties.insert(VCS_URL_PROP.to_string(), vcs);
                }
                parsed.push((
                    Component {
                        component_type: "library".to_string(),
                        bom_ref: purl.clone(),
                        name: name.to_string(),
                        version: Some(clean_ver.to_string()),
                        purl,
                        supplier,
                        licenses,
                        hashes,
                        dependencies: Vec::new(),
                        properties,
                        skipped_reason,
                    },
                    requires,
                ));
            }
        }

        let mut out = Vec::with_capacity(parsed.len());
        for (mut comp, requires) in parsed {
            let self_ref = comp.bom_ref.clone().or_else(|| comp.purl.clone());
            for req in requires {
                if let Some(target_ref) = name_to_ref.get(&req) {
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
