//! Pure-Rust parser for C/C++ `vcpkg.json` manifests.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;

use crate::models::Component;
use crate::sbom::native::util::make_library_component;
use crate::sbom::native::LockfileParser;

/// Parses C/C++ `vcpkg.json` manifests (pinned `overrides` and versioned `dependencies`).
#[derive(Debug, Default, Clone, Copy)]
pub struct VcpkgManifestParser;

impl LockfileParser for VcpkgManifestParser {
    fn ecosystem(&self) -> &'static str {
        "vcpkg"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("vcpkg.json")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
            return Vec::new();
        };
        let mut versions: BTreeMap<String, String> = BTreeMap::new();

        if let Some(overrides) = root.get("overrides").and_then(Value::as_array) {
            for item in overrides {
                if let (Some(name), Some(ver)) = (
                    item.get("name").and_then(Value::as_str),
                    item.get("version")
                        .or_else(|| item.get("version-semver"))
                        .or_else(|| item.get("version-date"))
                        .or_else(|| item.get("version-string"))
                        .and_then(Value::as_str),
                ) {
                    versions.insert(name.to_string(), ver.to_string());
                }
            }
        }

        if let Some(deps) = root.get("dependencies").and_then(Value::as_array) {
            for dep in deps {
                if let Some(obj) = dep.as_object() {
                    if let (Some(name), Some(ver)) = (
                        obj.get("name").and_then(Value::as_str),
                        obj.get("version>=").and_then(Value::as_str),
                    ) {
                        versions
                            .entry(name.to_string())
                            .or_insert_with(|| ver.to_string());
                    }
                }
            }
        }

        versions
            .into_iter()
            .map(|(name, ver)| {
                make_library_component(&name, &ver, &format!("pkg:generic/vcpkg/{name}@{ver}"))
            })
            .collect()
    }
}
