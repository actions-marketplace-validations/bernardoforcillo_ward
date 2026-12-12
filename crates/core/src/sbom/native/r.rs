//! Pure-Rust parser for R `renv.lock`.

use std::path::Path;

use serde_json::Value;

use crate::models::Component;
use crate::sbom::native::util::make_library_component;
use crate::sbom::native::LockfileParser;

/// Parses R `renv.lock` JSON lockfiles (`Packages`).
#[derive(Debug, Default, Clone, Copy)]
pub struct RenvLockParser;

impl LockfileParser for RenvLockParser {
    fn ecosystem(&self) -> &'static str {
        "cran"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("renv.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
            return Vec::new();
        };
        let Some(packages) = root.get("Packages").and_then(Value::as_object) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (key, val) in packages {
            let name = val
                .get("Package")
                .and_then(Value::as_str)
                .unwrap_or(key.as_str());
            if let Some(ver) = val.get("Version").and_then(Value::as_str) {
                if !name.is_empty() && !ver.is_empty() {
                    out.push(make_library_component(
                        name,
                        ver,
                        &format!("pkg:cran/{name}@{ver}"),
                    ));
                }
            }
        }
        out
    }
}
