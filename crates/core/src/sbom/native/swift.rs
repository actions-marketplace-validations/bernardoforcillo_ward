//! Pure-Rust parser for Swift Package Manager `Package.resolved`.

use std::path::Path;

use serde_json::Value;

use crate::models::Component;
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::make_library_component;

/// Parses Swift Package Manager `Package.resolved` (v1 & v2 JSON).
#[derive(Debug, Default, Clone, Copy)]
pub struct SwiftResolvedParser;

impl LockfileParser for SwiftResolvedParser {
    fn ecosystem(&self) -> &'static str {
        "swift"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("Package.resolved")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
            return Vec::new();
        };
        let pins = root.get("pins").and_then(Value::as_array).or_else(|| {
            root.get("object")
                .and_then(|o| o.get("pins"))
                .and_then(Value::as_array)
        });
        let Some(pins) = pins else {
            return Vec::new();
        };

        let mut out = Vec::new();
        for pin in pins {
            let name = pin
                .get("identity")
                .or_else(|| pin.get("package"))
                .and_then(Value::as_str);
            let version = pin
                .get("state")
                .and_then(|s| s.get("version"))
                .and_then(Value::as_str);
            if let (Some(n), Some(v)) = (name, version)
                && !n.is_empty()
                && !v.is_empty()
            {
                out.push(make_library_component(n, v, &format!("pkg:swift/{n}@{v}")));
            }
        }
        out
    }
}
