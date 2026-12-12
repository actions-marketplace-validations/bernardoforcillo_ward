//! Pure-Rust parser for Dart / Flutter `pubspec.lock`.

use std::path::Path;

use crate::models::Component;
use crate::sbom::native::util::make_library_component;
use crate::sbom::native::LockfileParser;

/// Parses Dart/Flutter `pubspec.lock` files.
#[derive(Debug, Default, Clone, Copy)]
pub struct PubspecLockParser;

impl LockfileParser for PubspecLockParser {
    fn ecosystem(&self) -> &'static str {
        "pub"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("pubspec.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        let mut in_packages = false;
        let mut current_name: Option<String> = None;

        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = raw_line.len() - raw_line.trim_start().len();
            if indent == 0 {
                in_packages = trimmed == "packages:";
                current_name = None;
                continue;
            }
            if !in_packages {
                continue;
            }
            if indent == 2 && trimmed.ends_with(':') {
                current_name = Some(trimmed.trim_end_matches(':').trim().to_string());
                continue;
            }
            if indent == 4 {
                if let (Some(ref name), Some(ver)) =
                    (&current_name, trimmed.strip_prefix("version:"))
                {
                    let version = ver.trim().trim_matches(['"', '\'']);
                    if !version.is_empty() {
                        out.push(make_library_component(
                            name,
                            version,
                            &format!("pkg:pub/{name}@{version}"),
                        ));
                        current_name = None;
                    }
                }
            }
        }
        out
    }
}
