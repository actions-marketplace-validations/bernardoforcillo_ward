//! Pure-Rust parser for Julia `Manifest.toml`.

use std::path::Path;

use crate::models::Component;
use crate::sbom::native::util::make_library_component;
use crate::sbom::native::LockfileParser;

/// Parses Julia `Manifest.toml` (`[[deps.<Name>]]` or `[[<Name>]]`).
#[derive(Debug, Default, Clone, Copy)]
pub struct JuliaManifestParser;

impl LockfileParser for JuliaManifestParser {
    fn ecosystem(&self) -> &'static str {
        "julia"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("Manifest.toml")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        let mut current_name: Option<String> = None;

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.starts_with("[[") && line.ends_with("]]") {
                let inner = &line[2..line.len() - 2];
                let name = inner.strip_prefix("deps.").unwrap_or(inner).trim();
                current_name = if name.is_empty() {
                    None
                } else {
                    Some(name.to_string())
                };
                continue;
            }
            if let (Some(ref name), Some(rest)) = (&current_name, line.strip_prefix("version")) {
                if let Some((_, rhs)) = rest.split_once('=') {
                    let ver = rhs.trim().trim_matches('"');
                    if !ver.is_empty() {
                        out.push(make_library_component(
                            name,
                            ver,
                            &format!("pkg:generic/julia/{name}@{ver}"),
                        ));
                        current_name = None;
                    }
                }
            }
        }
        out
    }
}
