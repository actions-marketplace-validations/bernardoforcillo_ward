//! Pure-Rust parser for Elixir Hex `mix.lock`.

use std::path::Path;

use crate::models::Component;
use crate::sbom::native::util::make_library_component;
use crate::sbom::native::LockfileParser;

/// Parses Elixir Hex `mix.lock` files.
#[derive(Debug, Default, Clone, Copy)]
pub struct MixLockParser;

impl LockfileParser for MixLockParser {
    fn ecosystem(&self) -> &'static str {
        "hex"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("mix.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            let Some((left, right)) = trimmed.split_once(": {:hex,") else {
                continue;
            };
            let name = left.trim().trim_matches('"');
            let parts: Vec<&str> = right.split(',').collect();
            if parts.len() >= 2 {
                let version = parts[1].trim().trim_matches('"');
                if !name.is_empty() && !version.is_empty() {
                    out.push(make_library_component(
                        name,
                        version,
                        &format!("pkg:hex/{name}@{version}"),
                    ));
                }
            }
        }
        out
    }
}
