//! Pure-Rust parser for Erlang `rebar.lock`.

use std::path::Path;

use crate::models::Component;
use crate::sbom::native::util::make_library_component;
use crate::sbom::native::LockfileParser;

/// Parses Erlang `rebar.lock` hex package entries.
#[derive(Debug, Default, Clone, Copy)]
pub struct RebarLockParser;

impl LockfileParser for RebarLockParser {
    fn ecosystem(&self) -> &'static str {
        "hex"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("rebar.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        let needle = "{pkg,<<\"";
        let mut rest = content;
        while let Some(idx) = rest.find(needle) {
            let after = &rest[idx + needle.len()..];
            let Some((name, after_name)) = after.split_once("\">>,<<\"") else {
                break;
            };
            let Some((ver, after_ver)) = after_name.split_once("\">>}") else {
                break;
            };
            if !name.is_empty() && !ver.is_empty() {
                out.push(make_library_component(
                    name,
                    ver,
                    &format!("pkg:hex/{name}@{ver}"),
                ));
            }
            rest = after_ver;
        }
        out
    }
}
