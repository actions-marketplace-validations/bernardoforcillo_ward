//! Pure-Rust parser for Haskell `cabal.project.freeze`.

use std::path::Path;

use crate::models::Component;
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::make_library_component;

/// Parses Haskell `cabal.project.freeze` (`any.<pkg> ==<ver>`).
#[derive(Debug, Default, Clone, Copy)]
pub struct CabalFreezeParser;

impl LockfileParser for CabalFreezeParser {
    fn ecosystem(&self) -> &'static str {
        "hackage"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("cabal.project.freeze")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        for raw_line in content.lines() {
            let trimmed = raw_line.trim().trim_end_matches(',');
            let Some(idx) = trimmed.find("any.") else {
                continue;
            };
            let rest = &trimmed[idx + "any.".len()..];
            if let Some((name, ver)) = rest.split_once("==") {
                let name = name.trim();
                let ver = ver.split_whitespace().next().unwrap_or("").trim();
                if !name.is_empty() && !ver.is_empty() {
                    out.push(make_library_component(
                        name,
                        ver,
                        &format!("pkg:hackage/{name}@{ver}"),
                    ));
                }
            }
        }
        out
    }
}
