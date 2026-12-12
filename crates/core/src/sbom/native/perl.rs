//! Pure-Rust parser for Perl `cpanfile.snapshot`.

use std::path::Path;

use crate::models::Component;
use crate::sbom::native::util::make_library_component;
use crate::sbom::native::LockfileParser;

/// Parses Perl `cpanfile.snapshot` distributions.
#[derive(Debug, Default, Clone, Copy)]
pub struct CpanSnapshotParser;

impl LockfileParser for CpanSnapshotParser {
    fn ecosystem(&self) -> &'static str {
        "cpan"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("cpanfile.snapshot")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        let mut in_dists = false;

        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let indent = raw_line.len() - raw_line.trim_start().len();
            if indent == 0 {
                in_dists = trimmed == "DISTRIBUTIONS";
                continue;
            }
            if in_dists && indent == 2 {
                if let Some((name, ver)) = trimmed.rsplit_once('-') {
                    if !name.is_empty()
                        && !ver.is_empty()
                        && ver
                            .chars()
                            .next()
                            .map(|c| c.is_ascii_digit() || c == 'v')
                            .unwrap_or(false)
                    {
                        out.push(make_library_component(
                            name,
                            ver,
                            &format!("pkg:cpan/{name}@{ver}"),
                        ));
                    }
                }
            }
        }
        out
    }
}
