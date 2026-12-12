//! Pure-Rust parser for Crystal `shard.lock`.

use std::path::Path;

use crate::models::Component;
use crate::sbom::native::util::make_library_component;
use crate::sbom::native::LockfileParser;

/// Parses Crystal `shard.lock` YAML files.
#[derive(Debug, Default, Clone, Copy)]
pub struct CrystalShardLockParser;

impl LockfileParser for CrystalShardLockParser {
    fn ecosystem(&self) -> &'static str {
        "shards"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("shard.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        let mut in_shards = false;
        let mut current_name: Option<String> = None;

        for raw_line in content.lines() {
            let trimmed = raw_line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            let indent = raw_line.len() - raw_line.trim_start().len();
            if indent == 0 {
                in_shards = trimmed == "shards:";
                current_name = None;
                continue;
            }
            if !in_shards {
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
                            &format!("pkg:generic/shards/{name}@{version}"),
                        ));
                        current_name = None;
                    }
                }
            }
        }
        out
    }
}
