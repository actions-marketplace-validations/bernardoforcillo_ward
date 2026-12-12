//! Pure-Rust parser for Terraform `.terraform.lock.hcl`.

use std::path::Path;

use crate::models::Component;
use crate::sbom::native::util::make_library_component;
use crate::sbom::native::LockfileParser;

/// Parses Terraform `.terraform.lock.hcl` provider blocks.
#[derive(Debug, Default, Clone, Copy)]
pub struct TerraformLockParser;

impl LockfileParser for TerraformLockParser {
    fn ecosystem(&self) -> &'static str {
        "terraform"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some(".terraform.lock.hcl")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        let mut current_provider: Option<String> = None;

        for raw_line in content.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if let Some(rest) = line.strip_prefix("provider ") {
                if let Some(start) = rest.find('"') {
                    if let Some(end) = rest[start + 1..].find('"') {
                        let full = &rest[start + 1..start + 1 + end];
                        current_provider = Some(full.to_string());
                    }
                }
                continue;
            }
            if line == "}" {
                current_provider = None;
                continue;
            }
            if let (Some(ref prov), Some(rest)) = (&current_provider, line.strip_prefix("version"))
            {
                if let Some((_, rhs)) = rest.split_once('=') {
                    let ver = rhs.trim().trim_matches('"');
                    if !ver.is_empty() {
                        out.push(make_library_component(
                            prov,
                            ver,
                            &format!("pkg:generic/terraform/{prov}@{ver}"),
                        ));
                        current_provider = None;
                    }
                }
            }
        }
        out
    }
}
