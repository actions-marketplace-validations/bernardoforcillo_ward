//! Pure-Rust parser for CocoaPods `Podfile.lock` (iOS / Objective-C / Swift).

use std::path::Path;

use crate::models::Component;
use crate::sbom::native::util::make_library_component;
use crate::sbom::native::LockfileParser;

/// Parses CocoaPods `Podfile.lock` (`PODS:` section).
#[derive(Debug, Default, Clone, Copy)]
pub struct CocoaPodsLockParser;

impl LockfileParser for CocoaPodsLockParser {
    fn ecosystem(&self) -> &'static str {
        "cocoapods"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("Podfile.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        let mut in_pods = false;

        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let indent = raw_line.len() - raw_line.trim_start().len();
            if indent == 0 {
                in_pods = trimmed == "PODS:";
                continue;
            }
            if in_pods && indent == 2 {
                if let Some(entry) = trimmed.strip_prefix("- ") {
                    let clean = entry.trim_end_matches(':').trim().trim_matches(['"', '\'']);
                    if let Some((name, rest)) = clean.split_once(" (") {
                        if let Some(ver) = rest.strip_suffix(')') {
                            let pod_name = name.split('/').next().unwrap_or(name).trim();
                            let ver = ver.trim();
                            if !pod_name.is_empty() && !ver.is_empty() {
                                out.push(make_library_component(
                                    pod_name,
                                    ver,
                                    &format!("pkg:cocoapods/{pod_name}@{ver}"),
                                ));
                            }
                        }
                    }
                }
            }
        }
        out
    }
}
