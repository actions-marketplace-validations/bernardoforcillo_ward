//! Pure-Rust parser for Ruby `Gemfile.lock` with spec dependency graph.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use crate::models::Component;
use crate::sbom::native::util::push_unique;
use crate::sbom::native::LockfileParser;
use crate::sbom::purl::normalize_purl;

/// Parses Ruby `Gemfile.lock` `GEM` `specs:` entries into normalized gem components with dependency edges.
#[derive(Debug, Default, Clone, Copy)]
pub struct GemfileLockParser;

impl LockfileParser for GemfileLockParser {
    fn ecosystem(&self) -> &'static str {
        "gem"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("Gemfile.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut parsed: Vec<(Component, Vec<String>)> = Vec::new();
        let mut name_to_ref: HashMap<String, String> = HashMap::new();
        let mut in_specs = false;

        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                in_specs = false;
                continue;
            }
            if !raw_line.starts_with(' ') {
                in_specs = false;
                continue;
            }
            let indent = raw_line.len() - raw_line.trim_start().len();
            if indent == 2 && trimmed == "specs:" {
                in_specs = true;
                continue;
            }
            if !in_specs {
                continue;
            }
            if indent == 4 {
                if let Some((name, rest)) = trimmed.split_once(" (") {
                    if let Some(version) = rest.strip_suffix(')') {
                        let name = name.trim();
                        let version = version.trim();
                        if !name.is_empty() && !version.is_empty() {
                            let purl = normalize_purl(Some(&format!("pkg:gem/{name}@{version}")));
                            let skipped_reason = if purl.is_some() {
                                None
                            } else {
                                Some("invalid or missing PURL".to_string())
                            };
                            if let Some(ref p) = purl {
                                name_to_ref.insert(name.to_ascii_lowercase(), p.clone());
                            }
                            parsed.push((
                                Component {
                                    component_type: "library".to_string(),
                                    bom_ref: purl.clone(),
                                    name: name.to_string(),
                                    version: Some(version.to_string()),
                                    purl,
                                    supplier: None,
                                    licenses: Vec::new(),
                                    hashes: BTreeMap::new(),
                                    dependencies: Vec::new(),
                                    properties: BTreeMap::new(),
                                    skipped_reason,
                                },
                                Vec::new(),
                            ));
                        }
                    }
                }
            } else if indent == 6 {
                if let Some((_, deps)) = parsed.last_mut() {
                    let dep_name = trimmed
                        .split(" (")
                        .next()
                        .unwrap_or(trimmed)
                        .trim()
                        .to_ascii_lowercase();
                    if !dep_name.is_empty() {
                        deps.push(dep_name);
                    }
                }
            }
        }

        let mut out = Vec::with_capacity(parsed.len());
        for (mut comp, deps) in parsed {
            let self_ref = comp.bom_ref.clone().or_else(|| comp.purl.clone());
            for dep in deps {
                if let Some(target_ref) = name_to_ref.get(&dep) {
                    if self_ref.as_deref() != Some(target_ref.as_str()) {
                        push_unique(&mut comp.dependencies, target_ref.clone());
                    }
                }
            }
            out.push(comp);
        }
        out
    }
}
