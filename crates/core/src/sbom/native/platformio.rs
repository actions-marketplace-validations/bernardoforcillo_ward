//! Pure-Rust parsers for PlatformIO `platformio.ini` and `library.json`.

use std::path::Path;

use serde_json::Value;

use crate::models::{Component, SbomEntity};
use crate::sbom::native::util::{dep_placeholder, make_library_component, push_unique};
use crate::sbom::native::LockfileParser;

fn parse_pio_dep(entry: &str) -> Option<Component> {
    let cleaned = entry.split(';').next()?.trim().trim_matches(['"', '\'']);
    if cleaned.is_empty() || cleaned.starts_with("http://") || cleaned.starts_with("https://") {
        return None;
    }
    let (name_part, ver_part) = cleaned.split_once('@')?;
    let name = name_part.trim();
    let version = ver_part
        .trim()
        .trim_start_matches(['^', '~', '=', '>', '<']);
    if name.is_empty() || version.is_empty() {
        return None;
    }
    let safe = name.replace(' ', "-");
    let raw_purl = if name.contains('/') {
        format!("pkg:github/{safe}@{version}")
    } else {
        format!("pkg:generic/platformio/{safe}@{version}")
    };
    Some(make_library_component(name, version, &raw_purl))
}

/// Parses PlatformIO `platformio.ini` (`lib_deps` and pinned `platform`), linking
/// each environment's `lib_deps` to its pinned `platform`.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformIoParser;

impl LockfileParser for PlatformIoParser {
    fn ecosystem(&self) -> &'static str {
        "platformio"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("platformio.ini")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        let mut in_lib_deps = false;
        let mut env_platforms: Vec<Component> = Vec::new();
        let mut env_libs: Vec<Component> = Vec::new();

        let flush_section = |out: &mut Vec<Component>,
                             platforms: &mut Vec<Component>,
                             libs: &mut Vec<Component>| {
            let platform_refs: Vec<String> = platforms
                .iter()
                .filter_map(|p| p.bom_ref.clone().or_else(|| p.purl.clone()))
                .collect();
            for lib in libs.iter_mut() {
                for pref in &platform_refs {
                    push_unique(&mut lib.dependencies, pref.clone());
                }
            }
            out.append(platforms);
            out.append(libs);
        };

        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.starts_with('[') {
                flush_section(&mut out, &mut env_platforms, &mut env_libs);
                in_lib_deps = false;
                continue;
            }
            if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') {
                if let Some((k, v)) = trimmed.split_once('=') {
                    let key = k.trim();
                    if key == "lib_deps" {
                        in_lib_deps = true;
                        for part in v.split(',') {
                            if let Some(c) = parse_pio_dep(part) {
                                env_libs.push(c);
                            }
                        }
                    } else {
                        in_lib_deps = false;
                        if key == "platform" {
                            if let Some(c) = parse_pio_dep(v) {
                                env_platforms.push(c);
                            }
                        }
                    }
                }
            } else if in_lib_deps {
                if let Some(c) = parse_pio_dep(trimmed) {
                    env_libs.push(c);
                }
            }
        }
        flush_section(&mut out, &mut env_platforms, &mut env_libs);
        out
    }
}

/// Parses PlatformIO `library.json` manifests (including `.pio/libdeps/*/*/library.json`)
/// with their explicit `dependencies` graph.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformIoLibraryJsonParser;

impl LockfileParser for PlatformIoLibraryJsonParser {
    fn ecosystem(&self) -> &'static str {
        "platformio"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("library.json")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
            return Vec::new();
        };
        let (Some(name), Some(version)) = (
            root.get("name").and_then(Value::as_str),
            root.get("version").and_then(Value::as_str),
        ) else {
            return Vec::new();
        };
        let name = name.trim();
        let version = version.trim();
        if name.is_empty() || version.is_empty() {
            return Vec::new();
        }
        let safe = name.replace(' ', "-");
        let raw_purl = if name.contains('/') {
            format!("pkg:github/{safe}@{version}")
        } else {
            format!("pkg:generic/platformio/{safe}@{version}")
        };
        let mut comp = make_library_component(name, version, &raw_purl);

        if let Some(lic) = root.get("license").and_then(Value::as_str) {
            let trimmed = lic.trim();
            if !trimmed.is_empty() {
                comp.licenses.push(trimmed.to_string());
            }
        }
        if let Some(authors) = root.get("authors") {
            let first = authors.as_array().and_then(|a| a.first()).or(Some(authors));
            if let Some(obj) = first.and_then(Value::as_object) {
                if let Some(a_name) = obj.get("name").and_then(Value::as_str) {
                    let a_name = a_name.trim();
                    if !a_name.is_empty() {
                        comp.supplier = Some(SbomEntity {
                            name: a_name.to_string(),
                            email: obj
                                .get("email")
                                .and_then(Value::as_str)
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty()),
                            url: obj
                                .get("url")
                                .and_then(Value::as_str)
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty()),
                        });
                    }
                }
            }
        }

        if let Some(deps) = root.get("dependencies") {
            match deps {
                Value::Array(arr) => {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            let dep_name = s.split('@').next().unwrap_or("").trim();
                            if !dep_name.is_empty() {
                                push_unique(
                                    &mut comp.dependencies,
                                    dep_placeholder("platformio", dep_name),
                                );
                            }
                        } else if let Some(obj) = item.as_object() {
                            if let Some(dep_name) = obj.get("name").and_then(Value::as_str) {
                                let full_name = match obj.get("owner").and_then(Value::as_str) {
                                    Some(owner) if !owner.trim().is_empty() => {
                                        format!("{}/{}", owner.trim(), dep_name.trim())
                                    }
                                    _ => dep_name.trim().to_string(),
                                };
                                if !full_name.is_empty() {
                                    push_unique(
                                        &mut comp.dependencies,
                                        dep_placeholder("platformio", &full_name),
                                    );
                                }
                            }
                        }
                    }
                }
                Value::Object(map) => {
                    for dep_name in map.keys() {
                        let dep_name = dep_name.trim();
                        if !dep_name.is_empty() {
                            push_unique(
                                &mut comp.dependencies,
                                dep_placeholder("platformio", dep_name),
                            );
                        }
                    }
                }
                _ => {}
            }
        }

        vec![comp]
    }
}
