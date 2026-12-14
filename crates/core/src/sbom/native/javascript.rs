//! Pure-Rust parsers for JavaScript / TypeScript (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`)
//! with SRI hex hashes and dependency graph extraction.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

use serde_json::{Map, Value};

use crate::models::{Component, SbomEntity};
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::{
    VCS_URL_PROP, decode_sri_to_hex, make_library_component, normalize_vcs_url, parse_author_entity,
};
use crate::sbom::purl::normalize_purl;

fn extract_name_from_package_key(key: &str) -> Option<&str> {
    if key.is_empty() {
        return None;
    }
    let idx = key.rfind("node_modules/")?;
    let rest = &key[idx + "node_modules/".len()..];
    if rest.is_empty() { None } else { Some(rest) }
}

fn build_npm_component_with_hash(name: &str, version: &str, integrity: Option<&str>) -> Component {
    let purl = normalize_purl(Some(&format!("pkg:npm/{name}@{version}")));
    let mut hashes = BTreeMap::new();
    if let Some(int) = integrity
        && let Some((alg, hex_val)) = decode_sri_to_hex(int)
    {
        hashes.insert(alg, hex_val);
    }
    let skipped_reason = if purl.is_some() {
        None
    } else {
        Some("invalid or missing PURL".to_string())
    };
    Component {
        component_type: "library".to_string(),
        bom_ref: purl.clone(),
        name: name.to_string(),
        version: Some(version.to_string()),
        purl,
        supplier: None,
        licenses: Vec::new(),
        hashes,
        dependencies: Vec::new(),
        properties: BTreeMap::new(),
        skipped_reason,
    }
}

fn collect_v1_deps(deps: &Map<String, Value>, out: &mut Vec<Component>) {
    for (name, value) in deps {
        let Some(obj) = value.as_object() else {
            continue;
        };
        if let Some(version) = obj.get("version").and_then(Value::as_str) {
            let integrity = obj.get("integrity").and_then(Value::as_str);
            out.push(build_npm_component_with_hash(name, version, integrity));
        }
        if let Some(nested) = obj.get("dependencies").and_then(Value::as_object) {
            collect_v1_deps(nested, out);
        }
    }
}

/// Parses npm `package-lock.json` (v1, v2, and v3) with hex hashes and dependency links.
#[derive(Debug, Default, Clone, Copy)]
pub struct NpmLockParser;

impl LockfileParser for NpmLockParser {
    fn ecosystem(&self) -> &'static str {
        "npm"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("package-lock.json")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
            return Vec::new();
        };
        let mut out = Vec::new();

        if let Some(packages) = root.get("packages").and_then(Value::as_object) {
            // First pass: index name -> purl for dependency resolution.
            let mut name_to_purl: HashMap<String, String> = HashMap::new();
            let mut raw_entries: Vec<(Component, Vec<String>)> = Vec::new();

            for (key, value) in packages {
                if key.is_empty() {
                    continue;
                }
                let Some(obj) = value.as_object() else {
                    continue;
                };
                let Some(name) = obj
                    .get("name")
                    .and_then(Value::as_str)
                    .or_else(|| extract_name_from_package_key(key))
                else {
                    continue;
                };
                let Some(version) = obj.get("version").and_then(Value::as_str) else {
                    continue;
                };
                let integrity = obj.get("integrity").and_then(Value::as_str);
                let mut comp = build_npm_component_with_hash(name, version, integrity);
                if let Some(lic) = obj.get("license").and_then(Value::as_str)
                    && !lic.is_empty()
                {
                    comp.licenses.push(lic.to_string());
                }
                if let Some(ref p) = comp.purl {
                    name_to_purl
                        .entry(name.to_string())
                        .or_insert_with(|| p.clone());
                }

                let mut dep_names = Vec::new();
                for dep_key in ["dependencies", "optionalDependencies"] {
                    if let Some(d_map) = obj.get(dep_key).and_then(Value::as_object) {
                        for dep_name in d_map.keys() {
                            dep_names.push(dep_name.clone());
                        }
                    }
                }
                raw_entries.push((comp, dep_names));
            }

            for (mut comp, dep_names) in raw_entries {
                for dep_name in dep_names {
                    if let Some(dep_purl) = name_to_purl.get(&dep_name)
                        && !comp.dependencies.contains(dep_purl)
                    {
                        comp.dependencies.push(dep_purl.clone());
                    }
                }
                out.push(comp);
            }
            return out;
        }

        if let Some(deps) = root.get("dependencies").and_then(Value::as_object) {
            collect_v1_deps(deps, &mut out);
        }
        out
    }
}

fn extract_yarn_pkg_name(header: &str) -> Option<String> {
    let first = header.split(',').next()?.trim().trim_end_matches(':');
    let unquoted = first.trim_matches(['"', '\'']);
    if unquoted.is_empty() || unquoted.starts_with("__") {
        return None;
    }
    let search_from = if unquoted.starts_with('@') { 1 } else { 0 };
    let at_idx = unquoted[search_from..].find('@')? + search_from;
    let name = &unquoted[..at_idx];
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

/// Parses `yarn.lock` (Classic v1 and Berry v2+) including SRI integrity hashes.
#[derive(Debug, Default, Clone, Copy)]
pub struct YarnLockParser;

impl LockfileParser for YarnLockParser {
    fn ecosystem(&self) -> &'static str {
        "npm"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("yarn.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        let mut current_name: Option<String> = None;
        let mut current_ver: Option<String> = None;
        let mut current_integrity: Option<String> = None;

        let flush = |out: &mut Vec<Component>,
                     name: &mut Option<String>,
                     ver: &mut Option<String>,
                     integrity: &mut Option<String>| {
            if let (Some(n), Some(v)) = (name.take(), ver.take()) {
                out.push(build_npm_component_with_hash(
                    &n,
                    &v,
                    integrity.take().as_deref(),
                ));
            } else {
                *name = None;
                *ver = None;
                *integrity = None;
            }
        };

        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') && trimmed.ends_with(':') {
                flush(
                    &mut out,
                    &mut current_name,
                    &mut current_ver,
                    &mut current_integrity,
                );
                current_name = extract_yarn_pkg_name(trimmed);
                continue;
            }
            if current_name.is_some() {
                if let Some(v) = trimmed
                    .strip_prefix("version:")
                    .or_else(|| trimmed.strip_prefix("version "))
                {
                    let version = v.trim().trim_matches(['"', '\'']);
                    if !version.is_empty() {
                        current_ver = Some(version.to_string());
                    }
                } else if let Some(int) = trimmed
                    .strip_prefix("integrity:")
                    .or_else(|| trimmed.strip_prefix("integrity "))
                {
                    let val = int.trim().trim_matches(['"', '\'']);
                    if !val.is_empty() {
                        current_integrity = Some(val.to_string());
                    }
                }
            }
        }
        flush(
            &mut out,
            &mut current_name,
            &mut current_ver,
            &mut current_integrity,
        );
        out
    }
}

fn parse_pnpm_pkg_key(raw: &str) -> Option<(String, String)> {
    let key = raw
        .trim()
        .trim_end_matches(':')
        .trim_matches(['"', '\''])
        .trim_start_matches('/');
    if key.is_empty() {
        return None;
    }
    let without_peers = key.split('(').next().unwrap_or(key);
    let search_from = if without_peers.starts_with('@') { 1 } else { 0 };
    if let Some(at_rel) = without_peers[search_from..].rfind('@') {
        let idx = search_from + at_rel;
        let name = &without_peers[..idx];
        let version = &without_peers[idx + 1..];
        if !name.is_empty() && !version.is_empty() {
            return Some((name.to_string(), version.to_string()));
        }
    }
    if let Some(slash_idx) = without_peers.rfind('/') {
        let name = &without_peers[..slash_idx];
        let version = &without_peers[slash_idx + 1..];
        if !name.is_empty()
            && !version.is_empty()
            && version
                .chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
        {
            return Some((name.to_string(), version.to_string()));
        }
    }
    None
}

/// Parses `pnpm-lock.yaml` (`packages:` and `snapshots:` sections).
#[derive(Debug, Default, Clone, Copy)]
pub struct PnpmLockParser;

impl LockfileParser for PnpmLockParser {
    fn ecosystem(&self) -> &'static str {
        "npm"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("pnpm-lock.yaml")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut in_packages = false;

        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = raw_line.len() - raw_line.trim_start().len();
            if indent == 0 {
                in_packages = trimmed == "packages:" || trimmed == "snapshots:";
                continue;
            }
            if in_packages
                && indent == 2
                && trimmed.ends_with(':')
                && let Some((name, version)) = parse_pnpm_pkg_key(trimmed)
            {
                let purl = format!("pkg:npm/{name}@{version}");
                // v9 lists a package under both `packages:` and `snapshots:`.
                if seen.insert(purl.clone()) {
                    out.push(make_library_component(&name, &version, &purl));
                }
            }
        }
        out
    }
}

fn parse_npm_author(val: &Value, fallback_url: Option<String>) -> Option<SbomEntity> {
    if let Some(s) = val.as_str() {
        return parse_author_entity(s, fallback_url);
    }
    let obj = val.as_object()?;
    let name = obj.get("name").and_then(Value::as_str)?.trim();
    if name.is_empty() {
        return None;
    }
    let email = obj
        .get("email")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let url = obj
        .get("url")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or(fallback_url);
    Some(SbomEntity {
        name: name.to_string(),
        email,
        url,
    })
}

fn parse_npm_repository(val: &Value) -> Option<String> {
    let raw = val
        .as_str()
        .or_else(|| val.get("url").and_then(Value::as_str))?;
    if let Some(norm) = normalize_vcs_url(raw) {
        return Some(norm);
    }
    if let Some(slug) = raw.strip_prefix("github:") {
        let cleaned = slug.trim().trim_end_matches(".git");
        if !cleaned.is_empty() {
            return Some(format!("https://github.com/{cleaned}"));
        }
    }
    None
}

/// Enrich `pkg:npm/*` components with `licenses`, creator `supplier`, and `vcs` repository URLs
/// from local `node_modules/<pkg>/package.json` manifests when present.
pub(crate) fn enrich_npm_components_from_node_modules(root: &Path, components: &mut [Component]) {
    let base_dir = if root.is_file() {
        root.parent().unwrap_or(root)
    } else {
        root
    };
    let node_modules = base_dir.join("node_modules");
    if !node_modules.is_dir() {
        return;
    }

    for comp in components.iter_mut() {
        let is_npm = comp
            .purl
            .as_deref()
            .map(|p| p.starts_with("pkg:npm/"))
            .unwrap_or(false);
        if !is_npm {
            continue;
        }
        if !comp.licenses.is_empty()
            && comp.supplier.is_some()
            && comp.properties.contains_key(VCS_URL_PROP)
        {
            continue;
        }
        let pkg_json_path = node_modules.join(&comp.name).join("package.json");
        let Ok(text) = fs::read_to_string(&pkg_json_path) else {
            continue;
        };
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&text) else {
            continue;
        };

        if comp.licenses.is_empty() {
            let lic = obj
                .get("license")
                .and_then(|v| v.as_str().or_else(|| v.get("type").and_then(Value::as_str)))
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(l) = lic {
                comp.licenses.push(l.to_string());
            }
        }

        let repo_url = obj.get("repository").and_then(parse_npm_repository);
        let homepage = obj
            .get("homepage")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        if comp.supplier.is_none() {
            let fallback_url = repo_url.clone().or(homepage);
            comp.supplier = obj
                .get("author")
                .and_then(|a| parse_npm_author(a, fallback_url));
        }
        if let Some(vcs) = repo_url {
            comp.properties
                .entry(VCS_URL_PROP.to_string())
                .or_insert(vcs);
        }
    }
}
