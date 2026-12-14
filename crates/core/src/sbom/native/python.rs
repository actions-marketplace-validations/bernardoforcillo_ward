//! Pure-Rust parsers for Python `requirements.txt`, `poetry.lock`, and `uv.lock`
//! with SHA-256 hash extraction and dependency graph resolution.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use crate::models::{Component, SbomEntity};
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::{
    VCS_URL_PROP, normalize_vcs_url, parse_author_entity, push_unique,
};
use crate::sbom::purl::normalize_purl;

fn normalize_pypi_name(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace('_', "-")
}

pub(crate) fn make_pypi_component(name: &str, version: &str, sha256: Option<String>) -> Component {
    // PURL spec: PyPI names are lowercased with underscores replaced by dashes.
    let normalized_name = name.trim().to_ascii_lowercase().replace('_', "-");
    let purl = normalize_purl(Some(&format!("pkg:pypi/{normalized_name}@{version}")));
    let mut hashes = BTreeMap::new();
    if let Some(h) = sha256 {
        hashes.insert("SHA-256".to_string(), h);
    }
    let skipped_reason = if purl.is_some() {
        None
    } else {
        Some("invalid or missing PURL".to_string())
    };
    Component {
        component_type: "library".to_string(),
        bom_ref: purl.clone(),
        name: normalized_name,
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

/// Parses pinned `name==version` entries from `requirements.txt`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RequirementsTxtParser;

impl LockfileParser for RequirementsTxtParser {
    fn ecosystem(&self) -> &'static str {
        "pypi"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name()
            .and_then(|n| n.to_str())
            .map(|n| {
                n == "requirements.txt" || (n.starts_with("requirements") && n.ends_with(".txt"))
            })
            .unwrap_or(false)
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        for raw_line in content.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() || line.starts_with('-') {
                continue;
            }
            let spec = line.split(';').next().unwrap_or("").trim();
            if let Some((raw_name, raw_ver)) = spec.split_once("==") {
                let name = raw_name.split('[').next().unwrap_or("").trim();
                let ver = raw_ver
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('\\');
                if !name.is_empty() && !ver.is_empty() {
                    out.push(make_pypi_component(name, ver, None));
                }
            }
        }
        out
    }
}

/// Parses `[[package]]` tables from `poetry.lock` and `uv.lock`, extracting SHA-256 hashes
/// and dependency edges (`[package.dependencies]` in Poetry, `dependencies = [...]` in uv).
#[derive(Debug, Default, Clone, Copy)]
pub struct PythonTomlLockParser;

fn parse_quoted_value(line: &str) -> Option<String> {
    let (_, rhs) = line.split_once('=')?;
    let trimmed = rhs.trim();
    if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        Some(trimmed[1..trimmed.len() - 1].to_string())
    } else {
        None
    }
}

fn extract_sha256_token(line: &str) -> Option<String> {
    let idx = line.find("sha256:")?;
    let rest = &line[idx + "sha256:".len()..];
    let hex: String = rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() == 64 {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

fn extract_uv_inline_dep_names(line: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = line;
    while let Some(idx) = rest.find("name") {
        let after = &rest[idx + 4..];
        let trimmed = after.trim_start();
        if let Some(after_eq) = trimmed.strip_prefix('=') {
            let after_eq = after_eq.trim_start();
            if let Some(after_quote) = after_eq.strip_prefix('"')
                && let Some(end) = after_quote.find('"')
            {
                let dep = &after_quote[..end];
                if !dep.is_empty() {
                    names.push(normalize_pypi_name(dep));
                }
                rest = &after_quote[end + 1..];
                continue;
            }
        }
        rest = after;
    }
    names
}

impl LockfileParser for PythonTomlLockParser {
    fn ecosystem(&self) -> &'static str {
        "pypi"
    }

    fn matches(&self, path: &Path) -> bool {
        matches!(
            path.file_name().and_then(|n| n.to_str()),
            Some("poetry.lock" | "uv.lock")
        )
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut parsed: Vec<(Component, Vec<String>)> = Vec::new();
        let mut name_to_ref: HashMap<String, String> = HashMap::new();
        let mut in_package = false;
        let mut in_poetry_deps = false;
        let mut in_uv_deps_array = false;
        let mut name: Option<String> = None;
        let mut version: Option<String> = None;
        let mut sha256: Option<String> = None;
        let mut deps: Vec<String> = Vec::new();

        let flush = |parsed: &mut Vec<(Component, Vec<String>)>,
                     name_to_ref: &mut HashMap<String, String>,
                     name: &mut Option<String>,
                     version: &mut Option<String>,
                     sha256: &mut Option<String>,
                     deps: &mut Vec<String>| {
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                let comp = make_pypi_component(&n, &v, sha256.take());
                if let Some(ref p) = comp.purl {
                    name_to_ref.insert(normalize_pypi_name(&n), p.clone());
                }
                parsed.push((comp, std::mem::take(deps)));
            } else {
                *name = None;
                *version = None;
                *sha256 = None;
                deps.clear();
            }
        };

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line == "[[package]]" {
                flush(
                    &mut parsed,
                    &mut name_to_ref,
                    &mut name,
                    &mut version,
                    &mut sha256,
                    &mut deps,
                );
                in_package = true;
                in_poetry_deps = false;
                in_uv_deps_array = false;
                continue;
            }
            if line == "[package.dependencies]" {
                in_poetry_deps = in_package;
                in_uv_deps_array = false;
                continue;
            }
            if line.starts_with('[') && line != "[[package]]" {
                if !line.starts_with("[package.") {
                    flush(
                        &mut parsed,
                        &mut name_to_ref,
                        &mut name,
                        &mut version,
                        &mut sha256,
                        &mut deps,
                    );
                    in_package = false;
                }
                in_poetry_deps = false;
                in_uv_deps_array = false;
                continue;
            }
            if !in_package || line.is_empty() || line.starts_with('#') {
                continue;
            }
            if in_poetry_deps {
                if let Some((dep_key, _)) = line.split_once('=') {
                    let dep_name = normalize_pypi_name(dep_key.trim().trim_matches('"'));
                    if !dep_name.is_empty() && dep_name != "python" {
                        push_unique(&mut deps, dep_name);
                    }
                }
                continue;
            }
            if in_uv_deps_array {
                for dep_name in extract_uv_inline_dep_names(line) {
                    push_unique(&mut deps, dep_name);
                }
                if line.contains(']') {
                    in_uv_deps_array = false;
                }
                continue;
            }
            if line.starts_with("dependencies") && line.contains('[') {
                for dep_name in extract_uv_inline_dep_names(line) {
                    push_unique(&mut deps, dep_name);
                }
                if !line.contains(']') {
                    in_uv_deps_array = true;
                }
            } else if line.starts_with("name") && name.is_none() {
                name = parse_quoted_value(line);
            } else if line.starts_with("version") && version.is_none() {
                version = parse_quoted_value(line);
            } else if sha256.is_none() && line.contains("sha256:") {
                sha256 = extract_sha256_token(line);
            }
        }
        flush(
            &mut parsed,
            &mut name_to_ref,
            &mut name,
            &mut version,
            &mut sha256,
            &mut deps,
        );

        let mut out = Vec::with_capacity(parsed.len());
        for (mut comp, dep_names) in parsed {
            let self_ref = comp.bom_ref.clone().or_else(|| comp.purl.clone());
            for dep in dep_names {
                if let Some(target_ref) = name_to_ref.get(&dep)
                    && self_ref.as_deref() != Some(target_ref.as_str())
                {
                    push_unique(&mut comp.dependencies, target_ref.clone());
                }
            }
            out.push(comp);
        }
        out
    }
}

#[derive(Debug, Default)]
struct DistInfoMeta {
    license: Option<String>,
    supplier: Option<SbomEntity>,
    vcs_url: Option<String>,
}

fn parse_dist_info_metadata(content: &str) -> Option<(String, DistInfoMeta)> {
    let mut name: Option<String> = None;
    let mut license_expr: Option<String> = None;
    let mut license: Option<String> = None;
    let mut author: Option<String> = None;
    let mut author_email: Option<String> = None;
    let mut maintainer: Option<String> = None;
    let mut maintainer_email: Option<String> = None;
    let mut homepage: Option<String> = None;
    let mut vcs_url: Option<String> = None;

    for raw_line in content.lines() {
        // RFC 822 headers end at the first blank line.
        if raw_line.trim().is_empty() {
            break;
        }
        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            continue;
        }
        let Some((k, v)) = raw_line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() || val.eq_ignore_ascii_case("UNKNOWN") {
            continue;
        }
        match key {
            "Name" => name = Some(normalize_pypi_name(val)),
            "License-Expression" => license_expr = Some(val.to_string()),
            "License" if val.len() <= 80 && !val.eq_ignore_ascii_case("NONE") => {
                license = Some(val.to_string());
            }
            "Author" => author = Some(val.to_string()),
            "Author-email" => author_email = Some(val.to_string()),
            "Maintainer" => maintainer = Some(val.to_string()),
            "Maintainer-email" => maintainer_email = Some(val.to_string()),
            "Home-page" => homepage = Some(val.to_string()),
            "Project-URL" => {
                if let Some((label, url)) = val.split_once(',') {
                    let lbl = label.trim().to_ascii_lowercase();
                    let url_str = url.trim();
                    if matches!(
                        lbl.as_str(),
                        "repository" | "source" | "source code" | "code" | "github"
                    ) {
                        if let Some(norm) = normalize_vcs_url(url_str) {
                            vcs_url = Some(norm);
                        }
                    } else if homepage.is_none()
                        && matches!(lbl.as_str(), "homepage" | "home")
                        && !url_str.is_empty()
                    {
                        homepage = Some(url_str.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    let pkg_name = name?;
    let fallback_url = vcs_url.clone().or(homepage);
    let supplier = author_email
        .as_deref()
        .and_then(|s| parse_author_entity(s.split(',').next().unwrap_or(s), fallback_url.clone()))
        .or_else(|| {
            author
                .as_deref()
                .and_then(|s| parse_author_entity(s, fallback_url.clone()))
        })
        .or_else(|| {
            maintainer_email.as_deref().and_then(|s| {
                parse_author_entity(s.split(',').next().unwrap_or(s), fallback_url.clone())
            })
        })
        .or_else(|| {
            maintainer
                .as_deref()
                .and_then(|s| parse_author_entity(s, fallback_url.clone()))
        });

    Some((
        pkg_name,
        DistInfoMeta {
            license: license_expr.or(license),
            supplier,
            vcs_url,
        },
    ))
}

fn find_site_packages_dirs(base: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for venv_name in [".venv", "venv", "env"] {
        let venv = base.join(venv_name);
        if !venv.is_dir() {
            continue;
        }
        let win_sp = venv.join("Lib").join("site-packages");
        if win_sp.is_dir() {
            dirs.push(win_sp);
        }
        let unix_lib = venv.join("lib");
        if let Ok(entries) = fs::read_dir(&unix_lib) {
            for entry in entries.flatten() {
                let sp = entry.path().join("site-packages");
                if sp.is_dir() {
                    dirs.push(sp);
                }
            }
        }
    }
    dirs
}

/// Enrich `pkg:pypi/*` components with `licenses`, creator `supplier`, and `vcs` URLs
/// from local virtual environment `*.dist-info/METADATA` files when present.
pub(crate) fn enrich_python_components_from_venv(root: &Path, components: &mut [Component]) {
    let has_pypi = components.iter().any(|c| {
        c.purl
            .as_deref()
            .map(|p| p.starts_with("pkg:pypi/"))
            .unwrap_or(false)
    });
    if !has_pypi {
        return;
    }

    let base_dir = if root.is_file() {
        root.parent().unwrap_or(root)
    } else {
        root
    };
    let sp_dirs = find_site_packages_dirs(base_dir);
    if sp_dirs.is_empty() {
        return;
    }

    let mut meta_map: HashMap<String, DistInfoMeta> = HashMap::new();
    for sp in sp_dirs {
        let Ok(entries) = fs::read_dir(&sp) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(dir_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !dir_name.ends_with(".dist-info") {
                continue;
            }
            if let Ok(text) = fs::read_to_string(path.join("METADATA"))
                && let Some((pkg_name, meta)) = parse_dist_info_metadata(&text)
            {
                meta_map.entry(pkg_name).or_insert(meta);
            }
        }
    }

    if meta_map.is_empty() {
        return;
    }

    for comp in components.iter_mut() {
        let is_pypi = comp
            .purl
            .as_deref()
            .map(|p| p.starts_with("pkg:pypi/"))
            .unwrap_or(false);
        if !is_pypi {
            continue;
        }
        let key = normalize_pypi_name(&comp.name);
        let Some(meta) = meta_map.get(&key) else {
            continue;
        };
        if comp.licenses.is_empty()
            && let Some(lic) = &meta.license
        {
            comp.licenses.push(lic.clone());
        }
        if comp.supplier.is_none() {
            comp.supplier = meta.supplier.clone();
        }
        if let Some(vcs) = &meta.vcs_url {
            comp.properties
                .entry(VCS_URL_PROP.to_string())
                .or_insert_with(|| vcs.clone());
        }
    }
}
