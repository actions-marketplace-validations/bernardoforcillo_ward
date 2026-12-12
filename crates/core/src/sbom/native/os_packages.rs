//! Pure-Rust OS package database parsers (`dpkg` for Debian/Ubuntu, `apk` for Alpine)
//! with installed dependency graph resolution.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use crate::models::Component;
use crate::sbom::native::util::{parse_author_entity, push_unique};
use crate::sbom::native::LockfileParser;
use crate::sbom::purl::normalize_purl;

/// Extract lowercase distro ID (e.g. `"ubuntu"`, `"debian"`, `"alpine"`) from `/etc/os-release`.
pub fn detect_os_distro(os_release_content: &str) -> Option<String> {
    for raw_line in os_release_content.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("ID=") {
            let id = rest.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
            if !id.is_empty() {
                return Some(id);
            }
        }
    }
    None
}

fn parse_deb_dep_names(raw: &str) -> Vec<String> {
    let mut names = Vec::new();
    for part in raw.split(',') {
        for alt in part.split('|') {
            let name = alt
                .split('(')
                .next()
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("")
                .trim();
            if !name.is_empty() {
                names.push(name.to_string());
            }
        }
    }
    names
}

fn parse_apk_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for part in raw.split_whitespace() {
        if part.starts_with('!') {
            continue;
        }
        let name = part.split(['=', '<', '>', '~']).next().unwrap_or("").trim();
        if !name.is_empty() {
            tokens.push(name.to_string());
        }
    }
    tokens
}

struct RawOsStanza {
    component: Component,
    depends: Vec<String>,
    provides: Vec<String>,
}

fn resolve_os_stanzas(stanzas: Vec<RawOsStanza>) -> Vec<Component> {
    let mut name_to_ref: HashMap<String, String> = HashMap::new();
    for stanza in &stanzas {
        if let Some(ref_id) = stanza
            .component
            .bom_ref
            .clone()
            .or_else(|| stanza.component.purl.clone())
        {
            name_to_ref.insert(stanza.component.name.clone(), ref_id.clone());
            for alias in &stanza.provides {
                name_to_ref
                    .entry(alias.clone())
                    .or_insert_with(|| ref_id.clone());
            }
        }
    }

    let mut out = Vec::with_capacity(stanzas.len());
    for mut stanza in stanzas {
        let self_ref = stanza
            .component
            .bom_ref
            .clone()
            .or_else(|| stanza.component.purl.clone());
        for dep in stanza.depends {
            if let Some(target_ref) = name_to_ref.get(&dep) {
                if self_ref.as_deref() != Some(target_ref.as_str()) {
                    push_unique(&mut stanza.component.dependencies, target_ref.clone());
                }
            }
        }
        out.push(stanza.component);
    }
    out
}

/// Parse a Debian/Ubuntu `/var/lib/dpkg/status` file into `pkg:deb/<distro>/...` components
/// with `Depends:` / `Pre-Depends:` graph edges.
pub fn parse_dpkg_status(content: &str, distro: &str) -> Vec<Component> {
    let mut stanzas: Vec<RawOsStanza> = Vec::new();
    let mut package: Option<String> = None;
    let mut version: Option<String> = None;
    let mut arch: Option<String> = None;
    let mut maintainer: Option<String> = None;
    let mut homepage: Option<String> = None;
    let mut depends: Vec<String> = Vec::new();
    let mut provides: Vec<String> = Vec::new();
    let mut installed = true;

    let flush = |stanzas: &mut Vec<RawOsStanza>,
                 package: &mut Option<String>,
                 version: &mut Option<String>,
                 arch: &mut Option<String>,
                 maintainer: &mut Option<String>,
                 homepage: &mut Option<String>,
                 depends: &mut Vec<String>,
                 provides: &mut Vec<String>,
                 installed: &mut bool| {
        if *installed {
            if let (Some(pkg), Some(ver)) = (package.take(), version.take()) {
                let raw_purl = match arch.take() {
                    Some(a) if !a.is_empty() => format!("pkg:deb/{distro}/{pkg}@{ver}?arch={a}"),
                    _ => format!("pkg:deb/{distro}/{pkg}@{ver}"),
                };
                let purl = normalize_purl(Some(&raw_purl));
                let skipped_reason = if purl.is_some() {
                    None
                } else {
                    Some("invalid or missing PURL".to_string())
                };
                let hp = homepage.take();
                let supplier = maintainer.take().and_then(|m| parse_author_entity(&m, hp));
                stanzas.push(RawOsStanza {
                    component: Component {
                        component_type: "library".to_string(),
                        bom_ref: purl.clone(),
                        name: pkg,
                        version: Some(ver),
                        purl,
                        supplier,
                        licenses: Vec::new(),
                        hashes: BTreeMap::new(),
                        dependencies: Vec::new(),
                        properties: BTreeMap::new(),
                        skipped_reason,
                    },
                    depends: std::mem::take(depends),
                    provides: std::mem::take(provides),
                });
            }
        }
        *package = None;
        *version = None;
        *arch = None;
        *maintainer = None;
        *homepage = None;
        depends.clear();
        provides.clear();
        *installed = true;
    };

    for raw_line in content.lines() {
        if raw_line.trim().is_empty() {
            flush(
                &mut stanzas,
                &mut package,
                &mut version,
                &mut arch,
                &mut maintainer,
                &mut homepage,
                &mut depends,
                &mut provides,
                &mut installed,
            );
            continue;
        }
        if let Some(val) = raw_line.strip_prefix("Package:") {
            package = Some(val.trim().to_string());
        } else if let Some(val) = raw_line.strip_prefix("Version:") {
            version = Some(val.trim().to_string());
        } else if let Some(val) = raw_line.strip_prefix("Architecture:") {
            arch = Some(val.trim().to_string());
        } else if let Some(val) = raw_line.strip_prefix("Maintainer:") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                maintainer = Some(trimmed.to_string());
            }
        } else if let Some(val) = raw_line.strip_prefix("Homepage:") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                homepage = Some(trimmed.to_string());
            }
        } else if let Some(val) = raw_line.strip_prefix("Status:") {
            installed = val.contains("installed");
        } else if let Some(val) = raw_line
            .strip_prefix("Depends:")
            .or_else(|| raw_line.strip_prefix("Pre-Depends:"))
        {
            depends.extend(parse_deb_dep_names(val));
        } else if let Some(val) = raw_line.strip_prefix("Provides:") {
            provides.extend(parse_deb_dep_names(val));
        }
    }
    flush(
        &mut stanzas,
        &mut package,
        &mut version,
        &mut arch,
        &mut maintainer,
        &mut homepage,
        &mut depends,
        &mut provides,
        &mut installed,
    );
    resolve_os_stanzas(stanzas)
}

/// Parse an Alpine `/lib/apk/db/installed` database into `pkg:apk/<distro>/...` components
/// with `D:` dependency graph edges.
pub fn parse_apk_installed(content: &str, distro: &str) -> Vec<Component> {
    let mut stanzas: Vec<RawOsStanza> = Vec::new();
    let mut package: Option<String> = None;
    let mut version: Option<String> = None;
    let mut arch: Option<String> = None;
    let mut license: Option<String> = None;
    let mut maintainer: Option<String> = None;
    let mut homepage: Option<String> = None;
    let mut depends: Vec<String> = Vec::new();
    let mut provides: Vec<String> = Vec::new();

    let flush = |stanzas: &mut Vec<RawOsStanza>,
                 package: &mut Option<String>,
                 version: &mut Option<String>,
                 arch: &mut Option<String>,
                 license: &mut Option<String>,
                 maintainer: &mut Option<String>,
                 homepage: &mut Option<String>,
                 depends: &mut Vec<String>,
                 provides: &mut Vec<String>| {
        if let (Some(pkg), Some(ver)) = (package.take(), version.take()) {
            let raw_purl = match arch.take() {
                Some(a) if !a.is_empty() => format!("pkg:apk/{distro}/{pkg}@{ver}?arch={a}"),
                _ => format!("pkg:apk/{distro}/{pkg}@{ver}"),
            };
            let purl = normalize_purl(Some(&raw_purl));
            let skipped_reason = if purl.is_some() {
                None
            } else {
                Some("invalid or missing PURL".to_string())
            };
            let licenses = license.take().into_iter().collect();
            let hp = homepage.take();
            let supplier = maintainer.take().and_then(|m| parse_author_entity(&m, hp));
            stanzas.push(RawOsStanza {
                component: Component {
                    component_type: "library".to_string(),
                    bom_ref: purl.clone(),
                    name: pkg,
                    version: Some(ver),
                    purl,
                    supplier,
                    licenses,
                    hashes: BTreeMap::new(),
                    dependencies: Vec::new(),
                    properties: BTreeMap::new(),
                    skipped_reason,
                },
                depends: std::mem::take(depends),
                provides: std::mem::take(provides),
            });
        } else {
            *package = None;
            *version = None;
            *arch = None;
            *license = None;
            *maintainer = None;
            *homepage = None;
            depends.clear();
            provides.clear();
        }
    };

    for raw_line in content.lines() {
        if raw_line.trim().is_empty() {
            flush(
                &mut stanzas,
                &mut package,
                &mut version,
                &mut arch,
                &mut license,
                &mut maintainer,
                &mut homepage,
                &mut depends,
                &mut provides,
            );
            continue;
        }
        if let Some(val) = raw_line.strip_prefix("P:") {
            package = Some(val.trim().to_string());
        } else if let Some(val) = raw_line.strip_prefix("V:") {
            version = Some(val.trim().to_string());
        } else if let Some(val) = raw_line.strip_prefix("A:") {
            arch = Some(val.trim().to_string());
        } else if let Some(val) = raw_line.strip_prefix("L:") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                license = Some(trimmed.to_string());
            }
        } else if let Some(val) = raw_line.strip_prefix("m:") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                maintainer = Some(trimmed.to_string());
            }
        } else if let Some(val) = raw_line.strip_prefix("U:") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                homepage = Some(trimmed.to_string());
            }
        } else if let Some(val) = raw_line.strip_prefix("D:") {
            depends.extend(parse_apk_tokens(val));
        } else if let Some(val) = raw_line.strip_prefix("p:") {
            provides.extend(parse_apk_tokens(val));
        }
    }
    flush(
        &mut stanzas,
        &mut package,
        &mut version,
        &mut arch,
        &mut license,
        &mut maintainer,
        &mut homepage,
        &mut depends,
        &mut provides,
    );
    resolve_os_stanzas(stanzas)
}

/// [`LockfileParser`] matching `/var/lib/dpkg/status` and `/var/lib/dpkg/status.d/*`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DpkgStatusParser;

impl LockfileParser for DpkgStatusParser {
    fn ecosystem(&self) -> &'static str {
        "deb"
    }

    fn matches(&self, path: &Path) -> bool {
        let normalized = path.to_string_lossy().replace('\\', "/");
        normalized.ends_with("/var/lib/dpkg/status")
            || normalized == "var/lib/dpkg/status"
            || normalized.contains("/var/lib/dpkg/status.d/")
            || normalized.starts_with("var/lib/dpkg/status.d/")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        parse_dpkg_status(content, "debian")
    }
}

/// [`LockfileParser`] matching `/lib/apk/db/installed`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ApkInstalledParser;

impl LockfileParser for ApkInstalledParser {
    fn ecosystem(&self) -> &'static str {
        "apk"
    }

    fn matches(&self, path: &Path) -> bool {
        let normalized = path.to_string_lossy().replace('\\', "/");
        normalized.ends_with("/lib/apk/db/installed") || normalized == "lib/apk/db/installed"
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        parse_apk_installed(content, "alpine")
    }
}
