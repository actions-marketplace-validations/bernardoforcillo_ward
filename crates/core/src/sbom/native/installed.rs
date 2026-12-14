//! Packages that are *installed* in a filesystem (for example inside a container image) rather
//! than described by a lockfile: Python `*.dist-info/METADATA` and npm `node_modules/**/package.json`.
//!
//! Images such as `python:3.12` or `node:20` carry their runtime packages only in these
//! directories, so lockfile parsing alone misses them.

use serde_json::Value;

use crate::models::Component;
use crate::sbom::native::python::make_pypi_component;
use crate::sbom::native::util::make_library_component;

/// Kind of installed-package metadata file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstalledKind {
    /// `<site-packages>/<name>-<version>.dist-info/METADATA` (or `.egg-info/PKG-INFO`).
    PythonMetadata,
    /// `node_modules/<name>/package.json` (including scoped and nested packages).
    NpmPackageJson,
}

/// Classify a normalized (no leading slash) path as installed-package metadata.
pub fn installed_kind(path: &str) -> Option<InstalledKind> {
    let segments: Vec<&str> = path.split('/').collect();
    let n = segments.len();
    if n >= 3 {
        let file = segments[n - 1];
        let dir = segments[n - 2];
        let parent = segments[n - 3];
        let in_site = matches!(parent, "site-packages" | "dist-packages");
        if in_site
            && ((file == "METADATA" && dir.ends_with(".dist-info"))
                || (file == "PKG-INFO" && dir.ends_with(".egg-info")))
        {
            return Some(InstalledKind::PythonMetadata);
        }
    }
    if n >= 3 && segments[n - 1] == "package.json" {
        let pkg_dir = segments[n - 2];
        let above = segments[n - 3];
        let plain = above == "node_modules" && !pkg_dir.starts_with('@');
        let scoped = n >= 4 && segments[n - 4] == "node_modules" && above.starts_with('@');
        if plain || scoped {
            return Some(InstalledKind::NpmPackageJson);
        }
    }
    None
}

/// Read single-line RFC 822 style headers from a Python `METADATA` / `PKG-INFO` document.
fn metadata_header<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}:");
    for line in text.lines() {
        if line.trim().is_empty() {
            break; // end of headers; the long description follows
        }
        if let Some(value) = line.strip_prefix(&prefix) {
            let value = value.trim();
            if !value.is_empty() && value != "UNKNOWN" {
                return Some(value);
            }
        }
    }
    None
}

fn parse_python_metadata(text: &str) -> Option<Component> {
    let name = metadata_header(text, "Name")?;
    let version = metadata_header(text, "Version")?;
    let mut comp = make_pypi_component(name, version, None);
    // Prefer an SPDX expression; accept a short single-line `License:` only (it may hold full text).
    let license = metadata_header(text, "License-Expression")
        .or_else(|| metadata_header(text, "License").filter(|l| l.len() <= 64 && !l.contains(' ')));
    if let Some(license) = license {
        comp.licenses.push(license.to_string());
    }
    Some(comp)
}

fn parse_npm_package_json(text: &str) -> Option<Component> {
    let value: Value = serde_json::from_str(text).ok()?;
    let name = value.get("name")?.as_str()?.trim();
    let version = value.get("version")?.as_str()?.trim();
    if name.is_empty() || version.is_empty() {
        return None;
    }
    let mut comp = make_library_component(name, version, &format!("pkg:npm/{name}@{version}"));
    let license = value.get("license").and_then(|l| {
        l.as_str().map(ToString::to_string).or_else(|| {
            l.get("type")
                .and_then(Value::as_str)
                .map(ToString::to_string)
        })
    });
    if let Some(license) = license.filter(|l| !l.trim().is_empty()) {
        comp.licenses.push(license);
    }
    Some(comp)
}

/// Parse installed-package metadata into a component tagged as installed (not locked).
pub fn parse_installed(kind: InstalledKind, text: &str) -> Option<Component> {
    let mut comp = match kind {
        InstalledKind::PythonMetadata => parse_python_metadata(text),
        InstalledKind::NpmPackageJson => parse_npm_package_json(text),
    }?;
    comp.properties
        .insert("ward:source".to_string(), "installed".to_string());
    Some(comp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_installed_package_paths() {
        let py = |p| installed_kind(p) == Some(InstalledKind::PythonMetadata);
        let npm = |p| installed_kind(p) == Some(InstalledKind::NpmPackageJson);
        assert!(py(
            "usr/local/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA"
        ));
        assert!(py(
            "usr/lib/python3/dist-packages/foo-1.0.egg-info/PKG-INFO"
        ));
        assert!(!py(
            "usr/local/lib/python3.12/site-packages/requests/METADATA"
        ));
        assert!(npm("app/node_modules/express/package.json"));
        assert!(npm("app/node_modules/@scope/pkg/package.json"));
        assert!(npm("app/node_modules/a/node_modules/b/package.json"));
        // The application's own package.json and files deeper inside a package are not packages.
        assert!(!npm("app/package.json"));
        assert!(!npm("app/node_modules/express/lib/package.json"));
        assert!(!npm("app/node_modules/@scope/package.json"));
    }

    #[test]
    fn parses_python_and_npm_metadata() {
        let meta = "Metadata-Version: 2.1\nName: Typing_Extensions\nVersion: 4.9.0\nLicense-Expression: PSF-2.0\n\nName: not-a-header\n";
        let c = parse_installed(InstalledKind::PythonMetadata, meta).expect("python");
        assert_eq!(c.purl.as_deref(), Some("pkg:pypi/typing-extensions@4.9.0"));
        assert_eq!(c.licenses, vec!["PSF-2.0".to_string()]);
        assert_eq!(
            c.properties.get("ward:source").map(String::as_str),
            Some("installed")
        );

        let pkg = r#"{"name":"@scope/pkg","version":"2.0.1","license":"MIT"}"#;
        let c = parse_installed(InstalledKind::NpmPackageJson, pkg).expect("npm");
        assert_eq!(c.purl.as_deref(), Some("pkg:npm/@scope/pkg@2.0.1"));
        assert_eq!(c.licenses, vec!["MIT".to_string()]);

        assert!(parse_installed(InstalledKind::NpmPackageJson, "{\"name\":\"x\"}").is_none());
        assert!(parse_installed(InstalledKind::PythonMetadata, "Name: x\n").is_none());
    }
}
