//! Pure-Rust native SBOM generator with one atomic module per language/ecosystem,
//! plus OS package databases, compiled binaries (Go/Rust), and OCI/Docker container scanning.

pub mod arduino;
pub mod binaries;
pub mod cargo_lock;
pub mod cocoapods;
pub mod composer;
pub mod conan;
pub mod container;
pub mod crystal;
pub mod dart;
pub mod dotnet;
pub mod elixir;
pub mod erlang;
pub mod espidf;
pub mod go_mod;
pub mod haskell;
pub mod installed;
pub mod java;
pub mod javascript;
pub mod julia;
pub mod opkg;
pub mod os_packages;
pub mod perl;
pub mod platformio;
pub mod python;
pub mod r;
pub mod ruby;
pub mod swift;
pub mod terraform;
pub(crate) mod util;
pub mod vcpkg;
pub mod zephyr;
pub mod zig;

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use jiff::Timestamp;

use crate::error::{Result, WardError};
use crate::models::{Component, SbomDocument, SbomMetadata, SbomTool};
use crate::sbom::native::arduino::{ArduinoLibraryParser, ArduinoSketchParser};
use crate::sbom::native::binaries::{inspect_binary_file, is_executable_magic};
use crate::sbom::native::cargo_lock::CargoLockParser;
use crate::sbom::native::cocoapods::CocoaPodsLockParser;
use crate::sbom::native::composer::ComposerLockParser;
use crate::sbom::native::conan::ConanLockParser;
use crate::sbom::native::container::{
    is_oci_layout_dir, is_tar_archive_path, scan_docker_tar, scan_oci_layout, scan_remote_oci_image,
};
use crate::sbom::native::crystal::CrystalShardLockParser;
use crate::sbom::native::dart::PubspecLockParser;
use crate::sbom::native::dotnet::NugetLockParser;
use crate::sbom::native::elixir::MixLockParser;
use crate::sbom::native::erlang::RebarLockParser;
use crate::sbom::native::espidf::EspIdfLockParser;
use crate::sbom::native::go_mod::GoModParser;
use crate::sbom::native::haskell::CabalFreezeParser;
use crate::sbom::native::java::{GradleLockParser, MavenPomParser};
use crate::sbom::native::javascript::{NpmLockParser, PnpmLockParser, YarnLockParser};
use crate::sbom::native::julia::JuliaManifestParser;
use crate::sbom::native::opkg::OpkgStatusParser;
use crate::sbom::native::os_packages::{ApkInstalledParser, DpkgStatusParser};
use crate::sbom::native::perl::CpanSnapshotParser;
use crate::sbom::native::platformio::{PlatformIoLibraryJsonParser, PlatformIoParser};
use crate::sbom::native::python::{PythonTomlLockParser, RequirementsTxtParser};
use crate::sbom::native::r::RenvLockParser;
use crate::sbom::native::ruby::GemfileLockParser;
use crate::sbom::native::swift::SwiftResolvedParser;
use crate::sbom::native::terraform::TerraformLockParser;
use crate::sbom::native::vcpkg::VcpkgManifestParser;
use crate::sbom::native::zephyr::{ZephyrModuleParser, ZephyrWestParser};
use crate::sbom::native::zig::ZigZonParser;

const IGNORED_DIRS: [&str; 10] = [
    ".git",
    ".hg",
    ".svn",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
];

const MAX_BINARY_INSPECT_BYTES: u64 = 32 * 1024 * 1024;
/// Upper bound for streaming Go `BuildInfo` extraction from large binaries.
const MAX_BINARY_STREAM_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Summary list of ecosystems and artifacts supported natively without external binaries.
pub const SUPPORTED_LOCKFILES: &str = "\
Cargo.lock, package-lock.json, yarn.lock, pnpm-lock.yaml, requirements.txt, poetry.lock, uv.lock, \
go.mod, composer.lock, pom.xml, gradle.lockfile, Gemfile.lock, packages.lock.json, pubspec.lock, \
Package.resolved, mix.lock, conan.lock, vcpkg.json, sketch.yaml, library.properties, \
platformio.ini, dependencies.lock (ESP-IDF), west.yml (Zephyr), Podfile.lock, renv.lock, \
Manifest.toml (Julia), build.zig.zon, rebar.lock, shard.lock, cabal.project.freeze, \
cpanfile.snapshot, .terraform.lock.hcl, dpkg/apk/opkg OS DBs, Go/Rust binaries, Docker/OCI images";

/// Atomic parser trait for adding new language ecosystems or package databases.
pub trait LockfileParser: Send + Sync {
    /// Ecosystem identifier (e.g. `"cargo"`, `"npm"`, `"pypi"`).
    fn ecosystem(&self) -> &'static str;

    /// Return `true` when this parser handles the given file path.
    fn matches(&self, path: &Path) -> bool;

    /// Parse raw file contents into normalized [`Component`] records.
    fn parse(&self, content: &str) -> Vec<Component>;
}

/// Pure-Rust SBOM scanner aggregating lockfiles, OS packages, compiled binaries, and OCI/Docker images.
pub struct NativeSbomScanner {
    parsers: Vec<Box<dyn LockfileParser>>,
}

impl Default for NativeSbomScanner {
    fn default() -> Self {
        Self::with_default_parsers()
    }
}

/// Remember which file declares each component. A lockfile wins over a manifest, then the
/// shortest path, so the answer does not depend on the order the directory is read in.
fn record_sources(sources: &mut BTreeMap<String, String>, found: &[Component], file: &str) {
    let rank = |path: &str| {
        let name = path.rsplit('/').next().unwrap_or(path);
        let is_lockfile = name.contains("lock") || name == "go.sum";
        (!is_lockfile, path.len(), path.to_string())
    };
    let file = file.replace('\\', "/");
    for purl in found.iter().filter_map(|c| c.purl.as_ref()) {
        match sources.get_mut(purl) {
            Some(current) if rank(&file) < rank(current) => current.clone_from(&file),
            Some(_) => {}
            None => {
                sources.insert(purl.clone(), file.clone());
            }
        }
    }
}

fn parse_cargo_toml_root_metadata(content: &str) -> (Option<String>, Option<String>) {
    let mut section = "";
    let mut pkg_name: Option<String> = None;
    let mut pkg_version: Option<String> = None;
    let mut version_from_workspace = false;
    let mut ws_version: Option<String> = None;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line;
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.split('#').next().unwrap_or(v).trim();
        let unquoted = val
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        match section {
            "[package]" => {
                if key == "name" {
                    pkg_name = unquoted;
                } else if key == "version" {
                    if let Some(ver) = unquoted {
                        pkg_version = Some(ver);
                    }
                } else if key == "version.workspace" && val == "true" {
                    version_from_workspace = true;
                }
            }
            "[workspace.package]" if key == "version" => {
                ws_version = unquoted;
            }
            _ => {}
        }
    }

    let resolved_version = if version_from_workspace || pkg_version.is_none() {
        pkg_version.or(ws_version)
    } else {
        pkg_version
    };
    (pkg_name, resolved_version)
}

fn parse_pyproject_toml_root(content: &str) -> (Option<String>, Option<String>) {
    let mut section = "";
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line;
            continue;
        }
        if section != "[project]" && section != "[tool.poetry]" {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.split('#').next().unwrap_or(v).trim();
        let unquoted = val
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        if key == "name" && name.is_none() {
            name = unquoted;
        } else if key == "version" && version.is_none() {
            version = unquoted;
        }
    }
    (name, version)
}

fn parse_simple_yaml_name_version(content: &str) -> (Option<String>, Option<String>) {
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    for raw in content.lines() {
        if raw.starts_with(' ') || raw.starts_with('\t') {
            continue;
        }
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("name:") {
            let v = rest
                .split('#')
                .next()
                .unwrap_or(rest)
                .trim()
                .trim_matches(['"', '\'']);
            if !v.is_empty() && name.is_none() {
                name = Some(v.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("version:") {
            let v = rest
                .split('#')
                .next()
                .unwrap_or(rest)
                .trim()
                .trim_matches(['"', '\'']);
            if !v.is_empty() && version.is_none() {
                version = Some(v.to_string());
            }
        }
    }
    (name, version)
}

fn extract_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    let val = xml[start..start + end].trim();
    if val.is_empty() || val.starts_with("${") {
        None
    } else {
        Some(val.to_string())
    }
}

fn parse_pom_xml_root(content: &str) -> (Option<String>, Option<String>) {
    // Strip `<dependencies>...</dependencies>` and `<parent>...</parent>` so we read the project's own coordinates.
    let mut stripped = content.to_string();
    for block in ["dependencies", "parent", "build", "profiles"] {
        let open = format!("<{block}>");
        let close = format!("</{block}>");
        while let Some(s) = stripped.find(&open) {
            if let Some(e_rel) = stripped[s..].find(&close) {
                stripped.replace_range(s..s + e_rel + close.len(), "");
            } else {
                break;
            }
        }
    }
    (
        extract_xml_tag_value(&stripped, "artifactId"),
        extract_xml_tag_value(&stripped, "version"),
    )
}

fn parse_zig_zon_root(content: &str) -> (Option<String>, Option<String>) {
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    for raw in content.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix(".name") {
            if let Some((_, rhs)) = rest.split_once('=') {
                let cleaned = rhs
                    .trim()
                    .trim_end_matches(',')
                    .trim()
                    .trim_start_matches('.')
                    .trim_matches('"');
                if !cleaned.is_empty() && name.is_none() {
                    name = Some(cleaned.to_string());
                }
            }
        } else if let Some(rest) = line.strip_prefix(".version")
            && let Some((_, rhs)) = rest.split_once('=')
        {
            let cleaned = rhs.trim().trim_end_matches(',').trim().trim_matches('"');
            if !cleaned.is_empty() && version.is_none() {
                version = Some(cleaned.to_string());
            }
        }
    }
    (name, version)
}

/// Directory holding the manifests of a scan target: the target itself, or a file's folder.
fn project_dir(root: &Path) -> &Path {
    if !root.is_file() {
        return root;
    }
    match root.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Product name and version declared by the manifest next to (or inside) `root`.
pub(crate) fn detect_root_project_metadata(root: &Path) -> (Option<String>, Option<String>) {
    let base = project_dir(root);

    if let Ok(content) = fs::read_to_string(base.join("Cargo.toml")) {
        let (name, ver) = parse_cargo_toml_root_metadata(&content);
        if name.is_some() || ver.is_some() {
            return (name, ver);
        }
    }

    for json_manifest in ["package.json", "composer.json", "vcpkg.json"] {
        if let Ok(content) = fs::read_to_string(base.join(json_manifest))
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&content)
        {
            let name = val
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let ver = val
                .get("version")
                .or_else(|| val.get("version-semver"))
                .or_else(|| val.get("version-string"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            if name.is_some() || ver.is_some() {
                return (name, ver);
            }
        }
    }

    if let Ok(content) = fs::read_to_string(base.join("pyproject.toml")) {
        let (name, ver) = parse_pyproject_toml_root(&content);
        if name.is_some() || ver.is_some() {
            return (name, ver);
        }
    }

    if let Ok(content) = fs::read_to_string(base.join("pom.xml")) {
        let (name, ver) = parse_pom_xml_root(&content);
        if name.is_some() || ver.is_some() {
            return (name, ver);
        }
    }

    for yaml_manifest in ["pubspec.yaml", "shard.yml"] {
        if let Ok(content) = fs::read_to_string(base.join(yaml_manifest)) {
            let (name, ver) = parse_simple_yaml_name_version(&content);
            if name.is_some() || ver.is_some() {
                return (name, ver);
            }
        }
    }

    if let Ok(content) = fs::read_to_string(base.join("build.zig.zon")) {
        let (name, ver) = parse_zig_zon_root(&content);
        if name.is_some() || ver.is_some() {
            return (name, ver);
        }
    }

    if let Ok(entries) = fs::read_dir(base) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("csproj")
                && let Ok(content) = fs::read_to_string(&path)
            {
                let name = extract_xml_tag_value(&content, "PackageId")
                    .or_else(|| extract_xml_tag_value(&content, "AssemblyName"));
                let ver = extract_xml_tag_value(&content, "Version");
                if name.is_some() || ver.is_some() {
                    return (name, ver);
                }
            }
        }
    }

    (None, None)
}

impl NativeSbomScanner {
    /// Construct a scanner with all built-in pure-Rust ecosystem and OS package parsers.
    pub fn with_default_parsers() -> Self {
        Self {
            parsers: vec![
                Box::new(CargoLockParser),
                Box::new(NpmLockParser),
                Box::new(YarnLockParser),
                Box::new(PnpmLockParser),
                Box::new(RequirementsTxtParser),
                Box::new(PythonTomlLockParser),
                Box::new(GoModParser),
                Box::new(ComposerLockParser),
                Box::new(MavenPomParser),
                Box::new(GradleLockParser),
                Box::new(GemfileLockParser),
                Box::new(NugetLockParser),
                Box::new(PubspecLockParser),
                Box::new(SwiftResolvedParser),
                Box::new(MixLockParser),
                Box::new(ConanLockParser),
                Box::new(VcpkgManifestParser),
                Box::new(ArduinoSketchParser),
                Box::new(ArduinoLibraryParser),
                Box::new(PlatformIoParser),
                Box::new(PlatformIoLibraryJsonParser),
                Box::new(EspIdfLockParser),
                Box::new(ZephyrWestParser),
                Box::new(ZephyrModuleParser),
                Box::new(OpkgStatusParser),
                Box::new(CocoaPodsLockParser),
                Box::new(RenvLockParser),
                Box::new(JuliaManifestParser),
                Box::new(ZigZonParser),
                Box::new(RebarLockParser),
                Box::new(CrystalShardLockParser),
                Box::new(CabalFreezeParser),
                Box::new(CpanSnapshotParser),
                Box::new(TerraformLockParser),
                Box::new(DpkgStatusParser),
                Box::new(ApkInstalledParser),
            ],
        }
    }

    /// Register an additional custom [`LockfileParser`].
    /// Registered lockfile parsers (used by conformance and robustness tests).
    pub fn parsers(&self) -> &[Box<dyn LockfileParser>] {
        &self.parsers
    }

    pub fn with_parser(mut self, parser: impl LockfileParser + 'static) -> Self {
        self.parsers.push(Box::new(parser));
        self
    }

    /// Pull and scan a remote OCI/Docker container image directly via the OCI v2 HTTP API.
    pub fn scan_remote_image(&self, image_ref: &str) -> Result<SbomDocument> {
        scan_remote_oci_image(image_ref, &self.parsers)
    }

    /// Scan a local directory, lockfile, binary, Docker tarball, or OCI Image Layout directory.
    pub fn scan_path(&self, root: &Path) -> Result<SbomDocument> {
        self.scan_path_excluding(root, &HashSet::new())
    }

    /// Scan a path while skipping any subdirectories listed in `excluded_dirs`
    /// (used in workspace mode so parent directories do not double-count child projects).
    pub fn scan_path_excluding(
        &self,
        root: &Path,
        excluded_dirs: &HashSet<PathBuf>,
    ) -> Result<SbomDocument> {
        if !root.exists() {
            return Err(WardError::Config(format!(
                "Scan path does not exist: {}",
                root.display()
            )));
        }

        if is_oci_layout_dir(root) {
            return scan_oci_layout(root, &self.parsers);
        }
        if is_tar_archive_path(root) {
            return scan_docker_tar(root, &self.parsers);
        }

        let mut raw_components = Vec::new();
        let mut sources = BTreeMap::new();
        if root.is_file() {
            self.scan_file(root, &mut raw_components);
        } else {
            self.walk_dir(root, root, excluded_dirs, &mut raw_components, &mut sources)?;
        }

        let mut components = util::resolve_and_deduplicate_components(raw_components);
        cargo_lock::enrich_cargo_components_from_manifests(root, &mut components);
        javascript::enrich_npm_components_from_node_modules(root, &mut components);
        python::enrich_python_components_from_venv(root, &mut components);

        let dir_name = root
            .file_name()
            .and_then(|n| n.to_str())
            .map(ToString::to_string)
            .or_else(|| {
                fs::canonicalize(root).ok().and_then(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(ToString::to_string)
                })
            });
        let (manifest_name, manifest_version) = detect_root_project_metadata(root);
        // A lockfile that belongs to a project takes that project's name, not its own file name.
        let project_name = (root.is_file() && manifest_version.is_some())
            .then(|| crate::workspace::folder_name(&project_dir(root).to_string_lossy()));

        Ok(SbomDocument {
            metadata: SbomMetadata {
                timestamp: Some(Timestamp::now()),
                name: manifest_name.or(project_name).or(dir_name),
                version: manifest_version,
                component_type: "application".to_string(),
                author: None,
                supplier: None,
                tools: vec![SbomTool {
                    name: "ward-native".to_string(),
                    version: Some(env!("CARGO_PKG_VERSION").to_string()),
                }],
                // Lockfiles/manifests describe dependencies before the build.
                lifecycle: Some("pre-build".to_string()),
            },
            components,
            sources,
            ..SbomDocument::default()
        })
    }

    fn walk_dir(
        &self,
        root: &Path,
        dir: &Path,
        excluded_dirs: &HashSet<PathBuf>,
        out: &mut Vec<Component>,
        sources: &mut BTreeMap<String, String>,
    ) -> Result<()> {
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(_) => return Ok(()),
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if excluded_dirs.contains(&path) {
                    continue;
                }
                let skip = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|name| IGNORED_DIRS.contains(&name))
                    .unwrap_or(false);
                if !skip {
                    self.walk_dir(root, &path, excluded_dirs, out, sources)?;
                }
            } else if ft.is_file() {
                let start = out.len();
                self.scan_file(&path, out);
                if let Ok(relative) = path.strip_prefix(root) {
                    record_sources(sources, &out[start..], &relative.to_string_lossy());
                }
            }
        }
        Ok(())
    }

    fn scan_file(&self, path: &Path, out: &mut Vec<Component>) {
        let matching: Vec<&dyn LockfileParser> = self
            .parsers
            .iter()
            .filter(|p| p.matches(path))
            .map(Box::as_ref)
            .collect();
        if !matching.is_empty() {
            if let Ok(content) = fs::read_to_string(path) {
                let start_len = out.len();
                for parser in matching {
                    out.extend(parser.parse(&content));
                }
                // Enrich Go modules with SHA-256 hashes from sibling `go.sum` when present.
                if path.file_name().and_then(|n| n.to_str()) == Some("go.mod") {
                    let go_sum_path = path.with_file_name("go.sum");
                    if let Ok(sum_content) = fs::read_to_string(go_sum_path) {
                        let sum_map = go_mod::parse_go_sum(&sum_content);
                        for comp in &mut out[start_len..] {
                            if let Some(ver) = &comp.version
                                && let Some(hash) = sum_map.get(&(comp.name.clone(), ver.clone()))
                            {
                                comp.hashes.insert("SHA-256".to_string(), hash.clone());
                            }
                        }
                    }
                }
            }
            return;
        }

        // Fast check for compiled binaries (ELF / PE / Mach-O) without reading large non-binaries.
        let Ok(meta) = fs::metadata(path) else {
            return;
        };
        if meta.len() < 64 || meta.len() > MAX_BINARY_STREAM_BYTES {
            return;
        }
        let Ok(mut file) = fs::File::open(path) else {
            return;
        };
        let mut head = [0u8; 4];
        if file.read_exact(&mut head).is_err() || !is_executable_magic(&head) {
            return;
        }
        out.extend(inspect_binary_file(
            path,
            meta.len(),
            MAX_BINARY_INSPECT_BYTES,
        ));
    }
}
