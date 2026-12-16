//! Pure-Rust OCI / Docker container image scanner.
//!
//! Supports:
//! - Docker `save` tarballs (`.tar`, `.tar.gz`, `.tgz`)
//! - OCI Image Layout directories (`oci-layout` + `index.json` + `blobs/sha256/*`)
//! - Remote OCI Distribution Spec v2 registries (e.g. `alpine:3.20`, `ghcr.io/org/img:tag`, `oci://...`)
//!
//! Reconstructs relevant files across image layers with full `.wh.` whiteout semantics
//! and runs all native lockfile, OS package (`dpkg`/`apk`), and binary (`Go`/`Rust`) analyzers.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;
use std::time::Duration;

use flate2::read::GzDecoder;
use jiff::Timestamp;
use serde_json::Value;

use crate::error::{Result, WardError};
use crate::http::{self, HTTP_TIMEOUT};
use crate::models::{Component, SbomDocument, SbomMetadata, SbomTool};
use crate::sbom::native::LockfileParser;
use crate::sbom::native::binaries::{
    go_buildinfo_blob_from_reader, inspect_binary_bytes, is_executable_magic,
};
use crate::sbom::native::installed::{installed_kind, parse_installed};
use crate::sbom::native::os_packages::{detect_os_distro, parse_apk_installed, parse_dpkg_status};

const LAYER_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_TEXT_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_BINARY_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// Cap on installed-package metadata files kept per layer, bounding memory on huge `node_modules`.
const MAX_INSTALLED_PACKAGES: usize = 50_000;
/// Upper bound for streaming Go `BuildInfo` extraction from large binaries in image layers.
const MAX_BINARY_STREAM_BYTES: u64 = 2 * 1024 * 1024 * 1024;

fn is_gzip(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1F && bytes[1] == 0x8B
}

fn normalize_tar_path(raw: &str) -> String {
    raw.replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string()
}

fn is_interesting_os_file(path: &str) -> bool {
    path == "etc/os-release"
        || path == "usr/lib/os-release"
        || path == "var/lib/dpkg/status"
        || path.starts_with("var/lib/dpkg/status.d/")
        || path == "lib/apk/db/installed"
}

fn is_candidate_binary_path(path: &str) -> bool {
    path.starts_with("usr/local/bin/")
        || path.starts_with("usr/bin/")
        || path.starts_with("bin/")
        || path.starts_with("app/")
        || path.starts_with("opt/")
}

fn apply_whiteouts(files: &mut BTreeMap<String, Vec<u8>>, norm_path: &str) -> bool {
    let (dir, file_name) = match norm_path.rsplit_once('/') {
        Some((d, f)) => (d, f),
        None => ("", norm_path),
    };

    if file_name == ".wh..wh..opq" {
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };
        files.retain(|k, _| !k.starts_with(&prefix));
        return true;
    }

    if let Some(target_name) = file_name.strip_prefix(".wh.") {
        let target = if dir.is_empty() {
            target_name.to_string()
        } else {
            format!("{dir}/{target_name}")
        };
        let dir_prefix = format!("{target}/");
        files.retain(|k, _| k != &target && !k.starts_with(&dir_prefix));
        return true;
    }

    false
}

fn apply_layer_tar(
    layer_bytes: &[u8],
    parsers: &[Box<dyn LockfileParser>],
    files: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    let reader: Box<dyn Read> = if is_gzip(layer_bytes) {
        Box::new(GzDecoder::new(Cursor::new(layer_bytes)))
    } else {
        Box::new(Cursor::new(layer_bytes))
    };

    let mut installed_seen = 0usize;
    let mut archive = tar::Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|e| WardError::Config(format!("Failed to read container layer tar: {e}")))?;

    for entry in entries {
        let Ok(mut entry) = entry else {
            continue;
        };
        let Ok(raw_path) = entry.path() else {
            continue;
        };
        let norm = normalize_tar_path(&raw_path.to_string_lossy());
        if norm.is_empty() {
            continue;
        }
        if apply_whiteouts(files, &norm) {
            continue;
        }
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let size = entry.size();
        let path_ref = Path::new(&norm);
        let is_lockfile = parsers.iter().any(|p| p.matches(path_ref));
        let is_os = is_interesting_os_file(&norm);
        let is_installed =
            installed_seen < MAX_INSTALLED_PACKAGES && installed_kind(&norm).is_some();
        let is_bin = is_candidate_binary_path(&norm);

        if (is_lockfile || is_os || is_installed) && size <= MAX_TEXT_FILE_BYTES {
            let mut buf = Vec::new();
            if entry.read_to_end(&mut buf).is_ok() {
                if is_installed {
                    installed_seen += 1;
                }
                files.insert(norm, buf);
            }
        } else if is_bin && size <= MAX_BINARY_FILE_BYTES {
            let mut buf = Vec::new();
            if entry.read_to_end(&mut buf).is_ok() && is_executable_magic(&buf) {
                files.insert(norm, buf);
            }
        } else if is_bin && size > MAX_BINARY_FILE_BYTES && size <= MAX_BINARY_STREAM_BYTES {
            // Large (typically Go) binaries: keep only a compact BuildInfo summary, and never
            // stream through large files that do not start with executable magic.
            let mut head = [0u8; 4];
            if entry.read_exact(&mut head).is_ok()
                && is_executable_magic(&head)
                && let Ok(Some(blob)) =
                    go_buildinfo_blob_from_reader(head.as_slice().chain(&mut entry))
            {
                files.insert(norm, blob);
            }
        }
    }
    Ok(())
}

fn detect_os_version(os_release: &str) -> Option<String> {
    for line in os_release.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("VERSION_ID=") {
            let cleaned = val.trim().trim_matches('"').trim_matches('\'').trim();
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

/// Split an image reference such as `alpine:3.20` or `oci://ghcr.io/org/app:v1.2.3`
/// into `(name, Option<version>)`.
pub fn split_image_name_version(raw: &str) -> (String, Option<String>) {
    let trimmed = raw
        .trim()
        .strip_prefix("oci://")
        .or_else(|| raw.trim().strip_prefix("docker://"))
        .unwrap_or(raw.trim());
    if let Some((before_at, digest)) = trimmed.split_once('@') {
        let name = match before_at.rsplit_once(':') {
            Some((n, tag)) if !tag.contains('/') => n,
            _ => before_at,
        };
        let ver = digest.trim();
        return (name.to_string(), (!ver.is_empty()).then(|| ver.to_string()));
    }
    if let Some((name, tag)) = trimmed.rsplit_once(':')
        && !tag.contains('/')
        && !tag.is_empty()
    {
        return (name.to_string(), Some(tag.to_string()));
    }
    (trimmed.to_string(), None)
}

fn analyze_layer_files(
    image_name: &str,
    image_version: Option<&str>,
    files: &BTreeMap<String, Vec<u8>>,
    parsers: &[Box<dyn LockfileParser>],
) -> SbomDocument {
    let os_release_text = files
        .get("etc/os-release")
        .or_else(|| files.get("usr/lib/os-release"))
        .and_then(|b| std::str::from_utf8(b).ok());
    let distro = os_release_text.and_then(detect_os_distro);
    let resolved_version = image_version
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| os_release_text.and_then(detect_os_version));

    let mut raw_components: Vec<Component> = Vec::new();

    for (path, bytes) in files {
        if path == "var/lib/dpkg/status" || path.starts_with("var/lib/dpkg/status.d/") {
            if let Ok(text) = std::str::from_utf8(bytes) {
                raw_components.extend(parse_dpkg_status(
                    text,
                    distro.as_deref().unwrap_or("debian"),
                ));
            }
            continue;
        }
        if path == "lib/apk/db/installed" {
            if let Ok(text) = std::str::from_utf8(bytes) {
                raw_components.extend(parse_apk_installed(
                    text,
                    distro.as_deref().unwrap_or("alpine"),
                ));
            }
            continue;
        }

        if let Some(kind) = installed_kind(path) {
            if let Ok(text) = std::str::from_utf8(bytes)
                && let Some(comp) = parse_installed(kind, text)
            {
                raw_components.push(comp);
            }
            continue;
        }

        let path_ref = Path::new(path);
        let mut matched_parser = false;
        for parser in parsers {
            if parser.matches(path_ref) {
                matched_parser = true;
                if let Ok(text) = std::str::from_utf8(bytes) {
                    raw_components.extend(parser.parse(text));
                }
            }
        }

        if !matched_parser && is_executable_magic(bytes) {
            raw_components.extend(inspect_binary_bytes(bytes));
        }
    }

    let components = crate::sbom::native::util::resolve_and_deduplicate_components(raw_components);

    SbomDocument {
        metadata: SbomMetadata {
            timestamp: Some(Timestamp::now()),
            name: Some(image_name.to_string()),
            version: resolved_version,
            component_type: "container".to_string(),
            author: None,
            supplier: None,
            tools: vec![SbomTool {
                name: "ward-native".to_string(),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
            }],
            // An image is a built artifact.
            lifecycle: Some("post-build".to_string()),
        },
        components,
        ..SbomDocument::default()
    }
}

/// Return `true` if `path` is a `.tar`, `.tar.gz`, or `.tgz` file.
pub fn is_tar_archive_path(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.ends_with(".tar") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz")
}

/// Return `true` if `path` is an OCI Image Layout directory (`oci-layout` + `index.json`).
pub fn is_oci_layout_dir(path: &Path) -> bool {
    path.is_dir() && path.join("oci-layout").is_file() && path.join("index.json").is_file()
}

/// Scan a Docker `save` archive (`.tar` / `.tar.gz`) into an [`SbomDocument`].
pub fn scan_docker_tar(path: &Path, parsers: &[Box<dyn LockfileParser>]) -> Result<SbomDocument> {
    let raw_bytes = fs::read(path)?;
    let reader: Box<dyn Read> = if is_gzip(&raw_bytes) {
        Box::new(GzDecoder::new(Cursor::new(&raw_bytes)))
    } else {
        Box::new(Cursor::new(&raw_bytes))
    };

    let mut outer = tar::Archive::new(reader);
    let mut entries_map: HashMap<String, Vec<u8>> = HashMap::new();
    for entry in outer
        .entries()
        .map_err(|e| WardError::Config(format!("Failed to read image archive: {e}")))?
    {
        let Ok(mut entry) = entry else {
            continue;
        };
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let Ok(p) = entry.path() else {
            continue;
        };
        let norm = normalize_tar_path(&p.to_string_lossy());
        let mut buf = Vec::new();
        if entry.read_to_end(&mut buf).is_ok() {
            entries_map.insert(norm, buf);
        }
    }

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut image_name: Option<String> = None;
    let mut image_version: Option<String> = None;

    if let Some(manifest_bytes) = entries_map.get("manifest.json") {
        let manifest: Value = serde_json::from_slice(manifest_bytes)?;
        let first = manifest.as_array().and_then(|arr| arr.first());
        if let Some(repo_tag) = first
            .and_then(|item| item.get("RepoTags"))
            .and_then(Value::as_array)
            .and_then(|tags| tags.first())
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty() && *t != "<none>:<none>")
        {
            let (parsed_name, parsed_ver) = split_image_name_version(repo_tag);
            if !parsed_name.is_empty() {
                image_name = Some(parsed_name);
            }
            image_version = parsed_ver;
        }
        if image_version.is_none()
            && let Some(cfg) = first
                .and_then(|item| item.get("Config"))
                .and_then(Value::as_str)
        {
            let stem = cfg
                .rsplit('/')
                .next()
                .unwrap_or(cfg)
                .trim_end_matches(".json");
            if !stem.is_empty() {
                image_version = Some(if stem.starts_with("sha256:") {
                    stem.to_string()
                } else {
                    format!("sha256:{stem}")
                });
            }
        }
        let layers = first
            .and_then(|item| item.get("Layers"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        for layer_val in layers {
            if let Some(layer_path) = layer_val.as_str() {
                let norm = normalize_tar_path(layer_path);
                if let Some(layer_bytes) = entries_map.get(&norm) {
                    apply_layer_tar(layer_bytes, parsers, &mut files)?;
                }
            }
        }
    } else {
        // Fallback: treat the tarball itself as a single rootfs layer.
        apply_layer_tar(&raw_bytes, parsers, &mut files)?;
    }

    let fallback_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("container.tar")
        .to_string();
    let final_name = image_name.unwrap_or(fallback_name);
    Ok(analyze_layer_files(
        &final_name,
        image_version.as_deref(),
        &files,
        parsers,
    ))
}

fn read_oci_blob(layout_dir: &Path, digest: &str) -> Result<Vec<u8>> {
    let (alg, hex) = digest
        .split_once(':')
        .ok_or_else(|| WardError::Config(format!("Invalid OCI digest: {digest}")))?;
    let blob_path = layout_dir.join("blobs").join(alg).join(hex);
    Ok(fs::read(blob_path)?)
}

fn select_manifest_entry(index: &Value) -> Option<&Value> {
    let manifests = index.get("manifests").and_then(Value::as_array)?;
    // Prefer linux/amd64 when multiple architectures exist.
    for item in manifests {
        let os = item
            .get("platform")
            .and_then(|p| p.get("os"))
            .and_then(Value::as_str);
        let arch = item
            .get("platform")
            .and_then(|p| p.get("architecture"))
            .and_then(Value::as_str);
        if os == Some("linux")
            && arch == Some("amd64")
            && item.get("digest").and_then(Value::as_str).is_some()
        {
            return Some(item);
        }
    }
    manifests
        .first()
        .filter(|item| item.get("digest").and_then(Value::as_str).is_some())
}

fn select_manifest_digest(index: &Value) -> Option<String> {
    select_manifest_entry(index)
        .and_then(|item| item.get("digest"))
        .and_then(Value::as_str)
        .map(ToString::to_string)
}

/// Scan an OCI Image Layout directory (`oci-layout` + `index.json` + `blobs/`).
pub fn scan_oci_layout(
    layout_dir: &Path,
    parsers: &[Box<dyn LockfileParser>],
) -> Result<SbomDocument> {
    let index_bytes = fs::read(layout_dir.join("index.json"))?;
    let index: Value = serde_json::from_slice(&index_bytes)?;
    let selected_entry = select_manifest_entry(&index)
        .ok_or_else(|| WardError::Config("OCI index.json contains no manifests.".to_string()))?;
    let mut manifest_digest = selected_entry
        .get("digest")
        .and_then(Value::as_str)
        .ok_or_else(|| WardError::Config("OCI index.json manifest missing digest.".to_string()))?
        .to_string();

    let mut image_name: Option<String> = None;
    let mut image_version: Option<String> = selected_entry
        .get("annotations")
        .and_then(|a| a.get("org.opencontainers.image.version"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    if let Some(ref_name) = selected_entry
        .get("annotations")
        .and_then(|a| a.get("org.opencontainers.image.ref.name"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let (parsed_name, parsed_ver) = split_image_name_version(ref_name);
        if parsed_ver.is_some() {
            if !parsed_name.is_empty() {
                image_name = Some(parsed_name);
            }
            if image_version.is_none() {
                image_version = parsed_ver;
            }
        } else if image_version.is_none() {
            image_version = Some(ref_name.to_string());
        }
    }

    let mut manifest: Value =
        serde_json::from_slice(&read_oci_blob(layout_dir, &manifest_digest)?)?;
    // Follow nested image index if present.
    if manifest.get("layers").is_none()
        && let Some(nested) = select_manifest_digest(&manifest)
    {
        manifest_digest = nested;
        manifest = serde_json::from_slice(&read_oci_blob(layout_dir, &manifest_digest)?)?;
    }

    if image_version.is_none() {
        image_version = manifest
            .get("annotations")
            .and_then(|a| a.get("org.opencontainers.image.version"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| Some(manifest_digest.clone()));
    }

    let layers = manifest
        .get("layers")
        .and_then(Value::as_array)
        .ok_or_else(|| WardError::Config("OCI manifest contains no layers.".to_string()))?;

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for layer in layers {
        if let Some(digest) = layer.get("digest").and_then(Value::as_str) {
            let blob = read_oci_blob(layout_dir, digest)?;
            apply_layer_tar(&blob, parsers, &mut files)?;
        }
    }

    let fallback_name = layout_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("oci-image")
        .to_string();
    let final_name = image_name.unwrap_or(fallback_name);
    Ok(analyze_layer_files(
        &final_name,
        image_version.as_deref(),
        &files,
        parsers,
    ))
}

/// Parsed OCI image reference `(registry, repository, reference)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageReference {
    /// Registry hostname (e.g. `"registry-1.docker.io"`, `"ghcr.io"`).
    pub registry: String,
    /// Repository path (e.g. `"library/alpine"`).
    pub repository: String,
    /// Tag or digest (e.g. `"3.20"` or `"sha256:..."`).
    pub reference: String,
}

/// Parse an OCI image reference such as `alpine:3.20`, `oci://ghcr.io/org/app:v1`, or `ubuntu`.
pub fn parse_image_reference(raw: &str) -> Option<ImageReference> {
    let trimmed = raw
        .trim()
        .strip_prefix("oci://")
        .or_else(|| raw.trim().strip_prefix("docker://"))
        .unwrap_or(raw.trim());
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return None;
    }

    let (name_part, reference) = if let Some((n, d)) = trimmed.split_once('@') {
        (n, d.to_string())
    } else if let Some((n, tag)) = trimmed.rsplit_once(':') {
        // Ensure ':' is a tag separator and not a registry port like `localhost:5000/app`.
        if !tag.contains('/') {
            (n, tag.to_string())
        } else {
            (trimmed, "latest".to_string())
        }
    } else {
        (trimmed, "latest".to_string())
    };

    let (registry, repository) = match name_part.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            (first.to_string(), rest.to_string())
        }
        Some(_) => ("registry-1.docker.io".to_string(), name_part.to_string()),
        None => (
            "registry-1.docker.io".to_string(),
            format!("library/{name_part}"),
        ),
    };

    if repository.is_empty() || reference.is_empty() {
        return None;
    }

    Some(ImageReference {
        registry,
        repository,
        reference,
    })
}

fn parse_bearer_challenge(header: &str) -> Option<(String, Option<String>, Option<String>)> {
    let rest = header
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| header.trim().strip_prefix("bearer "))?;
    let mut realm = None;
    let mut service = None;
    let mut scope = None;

    for part in rest.split(',') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let val = v.trim().trim_matches('"').to_string();
        match k.trim() {
            "realm" => realm = Some(val),
            "service" => service = Some(val),
            "scope" => scope = Some(val),
            _ => {}
        }
    }
    Some((realm?, service, scope))
}

fn fetch_registry_token(agent: &ureq::Agent, www_auth: &str) -> Result<String> {
    let (realm, service, scope) = parse_bearer_challenge(www_auth).ok_or_else(|| {
        WardError::Http(format!("Unsupported registry auth challenge: {www_auth}"))
    })?;
    let mut req = agent.get(&realm);
    if let Some(svc) = service {
        req = req.query("service", &svc);
    }
    if let Some(scp) = scope {
        req = req.query("scope", &scp);
    }
    let body: Value = req
        .call()
        .map_err(|e| WardError::Http(format!("Registry token request failed: {e}")))?
        .body_mut()
        .read_json()
        .map_err(|e| WardError::Http(format!("Invalid registry token JSON: {e}")))?;

    body.get("token")
        .or_else(|| body.get("access_token"))
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| WardError::Http("Registry token response missing token.".to_string()))
}

fn oci_get_with_auth(
    agent: &ureq::Agent,
    url: &str,
    accept: Option<&str>,
    token: &mut Option<String>,
) -> Result<ureq::http::Response<ureq::Body>> {
    let send = |tok: Option<&str>, status_as_error: bool| {
        let mut req = agent
            .get(url)
            .config()
            .http_status_as_error(status_as_error)
            .build();
        if let Some(a) = accept {
            req = req.header("Accept", a);
        }
        if let Some(t) = tok {
            req = req.header("Authorization", &format!("Bearer {t}"));
        }
        req.call()
    };

    let resp = send(token.as_deref(), false)
        .map_err(|e| WardError::Http(format!("Registry request to {url} failed: {e}")))?;

    if resp.status().as_u16() == 401 {
        let www_auth = resp
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                WardError::Http("Registry returned 401 without WWW-Authenticate.".to_string())
            })?
            .to_string();
        let new_token = fetch_registry_token(agent, &www_auth)?;
        *token = Some(new_token);
        return send(token.as_deref(), true)
            .map_err(|e| WardError::Http(format!("Registry request failed after auth: {e}")));
    }

    if !resp.status().is_success() {
        return Err(WardError::Http(format!(
            "Registry request to {url} returned HTTP {}",
            resp.status().as_u16()
        )));
    }

    Ok(resp)
}

/// Pull and scan a remote container image directly via the OCI Distribution Spec v2 HTTP API.
pub fn scan_remote_oci_image(
    raw_ref: &str,
    parsers: &[Box<dyn LockfileParser>],
) -> Result<SbomDocument> {
    let img = parse_image_reference(raw_ref).ok_or_else(|| {
        WardError::Config(format!("Invalid container image reference: {raw_ref}"))
    })?;

    let accept = "application/vnd.oci.image.index.v1+json, \
                  application/vnd.docker.distribution.manifest.list.v2+json, \
                  application/vnd.oci.image.manifest.v1+json, \
                  application/vnd.docker.distribution.manifest.v2+json";

    let api_agent = http::build_agent(HTTP_TIMEOUT);
    let dl_agent = http::build_agent(LAYER_DOWNLOAD_TIMEOUT);
    let mut token: Option<String> = None;

    let manifest_url = format!(
        "https://{}/v2/{}/manifests/{}",
        img.registry, img.repository, img.reference
    );
    let mut manifest: Value =
        oci_get_with_auth(&api_agent, &manifest_url, Some(accept), &mut token)?
            .body_mut()
            .read_json()
            .map_err(|e| WardError::Http(format!("Invalid OCI manifest JSON: {e}")))?;

    if manifest.get("layers").is_none() {
        let digest = select_manifest_digest(&manifest).ok_or_else(|| {
            WardError::Http("OCI manifest list contained no usable manifest.".to_string())
        })?;
        let sub_url = format!(
            "https://{}/v2/{}/manifests/{}",
            img.registry, img.repository, digest
        );
        manifest = oci_get_with_auth(&api_agent, &sub_url, Some(accept), &mut token)?
            .body_mut()
            .read_json()
            .map_err(|e| WardError::Http(format!("Invalid nested OCI manifest JSON: {e}")))?;
    }

    let layers = manifest
        .get("layers")
        .and_then(Value::as_array)
        .ok_or_else(|| WardError::Http("OCI manifest contained no layers.".to_string()))?;

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for layer in layers {
        if let Some(digest) = layer.get("digest").and_then(Value::as_str) {
            let blob_url = format!(
                "https://{}/v2/{}/blobs/{}",
                img.registry, img.repository, digest
            );
            let resp = oci_get_with_auth(&dl_agent, &blob_url, None, &mut token)?;
            let mut blob = Vec::new();
            resp.into_body()
                .into_reader()
                .read_to_end(&mut blob)
                .map_err(|e| WardError::Http(format!("Failed to read layer blob: {e}")))?;
            apply_layer_tar(&blob, parsers, &mut files)?;
        }
    }

    let (image_name, parsed_ver) = split_image_name_version(raw_ref);
    let image_version = parsed_ver.unwrap_or(img.reference);
    Ok(analyze_layer_files(
        &image_name,
        Some(&image_version),
        &files,
        parsers,
    ))
}
