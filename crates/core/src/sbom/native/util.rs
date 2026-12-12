//! Shared helpers for native lockfile parsers (component construction, dependency resolution, and hash decoding).

use std::collections::{BTreeMap, HashMap};

use crate::models::{Component, SbomEntity};
use crate::sbom::purl::normalize_purl;

/// Internal property key carrying a discovered VCS repository URL into CycloneDX `externalReferences`.
pub(crate) const VCS_URL_PROP: &str = "ward:vcs_url";

/// Normalize a VCS repository URL (strip `git+` / `scm:git:` prefixes and trailing `.git`).
pub(crate) fn normalize_vcs_url(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    for prefix in ["git+", "scm:git:"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim();
        }
    }
    if let Some(rest) = s.strip_prefix("git://") {
        return Some(format!("https://{}", rest.trim_end_matches(".git")));
    }
    if s.starts_with("http://") || s.starts_with("https://") {
        let cleaned = s.trim_end_matches(".git");
        return (!cleaned.is_empty()).then(|| cleaned.to_string());
    }
    None
}

/// Parse an author/maintainer string such as `"Name <email> (url)"`, `"Name <email>"`, or `"Name"`.
pub(crate) fn parse_author_entity(raw: &str, fallback_url: Option<String>) -> Option<SbomEntity> {
    let mut rest = raw.trim();
    if rest.is_empty() {
        return None;
    }

    let mut extracted_url: Option<String> = None;
    if let (Some(lp), Some(rp)) = (rest.rfind('('), rest.rfind(')')) {
        if rp > lp && rp == rest.len() - 1 {
            let candidate = rest[lp + 1..rp].trim();
            if candidate.starts_with("http://") || candidate.starts_with("https://") {
                extracted_url = Some(candidate.to_string());
                rest = rest[..lp].trim();
            }
        }
    }

    let mut email: Option<String> = None;
    if let (Some(lt), Some(gt)) = (rest.find('<'), rest.rfind('>')) {
        if gt > lt {
            let e = rest[lt + 1..gt].trim();
            if !e.is_empty() {
                email = Some(e.to_string());
            }
            rest = rest[..lt].trim();
        }
    }

    let name = if rest.is_empty() {
        email.as_deref().unwrap_or("")
    } else {
        rest
    };
    if name.is_empty() {
        return None;
    }

    Some(SbomEntity {
        name: name.to_string(),
        email,
        url: extracted_url.or(fallback_url),
    })
}

/// Prefix used for cross-file dependency placeholders resolved after scanning all files.
pub(crate) const DEP_PLACEHOLDER_PREFIX: &str = "dep:";

/// Normalize a package/library identifier for case- and separator-insensitive matching.
pub(crate) fn normalize_dep_name(name: &str) -> String {
    name.trim()
        .to_ascii_lowercase()
        .replace([' ', '_', ':'], "-")
}

/// Build a cross-file dependency placeholder (`dep:<ecosystem>:<normalized-name>`).
pub(crate) fn dep_placeholder(ecosystem: &str, name: &str) -> String {
    format!(
        "{DEP_PLACEHOLDER_PREFIX}{}:{}",
        ecosystem.to_ascii_lowercase(),
        normalize_dep_name(name)
    )
}

/// Push `value` into `list` only if it is not already present.
pub(crate) fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
    }
}

/// Deduplicate components while merging metadata (`dependencies`, `hashes`, `licenses`),
/// fold unversioned metadata stubs (e.g. `zephyr/module.yml`) into matching versioned components,
/// and resolve `dep:<ecosystem>:<name>` cross-file dependency placeholders into real `bom-ref`s.
pub(crate) fn resolve_and_deduplicate_components(raw_components: Vec<Component>) -> Vec<Component> {
    let mut index_by_key: HashMap<String, usize> = HashMap::new();
    let mut merged: Vec<Component> = Vec::new();
    let mut unversioned_stubs: Vec<Component> = Vec::new();

    for comp in raw_components {
        if comp.version.is_none() && comp.purl.is_none() && !comp.dependencies.is_empty() {
            unversioned_stubs.push(comp);
            continue;
        }
        let key = comp.purl.clone().unwrap_or_else(|| {
            format!(
                "{}@{}",
                comp.name,
                comp.version.as_deref().unwrap_or_default()
            )
        });
        if let Some(&idx) = index_by_key.get(&key) {
            let existing = &mut merged[idx];
            for dep in comp.dependencies {
                push_unique(&mut existing.dependencies, dep);
            }
            for (alg, val) in comp.hashes {
                existing.hashes.entry(alg).or_insert(val);
            }
            for lic in comp.licenses {
                push_unique(&mut existing.licenses, lic);
            }
            if existing.supplier.is_none() && comp.supplier.is_some() {
                existing.supplier = comp.supplier;
            }
            for (k, v) in comp.properties {
                existing.properties.entry(k).or_insert(v);
            }
        } else {
            index_by_key.insert(key, merged.len());
            merged.push(comp);
        }
    }

    // Fold unversioned metadata stubs (like `zephyr/module.yml`) into matching versioned components.
    for stub in unversioned_stubs {
        let stub_norm = normalize_dep_name(&stub.name);
        for comp in &mut merged {
            if normalize_dep_name(&comp.name) == stub_norm {
                for dep in &stub.dependencies {
                    push_unique(&mut comp.dependencies, dep.clone());
                }
            }
        }
    }

    // Build lookup maps for resolving `dep:<ecosystem>:<name>` placeholders.
    let mut by_eco_name: HashMap<(String, String), String> = HashMap::new();
    let mut by_name: HashMap<String, String> = HashMap::new();

    for comp in &merged {
        let Some(ref_id) = comp.bom_ref.clone().or_else(|| comp.purl.clone()) else {
            continue;
        };
        let norm_full = normalize_dep_name(&comp.name);
        let norm_short = comp
            .name
            .rsplit('/')
            .next()
            .map(normalize_dep_name)
            .unwrap_or_else(|| norm_full.clone());

        by_name
            .entry(norm_full.clone())
            .or_insert_with(|| ref_id.clone());
        by_name
            .entry(norm_short.clone())
            .or_insert_with(|| ref_id.clone());

        if let Some(purl) = &comp.purl {
            if let Some(eco) = infer_placeholder_ecosystem(purl) {
                by_eco_name
                    .entry((eco.clone(), norm_full))
                    .or_insert_with(|| ref_id.clone());
                by_eco_name
                    .entry((eco, norm_short))
                    .or_insert_with(|| ref_id.clone());
            }
        }
    }

    for comp in &mut merged {
        let self_ref = comp.bom_ref.clone().or_else(|| comp.purl.clone());
        let mut resolved = Vec::with_capacity(comp.dependencies.len());
        for dep in std::mem::take(&mut comp.dependencies) {
            if let Some(rest) = dep.strip_prefix(DEP_PLACEHOLDER_PREFIX) {
                if let Some((eco, name)) = rest.split_once(':') {
                    let target = by_eco_name
                        .get(&(eco.to_string(), name.to_string()))
                        .or_else(|| by_name.get(name));
                    if let Some(target_ref) = target {
                        if self_ref.as_deref() != Some(target_ref.as_str()) {
                            push_unique(&mut resolved, target_ref.clone());
                        }
                    }
                }
            } else if self_ref.as_deref() != Some(dep.as_str()) {
                push_unique(&mut resolved, dep);
            }
        }
        comp.dependencies = resolved;
    }

    merged
}

fn infer_placeholder_ecosystem(purl: &str) -> Option<String> {
    let rest = purl.strip_prefix("pkg:")?;
    let (ptype, after_type) = rest.split_once('/')?;
    if ptype == "generic" {
        if let Some((ns, _)) = after_type.split_once('/') {
            return Some(ns.to_ascii_lowercase());
        }
    }
    if ptype == "github" {
        return Some("platformio".to_string());
    }
    Some(ptype.to_ascii_lowercase())
}

/// Build a normalized library [`Component`] from a name, version, and candidate PURL.
pub(crate) fn make_library_component(name: &str, version: &str, raw_purl: &str) -> Component {
    let purl = normalize_purl(Some(raw_purl));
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
        hashes: BTreeMap::new(),
        dependencies: Vec::new(),
        properties: BTreeMap::new(),
        skipped_reason,
    }
}

/// Decode standard base64 bytes into raw bytes (ignoring whitespace and padding).
pub(crate) fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;

    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

/// Encode raw bytes as lowercase hexadecimal.
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Decode an SRI integrity string (e.g. `sha512-<base64>` or `sha256-<base64>`)
/// into `(CycloneDX_algorithm, lowercase_hex)`.
pub(crate) fn decode_sri_to_hex(sri: &str) -> Option<(String, String)> {
    let (alg_raw, b64) = sri.trim().split_once('-')?;
    let alg = match alg_raw.to_ascii_lowercase().as_str() {
        "sha512" => "SHA-512",
        "sha384" => "SHA-384",
        "sha256" => "SHA-256",
        "sha1" => "SHA-1",
        _ => return None,
    };
    let bytes = decode_base64(b64)?;
    if bytes.is_empty() {
        return None;
    }
    Some((alg.to_string(), encode_hex(&bytes)))
}
