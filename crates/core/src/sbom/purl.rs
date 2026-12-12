//! Atomic Package URL (PURL) validation, canonicalization, and synthesis.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

fn map_type_to_ecosystem(cdx_type: &str) -> Option<&'static str> {
    match cdx_type {
        "pypi" => Some("pypi"),
        "npm" => Some("npm"),
        "golang" | "go" => Some("golang"),
        "maven" => Some("maven"),
        "cargo" => Some("cargo"),
        "nuget" => Some("nuget"),
        "gem" => Some("gem"),
        "composer" => Some("composer"),
        "hex" => Some("hex"),
        "pub" => Some("pub"),
        "swift" => Some("swift"),
        "apk" => Some("apk"),
        "deb" => Some("deb"),
        "rpm" => Some("rpm"),
        _ => None,
    }
}

fn has_broken_percent_encoding(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

fn validate_and_canonicalize_purl(raw: &str) -> Option<String> {
    let rest = raw.strip_prefix("pkg:")?;
    let rest = rest.trim_start_matches('/');
    let (without_subpath, subpath) = match rest.split_once('#') {
        Some((before, after)) => (before, Some(after)),
        None => (rest, None),
    };
    let (without_qualifiers, qualifiers) = match without_subpath.split_once('?') {
        Some((before, after)) => (before, Some(after)),
        None => (without_subpath, None),
    };

    let (purl_type_raw, remainder) = without_qualifiers.split_once('/')?;
    let purl_type = purl_type_raw.trim().to_ascii_lowercase();
    if purl_type.is_empty()
        || !purl_type.bytes().next()?.is_ascii_alphabetic()
        || !purl_type
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
    {
        return None;
    }

    if remainder.is_empty() {
        return None;
    }

    let (path_part, version) = match remainder.rsplit_once('@') {
        Some((before, ver)) if !before.is_empty() => (before, Some(ver)),
        _ => (remainder, None),
    };

    let segments: Vec<&str> = path_part.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return None;
    }

    let normalized_qualifiers = if let Some(q) = qualifiers {
        if has_broken_percent_encoding(q) {
            return None;
        }
        let mut pairs = BTreeMap::new();
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=')?;
            let key = k.trim().to_ascii_lowercase();
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return None;
            }
            if !v.is_empty() {
                pairs.insert(key, v);
            }
        }
        if pairs.is_empty() {
            None
        } else {
            let joined = pairs
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&");
            Some(joined)
        }
    } else {
        None
    };

    let mut out = format!("pkg:{purl_type}/{}", segments.join("/"));
    if let Some(ver) = version {
        if !ver.is_empty() {
            out.push('@');
            out.push_str(ver);
        }
    }
    if let Some(q) = normalized_qualifiers {
        out.push('?');
        out.push_str(&q);
    }
    if let Some(sub) = subpath {
        let sub_segments: Vec<&str> = sub
            .split('/')
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
            .collect();
        if !sub_segments.is_empty() {
            out.push('#');
            out.push_str(&sub_segments.join("/"));
        }
    }

    Some(out)
}

/// Parse and re-serialize a Package URL, dropping invalid/unencodable qualifiers.
///
/// Returns `None` if the value cannot be made into a valid Package URL.
pub fn normalize_purl(value: Option<&str>) -> Option<String> {
    let raw = value?.trim();
    if raw.is_empty() {
        return None;
    }

    let candidate = if let Some((before_q, after_q)) = raw.split_once('?') {
        if has_broken_percent_encoding(after_q) {
            before_q.split_once('#').map_or(before_q, |(b, _)| b)
        } else {
            raw
        }
    } else {
        raw
    };

    if let Some(normalized) = validate_and_canonicalize_purl(candidate) {
        return Some(normalized);
    }

    let base = raw
        .split_once('?')
        .map_or(raw, |(b, _)| b)
        .split_once('#')
        .map_or(raw, |(b, _)| b);
    validate_and_canonicalize_purl(base)
}

/// Attempt to synthesize a valid PURL from raw CycloneDX component fields.
pub fn synthesize_purl(component: &Map<String, Value>) -> Option<String> {
    let name = component.get("name").and_then(Value::as_str)?;
    let version = component.get("version").and_then(Value::as_str)?;
    if name.is_empty() || version.is_empty() {
        return None;
    }

    if let Some(bom_ref) = component.get("bom-ref").and_then(Value::as_str) {
        if bom_ref.starts_with("pkg:") {
            return normalize_purl(Some(bom_ref));
        }
    }

    let cdx_type = component
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("library")
        .to_ascii_lowercase();
    let purl_type = component
        .get("purl-type")
        .and_then(Value::as_str)
        .or_else(|| map_type_to_ecosystem(&cdx_type))?;

    let candidate = format!("pkg:{purl_type}/{name}@{version}");
    normalize_purl(Some(&candidate))
}
