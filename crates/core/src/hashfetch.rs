//! Opt-in SHA-512 computation for registry packages (BSI TR-03183-2).
//!
//! Lockfiles rarely carry SHA-512, so with `--hash-download` Ward downloads the package archive
//! from the public registry and hashes it. Supported: crates.io (`.crate`) and the Go module
//! proxy (`.zip`). Each archive is downloaded once and cached forever (archives are immutable).
//! For crates.io the lockfile's SHA-256 is cross-checked against the download; a mismatch means
//! the archive is not what the lockfile pinned, so no hash is recorded.

use std::io::Read;
use std::time::Duration;

use sha2::{Digest, Sha256, Sha512};

use crate::cache::Cache;
use crate::http;
use crate::models::Component;

/// Default cap on a single archive download (64 MiB).
pub const DEFAULT_MAX_BYTES: u64 = 64 * 1024 * 1024;

const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);

/// Outcome of a hashing pass.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HashReport {
    /// Components that gained a SHA-512 (from cache or download).
    pub added: usize,
    /// Of those, how many came from the local cache.
    pub from_cache: usize,
    /// Components whose archive could not be fetched or exceeded the size cap (with reason).
    pub failed: Vec<String>,
    /// Components whose download did not match the lockfile SHA-256 (not hashed).
    pub mismatched: Vec<String>,
}

/// Maximum archive size, from `WARD_HASH_MAX_BYTES` or [`DEFAULT_MAX_BYTES`].
pub fn max_bytes() -> u64 {
    std::env::var("WARD_HASH_MAX_BYTES")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(DEFAULT_MAX_BYTES)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Archive URL for a PURL, if its ecosystem is supported.
pub fn archive_url(purl: &str) -> Option<String> {
    let rest = purl.strip_prefix("pkg:")?;
    let rest = rest.split(['?', '#']).next()?;
    let (kind, path) = rest.split_once('/')?;
    let (name, version) = path.rsplit_once('@')?;
    let name = percent_decode(name);
    let version = percent_decode(version);
    if name.is_empty() || version.is_empty() {
        return None;
    }
    match kind {
        "cargo" if !name.contains('/') => Some(format!(
            "https://static.crates.io/crates/{name}/{name}-{version}.crate"
        )),
        "golang" if version.starts_with('v') && name != "stdlib" => {
            // Go proxy escapes uppercase letters as `!lowercase`.
            let escape = |s: &str| {
                s.chars()
                    .flat_map(|c| {
                        if c.is_ascii_uppercase() {
                            vec!['!', c.to_ascii_lowercase()]
                        } else {
                            vec![c]
                        }
                    })
                    .collect::<String>()
            };
            Some(format!(
                "https://proxy.golang.org/{}/@v/{}.zip",
                escape(&name),
                escape(&version)
            ))
        }
        _ => None,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Download `url` (at most `limit` bytes) and return `(sha256, sha512)` hex digests.
fn download_digests(url: &str, limit: u64) -> Result<(String, String), String> {
    let agent = http::build_agent(DOWNLOAD_TIMEOUT);
    let mut response = http::with_retry(|| agent.get(url).call()).map_err(|e| e.to_string())?;
    let mut reader = response.body_mut().with_config().limit(limit).reader();
    let (mut s256, mut s512) = (Sha256::new(), Sha512::new());
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).map_err(|e| {
            if total >= limit {
                format!("archive larger than {limit} bytes (raise WARD_HASH_MAX_BYTES)")
            } else {
                e.to_string()
            }
        })?;
        if n == 0 {
            break;
        }
        total += n as u64;
        s256.update(&buf[..n]);
        s512.update(&buf[..n]);
    }
    Ok((hex(&s256.finalize()), hex(&s512.finalize())))
}

/// Add a SHA-512 to every supported component that lacks one.
pub fn enrich_sha512(components: &mut [Component], cache: &Cache, limit: u64) -> HashReport {
    let mut report = HashReport::default();
    let mut digests: std::collections::HashMap<String, (String, String)> =
        std::collections::HashMap::new();
    let mut todo: Vec<(String, String)> = Vec::new();

    for component in components.iter() {
        let Some(purl) = component.purl.as_deref() else {
            continue;
        };
        if component.hashes.contains_key("SHA-512") || digests.contains_key(purl) {
            continue;
        }
        let Some(url) = archive_url(purl) else {
            continue;
        };
        match cache.get_artifact_hash(purl) {
            Ok(Some(found)) => {
                digests.insert(purl.to_string(), found);
            }
            _ => {
                if !todo.iter().any(|(p, _)| p == purl) {
                    todo.push((purl.to_string(), url));
                }
            }
        }
    }
    let cached: std::collections::HashSet<String> = digests.keys().cloned().collect();

    let fetched = http::parallel_map(&todo, |(_, url)| download_digests(url, limit));
    let mut errors: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for ((purl, _), result) in todo.iter().zip(fetched) {
        match result {
            Ok((s256, s512)) => {
                let _ = cache.save_artifact_hash(purl, &s256, &s512);
                digests.insert(purl.clone(), (s256, s512));
            }
            Err(reason) => {
                errors.insert(purl.clone(), reason);
            }
        }
    }

    for component in components.iter_mut() {
        let Some(purl) = component.purl.clone() else {
            continue;
        };
        if component.hashes.contains_key("SHA-512") {
            continue;
        }
        if let Some(reason) = errors.remove(&purl) {
            report.failed.push(format!("{purl}: {reason}"));
            continue;
        }
        let Some((s256, s512)) = digests.get(&purl) else {
            continue;
        };
        // crates.io lockfile checksums are the SHA-256 of the same `.crate` archive.
        if purl.starts_with("pkg:cargo/")
            && component
                .hashes
                .get("SHA-256")
                .is_some_and(|locked| !locked.eq_ignore_ascii_case(s256))
        {
            report.mismatched.push(purl);
            continue;
        }
        component.hashes.insert("SHA-512".to_string(), s512.clone());
        report.added += 1;
        if cached.contains(&purl) {
            report.from_cache += 1;
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_supported_purls_to_archive_urls() {
        assert_eq!(
            archive_url("pkg:cargo/serde@1.0.200").as_deref(),
            Some("https://static.crates.io/crates/serde/serde-1.0.200.crate")
        );
        assert_eq!(
            archive_url("pkg:golang/github.com/Azure/go-x@v1.2.3").as_deref(),
            Some("https://proxy.golang.org/github.com/!azure/go-x/@v/v1.2.3.zip")
        );
        assert_eq!(
            archive_url("pkg:golang/github.com/a/b@v2.0.0%2Bincompatible").as_deref(),
            Some("https://proxy.golang.org/github.com/a/b/@v/v2.0.0+incompatible.zip")
        );
    }

    #[test]
    fn leaves_unsupported_or_unfetchable_purls_alone() {
        assert!(archive_url("pkg:npm/left-pad@1.0.0").is_none());
        assert!(archive_url("pkg:golang/stdlib@v1.22.0").is_none());
        assert!(archive_url("pkg:cargo/serde").is_none());
        assert!(archive_url("not-a-purl").is_none());
    }

    #[test]
    fn cached_digests_fill_missing_sha512_and_cargo_mismatch_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path().join("c.db")).unwrap();
        let (s256, s512) = ("a".repeat(64), "b".repeat(128));
        cache
            .save_artifact_hash("pkg:cargo/ok@1.0.0", &s256, &s512)
            .unwrap();
        cache
            .save_artifact_hash("pkg:cargo/bad@1.0.0", &s256, &s512)
            .unwrap();
        let comp = |name: &str, sha256: &str| -> Component {
            serde_json::from_value(serde_json::json!({
                "name": name, "version": "1.0.0",
                "purl": format!("pkg:cargo/{name}@1.0.0"),
                "hashes": {"SHA-256": sha256}
            }))
            .unwrap()
        };
        let mut comps = vec![comp("ok", &s256), comp("bad", &"c".repeat(64))];
        let report = enrich_sha512(&mut comps, &cache, DEFAULT_MAX_BYTES);
        assert_eq!(comps[0].hashes.get("SHA-512"), Some(&s512));
        assert!(!comps[1].hashes.contains_key("SHA-512"));
        assert_eq!(report.added, 1);
        assert_eq!(report.from_cache, 1);
        assert_eq!(report.mismatched, vec!["pkg:cargo/bad@1.0.0".to_string()]);
    }
}
