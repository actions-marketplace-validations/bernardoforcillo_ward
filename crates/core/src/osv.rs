//! OSV `querybatch` client with 100-item chunks, `/v1/vulns/{id}` hydration,
//! local SQLite caching, and explicit unverified component tracking.

use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::{Value, json};

use crate::cache::Cache;
use crate::error::Result;
use crate::http::{self, HTTP_TIMEOUT};
use crate::kev::extract_cves;

/// OSV batch query endpoint.
pub const OSV_QUERYBATCH: &str = "https://api.osv.dev/v1/querybatch";

/// OSV single-vulnerability detail endpoint prefix.
pub const OSV_VULN: &str = "https://api.osv.dev/v1/vulns";

/// Maximum number of PURLs queried per `querybatch` request.
pub const BATCH_SIZE: usize = 100;

const HYDRATE_KEYS: [&str; 4] = ["aliases", "summary", "severity", "database_specific"];

/// Outcome of an OSV batch lookup, distinguishing verified advisories from unverified PURLs.
#[derive(Debug, Default, Clone)]
pub struct OsvBatchResult {
    /// Advisories keyed by verified PURL.
    pub advisories: HashMap<String, Vec<Value>>,
    /// PURLs whose vulnerability status could not be verified (network error or hydration failure).
    pub unverified_purls: Vec<String>,
    /// Human-readable warnings (e.g., OSV HTTP or hydration errors).
    pub warnings: Vec<String>,
}

fn vuln_id(vuln: &Value) -> &str {
    vuln.get("id").and_then(Value::as_str).unwrap_or("")
}

fn has_cve(vuln: &Value) -> bool {
    let aliases: Vec<String> = vuln
        .get("aliases")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let vid = vuln_id(vuln);
    !extract_cves(&aliases, if vid.is_empty() { None } else { Some(vid) }).is_empty()
}

fn is_empty_json_value(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

fn merge_detail(vuln: &Value, detail: &Value) -> Value {
    let Some(mut merged) = vuln.as_object().cloned() else {
        return vuln.clone();
    };
    let Some(detail_obj) = detail.as_object() else {
        return Value::Object(merged);
    };
    for key in HYDRATE_KEYS {
        if let Some(detail_val) = detail_obj.get(key) {
            let needs_fill = merged.get(key).map(is_empty_json_value).unwrap_or(true);
            if needs_fill {
                merged.insert(key.to_string(), detail_val.clone());
            }
        }
    }
    Value::Object(merged)
}

/// Hydrate OSV vulnerability stubs with aliases, summary, and severity from `/v1/vulns/{id}`.
///
/// Returns `(hydrated_vulns, failed_ids)` so callers never silently swallow hydration failures.
pub fn hydrate_vulns(vulns: &[Value], cache: &Cache) -> Result<(Vec<Value>, Vec<String>)> {
    if vulns.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let mut failed_ids = Vec::new();
    let mut to_fetch = Vec::new();
    let mut seen_fetch = HashSet::new();

    for vuln in vulns {
        if !vuln.is_object() || has_cve(vuln) {
            continue;
        }
        let vid = vuln_id(vuln);
        if !vid.is_empty()
            && cache.get_osv_vuln(vid)?.is_none()
            && seen_fetch.insert(vid.to_string())
        {
            to_fetch.push(vid.to_string());
        }
    }

    if !to_fetch.is_empty() {
        let agent = http::build_agent(HTTP_TIMEOUT);
        for vid in to_fetch {
            let url = format!("{OSV_VULN}/{vid}");
            match agent.get(&url).call() {
                Ok(mut resp) => match resp.body_mut().read_json::<Value>() {
                    Ok(body) if body.is_object() => {
                        cache.save_osv_vuln(&vid, &body)?;
                    }
                    _ => failed_ids.push(vid),
                },
                Err(_) => failed_ids.push(vid),
            }
        }
    }

    let mut hydrated = Vec::with_capacity(vulns.len());
    for vuln in vulns {
        if !vuln.is_object() {
            continue;
        }
        if has_cve(vuln) {
            hydrated.push(vuln.clone());
            continue;
        }
        let vid = vuln_id(vuln);
        let detail = if vid.is_empty() {
            None
        } else {
            cache
                .get_osv_vuln_with_meta(vid, false)?
                .map(|entry| entry.value)
        };
        match detail {
            Some(d) => hydrated.push(merge_detail(vuln, &d)),
            None => hydrated.push(vuln.clone()),
        }
    }
    Ok((hydrated, failed_ids))
}

/// Query OSV for a slice of validated PURLs, using the SQLite cache and 100-item batches.
///
/// Network failures, unreadable responses, and hydration failures are
/// explicitly reported in [`OsvBatchResult::unverified_purls`] instead of being treated as clean.
pub fn query_batch(purls: &[String], cache: &Cache) -> Result<OsvBatchResult> {
    let mut advisories: HashMap<String, Vec<Value>> = HashMap::new();
    let mut missing: Vec<String> = Vec::new();
    let mut persist: HashSet<String> = HashSet::new();
    let mut unverified_set: BTreeSet<String> = BTreeSet::new();
    let mut warnings: Vec<String> = Vec::new();

    for purl in purls {
        if let Some(cached) = cache.get_osv(purl)? {
            advisories.insert(purl.clone(), cached);
            persist.insert(purl.clone());
        } else {
            missing.push(purl.clone());
        }
    }

    if !missing.is_empty() {
        let agent = http::build_agent(HTTP_TIMEOUT);
        for chunk in missing.chunks(BATCH_SIZE) {
            let queries: Vec<Value> = chunk
                .iter()
                .map(|purl| json!({ "package": { "purl": purl } }))
                .collect();
            let payload = json!({ "queries": queries });

            let mut response = match agent.post(OSV_QUERYBATCH).send_json(&payload) {
                Ok(resp) => resp,
                Err(err) => {
                    warnings.push(format!(
                        "OSV querybatch request failed for {} component(s): {err}",
                        chunk.len()
                    ));
                    for purl in chunk {
                        unverified_set.insert(purl.clone());
                    }
                    continue;
                }
            };

            let body: Value = match response.body_mut().read_json() {
                Ok(v) => v,
                Err(err) => {
                    warnings.push(format!(
                        "OSV querybatch returned unreadable JSON for {} component(s): {err}",
                        chunk.len()
                    ));
                    for purl in chunk {
                        unverified_set.insert(purl.clone());
                    }
                    continue;
                }
            };

            let Some(results_list) = body.get("results").and_then(Value::as_array) else {
                warnings.push(format!(
                    "OSV querybatch response missing 'results' array for {} component(s).",
                    chunk.len()
                ));
                for purl in chunk {
                    unverified_set.insert(purl.clone());
                }
                continue;
            };

            for (idx, purl) in chunk.iter().enumerate() {
                if let Some(item) = results_list.get(idx) {
                    let vulns = item
                        .get("vulns")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    advisories.insert(purl.clone(), vulns);
                    persist.insert(purl.clone());
                } else {
                    unverified_set.insert(purl.clone());
                }
            }
        }
    }

    let keys: Vec<String> = advisories.keys().cloned().collect();
    let mut hydration_failures = 0usize;
    for purl in keys {
        if let Some(vulns) = advisories.get(&purl) {
            let (hydrated, failed_ids) = hydrate_vulns(vulns, cache)?;
            if !failed_ids.is_empty() {
                hydration_failures += failed_ids.len();
                unverified_set.insert(purl.clone());
            } else if persist.contains(&purl) {
                cache.save_osv(&purl, &hydrated)?;
            }
            advisories.insert(purl, hydrated);
        }
    }

    if hydration_failures > 0 {
        warnings.push(format!(
            "Failed to hydrate {hydration_failures} OSV advisory detail record(s); affected components are marked unverified."
        ));
    }

    Ok(OsvBatchResult {
        advisories,
        unverified_purls: unverified_set.into_iter().collect(),
        warnings,
    })
}

/// Check whether the OSV API is reachable.
pub fn ping() -> bool {
    let agent = http::build_agent(HTTP_TIMEOUT);
    match agent.get(OSV_QUERYBATCH).call() {
        Ok(resp) => matches!(resp.status().as_u16(), 200 | 405 | 415),
        Err(ureq::Error::StatusCode(code)) => matches!(code, 200 | 405 | 415),
        Err(_) => false,
    }
}
