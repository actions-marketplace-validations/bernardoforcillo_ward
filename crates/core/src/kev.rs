//! CISA Known Exploited Vulnerabilities (KEV) catalog parsing, indexing, and sync.

use std::collections::HashMap;

use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp, civil};
use serde_json::Value;

use crate::cache::Cache;
use crate::error::{Result, WardError};
use crate::http::{self, HTTP_TIMEOUT};
use crate::models::KevEntry;

/// Primary CISA KEV JSON feed URL.
pub const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

/// Mirror URL on GitHub maintained by CISA.
pub const KEV_FALLBACK_URL: &str = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";

/// Sources tried in order when refreshing CISA KEV.
pub const KEV_SOURCES: [&str; 2] = [KEV_URL, KEV_FALLBACK_URL];

/// Time-to-live for cached KEV catalogs before automatic online refresh.
pub const KEV_TTL_HOURS: i64 = 24;

fn parse_kev_date(value: Option<&Value>) -> Option<Timestamp> {
    let text = value?.as_str()?.trim();
    if text.is_empty() {
        return None;
    }
    if let Ok(timestamp) = text.parse::<Timestamp>() {
        return Some(timestamp);
    }
    // Without an offset (with or without a time of day) the date is read as UTC.
    let civil = text.parse::<civil::DateTime>().ok()?;
    civil.to_zoned(TimeZone::UTC).ok().map(|z| z.timestamp())
}

/// Parse a raw CISA KEV JSON payload into a list of [`KevEntry`] records.
pub fn parse_kev_catalog(payload: &Value) -> Vec<KevEntry> {
    let mut entries = Vec::new();
    let Some(vulns) = payload.get("vulnerabilities").and_then(Value::as_array) else {
        return entries;
    };
    for raw in vulns {
        let Some(obj) = raw.as_object() else {
            continue;
        };
        let Some(cve) = obj
            .get("cveID")
            .or_else(|| obj.get("cve_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        entries.push(KevEntry {
            cve_id: cve.to_ascii_uppercase(),
            vendor: obj
                .get("vendorProject")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            product: obj
                .get("product")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            vulnerability_name: obj
                .get("vulnerabilityName")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            date_added: parse_kev_date(obj.get("dateAdded")),
            short_description: obj
                .get("shortDescription")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            required_action: obj
                .get("requiredAction")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            due_date: parse_kev_date(obj.get("dueDate")),
            known_ransomware: obj
                .get("knownRansomwareCampaignUse")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            notes: obj
                .get("notes")
                .and_then(Value::as_str)
                .map(ToString::to_string),
        });
    }
    entries
}

/// Build an uppercase CVE-ID lookup map from parsed KEV entries.
pub fn index_kev_by_cve(entries: Vec<KevEntry>) -> HashMap<String, KevEntry> {
    entries
        .into_iter()
        .map(|entry| (entry.cve_id.to_ascii_uppercase(), entry))
        .collect()
}

/// Collect unique uppercase CVE IDs from OSV aliases and the primary advisory ID.
pub fn extract_cves(aliases: &[String], osv_id: Option<&str>) -> Vec<String> {
    let mut found = Vec::new();
    for candidate in aliases.iter().map(String::as_str).chain(osv_id) {
        let upper = candidate.to_ascii_uppercase();
        if upper.starts_with("CVE-") && !found.contains(&upper) {
            found.push(upper);
        }
    }
    found
}

fn fetch_kev_payload(agent: &ureq::Agent, url: &str) -> Result<Value> {
    let mut response = http::with_retry(|| {
        agent
            .get(url)
            .header("User-Agent", &http::user_agent())
            .call()
    })
    .map_err(|e| WardError::Kev(format!("request to {url} failed: {e}")))?;
    let payload: Value = response
        .body_mut()
        .read_json()
        .map_err(|e| WardError::Kev(format!("invalid KEV JSON from {url}: {e}")))?;
    if !payload.is_object() || payload.get("vulnerabilities").is_none() {
        return Err(WardError::Kev(
            "KEV catalog JSON is missing a vulnerabilities array.".to_string(),
        ));
    }
    Ok(payload)
}

/// Download the latest CISA KEV catalog and persist it in the local SQLite cache.
pub fn refresh(cache: &Cache) -> Result<(usize, Timestamp)> {
    let agent = http::build_agent(HTTP_TIMEOUT);
    let mut last_error: Option<WardError> = None;
    let mut payload: Option<Value> = None;

    for url in KEV_SOURCES {
        match fetch_kev_payload(&agent, url) {
            Ok(body) => {
                payload = Some(body);
                break;
            }
            Err(err) => {
                last_error = Some(err);
            }
        }
    }

    let payload = match payload {
        Some(p) => p,
        None => {
            let reason = last_error
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string());
            return Err(WardError::Kev(format!(
                "Failed to download CISA KEV catalog: {reason}"
            )));
        }
    };

    cache.save_kev_catalog(&payload)?;
    let entries = parse_kev_catalog(&payload);
    let fetched = cache.get_kev_fetched_at()?.unwrap_or_else(Timestamp::now);
    Ok((entries.len(), fetched))
}

/// Load the CISA KEV index, refreshing online when stale or when `force_refresh` is set.
pub fn load_index(cache: &Cache, force_refresh: bool) -> Result<HashMap<String, KevEntry>> {
    let fetched = cache.get_kev_fetched_at()?;
    let stale = fetched
        .map(|ts| Timestamp::now().duration_since(ts) > SignedDuration::from_hours(KEV_TTL_HOURS))
        .unwrap_or(true);

    if (stale || force_refresh)
        && let Err(err) = refresh(cache)
        && cache.get_kev_catalog()?.is_none()
    {
        return Err(err);
    }

    let payload = cache.get_kev_catalog()?;
    match payload {
        Some(body) => Ok(index_kev_by_cve(parse_kev_catalog(&body))),
        None => Err(WardError::Kev(
            "CISA KEV catalog is unavailable.".to_string(),
        )),
    }
}

#[cfg(test)]
mod date_tests {
    use super::*;

    #[test]
    fn kev_dates_are_read_with_or_without_time_and_offset() {
        let parsed = |text: &str| parse_kev_date(Some(&Value::from(text))).map(|t| t.to_string());
        assert_eq!(
            parsed("2024-03-05").as_deref(),
            Some("2024-03-05T00:00:00Z")
        );
        assert_eq!(
            parsed("2024-03-05T10:20:30").as_deref(),
            Some("2024-03-05T10:20:30Z")
        );
        assert_eq!(
            parsed("2024-03-05T10:20:30+02:00").as_deref(),
            Some("2024-03-05T08:20:30Z")
        );
        assert_eq!(parsed("soon"), None);
    }
}
