//! Optional NVD 2.0 CVSS enrichment (disabled by default to avoid rate limits).

use std::env;

use serde_json::Value;

use crate::http::{self, HTTP_TIMEOUT};

/// NVD 2.0 CVE REST API endpoint.
pub const NVD_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

/// Fetch a CVE record from the NVD 2.0 API. Returns `None` on HTTP or parse failure.
pub fn enrich_cve(cve_id: &str) -> Option<Value> {
    let agent = http::build_agent(HTTP_TIMEOUT);
    let mut req = agent.get(NVD_URL).query("cveId", cve_id);
    if let Ok(api_key) = env::var("NVD_API_KEY") {
        if !api_key.trim().is_empty() {
            req = req.header("apiKey", api_key.trim());
        }
    }
    let mut resp = req.call().ok()?;
    resp.body_mut().read_json().ok()
}

/// Extract the preferred CVSS base score (v3.1 -> v3.0 -> v2) from an NVD 2.0 response.
pub fn cvss_from_nvd(payload: &Value) -> Option<f64> {
    let metrics = payload
        .get("vulnerabilities")?
        .as_array()?
        .first()?
        .get("cve")?
        .get("metrics")?;

    for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"] {
        if let Some(score) = metrics
            .get(key)
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|item| item.get("cvssData"))
            .and_then(|data| data.get("baseScore"))
            .and_then(Value::as_f64)
        {
            return Some(score);
        }
    }
    None
}
