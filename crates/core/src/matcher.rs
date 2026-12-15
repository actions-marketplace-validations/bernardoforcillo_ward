//! Merge OSV vulnerability responses with the CISA KEV index, including CVSS vector scoring.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use serde_json::Value;

use crate::kev::extract_cves;
use crate::models::{Component, KevEntry, VulnMatch};

fn normalize_severity_label(raw: &str) -> Option<String> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => Some("CRITICAL".to_string()),
        "HIGH" => Some("HIGH".to_string()),
        "MEDIUM" | "MODERATE" => Some("MEDIUM".to_string()),
        "LOW" => Some("LOW".to_string()),
        "NONE" | "INFO" | "INFORMATIONAL" => Some("NONE".to_string()),
        _ => None,
    }
}

/// Ordering of severity labels (higher is more severe).
fn severity_rank(label: &str) -> u8 {
    match label {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

/// Map a numeric CVSS base score to its qualitative severity label.
pub fn severity_from_cvss(score: f64) -> String {
    if score >= 9.0 {
        "CRITICAL"
    } else if score >= 7.0 {
        "HIGH"
    } else if score >= 4.0 {
        "MEDIUM"
    } else if score > 0.0 {
        "LOW"
    } else {
        "NONE"
    }
    .to_string()
}

/// Which CVSS generation a score came from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CvssGen {
    V3,
    V4,
}

fn parse_cvss_score(raw: &Value) -> Option<(f64, CvssGen)> {
    if let Some(num) = raw.as_f64() {
        return Some((num, CvssGen::V3));
    }
    let text = raw.as_str()?.trim();
    if let Ok(num) = text.parse::<f64>() {
        return Some((num, CvssGen::V3));
    }
    if text.starts_with("CVSS:3.")
        && let Ok(v3) = cvss::v3::Vector::from_str(text)
    {
        return Some((v3.score().value(), CvssGen::V3));
    }
    if text.starts_with("CVSS:4.0")
        && let Ok(v4) = cvss::v4::Vector::from_str(text)
    {
        return Some((v4.score().value(), CvssGen::V4));
    }
    None
}

fn extract_severity(vuln: &Value) -> (Option<String>, Option<f64>, Option<f64>) {
    let mut severity: Option<String> = None;
    let mut best_v3: Option<f64> = None;
    let mut best_v4: Option<f64> = None;

    if let Some(items) = vuln.get("severity").and_then(Value::as_array) {
        for item in items {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let typ = obj
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_uppercase();
            if typ.starts_with("CVSS")
                && let Some((score, generation)) = obj.get("score").and_then(parse_cvss_score)
            {
                let slot = match generation {
                    CvssGen::V3 => &mut best_v3,
                    CvssGen::V4 => &mut best_v4,
                };
                *slot = Some(match *slot {
                    Some(prev) if prev >= score => prev,
                    _ => score,
                });
            }
        }
    }

    if let Some(sev) = vuln
        .get("database_specific")
        .and_then(|db| db.get("severity"))
        .and_then(Value::as_str)
    {
        severity = normalize_severity_label(sev);
    }

    let best = match (best_v3, best_v4) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    // A CVSS score and an advisory label can disagree (e.g. label LOW, CVSS v3 5.3). Never
    // understate: keep whichever is more severe, so `--fail-on` and SARIF levels follow the score.
    if let Some(cvss) = best {
        let from_score = severity_from_cvss(cvss);
        severity = Some(match severity {
            Some(label) if severity_rank(&label) >= severity_rank(&from_score) => label,
            _ => from_score,
        });
    }

    (severity, best_v3, best_v4)
}

/// Merge component PURLs, OSV advisories, and the CISA KEV index into deduplicated [`VulnMatch`] rows.
pub fn merge_matches(
    components: &[Component],
    osv_by_purl: &HashMap<String, Vec<Value>>,
    kev_index: &HashMap<String, KevEntry>,
) -> Vec<VulnMatch> {
    let mut matches = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    for component in components {
        let Some(purl) = &component.purl else {
            continue;
        };
        let Some(vulns) = osv_by_purl.get(purl) else {
            continue;
        };
        for vuln in vulns {
            let osv_id = vuln
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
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

            let cves = extract_cves(
                &aliases,
                if osv_id.is_empty() {
                    None
                } else {
                    Some(&osv_id)
                },
            );
            let mut cve_id = cves.first().cloned();
            let dedup_id = if !osv_id.is_empty() {
                osv_id.clone()
            } else {
                cve_id.clone().unwrap_or_default()
            };

            if !seen.insert((purl.clone(), dedup_id)) {
                continue;
            }

            let mut kev: Option<&KevEntry> = None;
            for cve in &cves {
                if let Some(entry) = kev_index.get(cve) {
                    kev = Some(entry);
                    cve_id = Some(cve.clone());
                    break;
                }
            }

            let (severity, cvss_v3, cvss_v4) = extract_severity(vuln);
            matches.push(VulnMatch {
                purl: purl.clone(),
                component_name: Some(component.name.clone()),
                component_version: component.version.clone(),
                osv_id: if osv_id.is_empty() {
                    None
                } else {
                    Some(osv_id)
                },
                cve_id,
                severity,
                cvss_v3,
                cvss_v4,
                epss: None,
                epss_percentile: None,
                euvd_id: None,
                in_euvd_kev: false,
                in_kev: kev.is_some(),
                kev_due_date: kev.and_then(|k| k.due_date),
                kev_added_at: kev.and_then(|k| k.date_added),
                kev_ransomware: kev.and_then(|k| k.known_ransomware.clone()),
                aliases,
                status: "open".to_string(),
                vex_status: None,
                summary: vuln
                    .get("summary")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
            });
        }
    }

    matches
}

#[cfg(test)]
mod cvss_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn score_never_understated_by_a_lower_advisory_label() {
        let vuln = json!({
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "database_specific": {"severity": "LOW"}
        });
        assert_eq!(extract_severity(&vuln).0.as_deref(), Some("CRITICAL"));
        let higher_label = json!({
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:N/A:N"}],
            "database_specific": {"severity": "HIGH"}
        });
        assert_eq!(extract_severity(&higher_label).0.as_deref(), Some("HIGH"));
    }

    #[test]
    fn cvss_v4_vector_is_scored_when_no_v3_is_present() {
        let vuln = json!({
            "severity": [{
                "type": "CVSS_V4",
                "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
            }]
        });
        let (severity, v3, v4) = extract_severity(&vuln);
        assert_eq!(v3, None);
        assert_eq!(v4, Some(9.3));
        assert_eq!(severity.as_deref(), Some("CRITICAL"));
    }

    #[test]
    fn v3_and_v4_are_kept_separately_and_severity_uses_the_highest() {
        let vuln = json!({
            "severity": [
                { "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N" },
                { "type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" }
            ]
        });
        let (severity, v3, v4) = extract_severity(&vuln);
        assert!(v3.is_some_and(|s| s < 6.0));
        assert_eq!(v4, Some(9.3));
        assert_eq!(severity.as_deref(), Some("CRITICAL"));
    }
}
