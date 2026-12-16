//! SARIF 2.1.0 JSON exporter for GitHub Code Scanning and GitLab Security views.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::models::{ScanResult, VulnMatch};
use crate::workspace::WorkspaceScanResult;

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const REPO_URI: &str = "https://github.com/bernardoforcillo/ward";

fn sarif_level(m: &VulnMatch) -> &'static str {
    if m.is_exploited() {
        return "error";
    }
    match m
        .severity
        .as_deref()
        .map(str::to_ascii_uppercase)
        .as_deref()
    {
        Some("CRITICAL" | "HIGH") => "error",
        Some("MEDIUM" | "MODERATE") => "warning",
        _ => "note",
    }
}

fn security_severity_score(m: &VulnMatch) -> String {
    if let Some(score) = m.max_cvss() {
        return format!("{score:.1}");
    }
    if m.in_kev {
        return "9.5".to_string();
    }
    match m
        .severity
        .as_deref()
        .map(str::to_ascii_uppercase)
        .as_deref()
    {
        Some("CRITICAL") => "9.5",
        Some("HIGH") => "7.5",
        Some("MEDIUM" | "MODERATE") => "5.0",
        Some("LOW") => "2.0",
        _ => "0.0",
    }
    .to_string()
}

fn rule_id_for(m: &VulnMatch) -> String {
    m.cve_id
        .clone()
        .or_else(|| m.osv_id.clone())
        .unwrap_or_else(|| format!("WARD-{}", m.purl))
}

fn help_uri_for(m: &VulnMatch) -> String {
    if let Some(osv) = &m.osv_id {
        format!("https://osv.dev/vulnerability/{osv}")
    } else if let Some(cve) = &m.cve_id {
        format!("https://nvd.nist.gov/vuln/detail/{cve}")
    } else {
        REPO_URI.to_string()
    }
}

/// Join the parts of a path as code scanning expects it: relative, with `/`, without `.`.
/// An absolute part is dropped, so a report does not carry the local path.
fn repository_path(parts: &[&str]) -> String {
    parts
        .iter()
        .filter(|part| !std::path::Path::new(part).has_root())
        .flat_map(|part| part.split(['/', '\\']))
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn build_sarif_document(entries: &[(String, &VulnMatch)]) -> Value {
    let mut rules_by_id: BTreeMap<String, Value> = BTreeMap::new();
    let mut results: Vec<Value> = Vec::with_capacity(entries.len());

    for (artifact_uri, m) in entries {
        let rule_id = rule_id_for(m);
        let level = sarif_level(m);
        let pkg = m.component_name.as_deref().unwrap_or(&m.purl);
        let ver = m.component_version.as_deref().unwrap_or("unknown");
        let summary = m
            .summary
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("Known vulnerability in software dependency");

        rules_by_id.entry(rule_id.clone()).or_insert_with(|| {
            let mut tags = vec!["security", "vulnerability", "sca"];
            if m.in_kev {
                tags.push("cisa-kev");
                tags.push("eu-cra-candidate");
            }
            if m.in_euvd_kev {
                tags.push("enisa-euvd-kev");
            }
            json!({
                "id": rule_id,
                "name": rule_id,
                "shortDescription": { "text": summary },
                "fullDescription": {
                    "text": format!("{rule_id}: {summary} (package {pkg}@{ver})")
                },
                "helpUri": help_uri_for(m),
                "defaultConfiguration": { "level": level },
                "properties": {
                    "tags": tags,
                    "precision": "high",
                    "security-severity": security_severity_score(m),
                }
            })
        });

        let kev_note = if m.in_kev {
            " [CISA KEV — CRA Article 14 candidate]"
        } else if m.in_euvd_kev {
            " [ENISA EUVD Exploited — CRA Article 14 candidate]"
        } else {
            ""
        };
        let message = format!(
            "{rule_id} in {pkg}@{ver} ({}) — {summary}{kev_note}",
            m.purl
        );

        let clean_uri = artifact_uri.replace('\\', "/");
        results.push(json!({
            "ruleId": rule_id,
            "level": level,
            "message": { "text": message },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": clean_uri }
                }
            }],
            "properties": {
                "purl": m.purl,
                "severity": m.severity,
                "cvss_v3": m.cvss_v3,
                "cvss_v4": m.cvss_v4,
                "epss": m.epss,
                "epss_percentile": m.epss_percentile,
                "euvd_id": m.euvd_id,
                "in_euvd_kev": m.in_euvd_kev,
                "in_kev": m.in_kev,
            }
        }));
    }

    let rules: Vec<Value> = rules_by_id.into_values().collect();

    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Ward",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": REPO_URI,
                    "rules": rules,
                }
            },
            "results": results,
        }]
    })
}

/// Render a single-target [`ScanResult`] as a SARIF 2.1.0 JSON value.
pub fn render_sarif(result: &ScanResult) -> Value {
    let entries: Vec<(String, &VulnMatch)> = result
        .matches
        .iter()
        .map(|m| {
            let uri = match result.sbom.sources.get(&m.purl) {
                Some(file) => repository_path(&[&result.target, file]),
                None => result.target.clone(),
            };
            (uri, m)
        })
        .collect();
    build_sarif_document(&entries)
}

/// Render a [`WorkspaceScanResult`] as a unified SARIF 2.1.0 JSON value.
pub fn render_workspace_sarif(result: &WorkspaceScanResult) -> Value {
    let entries: Vec<(String, &VulnMatch)> = result
        .projects
        .iter()
        .flat_map(|p| {
            p.result.matches.iter().map(|m| {
                let uri = match p.result.sbom.sources.get(&m.purl) {
                    Some(file) => repository_path(&[&result.root, &p.relative_path, file]),
                    None => p.relative_path.clone(),
                };
                (uri, m)
            })
        })
        .collect();
    build_sarif_document(&entries)
}
