//! OpenVEX v0.2.0 exporter: the lightweight VEX format consumed by Trivy, Grype, vexctl and
//! Docker Scout. Statements are derived from the same analysis state as the CycloneDX VEX.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use uuid::Uuid;

use crate::models::{ScanResult, VulnMatch};
use crate::workspace::WorkspaceScanResult;

const CONTEXT: &str = "https://openvex.dev/ns/v0.2.0";

/// VEX analysis state shared by the OpenVEX and CSAF exporters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VexState {
    Fixed,
    NotAffected,
    Affected,
    UnderInvestigation,
}

/// Normalize a match's `vex_status` (falling back to `status`) into a [`VexState`].
pub(crate) fn vex_state(m: &VulnMatch) -> VexState {
    let raw = m.vex_status.as_deref().unwrap_or(m.status.as_str());
    let norm = raw.trim().to_ascii_lowercase().replace([' ', '-'], "_");
    match norm.as_str() {
        "fixed" | "resolved" | "resolved_with_pedigree" => VexState::Fixed,
        "not_affected" | "false_positive" => VexState::NotAffected,
        "affected" | "exploitable" => VexState::Affected,
        _ => VexState::UnderInvestigation,
    }
}

/// OpenVEX status for a match, plus the extra field the spec requires for that status.
fn status_fields(m: &VulnMatch) -> (&'static str, (&'static str, &'static str)) {
    match vex_state(m) {
        VexState::Fixed => (
            "fixed",
            ("status_notes", "Reported as fixed in this product version."),
        ),
        VexState::NotAffected => (
            "not_affected",
            (
                "impact_statement",
                "Assessed by the maintainer as not affecting this product.",
            ),
        ),
        VexState::Affected => (
            "affected",
            (
                "action_statement",
                "Review the advisory and upgrade the component to a version that is not affected.",
            ),
        ),
        VexState::UnderInvestigation => (
            "under_investigation",
            ("status_notes", "Awaiting triage by the maintainer."),
        ),
    }
}

fn vulnerability_name(m: &VulnMatch) -> String {
    m.cve_id
        .clone()
        .or_else(|| m.osv_id.clone())
        .or_else(|| m.euvd_id.clone())
        .unwrap_or_else(|| "UNKNOWN".to_string())
}

/// Products, aliases and the status-specific `(field, text)` pair for one statement.
type Group = (Vec<String>, Vec<String>, (&'static str, &'static str));

fn build(author: &str, matches: &[VulnMatch]) -> Value {
    // One statement per (vulnerability, status); products are aggregated and de-duplicated.
    let mut grouped: BTreeMap<(String, &'static str), Group> = BTreeMap::new();
    for m in matches {
        let name = vulnerability_name(m);
        let (status, extra) = status_fields(m);
        let entry = grouped
            .entry((name.clone(), status))
            .or_insert_with(|| (Vec::new(), Vec::new(), extra));
        if !entry.0.contains(&m.purl) {
            entry.0.push(m.purl.clone());
        }
        for alias in &m.aliases {
            if *alias != name && !entry.1.contains(alias) {
                entry.1.push(alias.clone());
            }
        }
    }

    let timestamp = jiff::Timestamp::now().to_string();
    let statements: Vec<Value> = grouped
        .into_iter()
        .map(|((name, status), (mut products, aliases, (field, text)))| {
            products.sort();
            let mut vulnerability = json!({ "name": name });
            if !aliases.is_empty() {
                vulnerability["aliases"] = json!(aliases);
            }
            let mut statement = json!({
                "vulnerability": vulnerability,
                "products": products.iter().map(|p| json!({ "@id": p })).collect::<Vec<_>>(),
                "status": status,
            });
            statement[field] = json!(text);
            statement
        })
        .collect();

    json!({
        "@context": CONTEXT,
        "@id": format!("urn:uuid:{}", Uuid::new_v4()),
        "author": author,
        "role": "Document Creator",
        "timestamp": timestamp,
        "version": 1,
        "tooling": format!("ward {}", env!("CARGO_PKG_VERSION")),
        "statements": statements,
    })
}

fn author_of(result: &ScanResult) -> String {
    result
        .sbom
        .metadata
        .author
        .as_ref()
        .map(|a| a.name.clone())
        .unwrap_or_else(|| "ward".to_string())
}

/// Render an OpenVEX document for one scan.
pub fn render_openvex(result: &ScanResult) -> Value {
    build(&author_of(result), &result.matches)
}

/// Render one OpenVEX document for a whole workspace.
pub fn render_workspace_openvex(result: &WorkspaceScanResult) -> Value {
    let matches: Vec<VulnMatch> = result
        .projects
        .iter()
        .flat_map(|p| p.result.matches.iter().cloned())
        .collect();
    let author = result
        .projects
        .first()
        .map(|p| author_of(&p.result))
        .unwrap_or_else(|| "ward".to_string());
    build(&author, &matches)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vuln(purl: &str, cve: &str, vex: Option<&str>) -> VulnMatch {
        serde_json::from_value(json!({
            "purl": purl, "cve_id": cve, "status": "open", "vex_status": vex,
        }))
        .expect("vuln")
    }

    #[test]
    fn statements_group_products_and_carry_required_fields() {
        let doc = build(
            "acme",
            &[
                vuln("pkg:cargo/a@1.0.0", "CVE-2024-1", None),
                vuln("pkg:cargo/b@2.0.0", "CVE-2024-1", None),
                vuln("pkg:cargo/a@1.0.0", "CVE-2024-2", Some("not_affected")),
                vuln("pkg:cargo/a@1.0.0", "CVE-2024-3", Some("exploitable")),
            ],
        );
        assert_eq!(doc["@context"], CONTEXT);
        assert_eq!(doc["author"], "acme");
        let statements = doc["statements"].as_array().expect("statements");
        assert_eq!(statements.len(), 3);
        let first = &statements[0];
        assert_eq!(first["vulnerability"]["name"], "CVE-2024-1");
        assert_eq!(first["status"], "under_investigation");
        assert_eq!(first["products"].as_array().map(Vec::len), Some(2));
        let na = &statements[1];
        assert_eq!(na["status"], "not_affected");
        assert!(na.get("impact_statement").is_some());
        let affected = &statements[2];
        assert_eq!(affected["status"], "affected");
        assert!(affected.get("action_statement").is_some());
    }
}
