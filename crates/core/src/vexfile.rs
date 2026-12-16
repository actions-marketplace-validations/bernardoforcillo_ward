//! Apply externally authored VEX statements (OpenVEX or CycloneDX VEX) to scan results.
//!
//! Only `not_affected` (and CycloneDX `false_positive`) statements suppress a finding, and only
//! when the statement's product identifier equals the finding's PURL. Every suppression is
//! recorded as a scan warning so the decision stays auditable.

use std::collections::HashSet;

use serde_json::Value;

use crate::error::{Result, WardError};
use crate::models::{ScanResult, VulnMatch};
use crate::workspace::WorkspaceScanResult;

/// One parsed `not_affected` assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Assertion {
    /// Lower-cased vulnerability identifiers (name plus aliases).
    ids: Vec<String>,
    /// PURLs the assertion covers, normalized (qualifiers/subpath stripped).
    purls: Vec<String>,
    reason: String,
}

/// Parsed VEX input ready to be applied.
#[derive(Debug, Clone, Default)]
pub struct VexInput {
    assertions: Vec<Assertion>,
}

fn norm_purl(purl: &str) -> String {
    let end = purl.find(['?', '#']).unwrap_or(purl.len());
    purl[..end].to_ascii_lowercase()
}

impl VexInput {
    /// Parse an OpenVEX or CycloneDX VEX JSON document.
    pub fn parse(text: &str) -> Result<Self> {
        let doc: Value = serde_json::from_str(text)
            .map_err(|e| WardError::Config(format!("VEX file is not valid JSON: {e}")))?;
        if doc.get("@context").is_some() && doc.get("statements").is_some() {
            return Ok(Self::from_openvex(&doc));
        }
        if doc.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
            return Ok(Self::from_cyclonedx(&doc));
        }
        Err(WardError::Config(
            "VEX file is neither OpenVEX (@context/statements) nor CycloneDX VEX".to_string(),
        ))
    }

    fn from_openvex(doc: &Value) -> Self {
        let mut assertions = Vec::new();
        for st in doc["statements"].as_array().into_iter().flatten() {
            if st.get("status").and_then(Value::as_str) != Some("not_affected") {
                continue;
            }
            let vuln = &st["vulnerability"];
            let mut ids = Vec::new();
            // v0.2 uses `name`; v0.0/0.1 used a plain string or `@id`.
            if let Some(s) = vuln.as_str() {
                ids.push(s.to_ascii_lowercase());
            }
            for key in ["name", "@id"] {
                if let Some(s) = vuln.get(key).and_then(Value::as_str) {
                    ids.push(s.to_ascii_lowercase());
                }
            }
            for a in vuln["aliases"].as_array().into_iter().flatten() {
                if let Some(s) = a.as_str() {
                    ids.push(s.to_ascii_lowercase());
                }
            }
            let mut purls = Vec::new();
            for p in st["products"].as_array().into_iter().flatten() {
                if let Some(s) = p.get("@id").and_then(Value::as_str)
                    && s.starts_with("pkg:")
                {
                    purls.push(norm_purl(s));
                }
                if let Some(s) = p["identifiers"]["purl"].as_str() {
                    purls.push(norm_purl(s));
                }
            }
            let reason = st
                .get("justification")
                .or_else(|| st.get("impact_statement"))
                .and_then(Value::as_str)
                .unwrap_or("not_affected")
                .to_string();
            if !ids.is_empty() && !purls.is_empty() {
                assertions.push(Assertion { ids, purls, reason });
            }
        }
        Self { assertions }
    }

    fn from_cyclonedx(doc: &Value) -> Self {
        let mut assertions = Vec::new();
        for v in doc["vulnerabilities"].as_array().into_iter().flatten() {
            let state = v["analysis"]["state"].as_str().unwrap_or("");
            if state != "not_affected" && state != "false_positive" {
                continue;
            }
            let mut ids = Vec::new();
            if let Some(s) = v.get("id").and_then(Value::as_str) {
                ids.push(s.to_ascii_lowercase());
            }
            for r in v["references"].as_array().into_iter().flatten() {
                if let Some(s) = r.get("id").and_then(Value::as_str) {
                    ids.push(s.to_ascii_lowercase());
                }
            }
            let purls: Vec<String> = v["affects"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|a| a.get("ref").and_then(Value::as_str))
                .filter(|r| r.starts_with("pkg:"))
                .map(norm_purl)
                .collect();
            let reason = v["analysis"]
                .get("justification")
                .and_then(Value::as_str)
                .unwrap_or(state)
                .to_string();
            if !ids.is_empty() && !purls.is_empty() {
                assertions.push(Assertion { ids, purls, reason });
            }
        }
        Self { assertions }
    }

    /// Number of usable `not_affected` assertions.
    pub fn len(&self) -> usize {
        self.assertions.len()
    }

    /// Whether the file contained no usable assertions.
    pub fn is_empty(&self) -> bool {
        self.assertions.is_empty()
    }

    fn reason_for(&self, m: &VulnMatch) -> Option<&str> {
        let purl = norm_purl(&m.purl);
        let mut ids: HashSet<String> = HashSet::new();
        for id in [&m.cve_id, &m.osv_id, &m.euvd_id].into_iter().flatten() {
            ids.insert(id.to_ascii_lowercase());
        }
        for a in &m.aliases {
            ids.insert(a.to_ascii_lowercase());
        }
        self.assertions
            .iter()
            .find(|a| a.purls.contains(&purl) && a.ids.iter().any(|i| ids.contains(i)))
            .map(|a| a.reason.as_str())
    }

    /// Remove findings the VEX marks `not_affected`; return how many were suppressed.
    /// Each suppression is added to `result.warnings`.
    pub fn apply(&self, result: &mut ScanResult) -> usize {
        let mut suppressed = 0usize;
        let mut notes = Vec::new();
        let matches = std::mem::take(&mut result.matches);
        for m in matches {
            if let Some(reason) = self.reason_for(&m) {
                notes.push(format!(
                    "VEX suppressed {} on {} ({reason})",
                    m.cve_id.as_deref().or(m.osv_id.as_deref()).unwrap_or("?"),
                    m.purl
                ));
                suppressed += 1;
            } else {
                result.matches.push(m);
            }
        }
        result.warnings.extend(notes);
        suppressed
    }

    /// Apply to every project of a workspace scan and keep the summary counters consistent.
    pub fn apply_workspace(&self, ws: &mut WorkspaceScanResult) -> usize {
        let mut suppressed = 0;
        for p in &mut ws.projects {
            suppressed += self.apply(&mut p.result);
        }
        ws.summary.total_matches = ws.projects.iter().map(|p| p.result.matches.len()).sum();
        ws.summary.total_kev_hits = ws.projects.iter().map(|p| p.result.kev_hits().len()).sum();
        suppressed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vuln(purl: &str, cve: &str) -> VulnMatch {
        serde_json::from_value(json!({ "purl": purl, "cve_id": cve, "status": "open" }))
            .expect("vuln")
    }

    fn result(matches: Vec<VulnMatch>) -> ScanResult {
        ScanResult {
            target: ".".into(),
            scanned_at: jiff::Timestamp::now(),
            sbom: Default::default(),
            matches,
            skipped_components: vec![],
            unverified_components: vec![],
            warnings: vec![],
        }
    }

    #[test]
    fn openvex_not_affected_suppresses_only_matching_purl_and_id() {
        let vex = VexInput::parse(
            &json!({
                "@context": "https://openvex.dev/ns/v0.2.0",
                "statements": [
                    {
                        "vulnerability": { "name": "CVE-2024-1" },
                        "products": [{ "@id": "pkg:cargo/a@1.0.0" }],
                        "status": "not_affected",
                        "justification": "vulnerable_code_not_in_execute_path"
                    },
                    {
                        "vulnerability": { "name": "CVE-2024-9" },
                        "products": [{ "@id": "pkg:cargo/b@1.0.0" }],
                        "status": "affected"
                    }
                ]
            })
            .to_string(),
        )
        .expect("parse");
        assert_eq!(vex.len(), 1);
        let mut res = result(vec![
            vuln("pkg:cargo/a@1.0.0", "CVE-2024-1"),
            vuln("pkg:cargo/a@2.0.0", "CVE-2024-1"), // different version: kept
            vuln("pkg:cargo/b@1.0.0", "CVE-2024-9"), // affected: kept
        ]);
        assert_eq!(vex.apply(&mut res), 1);
        assert_eq!(res.matches.len(), 2);
        assert!(res.warnings[0].contains("vulnerable_code_not_in_execute_path"));
    }

    #[test]
    fn cyclonedx_false_positive_suppresses() {
        let vex = VexInput::parse(
            &json!({
                "bomFormat": "CycloneDX",
                "vulnerabilities": [{
                    "id": "CVE-2024-1",
                    "analysis": { "state": "false_positive" },
                    "affects": [{ "ref": "pkg:cargo/a@1.0.0" }]
                }]
            })
            .to_string(),
        )
        .expect("parse");
        let mut res = result(vec![vuln("pkg:cargo/a@1.0.0", "CVE-2024-1")]);
        assert_eq!(vex.apply(&mut res), 1);
        assert!(res.matches.is_empty());
    }

    #[test]
    fn unknown_documents_are_rejected() {
        assert!(VexInput::parse("{}").is_err());
        assert!(VexInput::parse("not json").is_err());
    }
}
