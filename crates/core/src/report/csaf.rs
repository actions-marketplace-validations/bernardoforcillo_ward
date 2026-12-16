//! CSAF 2.0 `csaf_vex` exporter.
//!
//! CSAF is the advisory format recommended by BSI TR-03183-2 for distributing vulnerability
//! information separately from the SBOM, and the one used by CERT-Bund and many vendor PSIRTs.
//! Product identification uses PURLs, so the document can be joined with the SBOM.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::models::{SbomDocument, ScanResult, VulnMatch};
use crate::report::openvex::{VexState, vex_state};
use crate::workspace::WorkspaceScanResult;

fn is_cve(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("CVE-") else {
        return false;
    };
    let mut parts = rest.splitn(2, '-');
    let year = parts.next().unwrap_or("");
    let seq = parts.next().unwrap_or("");
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && seq.len() >= 4
        && seq.bytes().all(|b| b.is_ascii_digit())
}

/// Primary identifier for grouping: a CVE when known, otherwise the OSV/EUVD id.
fn primary_id(m: &VulnMatch) -> String {
    m.cve_id
        .clone()
        .filter(|c| is_cve(c))
        .or_else(|| m.aliases.iter().find(|a| is_cve(a)).cloned())
        .or_else(|| m.osv_id.clone())
        .or_else(|| m.euvd_id.clone())
        .unwrap_or_else(|| "UNKNOWN".to_string())
}

#[derive(Default)]
struct Group {
    products: BTreeMap<VexStateKey, Vec<String>>,
    ids: Vec<(String, String)>,
    summary: Option<String>,
    kev: bool,
}

/// `VexState` is not `Ord`; this wrapper gives the statuses a stable output order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct VexStateKey(u8);

impl VexStateKey {
    fn of(state: VexState) -> Self {
        Self(match state {
            VexState::Affected => 0,
            VexState::NotAffected => 1,
            VexState::Fixed => 2,
            VexState::UnderInvestigation => 3,
        })
    }
}

fn add_id(group: &mut Group, system: &str, text: &str) {
    let entry = (system.to_string(), text.to_string());
    if !group.ids.contains(&entry) {
        group.ids.push(entry);
    }
}

fn build(sbom: &SbomDocument, matches: &[VulnMatch]) -> Value {
    // Stable product ids, one per distinct PURL.
    let mut purls: Vec<&str> = matches.iter().map(|m| m.purl.as_str()).collect();
    purls.sort_unstable();
    purls.dedup();
    let product_id = |purl: &str| -> String {
        let idx = purls.iter().position(|p| *p == purl).unwrap_or(0);
        format!("CSAFPID-{:04}", idx + 1)
    };
    let full_product_names: Vec<Value> = purls
        .iter()
        .map(|purl| {
            let comp = sbom
                .components
                .iter()
                .find(|c| c.purl.as_deref() == Some(*purl));
            let name = comp
                .map(|c| match &c.version {
                    Some(v) => format!("{} {v}", c.name),
                    None => c.name.clone(),
                })
                .unwrap_or_else(|| (*purl).to_string());
            json!({
                "name": name,
                "product_id": product_id(purl),
                "product_identification_helper": { "purl": purl },
            })
        })
        .collect();

    let mut groups: BTreeMap<String, Group> = BTreeMap::new();
    for m in matches {
        let id = primary_id(m);
        let g = groups.entry(id).or_default();
        if let Some(osv) = &m.osv_id {
            add_id(g, "OSV", osv);
        }
        if let Some(euvd) = &m.euvd_id {
            add_id(g, "EUVD", euvd);
        }
        if g.summary.is_none() {
            g.summary.clone_from(&m.summary);
        }
        g.kev |= m.in_kev;
        let list = g.products.entry(VexStateKey::of(vex_state(m))).or_default();
        let pid = product_id(&m.purl);
        if !list.contains(&pid) {
            list.push(pid);
        }
    }

    let vulnerabilities: Vec<Value> = groups
        .into_iter()
        .map(|(id, g)| {
            let mut v = serde_json::Map::new();
            if is_cve(&id) {
                v.insert("cve".into(), json!(id));
            } else {
                add_id_front(&mut v, &id);
            }
            if !g.ids.is_empty() {
                let mut ids: Vec<Value> = v
                    .remove("ids")
                    .and_then(|x| x.as_array().cloned())
                    .unwrap_or_default();
                for (system, text) in &g.ids {
                    if !ids.iter().any(|i| i["text"] == json!(text)) {
                        ids.push(json!({ "system_name": system, "text": text }));
                    }
                }
                v.insert("ids".into(), Value::Array(ids));
            }
            let mut notes = Vec::new();
            if let Some(summary) = &g.summary {
                notes.push(json!({ "category": "summary", "text": summary }));
            }
            if g.kev {
                notes.push(json!({
                    "category": "other",
                    "title": "Exploitation",
                    "text": "Listed in the CISA Known Exploited Vulnerabilities catalog.",
                }));
            }
            if !notes.is_empty() {
                v.insert("notes".into(), Value::Array(notes));
            }

            let mut status = serde_json::Map::new();
            let mut threats = Vec::new();
            let mut remediations = Vec::new();
            for (key, ids) in &g.products {
                let mut ids = ids.clone();
                ids.sort();
                match key.0 {
                    0 => {
                        status.insert("known_affected".into(), json!(ids));
                        remediations.push(json!({
                            "category": "mitigation",
                            "details": "Review the advisory and upgrade the component to a version that is not affected.",
                            "product_ids": ids,
                        }));
                    }
                    1 => {
                        status.insert("known_not_affected".into(), json!(ids));
                        threats.push(json!({
                            "category": "impact",
                            "details": "Assessed by the maintainer as not affecting this product.",
                            "product_ids": ids,
                        }));
                    }
                    2 => {
                        status.insert("fixed".into(), json!(ids));
                    }
                    _ => {
                        status.insert("under_investigation".into(), json!(ids));
                    }
                }
            }
            v.insert("product_status".into(), Value::Object(status));
            if !remediations.is_empty() {
                v.insert("remediations".into(), Value::Array(remediations));
            }
            if !threats.is_empty() {
                v.insert("threats".into(), Value::Array(threats));
            }
            Value::Object(v)
        })
        .collect();

    let now = Timestamp::now().to_string();
    let (publisher_name, publisher_namespace, publisher_category) = publisher(sbom);
    let title = format!(
        "Ward VEX for {} {}",
        sbom.metadata.name.as_deref().unwrap_or("unknown product"),
        sbom.metadata.version.as_deref().unwrap_or("")
    );
    json!({
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "title": title.trim(),
            "publisher": {
                "category": publisher_category,
                "name": publisher_name,
                "namespace": publisher_namespace,
            },
            "tracking": {
                "id": format!("ward-{}", Uuid::new_v4()),
                "status": "final",
                "version": "1",
                "initial_release_date": now,
                "current_release_date": now,
                "revision_history": [{
                    "date": now,
                    "number": "1",
                    "summary": "Initial release generated by Ward",
                }],
                "generator": {
                    "date": now,
                    "engine": { "name": "ward", "version": env!("CARGO_PKG_VERSION") },
                },
            },
        },
        "product_tree": { "full_product_names": full_product_names },
        "vulnerabilities": vulnerabilities,
    })
}

fn add_id_front(v: &mut serde_json::Map<String, Value>, id: &str) {
    let system = if id.starts_with("EUVD-") {
        "EUVD"
    } else {
        "OSV"
    };
    v.insert("ids".into(), json!([{ "system_name": system, "text": id }]));
}

/// Publisher block: the supplier when set, else the author, else an explicit "unspecified".
fn publisher(sbom: &SbomDocument) -> (String, String, &'static str) {
    if let Some(s) = &sbom.metadata.supplier {
        return (
            s.name.clone(),
            s.url
                .clone()
                .unwrap_or_else(|| "urn:ward:unspecified".to_string()),
            "vendor",
        );
    }
    if let Some(a) = &sbom.metadata.author {
        return (a.name.clone(), "urn:ward:unspecified".to_string(), "other");
    }
    (
        "unspecified".to_string(),
        "urn:ward:unspecified".to_string(),
        "other",
    )
}

/// Render a CSAF 2.0 `csaf_vex` document for one scan.
pub fn render_csaf(result: &ScanResult) -> Value {
    build(&result.sbom, &result.matches)
}

/// Render one CSAF 2.0 `csaf_vex` document for a whole workspace.
pub fn render_workspace_csaf(result: &WorkspaceScanResult) -> Value {
    let matches: Vec<VulnMatch> = result
        .projects
        .iter()
        .flat_map(|p| p.result.matches.iter().cloned())
        .collect();
    build(&result.merged_sbom(), &matches)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vuln(purl: &str, cve: Option<&str>, osv: &str, vex: Option<&str>) -> VulnMatch {
        serde_json::from_value(json!({
            "purl": purl, "cve_id": cve, "osv_id": osv, "status": "open", "vex_status": vex,
        }))
        .expect("vuln")
    }

    #[test]
    fn document_has_required_csaf_vex_structure() {
        let doc = build(
            &SbomDocument::default(),
            &[
                vuln("pkg:cargo/a@1.0.0", Some("CVE-2024-0001"), "GHSA-1", None),
                vuln(
                    "pkg:cargo/b@1.0.0",
                    Some("CVE-2024-0001"),
                    "GHSA-1",
                    Some("fixed"),
                ),
                vuln("pkg:cargo/a@1.0.0", None, "GHSA-2", Some("exploitable")),
                vuln("pkg:cargo/c@1.0.0", None, "GHSA-3", Some("not_affected")),
            ],
        );
        assert_eq!(doc["document"]["category"], "csaf_vex");
        assert_eq!(doc["document"]["csaf_version"], "2.0");
        assert!(doc["document"]["publisher"]["namespace"].is_string());
        assert_eq!(
            doc["product_tree"]["full_product_names"]
                .as_array()
                .map(Vec::len),
            Some(3)
        );

        let vulns = doc["vulnerabilities"].as_array().expect("vulns");
        assert_eq!(vulns.len(), 3);
        let cve = vulns
            .iter()
            .find(|v| v["cve"] == "CVE-2024-0001")
            .expect("cve");
        // One product still under investigation, one fixed.
        assert!(cve["product_status"]["under_investigation"].is_array());
        assert!(cve["product_status"]["fixed"].is_array());
        let affected = vulns
            .iter()
            .find(|v| v["ids"][0]["text"] == "GHSA-2")
            .expect("ghsa-2");
        assert!(affected["product_status"]["known_affected"].is_array());
        assert!(
            affected["remediations"].is_array(),
            "known_affected needs a remediation"
        );
        let na = vulns
            .iter()
            .find(|v| v["ids"][0]["text"] == "GHSA-3")
            .expect("ghsa-3");
        assert_eq!(na["threats"][0]["category"], "impact");
    }

    #[test]
    fn cve_pattern_is_strict() {
        assert!(is_cve("CVE-2024-12345"));
        assert!(!is_cve("CVE-24-1"));
        assert!(!is_cve("GHSA-xxxx"));
    }
}
