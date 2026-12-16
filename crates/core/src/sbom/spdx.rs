//! SPDX 2.3 JSON conversion with `checksums`, multi-license expressions, and `relationships`.
//!
//! Note: For BSI TR-03183-2 (Germany), CycloneDX 1.6 is recommended because TR-03183-2
//! requires CycloneDX >= 1.4 or SPDX >= 3.0.1.

use std::collections::HashMap;

use jiff::Timestamp;
use serde_json::{Map, Value, json};

use crate::models::SbomDocument;
use crate::sbom::cyclonedx::{
    component_ref, effective_root_dependencies, infer_component_supplier,
};

fn spdx_id(name: &str, version: Option<&str>) -> String {
    let base = format!("{name}-{}", version.unwrap_or("unknown"));
    base.chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .collect()
}

fn spdx_checksum_algorithm(alg: &str) -> Option<&'static str> {
    match alg.to_ascii_uppercase().as_str() {
        "SHA-256" | "SHA256" => Some("SHA256"),
        "SHA-512" | "SHA512" => Some("SHA512"),
        "SHA-384" | "SHA384" => Some("SHA384"),
        "SHA-1" | "SHA1" => Some("SHA1"),
        "MD5" => Some("MD5"),
        _ => None,
    }
}

/// Convert a normalized [`SbomDocument`] into an SPDX 2.3 JSON object including
/// root `DESCRIBES` and package `DEPENDS_ON` relationships, `checksums`, and full license expressions.
pub fn cyclonedx_to_spdx(document: &SbomDocument) -> Value {
    let root_name = document
        .metadata
        .name
        .as_deref()
        .unwrap_or(&document.serial_number);
    let root_spdx_id = "SPDXRef-Root".to_string();

    let mut packages = Vec::with_capacity(document.components.len() + 1);
    let mut root_pkg = Map::new();
    root_pkg.insert("name".to_string(), json!(root_name));
    root_pkg.insert("SPDXID".to_string(), json!(root_spdx_id));
    root_pkg.insert("downloadLocation".to_string(), json!("NOASSERTION"));
    root_pkg.insert("filesAnalyzed".to_string(), json!(false));
    if let Some(ver) = &document.metadata.version {
        root_pkg.insert("versionInfo".to_string(), json!(ver));
    }
    packages.push(Value::Object(root_pkg));

    let mut ref_to_spdx_id: HashMap<String, String> = HashMap::new();
    for component in &document.components {
        let comp_spdx_id = format!(
            "SPDXRef-{}",
            spdx_id(&component.name, component.version.as_deref())
        );
        ref_to_spdx_id.insert(component_ref(component), comp_spdx_id.clone());
        if let Some(purl) = &component.purl {
            ref_to_spdx_id.insert(purl.clone(), comp_spdx_id.clone());
        }

        let mut pkg = Map::new();
        pkg.insert("name".to_string(), json!(component.name));
        pkg.insert("SPDXID".to_string(), json!(comp_spdx_id));
        pkg.insert("downloadLocation".to_string(), json!("NOASSERTION"));
        pkg.insert("filesAnalyzed".to_string(), json!(false));
        if let Some(version) = &component.version {
            pkg.insert("versionInfo".to_string(), json!(version));
        }
        if let Some(purl) = &component.purl {
            pkg.insert(
                "externalRefs".to_string(),
                json!([
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": purl,
                    }
                ]),
            );
        }
        let checksums: Vec<Value> = component
            .hashes
            .iter()
            .filter_map(|(alg, val)| {
                spdx_checksum_algorithm(alg).map(|spdx_alg| {
                    json!({
                        "algorithm": spdx_alg,
                        "checksumValue": val,
                    })
                })
            })
            .collect();
        if !checksums.is_empty() {
            pkg.insert("checksums".to_string(), Value::Array(checksums));
        }
        let supplier = infer_component_supplier(component);
        let supplier_str = match &supplier.email {
            Some(email) => format!("Organization: {} ({email})", supplier.name),
            None => format!("Organization: {}", supplier.name),
        };
        pkg.insert("supplier".to_string(), json!(supplier_str));
        let license_expr = if component.licenses.is_empty() {
            "NOASSERTION".to_string()
        } else {
            component.licenses.join(" AND ")
        };
        pkg.insert("licenseConcluded".to_string(), json!(license_expr));
        packages.push(Value::Object(pkg));
    }

    let mut relationships: Vec<Value> = vec![json!({
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": root_spdx_id,
    })];

    for root_dep in effective_root_dependencies(document) {
        if let Some(target_id) = ref_to_spdx_id.get(&root_dep) {
            relationships.push(json!({
                "spdxElementId": root_spdx_id,
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": target_id,
            }));
        }
    }

    for component in &document.components {
        let Some(from_id) = ref_to_spdx_id.get(&component_ref(component)) else {
            continue;
        };
        for dep_ref in &component.dependencies {
            if let Some(to_id) = ref_to_spdx_id.get(dep_ref) {
                relationships.push(json!({
                    "spdxElementId": from_id,
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": to_id,
                }));
            }
        }
    }

    let created = document
        .metadata
        .timestamp
        .unwrap_or_else(Timestamp::now)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string();

    let mut creators = vec![format!("Tool: ward-{}", env!("CARGO_PKG_VERSION"))];
    if let Some(author) = &document.metadata.author {
        let entry = match &author.email {
            Some(email) => format!("Organization: {} ({email})", author.name),
            None => format!("Organization: {}", author.name),
        };
        creators.push(entry);
    }

    json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": root_name,
        "documentNamespace": document.serial_number,
        "creationInfo": {
            "created": created,
            "creators": creators,
        },
        "packages": packages,
        "relationships": relationships,
    })
}
