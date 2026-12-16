//! Reading SPDX 2.3 JSON and SPDX 3.0.1 JSON-LD into the normalized [`SbomDocument`], so the
//! compliance profiles can check SBOMs that are not CycloneDX.
//!
//! Only what the profiles look at is read: document metadata, packages with their versions, PURLs,
//! hashes, licenses and suppliers, and the dependency graph.

use std::collections::{BTreeMap, HashMap};

use jiff::Timestamp;
use serde_json::{Map, Value};

use crate::models::{Component, SbomDocument, SbomEntity, SbomTool};

/// Parse an SPDX 2.3 or 3.0.1 JSON document; `None` when `payload` is neither.
pub fn parse_spdx(payload: &Map<String, Value>) -> Option<SbomDocument> {
    if let Some(version) = payload.get("spdxVersion").and_then(Value::as_str) {
        return version.starts_with("SPDX-2.").then(|| parse_v2(payload));
    }
    let context = payload.get("@context")?.to_string();
    if !context.contains("spdx.org/rdf/3") {
        return None;
    }
    payload.get("@graph")?.as_array().map(|g| parse_v3(g))
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn timestamp(value: Option<&str>) -> Option<Timestamp> {
    value.and_then(|s| s.parse::<Timestamp>().ok())
}

/// `SHA512` / `sha512` to the CycloneDX spelling `SHA-512` the checks use.
fn hash_name(algorithm: &str) -> String {
    let upper = algorithm.to_ascii_uppercase();
    match upper.strip_prefix("SHA") {
        Some(bits) if !bits.starts_with(['-', '3']) => format!("SHA-{bits}"),
        _ => upper,
    }
}

/// `Organization: ACME (a@b.c)` or `Person: Jane Doe`.
fn entity_v2(raw: &str) -> Option<SbomEntity> {
    let rest = raw
        .strip_prefix("Organization:")
        .or_else(|| raw.strip_prefix("Person:"))?
        .trim();
    let (name, email) = match rest.split_once(" (") {
        Some((name, email)) => (name, Some(email.trim_end_matches(')').to_string())),
        None => (rest, None),
    };
    (!name.is_empty()).then(|| SbomEntity {
        name: name.to_string(),
        email: email.filter(|e| !e.is_empty()),
        url: None,
    })
}

fn component(name: &str, id: &str, version: Option<&str>) -> Component {
    Component {
        component_type: "library".to_string(),
        bom_ref: Some(id.to_string()),
        name: name.to_string(),
        version: version.map(ToString::to_string),
        purl: None,
        supplier: None,
        licenses: Vec::new(),
        hashes: BTreeMap::new(),
        dependencies: Vec::new(),
        properties: BTreeMap::new(),
        skipped_reason: None,
    }
}

fn parse_v2(payload: &Map<String, Value>) -> SbomDocument {
    let mut doc = SbomDocument {
        bom_format: "SPDX".to_string(),
        ..SbomDocument::default()
    };
    if let Some(info) = payload.get("creationInfo") {
        doc.metadata.timestamp = timestamp(text(info, "created"));
        for creator in list(info, "creators").iter().filter_map(Value::as_str) {
            if let Some(tool) = creator.strip_prefix("Tool:") {
                doc.metadata.tools.push(SbomTool {
                    name: tool.trim().to_string(),
                    version: None,
                });
            } else if doc.metadata.author.is_none() {
                doc.metadata.author = entity_v2(creator);
            }
        }
    }

    let relationships = payload
        .get("relationships")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let root_id = relationships
        .iter()
        .find(|r| text(r, "relationshipType") == Some("DESCRIBES"))
        .and_then(|r| text(r, "relatedSpdxElement"))
        .or_else(|| {
            payload
                .get("documentDescribes")
                .and_then(|d| d.get(0))
                .and_then(Value::as_str)
        });

    let mut depends: HashMap<&str, Vec<String>> = HashMap::new();
    for rel in relationships {
        let (Some(a), Some(b)) = (text(rel, "spdxElementId"), text(rel, "relatedSpdxElement"))
        else {
            continue;
        };
        match text(rel, "relationshipType") {
            Some("DEPENDS_ON") => depends.entry(a).or_default().push(b.to_string()),
            Some("DEPENDENCY_OF") => depends.entry(b).or_default().push(a.to_string()),
            _ => {}
        }
    }

    let packages = payload
        .get("packages")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    for package in packages {
        let (Some(name), Some(id)) = (text(package, "name"), text(package, "SPDXID")) else {
            continue;
        };
        let supplier = text(package, "supplier").and_then(entity_v2);
        if Some(id) == root_id {
            doc.metadata.name = Some(name.to_string());
            doc.metadata.version = text(package, "versionInfo").map(ToString::to_string);
            doc.metadata.supplier = supplier;
            doc.root_dependencies = depends.remove(id).unwrap_or_default();
            continue;
        }
        let mut item = component(name, id, text(package, "versionInfo"));
        item.supplier = supplier;
        item.purl = list(package, "externalRefs")
            .iter()
            .find(|r| text(r, "referenceType") == Some("purl"))
            .and_then(|r| text(r, "referenceLocator"))
            .map(ToString::to_string);
        item.licenses = ["licenseConcluded", "licenseDeclared"]
            .iter()
            .filter_map(|key| text(package, key))
            .find(|l| !matches!(*l, "NOASSERTION" | "NONE"))
            .map(|l| vec![l.to_string()])
            .unwrap_or_default();
        for checksum in list(package, "checksums") {
            if let (Some(alg), Some(value)) =
                (text(checksum, "algorithm"), text(checksum, "checksumValue"))
            {
                item.hashes.insert(hash_name(alg), value.to_string());
            }
        }
        item.dependencies = depends.remove(id).unwrap_or_default();
        doc.components.push(item);
    }
    doc
}

fn parse_v3(graph: &[Value]) -> SbomDocument {
    let mut doc = SbomDocument {
        bom_format: "SPDX".to_string(),
        ..SbomDocument::default()
    };
    let by_id: HashMap<&str, &Value> = graph
        .iter()
        .filter_map(|e| Some((text(e, "spdxId").or_else(|| text(e, "@id"))?, e)))
        .collect();
    let of_type = |t: &'static str| graph.iter().filter(move |e| text(e, "type") == Some(t));
    let agent = |id: &str| -> Option<SbomEntity> {
        let element = by_id.get(id)?;
        if !matches!(text(element, "type"), Some("Organization" | "Person")) {
            return None;
        }
        Some(SbomEntity {
            name: text(element, "name")?.to_string(),
            email: list(element, "externalIdentifier")
                .iter()
                .find(|i| text(i, "externalIdentifierType") == Some("email"))
                .and_then(|i| text(i, "identifier"))
                .map(ToString::to_string),
            url: None,
        })
    };

    if let Some(info) = of_type("CreationInfo").next() {
        doc.metadata.timestamp = timestamp(text(info, "created"));
        doc.metadata.author = list(info, "createdBy")
            .iter()
            .filter_map(Value::as_str)
            .find_map(agent);
        doc.metadata.tools = list(info, "createdUsing")
            .iter()
            .filter_map(Value::as_str)
            .filter_map(|id| by_id.get(id))
            .filter_map(|tool| text(tool, "name"))
            .map(|name| SbomTool {
                name: name.to_string(),
                version: None,
            })
            .collect();
    }

    let mut depends: HashMap<&str, Vec<String>> = HashMap::new();
    let mut licenses: HashMap<&str, Vec<String>> = HashMap::new();
    for rel in of_type("Relationship") {
        let Some(from) = text(rel, "from") else {
            continue;
        };
        let to = list(rel, "to").iter().filter_map(Value::as_str);
        match text(rel, "relationshipType") {
            Some("dependsOn") => depends
                .entry(from)
                .or_default()
                .extend(to.map(ToString::to_string)),
            Some("hasDeclaredLicense" | "hasConcludedLicense") => {
                licenses.entry(from).or_default().extend(
                    to.filter_map(|id| by_id.get(id))
                        .filter_map(|l| text(l, "simplelicensing_licenseExpression"))
                        .map(ToString::to_string),
                );
            }
            _ => {}
        }
    }

    let root_id = of_type("SpdxDocument")
        .next()
        .and_then(|d| list(d, "rootElement").first())
        .and_then(Value::as_str);
    for package in of_type("software_Package") {
        let (Some(name), Some(id)) = (text(package, "name"), text(package, "spdxId")) else {
            continue;
        };
        let version = text(package, "software_packageVersion");
        let supplier = text(package, "suppliedBy").and_then(agent);
        if Some(id) == root_id {
            doc.metadata.name = Some(name.to_string());
            doc.metadata.version = version.map(ToString::to_string);
            doc.metadata.supplier = supplier;
            doc.root_dependencies = depends.remove(id).unwrap_or_default();
            continue;
        }
        let mut item = component(name, id, version);
        item.supplier = supplier;
        item.purl = text(package, "software_packageUrl").map(ToString::to_string);
        item.licenses = licenses.remove(id).unwrap_or_default();
        for hash in list(package, "verifiedUsing") {
            if let (Some(alg), Some(value)) = (text(hash, "algorithm"), text(hash, "hashValue")) {
                item.hashes.insert(hash_name(alg), value.to_string());
            }
        }
        item.dependencies = depends.remove(id).unwrap_or_default();
        doc.components.push(item);
    }
    doc
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::sbom::{cyclonedx_to_spdx, serialize_spdx3};

    fn source() -> SbomDocument {
        let mut doc = SbomDocument::default();
        doc.metadata.name = Some("app".into());
        doc.metadata.version = Some("1.0.0".into());
        doc.metadata.timestamp = Some(Timestamp::now());
        doc.metadata.author = Some(SbomEntity {
            name: "ACME".into(),
            email: Some("sbom@example.com".into()),
            url: None,
        });
        doc.components = ["a", "b"]
            .iter()
            .map(|name| {
                let mut c = component(name, &format!("pkg:cargo/{name}@1.0.0"), Some("1.0.0"));
                c.purl = c.bom_ref.clone();
                c.licenses = vec!["MIT".into()];
                c.hashes.insert("SHA-512".into(), "a".repeat(128));
                c
            })
            .collect();
        doc.components[0].dependencies = vec!["pkg:cargo/b@1.0.0".into()];
        doc.root_dependencies = vec!["pkg:cargo/a@1.0.0".into()];
        doc
    }

    #[test]
    fn reads_back_what_ward_writes_in_both_spdx_versions() {
        for written in [cyclonedx_to_spdx(&source()), serialize_spdx3(&source())] {
            let doc = parse_spdx(written.as_object().expect("object")).expect("spdx");
            assert_eq!(doc.metadata.name.as_deref(), Some("app"));
            assert_eq!(doc.metadata.version.as_deref(), Some("1.0.0"));
            assert_eq!(
                doc.metadata.author.as_ref().map(|a| a.name.as_str()),
                Some("ACME")
            );
            assert!(doc.metadata.timestamp.is_some());
            assert!(!doc.metadata.tools.is_empty());
            assert_eq!(doc.components.len(), 2);
            assert_eq!(doc.root_dependencies.len(), 1);
            let a = doc.components.iter().find(|c| c.name == "a").expect("a");
            assert_eq!(a.purl.as_deref(), Some("pkg:cargo/a@1.0.0"));
            assert_eq!(a.licenses, ["MIT"]);
            assert!(a.hashes.contains_key("SHA-512"));
            assert_eq!(a.dependencies.len(), 1);
            assert!(a.supplier.is_some());
        }
    }

    #[test]
    fn other_json_is_rejected() {
        for other in [json!({"a": 1}), json!({"bomFormat": "CycloneDX"})] {
            assert!(parse_spdx(other.as_object().expect("object")).is_none());
        }
    }
}
