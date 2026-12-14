//! Pure-Rust parsers for Java Maven `pom.xml` and Gradle `gradle.lockfile`.

use std::collections::BTreeMap;
use std::path::Path;

use crate::models::Component;
use crate::sbom::native::LockfileParser;
use crate::sbom::purl::normalize_purl;

fn make_maven_component(group: &str, artifact: &str, version: &str) -> Component {
    let purl = normalize_purl(Some(&format!("pkg:maven/{group}/{artifact}@{version}")));
    let skipped_reason = if purl.is_some() {
        None
    } else {
        Some("invalid or missing PURL".to_string())
    };
    Component {
        component_type: "library".to_string(),
        bom_ref: purl.clone(),
        name: format!("{group}:{artifact}"),
        version: Some(version.to_string()),
        purl,
        supplier: None,
        licenses: Vec::new(),
        hashes: BTreeMap::new(),
        dependencies: Vec::new(),
        properties: BTreeMap::new(),
        skipped_reason,
    }
}

/// A declared dependency whose version cannot be determined from this file alone.
///
/// It stays in the SBOM (so the gap is visible) but is skipped for vulnerability lookup.
fn unresolved_maven_component(group: &str, artifact: &str, reason: &str) -> Component {
    Component {
        component_type: "library".to_string(),
        bom_ref: None,
        name: format!("{group}:{artifact}"),
        version: None,
        purl: None,
        supplier: None,
        licenses: Vec::new(),
        hashes: BTreeMap::new(),
        dependencies: Vec::new(),
        properties: BTreeMap::new(),
        skipped_reason: Some(reason.to_string()),
    }
}

fn extract_xml_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)? + start;
    let val = block[start..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

/// Collect `<properties>` entries plus the project's own version (`project.version`).
fn collect_pom_properties(content: &str) -> BTreeMap<String, String> {
    let mut props = BTreeMap::new();
    if let Some(start) = content.find("<properties>")
        && let Some(len) = content[start..].find("</properties>")
    {
        let mut rest = &content[start + "<properties>".len()..start + len];
        while let Some(open) = rest.find('<') {
            let Some(close) = rest[open..].find('>') else {
                break;
            };
            let tag = &rest[open + 1..open + close];
            if tag.starts_with('/') || tag.contains(' ') || tag.is_empty() {
                rest = &rest[open + close + 1..];
                continue;
            }
            let after = &rest[open + close + 1..];
            let Some(end) = after.find(&format!("</{tag}>")) else {
                break;
            };
            props.insert(tag.to_string(), after[..end].trim().to_string());
            rest = &after[end..];
        }
    }
    // The project version is the first <version> outside <parent>/<dependencies>.
    let head_end = content
        .find("<dependencies>")
        .or_else(|| content.find("<dependency>"))
        .unwrap_or(content.len());
    let mut head = content[..head_end].to_string();
    if let (Some(a), Some(b)) = (head.find("<parent>"), head.find("</parent>"))
        && b > a
    {
        head.replace_range(a..b + "</parent>".len(), "");
    }
    if let Some(version) = extract_xml_tag(&head, "version") {
        props.insert("project.version".to_string(), version.clone());
        props.insert("pom.version".to_string(), version);
    }
    props
}

/// Expand `${name}` references using `props`; returns `Err(name)` for the first unresolved one.
fn resolve_pom_value(raw: &str, props: &BTreeMap<String, String>) -> Result<String, String> {
    let mut value = raw.to_string();
    for _ in 0..8 {
        let Some(start) = value.find("${") else {
            return Ok(value);
        };
        let Some(len) = value[start..].find('}') else {
            return Err(raw.to_string());
        };
        let name = value[start + 2..start + len].to_string();
        let Some(replacement) = props.get(&name) else {
            return Err(name);
        };
        value.replace_range(start..start + len + 1, replacement);
    }
    Err(raw.to_string())
}

/// Parses `<dependency>` entries from Maven `pom.xml` files.
#[derive(Debug, Default, Clone, Copy)]
pub struct MavenPomParser;

impl LockfileParser for MavenPomParser {
    fn ecosystem(&self) -> &'static str {
        "maven"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("pom.xml")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        let props = collect_pom_properties(content);
        let mut rest = content;
        while let Some(start) = rest.find("<dependency>") {
            let after_open = &rest[start + "<dependency>".len()..];
            let Some(end) = after_open.find("</dependency>") else {
                break;
            };
            let block = &after_open[..end];
            if let (Some(group), Some(artifact)) = (
                extract_xml_tag(block, "groupId").map(|g| resolve_pom_value(&g, &props)),
                extract_xml_tag(block, "artifactId"),
            ) && let Ok(group) = group
            {
                match extract_xml_tag(block, "version") {
                    Some(raw) => match resolve_pom_value(&raw, &props) {
                        Ok(version) => out.push(make_maven_component(&group, &artifact, &version)),
                        Err(name) => out.push(unresolved_maven_component(
                            &group,
                            &artifact,
                            &format!("unresolved version property `{name}`"),
                        )),
                    },
                    // Versions managed by a parent POM or BOM cannot be resolved from this file.
                    None => out.push(unresolved_maven_component(
                        &group,
                        &artifact,
                        "version managed by a parent POM or BOM",
                    )),
                }
            }
            rest = &after_open[end + "</dependency>".len()..];
        }
        out
    }
}

/// Parses Gradle `gradle.lockfile` (`group:artifact:version=configs`).
#[derive(Debug, Default, Clone, Copy)]
pub struct GradleLockParser;

impl LockfileParser for GradleLockParser {
    fn ecosystem(&self) -> &'static str {
        "maven"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("gradle.lockfile")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("empty=") {
                continue;
            }
            let coord = line.split('=').next().unwrap_or("").trim();
            let parts: Vec<&str> = coord.split(':').collect();
            if parts.len() == 3
                && !parts[0].is_empty()
                && !parts[1].is_empty()
                && !parts[2].is_empty()
            {
                out.push(make_maven_component(parts[0], parts[1], parts[2]));
            }
        }
        out
    }
}
