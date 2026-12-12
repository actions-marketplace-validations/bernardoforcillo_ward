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

fn extract_xml_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)? + start;
    let val = block[start..end].trim();
    if val.is_empty() || val.starts_with("${") {
        None
    } else {
        Some(val.to_string())
    }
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
        let mut rest = content;
        while let Some(start) = rest.find("<dependency>") {
            let after_open = &rest[start + "<dependency>".len()..];
            let Some(end) = after_open.find("</dependency>") else {
                break;
            };
            let block = &after_open[..end];
            if let (Some(group), Some(artifact), Some(version)) = (
                extract_xml_tag(block, "groupId"),
                extract_xml_tag(block, "artifactId"),
                extract_xml_tag(block, "version"),
            ) {
                out.push(make_maven_component(&group, &artifact, &version));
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
