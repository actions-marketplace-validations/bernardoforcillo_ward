//! Markdown report rendering for single-target and `--workspace` scans (PR/MR comments).

use crate::models::ScanResult;
use crate::report::DISCLAIMER;
use crate::workspace::WorkspaceScanResult;

fn exploited_badge(in_kev: bool, in_euvd_kev: bool) -> &'static str {
    match (in_kev, in_euvd_kev) {
        (true, true) => "**KEV+EUVD**",
        (true, false) => "**KEV**",
        (false, true) => "**EUVD**",
        (false, false) => "",
    }
}

/// Render a Markdown scan report for a single target.
pub fn render_markdown(result: &ScanResult) -> String {
    let mut lines = vec![
        "# Ward scan report".to_string(),
        String::new(),
        format!("Target: `{}`", result.target),
        format!("Scanned: {}", result.scanned_at.to_rfc3339()),
        String::new(),
        format!("> {DISCLAIMER}"),
        String::new(),
        format!(
            "Components: {} · Matches: {} · Exploited (KEV/EUVD): {} · Unverified: {}",
            result.sbom.components.len(),
            result.matches.len(),
            result.kev_hits().len(),
            result.unverified_components.len()
        ),
        String::new(),
    ];

    if !result.warnings.is_empty() {
        for w in &result.warnings {
            lines.push(format!("- **Warning:** {w}"));
        }
        lines.push(String::new());
    }

    if result.matches.is_empty() {
        if result.unverified_components.is_empty() {
            lines.push("No vulnerability matches found.".to_string());
        } else {
            lines.push(format!(
                "No vulnerability matches among verified components; {} component(s) could not be verified.",
                result.unverified_components.len()
            ));
        }
    } else {
        let has_enrichment = result
            .matches
            .iter()
            .any(|m| m.epss.is_some() || m.euvd_id.is_some());
        if has_enrichment {
            lines.push(
                "| Package | Version | ID | Severity | EPSS | EUVD | Exploited (KEV/EUVD) |"
                    .to_string(),
            );
            lines.push("|---|---|---|---|---|---|---|".to_string());
            for m in &result.matches {
                let pkg = m.component_name.as_deref().unwrap_or(&m.purl);
                let ver = m.component_version.as_deref().unwrap_or("");
                let id = m.cve_id.as_deref().or(m.osv_id.as_deref()).unwrap_or("");
                let sev = m.severity.as_deref().unwrap_or("");
                let epss = m
                    .epss
                    .map(|e| format!("{:.1}%", e * 100.0))
                    .unwrap_or_default();
                let euvd = m.euvd_id.as_deref().unwrap_or("");
                let exploited = exploited_badge(m.in_kev, m.in_euvd_kev);
                lines.push(format!(
                    "| {pkg} | {ver} | {id} | {sev} | {epss} | {euvd} | {exploited} |"
                ));
            }
        } else {
            lines.push("| Package | Version | ID | Severity | Exploited (KEV/EUVD) |".to_string());
            lines.push("|---|---|---|---|---|".to_string());
            for m in &result.matches {
                let pkg = m.component_name.as_deref().unwrap_or(&m.purl);
                let ver = m.component_version.as_deref().unwrap_or("");
                let id = m.cve_id.as_deref().or(m.osv_id.as_deref()).unwrap_or("");
                let sev = m.severity.as_deref().unwrap_or("");
                let exploited = exploited_badge(m.in_kev, m.in_euvd_kev);
                lines.push(format!("| {pkg} | {ver} | {id} | {sev} | {exploited} |"));
            }
        }
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Render a Markdown report for a `--workspace` monorepo scan (suitable for PR/MR comments).
pub fn render_workspace_markdown(result: &WorkspaceScanResult) -> String {
    let ecosystems = if result.summary.ecosystems.is_empty() {
        "none".to_string()
    } else {
        result.summary.ecosystems.join(", ")
    };

    let mut lines = vec![
        "# Ward workspace scan report".to_string(),
        String::new(),
        format!("Root: `{}`", result.root),
        format!("Scanned: {}", result.scanned_at.to_rfc3339()),
        String::new(),
        format!("> {DISCLAIMER}"),
        String::new(),
        format!(
            "Projects: {} · Ecosystems: {} · Components: {} · Matches: {} · Exploited (KEV/EUVD): {} · Unverified: {}",
            result.summary.project_count,
            ecosystems,
            result.summary.total_components,
            result.summary.total_matches,
            result.summary.total_kev_hits,
            result.summary.total_unverified
        ),
        String::new(),
        "## Projects".to_string(),
        String::new(),
        "| Project | Path | Ecosystems | Components | Matches | Exploited (KEV/EUVD) |".to_string(),
        "|---|---|---|---:|---:|---:|".to_string(),
    ];

    for p in &result.projects {
        let eco = if p.ecosystems.is_empty() {
            "—".to_string()
        } else {
            p.ecosystems.join(", ")
        };
        lines.push(format!(
            "| {} | `{}` | {} | {} | {} | {} |",
            p.name,
            p.relative_path,
            eco,
            p.result.sbom.components.len(),
            p.result.matches.len(),
            p.result.kev_hits().len()
        ));
    }

    lines.push(String::new());
    lines.push("## Findings".to_string());
    lines.push(String::new());

    if result.summary.total_matches == 0 {
        if result.summary.total_unverified == 0 {
            lines.push("No vulnerability matches across workspace.".to_string());
        } else {
            lines.push(format!(
                "No vulnerability matches among verified components; {} component(s) across the workspace could not be verified.",
                result.summary.total_unverified
            ));
        }
    } else {
        lines.push(
            "| Project | Package | Version | ID | Severity | Exploited (KEV/EUVD) |".to_string(),
        );
        lines.push("|---|---|---|---|---|---|".to_string());
        for p in &result.projects {
            for m in &p.result.matches {
                let pkg = m.component_name.as_deref().unwrap_or(&m.purl);
                let ver = m.component_version.as_deref().unwrap_or("");
                let id = m.cve_id.as_deref().or(m.osv_id.as_deref()).unwrap_or("");
                let sev = m.severity.as_deref().unwrap_or("");
                let exploited = exploited_badge(m.in_kev, m.in_euvd_kev);
                lines.push(format!(
                    "| `{}` | {pkg} | {ver} | {id} | {sev} | {exploited} |",
                    p.relative_path
                ));
            }
        }
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}
