//! Payload formatters (JSON, CycloneDX, SPDX, SARIF, Markdown) and report export.

pub mod csaf;
pub mod markdown;
pub mod openvex;
pub mod sarif;
pub mod vex;

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::Result;
use crate::models::{OutputFormat, ScanResult};
use crate::sbom::{cyclonedx_to_spdx, serialize_cyclonedx, serialize_spdx3};
use crate::workspace::WorkspaceScanResult;

pub use csaf::{render_csaf, render_workspace_csaf};
pub use markdown::{render_markdown, render_workspace_markdown};
pub use openvex::{render_openvex, render_workspace_openvex};
pub use sarif::{render_sarif, render_workspace_sarif};
pub use vex::{render_vex, render_workspace_vex};

/// CRA Article 14 readiness notice included in human-facing reports.
pub const DISCLAIMER: &str = "\
CRA Art. 14 notice: Exploited (KEV/EUVD) matches are triage candidates, not legal awareness — \
notification deadlines begin only after human assessment.";

/// Infer an [`OutputFormat`] from an output file's extension.
///
/// Recognizes `.sarif` / `.sarif.json`, `.md` / `.markdown`, `.cdx.json`, `.spdx.json`, and `.json`.
pub fn infer_format_from_path(path: &Path) -> Option<OutputFormat> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())?
        .to_ascii_lowercase();
    if name.ends_with(".sarif") || name.ends_with(".sarif.json") {
        return Some(OutputFormat::Sarif);
    }
    if name.ends_with(".md") || name.ends_with(".markdown") {
        return Some(OutputFormat::Markdown);
    }
    if name.ends_with(".csaf.json") {
        return Some(OutputFormat::CsafVex);
    }
    if name.ends_with(".openvex.json") {
        return Some(OutputFormat::Openvex);
    }
    if name.ends_with(".vex.json") {
        return Some(OutputFormat::Vex);
    }
    if name.ends_with(".cdx.json") {
        return Some(OutputFormat::Cyclonedx);
    }
    if name.ends_with(".spdx3.json") {
        return Some(OutputFormat::Spdx3);
    }
    if name.ends_with(".spdx.json") {
        return Some(OutputFormat::Spdx);
    }
    if name.ends_with(".json") {
        return Some(OutputFormat::Json);
    }
    None
}

/// Serialize a [`ScanResult`] into the requested output format.
pub fn format_payload(result: &ScanResult, fmt: OutputFormat) -> Result<String> {
    let text = match fmt {
        OutputFormat::Table => String::new(),
        OutputFormat::Json => serde_json::to_string_pretty(result)?,
        OutputFormat::Cyclonedx => {
            serde_json::to_string_pretty(&serialize_cyclonedx(&result.sbom))?
        }
        OutputFormat::Spdx => serde_json::to_string_pretty(&cyclonedx_to_spdx(&result.sbom))?,
        OutputFormat::Spdx3 => serde_json::to_string_pretty(&serialize_spdx3(&result.sbom))?,
        OutputFormat::Vex => serde_json::to_string_pretty(&render_vex(result))?,
        OutputFormat::Openvex => serde_json::to_string_pretty(&render_openvex(result))?,
        OutputFormat::CsafVex => serde_json::to_string_pretty(&render_csaf(result))?,
        OutputFormat::Sarif => serde_json::to_string_pretty(&render_sarif(result))?,
        OutputFormat::Markdown => render_markdown(result),
    };
    Ok(text)
}

/// Write a formatted payload to `path`.
pub fn write_output(result: &ScanResult, fmt: OutputFormat, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let payload = format_payload(result, fmt)?;
    fs::write(path, payload)?;
    Ok(())
}

/// Serialize a [`WorkspaceScanResult`] into JSON, unified CycloneDX, unified SPDX 2.3, SARIF 2.1.0, or Markdown.
pub fn format_workspace_payload(result: &WorkspaceScanResult, fmt: OutputFormat) -> Result<String> {
    let text = match fmt {
        OutputFormat::Table => String::new(),
        OutputFormat::Json => serde_json::to_string_pretty(result)?,
        OutputFormat::Cyclonedx => {
            serde_json::to_string_pretty(&serialize_cyclonedx(&result.merged_sbom()))?
        }
        OutputFormat::Spdx => {
            serde_json::to_string_pretty(&cyclonedx_to_spdx(&result.merged_sbom()))?
        }
        OutputFormat::Spdx3 => {
            serde_json::to_string_pretty(&serialize_spdx3(&result.merged_sbom()))?
        }
        OutputFormat::Vex => serde_json::to_string_pretty(&render_workspace_vex(result))?,
        OutputFormat::Openvex => serde_json::to_string_pretty(&render_workspace_openvex(result))?,
        OutputFormat::CsafVex => serde_json::to_string_pretty(&render_workspace_csaf(result))?,
        OutputFormat::Sarif => serde_json::to_string_pretty(&render_workspace_sarif(result))?,
        OutputFormat::Markdown => render_workspace_markdown(result),
    };
    Ok(text)
}

/// Write a formatted workspace scan payload to `path`.
pub fn write_workspace_output(
    result: &WorkspaceScanResult,
    fmt: OutputFormat,
    path: &Path,
) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let payload = format_workspace_payload(result, fmt)?;
    fs::write(path, payload)?;
    Ok(())
}

/// Export a Markdown report to `path` (appending `.md` if no Markdown extension is present).
pub fn export_report(result: &ScanResult, path: &Path) -> Result<PathBuf> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let dest = if matches!(ext.as_deref(), Some("md" | "markdown")) {
        path.to_path_buf()
    } else {
        path.with_extension("md")
    };
    fs::write(&dest, render_markdown(result))?;
    Ok(dest)
}
