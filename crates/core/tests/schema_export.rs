//! Writes one fixed, feature-rich scan in every schema-validated format.
//!
//! Set `WARD_SCHEMA_EXPORT_DIR` to a directory to export the files; `scripts/validate-schemas.py`
//! then validates them against the official CycloneDX, SPDX 3.0.1 and CSAF 2.0 JSON schemas (CI
//! runs it). Without the variable the test still checks that every format serializes.

use std::path::PathBuf;

use serde_json::json;
use ward_core::models::{OutputFormat, ScanResult};
use ward_core::report::format_payload;

fn fixture() -> ScanResult {
    serde_json::from_value(json!({
        "target": "fixture",
        "scanned_at": "2026-12-01T10:00:00Z",
        "sbom": {
            "metadata": {},
            "components": [
                {
                    "type": "library", "name": "log4j-core", "version": "2.14.1",
                    "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                    "supplier": {"name": "Apache", "url": "https://logging.apache.org"},
                    "licenses": ["Apache-2.0"],
                    "hashes": {"SHA-256": "a".repeat(64), "SHA-512": "b".repeat(128)}
                },
                {
                    "type": "library", "name": "serde", "version": "1.0.0",
                    "purl": "pkg:cargo/serde@1.0.0",
                    "licenses": ["MIT/Apache-2.0"],
                    "hashes": {"SHA-256": "zz"}
                },
                {
                    "type": "library", "name": "odd", "version": "0.1",
                    "purl": "pkg:npm/odd@0.1",
                    "licenses": ["Custom Internal License"]
                }
            ]
        },
        "matches": [
            {
                "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                "component_name": "log4j-core", "component_version": "2.14.1",
                "osv_id": "GHSA-jfh8-c2jp-5v3q", "cve_id": "CVE-2021-44228",
                "severity": "CRITICAL", "cvss_v3": 10.0, "cvss_v4": 9.3, "epss": 0.97,
                "in_kev": true, "kev_due_date": "2021-12-24T00:00:00Z",
                "aliases": ["CVE-2021-44228"], "status": "open",
                "summary": "Remote code execution in Log4j"
            },
            {
                "purl": "pkg:cargo/serde@1.0.0", "osv_id": "RUSTSEC-2099-0001",
                "severity": "LOW", "cvss_v3": 3.1, "aliases": [], "status": "open"
            }
        ]
    }))
    .expect("fixture parses")
}

#[test]
fn every_format_serializes_and_optionally_exports() {
    let result = fixture();
    let dir = std::env::var_os("WARD_SCHEMA_EXPORT_DIR").map(PathBuf::from);
    let outputs = [
        (OutputFormat::Cyclonedx, "sbom.cdx.json"),
        (OutputFormat::Spdx3, "sbom.spdx3.json"),
        (OutputFormat::Vex, "vex.cdx.json"),
        (OutputFormat::CsafVex, "vex.csaf.json"),
    ];
    for (format, name) in outputs {
        let payload = format_payload(&result, format).expect("serializes");
        serde_json::from_str::<serde_json::Value>(&payload).expect("valid JSON");
        if let Some(dir) = &dir {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join(name), &payload).unwrap();
            if matches!(format, OutputFormat::Cyclonedx | OutputFormat::Vex) {
                let mut doc: serde_json::Value = serde_json::from_str(&payload).unwrap();
                doc["specVersion"] = json!("1.7");
                let v17 = name.replace(".cdx.", ".cdx17.");
                std::fs::write(dir.join(v17), serde_json::to_string_pretty(&doc).unwrap()).unwrap();
            }
        }
    }
}
