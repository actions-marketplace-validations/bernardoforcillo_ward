//! Scan history, components, and vulnerability match persistence.

use rusqlite::{params, OptionalExtension};

use crate::cache::Cache;
use crate::error::{Result, WardError};
use crate::models::ScanResult;

impl Cache {
    /// Persist a completed [`ScanResult`] along with its components and matches.
    pub fn save_scan(&self, result: &ScanResult) -> Result<i64> {
        let scanned_at = result.scanned_at.to_rfc3339();
        let sbom_json = serde_json::to_string(&result.sbom)?;
        let result_json = serde_json::to_string(result)?;

        self.conn
            .execute(
                "INSERT INTO scans (target, scanned_at, serial_number, sbom_json, result_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    result.target,
                    scanned_at,
                    result.sbom.serial_number,
                    sbom_json,
                    result_json
                ],
            )
            .map_err(|e| WardError::Cache(e.to_string()))?;

        let scan_id = self.conn.last_insert_rowid();

        for component in &result.sbom.components {
            self.conn
                .execute(
                    "INSERT INTO components (scan_id, purl, name, version)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![scan_id, component.purl, component.name, component.version],
                )
                .map_err(|e| WardError::Cache(e.to_string()))?;
        }

        for m in &result.matches {
            self.conn
                .execute(
                    "INSERT INTO matches (scan_id, purl, osv_id, cve_id, severity, in_kev, summary)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        scan_id,
                        m.purl,
                        m.osv_id,
                        m.cve_id,
                        m.severity,
                        if m.in_kev { 1i32 } else { 0i32 },
                        m.summary,
                    ],
                )
                .map_err(|e| WardError::Cache(e.to_string()))?;
        }

        Ok(scan_id)
    }

    /// Load the most recently saved [`ScanResult`], if any.
    pub fn last_scan(&self) -> Result<Option<ScanResult>> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT result_json FROM scans ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| WardError::Cache(e.to_string()))?;
        match raw {
            Some(text) => Ok(Some(serde_json::from_str(&text)?)),
            None => Ok(None),
        }
    }
}
