//! deps.dev license lookups cached in SQLite.

use jiff::{SignedDuration, Timestamp};
use rusqlite::{OptionalExtension, params};

use crate::cache::Cache;
use crate::error::{Result, WardError};

/// Time-to-live for cached license lookups (14 days).
pub const LICENSE_TTL_DAYS: i64 = 14;

impl Cache {
    /// Cached license list for `purl`, if present and fresh. An empty list means "looked up,
    /// nothing known".
    pub fn get_licenses(&self, purl: &str) -> Result<Option<Vec<String>>> {
        let row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT fetched_at, licenses_json FROM license_cache WHERE purl = ?1",
                params![purl],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| WardError::Cache(e.to_string()))?;
        let Some((fetched_at, json)) = row else {
            return Ok(None);
        };
        let fresh = fetched_at
            .parse::<Timestamp>()
            .map(|t| {
                Timestamp::now().duration_since(t)
                    < SignedDuration::from_hours(LICENSE_TTL_DAYS * 24)
            })
            .unwrap_or(false);
        Ok(if fresh {
            serde_json::from_str(&json).ok()
        } else {
            None
        })
    }

    /// Store the license list for `purl`.
    pub fn save_licenses(&self, purl: &str, licenses: &[String]) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO license_cache (purl, fetched_at, licenses_json) VALUES (?1, ?2, ?3)
                 ON CONFLICT(purl) DO UPDATE SET fetched_at = excluded.fetched_at,
                     licenses_json = excluded.licenses_json",
                params![
                    purl,
                    Timestamp::now().to_string(),
                    serde_json::to_string(licenses)?
                ],
            )
            .map_err(|e| WardError::Cache(e.to_string()))?;
        Ok(())
    }
}
