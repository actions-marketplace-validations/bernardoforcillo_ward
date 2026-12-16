//! Downloaded-artifact hash persistence (archives are immutable, so entries never expire).

use jiff::Timestamp;
use rusqlite::{OptionalExtension, params};

use crate::cache::Cache;
use crate::error::{Result, WardError};

impl Cache {
    /// Look up the cached `(sha256, sha512)` hex digests of a package archive.
    pub fn get_artifact_hash(&self, purl: &str) -> Result<Option<(String, String)>> {
        self.conn
            .query_row(
                "SELECT sha256, sha512 FROM artifact_hashes WHERE purl = ?1",
                params![purl],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| WardError::Cache(e.to_string()))
    }

    /// Store the digests of a package archive.
    pub fn save_artifact_hash(&self, purl: &str, sha256: &str, sha512: &str) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO artifact_hashes (purl, fetched_at, sha256, sha512)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(purl) DO UPDATE SET fetched_at = excluded.fetched_at,
                     sha256 = excluded.sha256, sha512 = excluded.sha512",
                params![purl, Timestamp::now().to_string(), sha256, sha512],
            )
            .map_err(|e| WardError::Cache(e.to_string()))?;
        Ok(())
    }
}
