//! CISA KEV catalog persistence in the local SQLite cache.

use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, params};
use serde_json::Value;

use crate::cache::Cache;
use crate::error::{Result, WardError};

impl Cache {
    /// Load the cached CISA KEV JSON payload, if present.
    pub fn get_kev_catalog(&self) -> Result<Option<Value>> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT catalog_json FROM kev_meta WHERE id = 1",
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

    /// Return the timestamp when the CISA KEV catalog was last cached.
    pub fn get_kev_fetched_at(&self) -> Result<Option<DateTime<Utc>>> {
        let raw: Option<String> = self
            .conn
            .query_row("SELECT fetched_at FROM kev_meta WHERE id = 1", [], |row| {
                row.get(0)
            })
            .optional()
            .map_err(|e| WardError::Cache(e.to_string()))?;
        Ok(raw
            .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
            .map(|dt| dt.with_timezone(&Utc)))
    }

    /// Store the CISA KEV catalog JSON with the current UTC timestamp.
    pub fn save_kev_catalog(&self, payload: &Value) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let serialized = serde_json::to_string(payload)?;
        self.conn
            .execute(
                "INSERT INTO kev_meta (id, fetched_at, catalog_json)
                 VALUES (1, ?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET fetched_at = excluded.fetched_at,
                                               catalog_json = excluded.catalog_json",
                params![now, serialized],
            )
            .map_err(|e| WardError::Cache(e.to_string()))?;
        Ok(())
    }
}
