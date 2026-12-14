//! ENISA EUVD lookup persistence with TTL and stale-offline support.

use chrono::{DateTime, Duration, Utc};
use rusqlite::{OptionalExtension, params};

use crate::cache::osv::CachedEntry;
use crate::cache::{Cache, EUVD_TTL_HOURS};
use crate::error::{Result, WardError};
use crate::euvd::EuvdRecord;

fn parse_fetched_at(fetched_raw: &str) -> Option<(DateTime<Utc>, bool)> {
    let dt = DateTime::parse_from_rfc3339(fetched_raw)
        .ok()?
        .with_timezone(&Utc);
    let stale = Utc::now() - dt > Duration::hours(EUVD_TTL_HOURS);
    Some((dt, stale))
}

impl Cache {
    /// Return a cached ENISA EUVD lookup result for `cve_id` with fetch metadata.
    ///
    /// A cached `Some(None)` indicates that `cve_id` was queried and had no EUVD record.
    /// When `allow_stale` is `true` (used in `--offline` mode or on network fallback),
    /// expired entries are still returned with `stale = true`.
    pub fn get_euvd_with_meta(
        &self,
        cve_id: &str,
        allow_stale: bool,
    ) -> Result<Option<CachedEntry<Option<EuvdRecord>>>> {
        let key = cve_id.trim().to_ascii_uppercase();
        if key.is_empty() {
            return Ok(None);
        }
        let row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT fetched_at, record_json FROM euvd_cache WHERE cve_id = ?1",
                params![key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| WardError::Cache(e.to_string()))?;

        let Some((fetched_raw, record_raw)) = row else {
            return Ok(None);
        };
        let Some((fetched_at, stale)) = parse_fetched_at(&fetched_raw) else {
            return Ok(None);
        };
        if stale && !allow_stale {
            return Ok(None);
        }
        let parsed: Option<EuvdRecord> = serde_json::from_str(&record_raw)?;
        Ok(Some(CachedEntry {
            value: parsed,
            fetched_at,
            stale,
        }))
    }

    /// Return a fresh cached ENISA EUVD lookup result for `cve_id` if it has not expired.
    pub fn get_euvd(&self, cve_id: &str) -> Result<Option<Option<EuvdRecord>>> {
        Ok(self.get_euvd_with_meta(cve_id, false)?.map(|e| e.value))
    }

    /// Persist an ENISA EUVD lookup result (`Some(record)` or `None` for not-found) with the current UTC timestamp.
    pub fn save_euvd(&self, cve_id: &str, record: Option<&EuvdRecord>) -> Result<()> {
        self.save_euvd_at(cve_id, record, Utc::now())
    }

    /// Persist an ENISA EUVD lookup result with an explicit UTC timestamp.
    pub fn save_euvd_at(
        &self,
        cve_id: &str,
        record: Option<&EuvdRecord>,
        fetched_at: DateTime<Utc>,
    ) -> Result<()> {
        let key = cve_id.trim().to_ascii_uppercase();
        if key.is_empty() {
            return Ok(());
        }
        let ts = fetched_at.to_rfc3339();
        let serialized = serde_json::to_string(&record)?;
        self.conn
            .execute(
                "INSERT INTO euvd_cache (cve_id, fetched_at, record_json)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(cve_id) DO UPDATE SET fetched_at = excluded.fetched_at,
                                                   record_json = excluded.record_json",
                params![key, ts, serialized],
            )
            .map_err(|e| WardError::Cache(e.to_string()))?;
        Ok(())
    }
}
