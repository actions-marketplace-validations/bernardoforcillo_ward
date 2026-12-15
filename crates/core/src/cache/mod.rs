//! Local SQLite cache in WAL mode (`~/.ward/cache.db`).

mod euvd;
mod hashes;
mod kev;
mod licenses;
mod osv;
mod scans;

use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::Connection;

use crate::error::{Result, WardError};
use crate::paths::default_db_path;

/// Time-to-live for cached OSV responses (12 hours).
pub const OSV_TTL_HOURS: i64 = 12;

/// Time-to-live for cached ENISA EUVD lookups (24 hours).
pub const EUVD_TTL_HOURS: i64 = 24;

/// Local SQLite cache for CISA KEV, OSV advisories, and scan history.
pub struct Cache {
    path: PathBuf,
    pub(super) conn: Connection,
}

impl Cache {
    /// Open or create the cache at the default path (`WARD_CACHE` or `~/.ward/cache.db`).
    pub fn open_default() -> Result<Self> {
        Self::open(default_db_path())
    }

    /// Open or create the cache at an explicit filesystem path.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(&path).map_err(|e| WardError::Cache(e.to_string()))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;",
        )
        .map_err(|e| WardError::Cache(e.to_string()))?;

        let cache = Self { path, conn };
        cache.init_schema()?;
        Ok(cache)
    }

    /// Return the path to the underlying SQLite database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn init_schema(&self) -> Result<()> {
        self.conn
            .execute_batch(
                "
                CREATE TABLE IF NOT EXISTS kev_meta (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    fetched_at TEXT NOT NULL,
                    catalog_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS osv_cache (
                    purl TEXT PRIMARY KEY,
                    fetched_at TEXT NOT NULL,
                    vulns_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS osv_vulns (
                    vuln_id TEXT PRIMARY KEY,
                    fetched_at TEXT NOT NULL,
                    vuln_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS euvd_cache (
                    cve_id TEXT PRIMARY KEY,
                    fetched_at TEXT NOT NULL,
                    record_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS artifact_hashes (
                    purl TEXT PRIMARY KEY,
                    fetched_at TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    sha512 TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS license_cache (
                    purl TEXT PRIMARY KEY,
                    fetched_at TEXT NOT NULL,
                    licenses_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT NOT NULL,
                    scanned_at TEXT NOT NULL,
                    serial_number TEXT,
                    sbom_json TEXT NOT NULL,
                    result_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS components (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    purl TEXT,
                    name TEXT NOT NULL,
                    version TEXT,
                    FOREIGN KEY (scan_id) REFERENCES scans(id)
                );
                CREATE TABLE IF NOT EXISTS matches (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    purl TEXT NOT NULL,
                    osv_id TEXT,
                    cve_id TEXT,
                    severity TEXT,
                    in_kev INTEGER NOT NULL DEFAULT 0,
                    summary TEXT,
                    FOREIGN KEY (scan_id) REFERENCES scans(id)
                );
                ",
            )
            .map_err(|e| WardError::Cache(e.to_string()))?;
        Ok(())
    }
}
