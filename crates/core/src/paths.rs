//! State directory and cache paths.
//!
//! Defaults to `~/.ward`, overridable via `WARD_HOME`.
//! The SQLite cache defaults to `$WARD_HOME/cache.db`, overridable via `WARD_CACHE`.

use std::env;
use std::path::PathBuf;

/// Marker filename written after the one-time first-run usage tip is displayed.
pub const FIRST_RUN_MARKER: &str = ".first_run_done";

/// Expand a leading `~` or `~/` path prefix using the user's home directory.
pub fn expand_tilde(raw: &str) -> PathBuf {
    if raw == "~" {
        if let Some(home) = dirs::home_dir() {
            return home;
        }
    } else if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(raw)
}

/// Return the Ward state directory (`WARD_HOME` or `~/.ward`).
pub fn ward_home() -> PathBuf {
    if let Ok(override_dir) = env::var("WARD_HOME") {
        if !override_dir.trim().is_empty() {
            return expand_tilde(&override_dir);
        }
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".ward")
}

/// Return the default SQLite cache path (`WARD_CACHE` or `$WARD_HOME/cache.db`).
pub fn default_db_path() -> PathBuf {
    if let Ok(override_path) = env::var("WARD_CACHE") {
        if !override_path.trim().is_empty() {
            return expand_tilde(&override_path);
        }
    }
    ward_home().join("cache.db")
}

/// Return the first-run marker file path (`$WARD_HOME/.first_run_done`).
pub fn first_run_marker_path() -> PathBuf {
    ward_home().join(FIRST_RUN_MARKER)
}
