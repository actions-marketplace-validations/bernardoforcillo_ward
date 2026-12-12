//! Error types for `ward-core`.

use thiserror::Error;

/// Unified error type for core scanning, caching, and reporting operations.
#[derive(Debug, Error)]
pub enum WardError {
    /// CISA KEV catalog download, parsing, or cache error.
    #[error("{0}")]
    Kev(String),

    /// SQLite cache error.
    #[error("cache error: {0}")]
    Cache(String),

    /// HTTP request error.
    #[error("HTTP error: {0}")]
    Http(String),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Invalid user input or configuration.
    #[error("{0}")]
    Config(String),
}

impl WardError {
    /// Return the recommended CLI exit code for this error.
    pub fn exit_code(&self) -> i32 {
        2
    }
}

/// Convenience result alias for `ward-core`.
pub type Result<T> = std::result::Result<T, WardError>;
