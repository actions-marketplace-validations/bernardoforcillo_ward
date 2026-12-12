//! Subcommand handlers and shared CLI helpers.

pub mod doctor;
pub mod kev;
pub mod report;
pub mod scan;

use std::process::ExitCode;

/// Print an optional error message to stderr and return the given exit code.
pub fn exit_with(code: u8, message: Option<&str>) -> ExitCode {
    if let Some(msg) = message {
        eprintln!("{msg}");
    }
    ExitCode::from(code)
}
