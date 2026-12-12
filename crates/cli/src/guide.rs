//! First-run usage guidance.

use std::fs;

use ward_core::paths::first_run_marker_path;

/// Short usage epilog shown in `--help`.
pub const USAGE_EPILOG: &str =
    "Try: ward scan .   ·   ward doctor   ·   ward kev refresh   ·   ward --help";

const USAGE_GUIDE: &str = "\
Ward is ready. Next commands:

  ward scan .          Scan this directory
  ward doctor          Check native SBOM scanner, cache, and OSV reachability
  ward kev refresh     Update the CISA KEV catalog
  ward --help          All commands

Directory scans run natively in Rust without external tools.";

/// Record that the one-time first-run usage tip has been shown.
pub fn mark_first_run_done() {
    let path = first_run_marker_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if !path.exists() {
        let _ = fs::write(&path, "");
    }
}

/// Print the one-time first-run usage tip to stderr unless suppressed or already shown.
pub fn maybe_print_first_run(quiet: bool) {
    if quiet || first_run_marker_path().is_file() {
        return;
    }
    eprintln!("{USAGE_GUIDE}");
    mark_first_run_done();
}
