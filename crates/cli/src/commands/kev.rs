//! Handler for `ward kev`.

use std::process::ExitCode;

use ward_core::cache::Cache;
use ward_core::kev;

use crate::cli::KevArgs;
use crate::commands::exit_with;
use crate::guide;

/// Execute `ward kev`.
pub fn run(args: KevArgs) -> ExitCode {
    guide::maybe_print_first_run(false);
    if args.action != "refresh" {
        return exit_with(2, Some("Usage: ward kev refresh"));
    }
    let cache = match Cache::open_default() {
        Ok(c) => c,
        Err(err) => return exit_with(2, Some(&err.to_string())),
    };
    match kev::refresh(&cache) {
        Ok((count, fetched)) => {
            println!(
                "Cached {count} CISA KEV entries ({}).",
                fetched.to_rfc3339()
            );
            ExitCode::SUCCESS
        }
        Err(err) => exit_with(2, Some(&err.to_string())),
    }
}
