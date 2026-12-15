//! Handler for `ward update`.

use std::process::ExitCode;

use ward_core::cache::Cache;
use ward_core::kev;

use crate::cli::LogArgs;
use crate::commands::exit_with;
use crate::guide;

/// Execute `ward update`: refresh the locally cached vulnerability data (the CISA KEV catalog).
pub fn run(log: LogArgs) -> ExitCode {
    guide::maybe_print_first_run(log.quiet);
    let cache = match Cache::open_default() {
        Ok(c) => c,
        Err(err) => return exit_with(2, Some(&err.to_string())),
    };
    match kev::refresh(&cache) {
        Ok((count, fetched)) => {
            if !log.quiet {
                println!(
                    "Cached {count} CISA KEV entries ({}).",
                    fetched.to_rfc3339()
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => exit_with(2, Some(&err.to_string())),
    }
}
