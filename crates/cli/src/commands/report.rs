//! Handler for `ward report`.

use std::process::ExitCode;

use ward_core::cache::Cache;
use ward_core::models::OutputFormat;
use ward_core::report::format_payload;
use ward_core::sbom::bsi_compliance_warnings;

use crate::cli::ReportArgs;
use crate::commands::exit_with;
use crate::{guide, render};

/// Execute `ward report`.
pub fn run(args: ReportArgs) -> ExitCode {
    guide::maybe_print_first_run(false);
    if !args.last {
        return exit_with(2, Some("Pass --last to print the most recent scan."));
    }
    let cache = match Cache::open_default() {
        Ok(c) => c,
        Err(err) => return exit_with(2, Some(&err.to_string())),
    };
    let result = match cache.last_scan() {
        Ok(Some(res)) => res,
        Ok(None) => return exit_with(2, Some("No cached scans. Run `ward scan .` first.")),
        Err(err) => return exit_with(2, Some(&err.to_string())),
    };

    let format: OutputFormat = args.format.into();
    if format == OutputFormat::Table {
        render::print_table(&result);
    } else {
        match format_payload(&result, format) {
            Ok(payload) => {
                println!("{payload}");
                if matches!(format, OutputFormat::Cyclonedx | OutputFormat::Spdx) {
                    for warning in bsi_compliance_warnings(&result.sbom) {
                        eprintln!("warn: {warning}");
                    }
                }
            }
            Err(err) => return exit_with(2, Some(&err.to_string())),
        }
    }

    ExitCode::SUCCESS
}
