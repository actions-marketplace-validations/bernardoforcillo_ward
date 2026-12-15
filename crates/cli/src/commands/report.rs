//! Handler for `ward report`.

use std::process::ExitCode;

use ward_core::cache::Cache;
use ward_core::models::OutputFormat;
use ward_core::report::format_payload;
use ward_core::sbom::bsi_compliance_warnings;

use crate::cli::{LogArgs, ReportArgs};
use crate::commands::{apply_cdx_version, exit_with, is_signable, load_sign_key, sign_payload};
use crate::{guide, render};

/// Execute `ward report`.
pub fn run(args: ReportArgs, log: LogArgs) -> ExitCode {
    guide::maybe_print_first_run(log.quiet);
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
    let sign_key = match load_sign_key(args.sign.sign_key.as_deref()) {
        Ok(key) => key,
        Err(msg) => return exit_with(2, Some(&msg)),
    };
    if sign_key.is_some() && !is_signable(format) && !log.quiet {
        eprintln!(
            "warn: signing applies only to --format cyclonedx or vex; {} output stays unsigned.",
            format.as_str()
        );
    }
    if format == OutputFormat::Table {
        render::print_table(&result);
    } else {
        match format_payload(&result, format) {
            Ok(payload) => {
                let payload = match apply_cdx_version(payload, format, args.sign.spec_version)
                    .and_then(|p| sign_payload(p, format, sign_key.as_deref()))
                {
                    Ok(p) => p,
                    Err(msg) => return exit_with(2, Some(&msg)),
                };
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
