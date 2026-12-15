//! Handler for `ward lint-sbom`.

use std::process::ExitCode;

use ward_core::sbom::cyclonedx::{load_cyclonedx_file, parse_cyclonedx};
use ward_core::sbom::{Profile, profile_reports};

use crate::cli::LintArgs;
use crate::commands::exit_with;

/// Execute `ward lint-sbom`.
pub fn run(args: LintArgs) -> ExitCode {
    let Some(payload) = load_cyclonedx_file(&args.file) else {
        return exit_with(
            2,
            Some(&format!(
                "'{}' is not a readable CycloneDX JSON file.",
                args.file.display()
            )),
        );
    };
    let document = parse_cyclonedx(&payload);
    let profiles: Vec<Profile> = if args.sbom_profile.is_empty() {
        Profile::ALL.to_vec()
    } else {
        args.sbom_profile.iter().map(|p| (*p).into()).collect()
    };

    let mut failed = false;
    println!(
        "{}: {} component(s)",
        args.file.display(),
        document.components.len()
    );
    for report in profile_reports(&document, &profiles) {
        println!(
            "{:<8} {:>3}%  {}/{} checks  ({})",
            report.profile.key(),
            report.score(),
            report.passed,
            report.total,
            report.profile.label()
        );
        for failure in &report.failures {
            println!("           - {failure}");
        }
        failed |= !report.failures.is_empty();
    }

    if failed && args.strict {
        return exit_with(1, Some("lint-sbom: one or more checks failed (--strict)."));
    }
    ExitCode::SUCCESS
}
