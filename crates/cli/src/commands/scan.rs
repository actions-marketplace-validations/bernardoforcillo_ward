//! Handler for `ward scan` (unified single-target and `--workspace` monorepo flows).

use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use ward_core::cache::Cache;
use ward_core::error::Result as CoreResult;
use ward_core::models::{FailOn, OutputFormat, SbomEntity, ScanResult};
use ward_core::report::{
    format_payload, format_workspace_payload, infer_format_from_path, write_output,
    write_workspace_output,
};
use ward_core::sbom::{Profile, bsi_compliance_warnings, compliance_warnings};
use ward_core::workspace::{WorkspaceScanResult, run_workspace_scan};
use ward_core::{ScanOptions, run_scan};

use crate::cli::CdxVersionArg;
use crate::cli::{FormatArg, ScanArgs};
use crate::commands::{apply_cdx_version, exit_with, is_signable, load_sign_key, sign_payload};
use crate::{guide, render};

enum ScanOutcome {
    Single(Box<ScanResult>),
    Workspace(WorkspaceScanResult),
}

impl ScanOutcome {
    fn save_to_cache(&self, cache: &Cache) -> CoreResult<()> {
        match self {
            Self::Single(res) => {
                cache.save_scan(res)?;
            }
            Self::Workspace(ws) => {
                for project in &ws.projects {
                    cache.save_scan(&project.result)?;
                }
            }
        }
        Ok(())
    }

    fn print_table(&self) {
        match self {
            Self::Single(res) => render::print_table(res),
            Self::Workspace(ws) => render::print_workspace_table(ws),
        }
    }

    fn format_payload(&self, fmt: OutputFormat) -> CoreResult<String> {
        match self {
            Self::Single(res) => format_payload(res, fmt),
            Self::Workspace(ws) => format_workspace_payload(ws, fmt),
        }
    }

    fn write_output(&self, fmt: OutputFormat, path: &Path) -> CoreResult<()> {
        match self {
            Self::Single(res) => write_output(res, fmt, path),
            Self::Workspace(ws) => write_workspace_output(ws, fmt, path),
        }
    }

    fn apply_vex(&mut self, vex: &ward_core::vexfile::VexInput) -> usize {
        match self {
            Self::Single(res) => vex.apply(res),
            Self::Workspace(ws) => vex.apply_workspace(ws),
        }
    }

    fn bsi_warnings(&self, profiles: &[Profile], signed: bool) -> Vec<String> {
        let check = |sbom: &ward_core::models::SbomDocument| {
            // The signature is attached to the serialized output, not the in-memory document,
            // so mark it here to keep the signature check truthful.
            let mut sbom = sbom.clone();
            if signed {
                sbom.raw
                    .insert("signature".to_string(), serde_json::Value::Bool(true));
            }
            let sbom = &sbom;
            if profiles.is_empty() {
                bsi_compliance_warnings(sbom)
            } else {
                compliance_warnings(sbom, profiles)
            }
        };
        match self {
            Self::Single(res) => check(&res.sbom),
            Self::Workspace(ws) => check(&ws.merged_sbom()),
        }
    }

    fn print_completion_banner(&self, to_stderr: bool) {
        match self {
            Self::Single(res) => render::print_completion_banner(res, to_stderr),
            Self::Workspace(ws) => render::print_workspace_completion_banner(ws, to_stderr),
        }
    }

    fn unverified_count(&self) -> usize {
        match self {
            Self::Single(res) => res.unverified_components.len(),
            Self::Workspace(ws) => ws.summary.total_unverified,
        }
    }

    fn fails(&self, threshold: FailOn) -> bool {
        match self {
            Self::Single(res) => res.fails(threshold),
            Self::Workspace(ws) => ws.fails(threshold),
        }
    }

    fn license_violations(&self, deny: &[String]) -> Vec<ward_core::licenses::Violation> {
        use ward_core::licenses::find_violations;
        match self {
            Self::Single(res) => find_violations(&res.sbom.components, deny),
            Self::Workspace(ws) => ws
                .projects
                .iter()
                .flat_map(|p| find_violations(&p.result.sbom.components, deny))
                .collect(),
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Single(_) => "Scan",
            Self::Workspace(_) => "Workspace scan",
        }
    }
}

fn write_stdout_payload(payload: &str) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(payload.as_bytes())?;
    if !payload.ends_with('\n') {
        stdout.write_all(b"\n")?;
    }
    stdout.flush()
}

fn resolve_output_format(
    explicit: Option<FormatArg>,
    output: Option<&Path>,
) -> Result<OutputFormat, String> {
    match (explicit, output) {
        (Some(FormatArg::Table), Some(_)) => Err(format!(
            "Cannot write `--format table` to `--output`. Pass `--format {{{}}}` or omit `--format` to infer it from the file extension.",
            OutputFormat::file_format_list()
        )),
        (Some(fmt), _) => Ok(fmt.into()),
        (None, Some(path)) => infer_format_from_path(path).ok_or_else(|| {
            format!(
                "Cannot infer output format from '{}'. Pass `--format {{{}}}` or use a recognized extension ({}).",
                path.display(),
                OutputFormat::file_format_list(),
                OutputFormat::SUFFIXES
                    .iter()
                    .map(|(suffix, _)| *suffix)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }),
        (None, None) => Ok(OutputFormat::Table),
    }
}

/// Execute `ward scan` (single target or `--workspace` monorepo).
pub fn run(args: ScanArgs) -> ExitCode {
    guide::maybe_print_first_run(args.quiet);

    let format = match resolve_output_format(args.output.format, args.output.output.as_deref()) {
        Ok(fmt) => fmt,
        Err(msg) => return exit_with(2, Some(&msg)),
    };

    let sign_key = match load_sign_key(args.sign.sbom_sign_key.as_deref()) {
        Ok(key) => key,
        Err(msg) => return exit_with(2, Some(&msg)),
    };
    if sign_key.is_some() && !is_signable(format) && !args.quiet {
        eprintln!(
            "warn: signing applies only to --format cyclonedx or vex; {} output stays unsigned.",
            format.as_str()
        );
    }
    let signed = sign_key.is_some() && is_signable(format);

    let cache = match Cache::open_default() {
        Ok(c) => c,
        Err(err) => return exit_with(2, Some(&err.to_string())),
    };

    if args.verbose && !args.quiet {
        eprintln!(
            "ward: scanning target={} workspace={} cache={}",
            args.target,
            args.workspace,
            cache.path().display()
        );
    }

    let env_or_arg = |arg: Option<&str>, env_key: &str| -> Option<String> {
        arg.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                std::env::var(env_key)
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
    };
    let sbom_author =
        env_or_arg(args.metadata.sbom_author.as_deref(), "WARD_SBOM_AUTHOR").map(|name| {
            SbomEntity {
                name,
                email: env_or_arg(
                    args.metadata.sbom_author_email.as_deref(),
                    "WARD_SBOM_AUTHOR_EMAIL",
                ),
                url: None,
            }
        });
    let sbom_supplier = env_or_arg(args.metadata.sbom_supplier.as_deref(), "WARD_SBOM_SUPPLIER")
        .map(|name| SbomEntity {
            name,
            email: None,
            url: env_or_arg(
                args.metadata.sbom_supplier_url.as_deref(),
                "WARD_SBOM_SUPPLIER_URL",
            ),
        });

    let opts_target = args.target.clone();
    let opts = ScanOptions {
        target: args.target,
        enrich: args.enrichment.enrich.into(),
        sbom_author,
        sbom_supplier,
        hash_download: args.enrichment.hash_download,
        license_lookup: args.enrichment.license_lookup,
    };

    let outcome = if args.workspace {
        match run_workspace_scan(&opts, &cache) {
            Ok(ws) => ScanOutcome::Workspace(ws),
            Err(err) => {
                let code = u8::try_from(err.exit_code()).unwrap_or(2);
                return exit_with(code, Some(&err.to_string()));
            }
        }
    } else {
        match run_scan(&opts, &cache) {
            Ok(res) => ScanOutcome::Single(Box::new(res)),
            Err(err) => {
                let code = u8::try_from(err.exit_code()).unwrap_or(2);
                return exit_with(code, Some(&err.to_string()));
            }
        }
    };

    let mut outcome = outcome;
    for path in &args.vex_file {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                return exit_with(
                    2,
                    Some(&format!("cannot read VEX file '{}': {e}", path.display())),
                );
            }
        };
        let vex = match ward_core::vexfile::VexInput::parse(&text) {
            Ok(v) => v,
            Err(e) => return exit_with(2, Some(&format!("{}: {e}", path.display()))),
        };
        let suppressed = outcome.apply_vex(&vex);
        if !args.quiet {
            eprintln!(
                "ward: VEX {} — {suppressed} finding(s) suppressed ({} not_affected statement(s)).",
                path.display(),
                vex.len()
            );
        }
    }

    if let Err(err) = outcome.save_to_cache(&cache) {
        return exit_with(2, Some(&err.to_string()));
    }

    if format == OutputFormat::Table {
        if !args.quiet {
            outcome.print_table();
        }
    } else if let Some(path) = args.output.output {
        let retarget = args.sign.cdx_version != CdxVersionArg::V16 && is_signable(format);
        if signed || retarget {
            let written = outcome
                .format_payload(format)
                .map_err(|e| e.to_string())
                .and_then(|payload| apply_cdx_version(payload, format, args.sign.cdx_version))
                .and_then(|payload| sign_payload(payload, format, sign_key.as_deref()))
                .and_then(|payload| {
                    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                    std::fs::write(&path, payload).map_err(|e| e.to_string())
                });
            if let Err(msg) = written {
                return exit_with(2, Some(&msg));
            }
        } else if let Err(err) = outcome.write_output(format, &path) {
            return exit_with(2, Some(&err.to_string()));
        }
        if !args.quiet {
            println!("Wrote {} to {}", format.as_str(), path.display());
        }
    } else {
        match outcome.format_payload(format) {
            Ok(payload) => {
                let payload = match apply_cdx_version(payload, format, args.sign.cdx_version)
                    .and_then(|p| sign_payload(p, format, sign_key.as_deref()))
                {
                    Ok(p) => p,
                    Err(msg) => return exit_with(2, Some(&msg)),
                };
                if let Err(err) = write_stdout_payload(&payload) {
                    return exit_with(2, Some(&err.to_string()));
                }
            }
            Err(err) => return exit_with(2, Some(&err.to_string())),
        }
    }

    if let Some(dir) = &args.output.bundle {
        let mut files: Vec<(String, Vec<u8>)> = Vec::new();
        for (name, fmt) in [
            ("sbom.cdx.json", OutputFormat::Cyclonedx),
            ("sbom.spdx3.json", OutputFormat::Spdx3),
            ("vex.cdx.json", OutputFormat::Vex),
            ("vex.csaf.json", OutputFormat::CsafVex),
        ] {
            let payload = outcome
                .format_payload(fmt)
                .map_err(|e| e.to_string())
                .and_then(|p| apply_cdx_version(p, fmt, args.sign.cdx_version))
                .and_then(|p| sign_payload(p, fmt, sign_key.as_deref()));
            match payload {
                Ok(p) => files.push((name.to_string(), p.into_bytes())),
                Err(msg) => return exit_with(2, Some(&format!("bundle {name}: {msg}"))),
            }
        }
        let generated_at = chrono::Utc::now().to_rfc3339();
        if let Err(err) = ward_core::bundle::write_bundle(dir, &opts_target, &generated_at, &files)
        {
            return exit_with(2, Some(&format!("cannot write bundle: {err}")));
        }
        if !args.quiet {
            eprintln!(
                "ward: wrote evidence bundle ({} files + manifest.json) to {}",
                files.len(),
                dir.display()
            );
        }
    }

    if !args.quiet {
        if matches!(format, OutputFormat::Cyclonedx | OutputFormat::Spdx) {
            let profiles: Vec<Profile> = args
                .policy
                .sbom_profile
                .iter()
                .map(|p| (*p).into())
                .collect();
            for warning in outcome.bsi_warnings(&profiles, signed) {
                eprintln!("warn: {warning}");
            }
        }
        let to_stderr = format != OutputFormat::Table;
        outcome.print_completion_banner(to_stderr);
    }

    let unverified = outcome.unverified_count();
    if unverified > 0 && !args.policy.allow_partial {
        return exit_with(
            2,
            Some(&format!(
                "{} incomplete: {unverified} component(s) could not be verified. Re-run online or pass --allow-partial.",
                outcome.label()
            )),
        );
    }

    let violations = outcome.license_violations(&args.policy.license_deny);
    if !violations.is_empty() {
        for v in violations.iter().take(20) {
            eprintln!("license denied: {} ({})", v.component, v.license);
        }
        return exit_with(
            1,
            Some(&format!(
                "{} failed --license-deny: {} component(s) use a denied license.",
                outcome.label(),
                violations.len()
            )),
        );
    }

    let fail_on: FailOn = args.policy.fail_on.into();
    if outcome.fails(fail_on) {
        return exit_with(
            1,
            Some(&format!(
                "{} failed --fail-on {}.",
                outcome.label(),
                fail_on.as_str()
            )),
        );
    }

    ExitCode::SUCCESS
}
