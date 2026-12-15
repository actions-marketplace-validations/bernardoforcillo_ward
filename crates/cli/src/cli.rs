//! Command-line argument definitions for `ward`.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use ward_core::models::{EnrichMode, FailOn, OutputFormat};
use ward_core::sbom::Profile;

use crate::guide;

/// CycloneDX specification version for `cyclonedx` and `vex` output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CdxVersionArg {
    /// CycloneDX 1.6 (default).
    #[value(name = "1.6")]
    V16,
    /// CycloneDX 1.7 (ECMA-424 2nd edition).
    #[value(name = "1.7")]
    V17,
}

impl CdxVersionArg {
    /// The `specVersion` string for this version.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V16 => "1.6",
            Self::V17 => "1.7",
        }
    }
}

/// CLI output format flag values.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum FormatArg {
    Table,
    Json,
    Cyclonedx,
    Spdx,
    Spdx3,
    Vex,
    Openvex,
    CsafVex,
    Sarif,
    Markdown,
}

impl From<FormatArg> for OutputFormat {
    fn from(value: FormatArg) -> Self {
        match value {
            FormatArg::Table => Self::Table,
            FormatArg::Json => Self::Json,
            FormatArg::Cyclonedx => Self::Cyclonedx,
            FormatArg::Spdx => Self::Spdx,
            FormatArg::Spdx3 => Self::Spdx3,
            FormatArg::Vex => Self::Vex,
            FormatArg::Openvex => Self::Openvex,
            FormatArg::CsafVex => Self::CsafVex,
            FormatArg::Sarif => Self::Sarif,
            FormatArg::Markdown => Self::Markdown,
        }
    }
}

/// CLI `--fail-on` threshold flag values.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum FailOnArg {
    None,
    Kev,
    /// Fail only when a KEV finding is past its CISA remediation due date.
    KevOverdue,
    Critical,
    High,
}

impl From<FailOnArg> for FailOn {
    fn from(value: FailOnArg) -> Self {
        match value {
            FailOnArg::None => Self::None,
            FailOnArg::Kev => Self::Kev,
            FailOnArg::KevOverdue => Self::KevOverdue,
            FailOnArg::Critical => Self::Critical,
            FailOnArg::High => Self::High,
        }
    }
}

/// CLI `--sbom-profile` compliance profile values.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ProfileArg {
    Cra,
    Bsi,
    Ntia,
    Cisa,
    Certin,
    Acn,
}

impl From<ProfileArg> for Profile {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::Cra => Self::Cra,
            ProfileArg::Bsi => Self::Bsi,
            ProfileArg::Ntia => Self::Ntia,
            ProfileArg::Cisa => Self::Cisa,
            ProfileArg::Certin => Self::CertIn,
            ProfileArg::Acn => Self::Acn,
        }
    }
}

/// CLI `--enrich` provider flag values.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum EnrichArg {
    None,
    Nvd,
    Epss,
    Euvd,
    All,
}

impl From<EnrichArg> for EnrichMode {
    fn from(value: EnrichArg) -> Self {
        match value {
            EnrichArg::None => Self::None,
            EnrichArg::Nvd => Self::Nvd,
            EnrichArg::Epss => Self::Epss,
            EnrichArg::Euvd => Self::Euvd,
            EnrichArg::All => Self::All,
        }
    }
}

/// Root CLI parser.
#[derive(Debug, Parser)]
#[command(
    name = "ward",
    version,
    about = "Ward: continuous dependency vulnerability scanning in support of EU CRA security processes.",
    after_help = guide::USAGE_EPILOG,
    arg_required_else_help = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

/// Top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Generate or ingest an SBOM and match components against OSV + CISA KEV.
    Scan(Box<ScanArgs>),
    /// Check native SBOM scanner, local cache, and OSV reachability.
    Doctor(DoctorArgs),
    /// Download or refresh the CISA KEV catalog into the local cache.
    Kev(KevArgs),
    /// Re-render the most recent cached scan.
    Report(ReportArgs),
    /// Work with existing SBOM files: `lint` against compliance profiles, `verify` signatures.
    #[command(subcommand)]
    Sbom(SbomCommand),
}

/// `ward sbom <command>`: operations on SBOM files that are not scans.
#[derive(Debug, Subcommand)]
pub enum SbomCommand {
    /// Score an existing CycloneDX SBOM against the compliance profiles.
    Lint(LintArgs),
    /// Verify the Ed25519 (JSF) signature of a CycloneDX SBOM or VEX file.
    Verify(VerifyArgs),
}

/// Arguments for `ward scan`. Flags are grouped by concern (see `--help` headings); each group is a
/// reusable struct, so a new feature adds a flag to one group instead of growing a flat list.
#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Local directory, lockfile, or CycloneDX JSON file.
    #[arg(default_value = ".")]
    pub target: String,

    /// Discover and scan all projects in a (multi-language) monorepo workspace.
    #[arg(long, help_heading = "Input")]
    pub workspace: bool,

    /// Apply VEX statements (OpenVEX or CycloneDX VEX; repeatable). Findings marked
    /// `not_affected` for the exact component PURL are removed and logged as warnings.
    #[arg(long = "vex-file", help_heading = "Input")]
    pub vex_file: Vec<PathBuf>,

    #[command(flatten)]
    pub output: OutputArgs,

    #[command(flatten)]
    pub sign: SignArgs,

    #[command(flatten)]
    pub metadata: MetadataArgs,

    #[command(flatten)]
    pub enrichment: EnrichmentArgs,

    #[command(flatten)]
    pub policy: PolicyArgs,

    /// Suppress non-essential output.
    #[arg(long, help_heading = "Logging")]
    pub quiet: bool,

    /// Enable verbose diagnostic messages on stderr.
    #[arg(long, help_heading = "Logging")]
    pub verbose: bool,
}

/// Where and how results are written.
#[derive(Debug, Args)]
pub struct OutputArgs {
    /// Output format (defaults to `table`, or inferred from `--output` file extension).
    #[arg(long, value_enum, help_heading = "Output")]
    pub format: Option<FormatArg>,

    /// Write formatted output to PATH (infers format from extension when `--format` is omitted).
    #[arg(long, help_heading = "Output")]
    pub output: Option<PathBuf>,

    /// Write an evidence bundle to DIR: SBOM (CycloneDX and SPDX 3.0.1), VEX (CycloneDX and CSAF)
    /// and a `manifest.json` with the SHA-256 of each file. CycloneDX files are signed when a key is set.
    #[arg(long, help_heading = "Output")]
    pub bundle: Option<PathBuf>,
}

/// Signing and CycloneDX version (shared by `scan` and `report`).
#[derive(Debug, Args)]
pub struct SignArgs {
    /// Sign CycloneDX/VEX output with this Ed25519 PKCS#8 PEM private key (JSF signature).
    /// Alternatively set `WARD_SBOM_SIGN_KEY` to the PEM contents.
    #[arg(long = "sbom-sign-key", help_heading = "Signing")]
    pub sbom_sign_key: Option<PathBuf>,

    /// CycloneDX `specVersion` for `--format cyclonedx` and `vex` (default 1.6).
    #[arg(long = "cdx-version", value_enum, default_value_t = CdxVersionArg::V16, help_heading = "Signing")]
    pub cdx_version: CdxVersionArg,
}

/// SBOM authorship and supplier metadata (BSI TR-03183-2); each also reads a `WARD_SBOM_*` variable.
#[derive(Debug, Args)]
pub struct MetadataArgs {
    /// SBOM creator/author name (or `WARD_SBOM_AUTHOR`).
    #[arg(long = "sbom-author", help_heading = "SBOM metadata")]
    pub sbom_author: Option<String>,

    /// SBOM creator/author contact email (or `WARD_SBOM_AUTHOR_EMAIL`).
    #[arg(long = "sbom-author-email", help_heading = "SBOM metadata")]
    pub sbom_author_email: Option<String>,

    /// Product supplier/manufacturer name (or `WARD_SBOM_SUPPLIER`).
    #[arg(long = "sbom-supplier", help_heading = "SBOM metadata")]
    pub sbom_supplier: Option<String>,

    /// Product supplier contact URL (or `WARD_SBOM_SUPPLIER_URL`).
    #[arg(long = "sbom-supplier-url", help_heading = "SBOM metadata")]
    pub sbom_supplier_url: Option<String>,
}

/// Optional network enrichment of the scan data.
#[derive(Debug, Args)]
pub struct EnrichmentArgs {
    /// Optional vulnerability enrichment provider (`nvd`, `epss`, `euvd`, or `all`).
    #[arg(long, value_enum, default_value_t = EnrichArg::None, help_heading = "Enrichment")]
    pub enrich: EnrichArg,

    /// Download crates.io and Go-proxy archives to compute the SHA-512 hashes BSI TR-03183-2
    /// requires (cached; size cap `WARD_HASH_MAX_BYTES`, default 64 MiB).
    #[arg(long = "hash-download", help_heading = "Enrichment")]
    pub hash_download: bool,

    /// Look up missing component licenses on deps.dev (cached for 14 days).
    #[arg(long = "license-lookup", help_heading = "Enrichment")]
    pub license_lookup: bool,
}

/// What makes the run fail (exit code) or warn.
#[derive(Debug, Args)]
pub struct PolicyArgs {
    /// Exit 1 when threshold is met.
    #[arg(long = "fail-on", value_enum, default_value_t = FailOnArg::Kev, help_heading = "Policy")]
    pub fail_on: FailOnArg,

    /// Exit 1 when a component's license is denied (comma-separated SPDX ids, case-insensitive;
    /// a trailing `*` is a prefix, e.g. `GPL-*,AGPL-*`). `OR` alternatives need all to be denied.
    #[arg(long = "license-deny", value_delimiter = ',', help_heading = "Policy")]
    pub license_deny: Vec<String>,

    /// Allow exit 0/1 even when some components could not be verified (e.g. OSV errors).
    #[arg(long = "allow-partial", help_heading = "Policy")]
    pub allow_partial: bool,

    /// Check the SBOM against a compliance profile (repeatable; warnings only).
    /// Without it, only the legacy BSI license/supplier warnings are shown.
    #[arg(long = "sbom-profile", value_enum, help_heading = "Policy")]
    pub sbom_profile: Vec<ProfileArg>,
}

/// Arguments for `ward doctor`.
#[derive(Debug, Args)]
pub struct DoctorArgs {}

/// Arguments for `ward kev`.
#[derive(Debug, Args)]
pub struct KevArgs {
    /// Action to perform (only 'refresh' is supported).
    #[arg(default_value = "refresh")]
    pub action: String,
}

/// Arguments for `ward report`.
#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Re-render the most recent local scan.
    #[arg(long)]
    pub last: bool,

    /// Output format.
    #[arg(long, value_enum, default_value_t = FormatArg::Table)]
    pub format: FormatArg,

    #[command(flatten)]
    pub sign: SignArgs,
}

/// Arguments for `ward sbom lint`.
#[derive(Debug, Args)]
pub struct LintArgs {
    /// CycloneDX JSON SBOM to evaluate.
    pub file: PathBuf,

    /// Profile to evaluate (repeatable; default: all profiles).
    #[arg(long = "sbom-profile", value_enum)]
    pub sbom_profile: Vec<ProfileArg>,

    /// Exit 1 when any evaluated check fails.
    #[arg(long)]
    pub strict: bool,
}

/// Arguments for `ward sbom verify`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Signed CycloneDX SBOM or VEX JSON file.
    pub file: PathBuf,

    /// Trusted Ed25519 public key (SPKI PEM). Without it only integrity is checked.
    #[arg(long = "public-key")]
    pub public_key: Option<PathBuf>,
}
