//! Command-line argument definitions for `ward`.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use ward_core::models::{EnrichMode, FailOn, OutputFormat};
use ward_core::sbom::Profile;

use crate::guide;

/// CLI output format flag values.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum FormatArg {
    Table,
    Json,
    Cyclonedx,
    Spdx,
    Vex,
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
            FormatArg::Vex => Self::Vex,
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
    Critical,
    High,
}

impl From<FailOnArg> for FailOn {
    fn from(value: FailOnArg) -> Self {
        match value {
            FailOnArg::None => Self::None,
            FailOnArg::Kev => Self::Kev,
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
    Scan(ScanArgs),
    /// Check native SBOM scanner, local cache, and OSV reachability.
    Doctor(DoctorArgs),
    /// Download or refresh the CISA KEV catalog into the local cache.
    Kev(KevArgs),
    /// Re-render the most recent cached scan.
    Report(ReportArgs),
    /// Verify the Ed25519 (JSF) signature of a CycloneDX SBOM or VEX file.
    #[command(name = "verify-sbom")]
    VerifySbom(VerifyArgs),
}

/// Arguments for `ward scan`.
#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Local directory, lockfile, or CycloneDX JSON file.
    #[arg(default_value = ".")]
    pub target: String,

    /// Output format (defaults to `table`, or inferred from `--output` file extension).
    #[arg(long, value_enum)]
    pub format: Option<FormatArg>,

    /// Write formatted output to PATH (infers format from extension when `--format` is omitted).
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Exit 1 when threshold is met.
    #[arg(long = "fail-on", value_enum, default_value_t = FailOnArg::Kev)]
    pub fail_on: FailOnArg,

    /// Allow exit 0/1 even when some components could not be verified (e.g. OSV errors).
    #[arg(long = "allow-partial")]
    pub allow_partial: bool,

    /// Discover and scan all projects in a (multi-language) monorepo workspace.
    #[arg(long)]
    pub workspace: bool,

    /// Optional enrichment provider (`nvd`, `epss`, `euvd`, or `all`).
    #[arg(long, value_enum, default_value_t = EnrichArg::None)]
    pub enrich: EnrichArg,

    /// Check the SBOM against a compliance profile (repeatable; warnings only).
    /// Without it, only the legacy BSI license/supplier warnings are shown.
    #[arg(long = "sbom-profile", value_enum)]
    pub sbom_profile: Vec<ProfileArg>,

    /// SBOM creator/author name for BSI TR-03183-2 metadata (or `WARD_SBOM_AUTHOR`).
    #[arg(long = "sbom-author")]
    pub sbom_author: Option<String>,

    /// SBOM creator/author contact email for BSI TR-03183-2 metadata (or `WARD_SBOM_AUTHOR_EMAIL`).
    #[arg(long = "sbom-author-email")]
    pub sbom_author_email: Option<String>,

    /// Product supplier/manufacturer name for BSI TR-03183-2 metadata (or `WARD_SBOM_SUPPLIER`).
    #[arg(long = "sbom-supplier")]
    pub sbom_supplier: Option<String>,

    /// Product supplier contact URL for BSI TR-03183-2 metadata (or `WARD_SBOM_SUPPLIER_URL`).
    #[arg(long = "sbom-supplier-url")]
    pub sbom_supplier_url: Option<String>,

    /// Sign CycloneDX/VEX output with this Ed25519 PKCS#8 PEM private key (JSF signature).
    /// Alternatively set `WARD_SBOM_SIGN_KEY` to the PEM contents.
    #[arg(long = "sbom-sign-key")]
    pub sbom_sign_key: Option<PathBuf>,

    /// Suppress non-essential output.
    #[arg(long)]
    pub quiet: bool,

    /// Enable verbose diagnostic messages on stderr.
    #[arg(long)]
    pub verbose: bool,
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

    /// Sign CycloneDX/VEX output with this Ed25519 PKCS#8 PEM private key (or `WARD_SBOM_SIGN_KEY`).
    #[arg(long = "sbom-sign-key")]
    pub sbom_sign_key: Option<PathBuf>,
}

/// Arguments for `ward verify-sbom`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Signed CycloneDX SBOM or VEX JSON file.
    pub file: PathBuf,

    /// Trusted Ed25519 public key (SPKI PEM). Without it only integrity is checked.
    #[arg(long = "public-key")]
    pub public_key: Option<PathBuf>,
}
