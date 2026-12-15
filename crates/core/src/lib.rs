//! Shared logic for dependency vulnerability scanning in the `ward` workspace.

pub mod bundle;
pub mod cache;
pub mod epss;
pub mod error;
pub mod euvd;
pub mod hashfetch;
pub mod http;
pub mod kev;
pub mod licenses;
pub mod matcher;
pub mod models;
pub mod nvd;
pub mod osv;
pub mod paths;
pub mod pipeline;
pub mod providers;
pub mod report;
pub mod sbom;
pub mod vexfile;
pub mod workspace;

use crate::cache::Cache;
use crate::error::Result;
use crate::models::{EnrichMode, SbomEntity, ScanResult};
use crate::pipeline::ScanPipeline;
use crate::providers::{
    CisaKevProvider, EpssEnricher, EuvdEnricher, NativeSbomProvider, NvdEnricher,
    OsvAdvisoryProvider,
};

/// Configuration options for executing a scan via [`run_scan`].
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Target directory, lockfile, or CycloneDX JSON file.
    pub target: String,
    /// Optional vulnerability score enrichment provider.
    pub enrich: EnrichMode,
    /// Optional SBOM creator/author metadata (BSI TR-03183-2).
    pub sbom_author: Option<SbomEntity>,
    /// Optional SBOM supplier/manufacturer metadata (BSI TR-03183-2).
    pub sbom_supplier: Option<SbomEntity>,
    /// Download registry archives to compute missing SHA-512 hashes (crates.io, Go proxy).
    pub hash_download: bool,
    /// Look up missing licenses on deps.dev.
    pub license_lookup: bool,
}

/// Fill missing licenses from deps.dev when `--license-lookup` is on.
pub(crate) fn apply_license_lookup(result: &mut ScanResult, opts: &ScanOptions, cache: &Cache) {
    if !opts.license_lookup {
        return;
    }
    let report = licenses::enrich_licenses(&mut result.sbom.components, cache);
    if report.unreachable > 0 {
        result.warnings.push(format!(
            "deps.dev was unreachable for {} component(s); their licenses stay unknown.",
            report.unreachable
        ));
    }
}

/// Compute missing SHA-512 hashes when `--hash-download` is on, recording problems as warnings.
pub(crate) fn apply_hash_download(result: &mut ScanResult, opts: &ScanOptions, cache: &Cache) {
    if !opts.hash_download {
        return;
    }
    let report =
        hashfetch::enrich_sha512(&mut result.sbom.components, cache, hashfetch::max_bytes());
    if !report.failed.is_empty() {
        result.warnings.push(format!(
            "SHA-512 download failed for {} component(s), e.g. {}",
            report.failed.len(),
            report.failed[0]
        ));
    }
    if !report.mismatched.is_empty() {
        result.warnings.push(format!(
            "{} crate archive(s) did not match the lockfile SHA-256 and were not hashed, e.g. {}",
            report.mismatched.len(),
            report.mismatched[0]
        ));
    }
}

/// Run a full native SBOM -> OSV -> CISA KEV scan using the default [`ScanPipeline`].
pub fn run_scan(opts: &ScanOptions, cache: &Cache) -> Result<ScanResult> {
    let sbom_provider = NativeSbomProvider::new();
    let advisory_provider = OsvAdvisoryProvider::new(cache);
    let kev_provider = CisaKevProvider::new(cache, false);
    let nvd_enricher = NvdEnricher;
    let epss_enricher = EpssEnricher;
    let euvd_enricher = EuvdEnricher::new(cache);

    let mut pipeline = ScanPipeline::new(&sbom_provider, &advisory_provider, &kev_provider);
    match opts.enrich {
        EnrichMode::None => {}
        EnrichMode::Nvd => {
            pipeline = pipeline.with_enricher(&nvd_enricher);
        }
        EnrichMode::Epss => {
            pipeline = pipeline.with_enricher(&epss_enricher);
        }
        EnrichMode::Euvd => {
            pipeline = pipeline.with_enricher(&euvd_enricher);
        }
        EnrichMode::All => {
            pipeline = pipeline
                .with_enricher(&epss_enricher)
                .with_enricher(&euvd_enricher)
                .with_enricher(&nvd_enricher);
        }
    }

    let mut result = pipeline.execute(&opts.target)?;
    apply_hash_download(&mut result, opts, cache);
    apply_license_lookup(&mut result, opts, cache);
    if opts.sbom_author.is_some() {
        result.sbom.metadata.author = opts.sbom_author.clone();
    }
    if opts.sbom_supplier.is_some() {
        result.sbom.metadata.supplier = opts.sbom_supplier.clone();
    }
    Ok(result)
}
