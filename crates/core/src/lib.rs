//! Shared logic for dependency vulnerability scanning in the `ward` workspace.

pub mod bundle;
pub mod cache;
pub mod epss;
pub mod error;
pub mod euvd;
pub mod http;
pub mod kev;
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
    if opts.sbom_author.is_some() {
        result.sbom.metadata.author = opts.sbom_author.clone();
    }
    if opts.sbom_supplier.is_some() {
        result.sbom.metadata.supplier = opts.sbom_supplier.clone();
    }
    Ok(result)
}
