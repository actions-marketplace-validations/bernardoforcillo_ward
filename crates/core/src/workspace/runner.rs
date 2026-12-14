//! Workspace scan runner orchestrating multi-language monorepo scans.

use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;

use chrono::Utc;

use crate::ScanOptions;
use crate::cache::Cache;
use crate::error::Result;
use crate::models::{EnrichMode, SbomDocument};
use crate::paths::expand_tilde;
use crate::pipeline::ScanPipeline;
use crate::providers::{
    CisaKevProvider, EpssEnricher, EuvdEnricher, NvdEnricher, OsvAdvisoryProvider, SbomProvider,
};
use crate::sbom::NativeSbomScanner;
use crate::workspace::discover::discover_workspace;
use crate::workspace::{ProjectScanResult, WorkspaceScanResult, WorkspaceSummary};

struct ScopedNativeSbomProvider {
    scanner: NativeSbomScanner,
    excluded_dirs: HashSet<PathBuf>,
}

impl SbomProvider for ScopedNativeSbomProvider {
    fn load_sbom(&self, target: &str) -> Result<SbomDocument> {
        let path = expand_tilde(target);
        self.scanner.scan_path_excluding(&path, &self.excluded_dirs)
    }
}

/// Discover and scan all projects in a (multi-language) monorepo workspace.
pub fn run_workspace_scan(opts: &ScanOptions, cache: &Cache) -> Result<WorkspaceScanResult> {
    let root = expand_tilde(&opts.target);
    let discovered = discover_workspace(&root)?;

    let all_project_dirs: Vec<PathBuf> = discovered.iter().map(|p| p.path.clone()).collect();
    let advisory_provider = OsvAdvisoryProvider::new(cache);
    let kev_provider = CisaKevProvider::new(cache, false);
    let nvd_enricher = NvdEnricher;
    let epss_enricher = EpssEnricher;
    let euvd_enricher = EuvdEnricher::new(cache);

    let mut project_results = Vec::with_capacity(discovered.len());
    let mut all_ecosystems = BTreeSet::new();
    let mut total_components = 0usize;
    let mut total_matches = 0usize;
    let mut total_kev_hits = 0usize;
    let mut total_unverified = 0usize;

    for project in discovered {
        // Exclude any other discovered project directories nested inside this project
        // so lockfiles are attributed to their owning project without double-counting.
        let excluded: HashSet<PathBuf> = all_project_dirs
            .iter()
            .filter(|other| *other != &project.path && other.starts_with(&project.path))
            .cloned()
            .collect();

        let sbom_provider = ScopedNativeSbomProvider {
            scanner: NativeSbomScanner::with_default_parsers(),
            excluded_dirs: excluded,
        };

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

        let target_str = project.path.to_string_lossy().to_string();
        let mut result = pipeline.execute(&target_str)?;
        if opts.sbom_author.is_some() {
            result.sbom.metadata.author = opts.sbom_author.clone();
        }
        if opts.sbom_supplier.is_some() {
            result.sbom.metadata.supplier = opts.sbom_supplier.clone();
        }

        for eco in &project.ecosystems {
            all_ecosystems.insert(eco.clone());
        }
        total_components += result.sbom.components.len();
        total_matches += result.matches.len();
        total_kev_hits += result.kev_hits().len();
        total_unverified += result.unverified_components.len();

        project_results.push(ProjectScanResult {
            name: project.name,
            relative_path: project.relative_path,
            ecosystems: project.ecosystems,
            result,
        });
    }

    let summary = WorkspaceSummary {
        project_count: project_results.len(),
        ecosystems: all_ecosystems.into_iter().collect(),
        total_components,
        total_matches,
        total_kev_hits,
        total_unverified,
    };

    Ok(WorkspaceScanResult {
        root: opts.target.clone(),
        scanned_at: Utc::now(),
        summary,
        projects: project_results,
    })
}
