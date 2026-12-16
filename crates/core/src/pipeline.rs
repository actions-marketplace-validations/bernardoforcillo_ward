//! Composable scan pipeline orchestrating SBOM, advisory, threat-intel, and enricher stages.

use std::collections::{BTreeSet, HashSet};

use jiff::Timestamp;

use crate::error::Result;
use crate::matcher;
use crate::models::{Component, ScanResult};
use crate::providers::{AdvisoryProvider, MatchEnricher, SbomProvider, ThreatIntelProvider};

/// Extract deduplicated valid PURLs and skipped components from an SBOM component slice.
pub fn partition_components(components: &[Component]) -> (Vec<String>, Vec<Component>) {
    let skipped = components
        .iter()
        .filter(|c| c.purl.is_none())
        .cloned()
        .collect();
    let valid_purls = components
        .iter()
        .filter_map(|c| c.purl.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    (valid_purls, skipped)
}

/// Composable dependency vulnerability scanning pipeline.
pub struct ScanPipeline<'a> {
    sbom: &'a dyn SbomProvider,
    advisories: &'a dyn AdvisoryProvider,
    threat_intel: &'a dyn ThreatIntelProvider,
    enrichers: Vec<&'a dyn MatchEnricher>,
}

impl<'a> ScanPipeline<'a> {
    /// Create a pipeline from its three required stage providers.
    pub fn new(
        sbom: &'a dyn SbomProvider,
        advisories: &'a dyn AdvisoryProvider,
        threat_intel: &'a dyn ThreatIntelProvider,
    ) -> Self {
        Self {
            sbom,
            advisories,
            threat_intel,
            enrichers: Vec::new(),
        }
    }

    /// Append a [`MatchEnricher`] stage to run after vulnerability matching.
    pub fn with_enricher(mut self, enricher: &'a dyn MatchEnricher) -> Self {
        self.enrichers.push(enricher);
        self
    }

    /// Execute the configured pipeline against `target` and return a normalized [`ScanResult`].
    pub fn execute(&self, target: &str) -> Result<ScanResult> {
        let document = self.sbom.load_sbom(target)?;
        let (valid_purls, skipped_components) = partition_components(&document.components);

        let mut warnings = Vec::new();
        if !skipped_components.is_empty() {
            warnings.push(format!(
                "Skipped {} component(s) with invalid or missing PURLs (they were not sent to OSV).",
                skipped_components.len()
            ));
        }

        let kev_index = self.threat_intel.load_kev_index()?;
        let batch = self.advisories.query_purls(&valid_purls)?;
        warnings.extend(batch.warnings);

        let unverified_purls: HashSet<&str> =
            batch.unverified_purls.iter().map(String::as_str).collect();
        let unverified_components: Vec<Component> = document
            .components
            .iter()
            .filter(|c| {
                c.purl
                    .as_deref()
                    .map(|p| unverified_purls.contains(p))
                    .unwrap_or(false)
            })
            .cloned()
            .collect();

        let mut matches =
            matcher::merge_matches(&document.components, &batch.advisories, &kev_index);

        for enricher in &self.enrichers {
            enricher.enrich(&mut matches);
        }

        Ok(ScanResult {
            target: target.to_string(),
            scanned_at: Timestamp::now(),
            sbom: document,
            matches,
            skipped_components,
            unverified_components,
            warnings,
        })
    }
}
