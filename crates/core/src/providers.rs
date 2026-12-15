//! Composable provider traits and default implementations for scanning pipelines.
//!
//! Implement these traits to plug in custom SBOM generators, advisory feeds,
//! threat-intelligence catalogs, or vulnerability enrichers without modifying
//! the core scan pipeline.

use std::collections::HashMap;

use crate::cache::Cache;
use crate::error::{Result, WardError};
use crate::models::{KevEntry, SbomDocument, VulnMatch};
use crate::osv::OsvBatchResult;
use crate::paths::expand_tilde;
use crate::sbom::native::container::parse_image_reference;
use crate::sbom::{NativeSbomScanner, load_cyclonedx_file, parse_cyclonedx};
use crate::{epss, euvd, http, kev, matcher, nvd, osv};

/// Batch result returned by an [`AdvisoryProvider`].
pub type AdvisoryBatchResult = OsvBatchResult;

/// Generates or loads a normalized [`SbomDocument`] for a scan target.
pub trait SbomProvider {
    /// Load or generate an SBOM for `target`.
    fn load_sbom(&self, target: &str) -> Result<SbomDocument>;
}

/// Queries vulnerability advisories for a batch of validated Package URLs.
pub trait AdvisoryProvider {
    /// Return advisories keyed by PURL along with any unverified PURLs and warnings.
    fn query_purls(&self, purls: &[String]) -> Result<AdvisoryBatchResult>;
}

/// Loads a CVE-keyed threat-intelligence index (such as CISA KEV).
pub trait ThreatIntelProvider {
    /// Return uppercase CVE-IDs mapped to [`KevEntry`] records.
    fn load_kev_index(&self) -> Result<HashMap<String, KevEntry>>;
}

/// Post-processes matched vulnerabilities (for example, adding CVSS or EPSS scores).
pub trait MatchEnricher {
    /// Enrich `matches` in place.
    fn enrich(&self, matches: &mut [VulnMatch]);
}

/// Pure-Rust [`SbomProvider`] supporting CycloneDX files, local directories/lockfiles,
/// compiled binaries, Docker/OCI tarballs, OCI layouts, and remote OCI registries.
#[derive(Default)]
pub struct NativeSbomProvider {
    scanner: NativeSbomScanner,
    excluded_dirs: std::collections::HashSet<std::path::PathBuf>,
}

impl NativeSbomProvider {
    /// Create a native provider with all default parsers.
    pub fn new() -> Self {
        Self {
            scanner: NativeSbomScanner::with_default_parsers(),
            excluded_dirs: std::collections::HashSet::new(),
        }
    }

    /// Skip these directories when scanning a directory target (see [`crate::scope::Scope`]).
    pub fn with_excluded_dirs(
        mut self,
        dirs: std::collections::HashSet<std::path::PathBuf>,
    ) -> Self {
        self.excluded_dirs = dirs;
        self
    }

    /// Wrap a custom [`NativeSbomScanner`].
    pub fn with_scanner(scanner: NativeSbomScanner) -> Self {
        Self {
            scanner,
            excluded_dirs: std::collections::HashSet::new(),
        }
    }
}

impl SbomProvider for NativeSbomProvider {
    fn load_sbom(&self, target: &str) -> Result<SbomDocument> {
        let path = expand_tilde(target);
        if let Some(payload) = load_cyclonedx_file(&path) {
            return Ok(parse_cyclonedx(&payload));
        }
        if path.exists() {
            return self.scanner.scan_path_excluding(&path, &self.excluded_dirs);
        }
        if parse_image_reference(target).is_some() {
            return self.scanner.scan_remote_image(target);
        }
        Err(WardError::Config(format!(
            "Scan target does not exist: {target}"
        )))
    }
}

/// Default [`AdvisoryProvider`] backed by the OSV API and local SQLite cache.
pub struct OsvAdvisoryProvider<'a> {
    cache: &'a Cache,
}

impl<'a> OsvAdvisoryProvider<'a> {
    /// Create an OSV advisory provider using `cache`.
    pub fn new(cache: &'a Cache) -> Self {
        Self { cache }
    }
}

impl AdvisoryProvider for OsvAdvisoryProvider<'_> {
    fn query_purls(&self, purls: &[String]) -> Result<AdvisoryBatchResult> {
        osv::query_batch(purls, self.cache)
    }
}

/// Default [`ThreatIntelProvider`] backed by the CISA KEV catalog and local SQLite cache.
pub struct CisaKevProvider<'a> {
    cache: &'a Cache,
    force_refresh: bool,
}

impl<'a> CisaKevProvider<'a> {
    /// Create a CISA KEV provider using `cache`.
    pub fn new(cache: &'a Cache, force_refresh: bool) -> Self {
        Self {
            cache,
            force_refresh,
        }
    }
}

impl ThreatIntelProvider for CisaKevProvider<'_> {
    fn load_kev_index(&self) -> Result<HashMap<String, KevEntry>> {
        kev::load_index(self.cache, self.force_refresh)
    }
}

/// No-op [`MatchEnricher`] that leaves matches unchanged.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopEnricher;

impl MatchEnricher for NoopEnricher {
    fn enrich(&self, _matches: &mut [VulnMatch]) {}
}

/// Apply an ENISA EUVD record to a [`VulnMatch`], backfilling missing `epss`, `cvss_v3`,
/// and qualitative `severity` derived from `cvss_v3`.
pub fn apply_euvd_record(m: &mut VulnMatch, rec: euvd::EuvdRecord) {
    if !m
        .aliases
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&rec.euvd_id))
    {
        m.aliases.push(rec.euvd_id.clone());
    }
    m.euvd_id = Some(rec.euvd_id);
    m.in_euvd_kev = rec.exploited;
    if m.epss.is_none() {
        m.epss = rec.epss;
    }
    if m.cvss_v3.is_none() {
        m.cvss_v3 = rec.base_score;
    }
    if m.severity.is_none()
        && let Some(score) = m.max_cvss()
    {
        m.severity = Some(matcher::severity_from_cvss(score));
    }
}

/// [`MatchEnricher`] that fills missing CVSS v3 scores (and derived severity) from the NVD 2.0 API.
#[derive(Debug, Default, Clone, Copy)]
pub struct NvdEnricher;

impl MatchEnricher for NvdEnricher {
    fn enrich(&self, matches: &mut [VulnMatch]) {
        for m in matches {
            if let (Some(cve_id), None) = (m.cve_id.as_deref(), m.cvss_v3)
                && let Some(payload) = nvd::enrich_cve(cve_id)
            {
                m.cvss_v3 = nvd::cvss_from_nvd(&payload);
            }
            if m.severity.is_none()
                && let Some(score) = m.max_cvss()
            {
                m.severity = Some(matcher::severity_from_cvss(score));
            }
        }
    }
}

/// [`MatchEnricher`] that populates EPSS probability and percentile scores from FIRST.org.
#[derive(Debug, Default, Clone, Copy)]
pub struct EpssEnricher;

impl MatchEnricher for EpssEnricher {
    fn enrich(&self, matches: &mut [VulnMatch]) {
        let cves: Vec<String> = matches.iter().filter_map(|m| m.cve_id.clone()).collect();
        if cves.is_empty() {
            return;
        }
        let scores = epss::fetch_epss_batch(&cves);
        for m in matches {
            if let Some(cve_id) = m.cve_id.as_deref()
                && let Some(score) = scores.get(&cve_id.to_ascii_uppercase())
            {
                m.epss = Some(score.epss);
                m.epss_percentile = Some(score.percentile);
            }
        }
    }
}

/// [`MatchEnricher`] that enriches CVE matches with ENISA EUVD identifiers,
/// EU exploitation status, and fallback EPSS/CVSS scores, backed by the local SQLite [`Cache`].
pub struct EuvdEnricher<'a> {
    cache: Option<&'a Cache>,
}

impl<'a> EuvdEnricher<'a> {
    /// Create a SQLite-cached ENISA EUVD enricher.
    pub fn new(cache: &'a Cache) -> Self {
        Self { cache: Some(cache) }
    }

    /// Create an uncached ENISA EUVD enricher (for callers without a [`Cache`]).
    pub fn uncached() -> Self {
        Self { cache: None }
    }
}

impl MatchEnricher for EuvdEnricher<'_> {
    fn enrich(&self, matches: &mut [VulnMatch]) {
        // Resolve every distinct CVE that is not freshly cached in parallel up front; the SQLite
        // cache is only touched from this thread.
        let mut keys: Vec<String> = matches
            .iter()
            .filter_map(|m| m.cve_id.as_deref().map(str::to_ascii_uppercase))
            .collect();
        keys.sort();
        keys.dedup();
        let pending: Vec<String> = keys
            .into_iter()
            .filter(|key| {
                self.cache
                    .is_none_or(|db| !matches!(db.get_euvd_with_meta(key, false), Ok(Some(_))))
            })
            .collect();
        let mut prefetched: HashMap<String, crate::error::Result<Option<euvd::EuvdRecord>>> =
            pending
                .iter()
                .cloned()
                .zip(http::parallel_map(&pending, |key| euvd::fetch_cve(key)))
                .collect();

        let mut session_cache: HashMap<String, Option<euvd::EuvdRecord>> = HashMap::new();
        for m in matches {
            let Some(cve_id) = m.cve_id.as_deref() else {
                continue;
            };
            let key = cve_id.to_ascii_uppercase();
            let record = if let Some(cached) = session_cache.get(&key) {
                cached.clone()
            } else {
                let fetched = prefetched.remove(&key);
                let resolved = if let Some(db) = self.cache {
                    match db.get_euvd_with_meta(&key, false) {
                        Ok(Some(entry)) => entry.value,
                        _ => match fetched.unwrap_or_else(|| euvd::fetch_cve(&key)) {
                            Ok(opt_rec) => {
                                let _ = db.save_euvd(&key, opt_rec.as_ref());
                                opt_rec
                            }
                            Err(_) => db
                                .get_euvd_with_meta(&key, true)
                                .ok()
                                .flatten()
                                .and_then(|entry| entry.value),
                        },
                    }
                } else {
                    fetched
                        .unwrap_or_else(|| euvd::fetch_cve(&key))
                        .ok()
                        .flatten()
                };
                session_cache.insert(key, resolved.clone());
                resolved
            };
            if let Some(rec) = record {
                apply_euvd_record(m, rec);
            }
        }
    }
}
