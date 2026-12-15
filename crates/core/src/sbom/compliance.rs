//! Atomic SBOM compliance checks composed into national/regional profiles.
//!
//! Each [`Check`] verifies exactly one requirement. A [`Profile`] is only a named list of checks,
//! so supporting another jurisdiction means adding a profile, not new check logic.

use crate::models::SbomDocument;
use crate::sbom::cyclonedx::{effective_root_dependencies, is_unknown_license};

/// A single, independent SBOM requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// Every component declares a known license.
    ComponentLicense,
    /// Every component has an explicit creator/supplier (not a registry fallback).
    ComponentSupplier,
    /// Every component carries at least one cryptographic hash.
    ComponentHash,
    /// Every component carries a SHA-512 hash (BSI TR-03183-2 requires SHA-512 of the
    /// deployable component).
    ComponentSha512,
    /// The SBOM does not embed vulnerability data (BSI TR-03183-2: vulnerabilities belong in a
    /// separate VEX/CSAF document).
    NoEmbeddedVulnerabilities,
    /// Every component's supplier/manufacturer has a URL.
    ComponentSupplierUrl,
    /// The SBOM records the tool that generated it (name).
    DocumentTool,
    /// The SBOM states its generation context (CycloneDX lifecycle phase).
    DocumentLifecycle,
    /// The SBOM carries a digital signature (CycloneDX `signature`).
    DocumentSignature,
    /// Every component has a version.
    ComponentVersion,
    /// Every component has a Package URL identifier.
    ComponentPurl,
    /// The SBOM names its author/creator.
    DocumentAuthor,
    /// The SBOM carries a generation timestamp.
    DocumentTimestamp,
    /// The SBOM names the described product and its version.
    DocumentProduct,
    /// The root product lists its top-level (direct) dependencies.
    TopLevelDependencies,
    /// Components list their own dependencies (transitive depth beyond the top level).
    TransitiveDependencies,
}

/// A national or regional SBOM requirement set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// EU Cyber Resilience Act, Annex I Part II (minimum: top-level dependencies).
    Cra,
    /// German BSI TR-03183-2.
    Bsi,
    /// US NTIA minimum elements for an SBOM (2021).
    Ntia,
    /// 2026 Minimum Elements for an SBOM, co-signed by CISA, NSA, ANSSI, BSI, CERT-In, ACN,
    /// METI, ASD and others.
    Cisa,
    /// India CERT-In Technical Guidelines on SBOM v2.0 (fields Ward can express).
    CertIn,
    /// Italy ACN procurement guideline (Law 90/2024, art. 14) minimum BOM fields.
    Acn,
}

impl Profile {
    /// Human-readable profile label used as a warning prefix.
    pub fn label(self) -> &'static str {
        match self {
            Self::Cra => "EU CRA",
            Self::Bsi => "BSI TR-03183-2",
            Self::Ntia => "NTIA minimum elements",
            Self::Cisa => "CISA 2026 minimum elements",
            Self::CertIn => "CERT-In SBOM guidelines",
            Self::Acn => "ACN procurement guideline",
        }
    }

    /// The atomic checks that make up this profile.
    pub fn checks(self) -> &'static [Check] {
        match self {
            Self::Cra => &[Check::DocumentProduct, Check::TopLevelDependencies],
            Self::Bsi => &[
                Check::ComponentLicense,
                Check::ComponentSupplier,
                Check::ComponentSha512,
                Check::NoEmbeddedVulnerabilities,
                Check::ComponentVersion,
                Check::ComponentPurl,
                Check::DocumentAuthor,
                Check::DocumentTimestamp,
                Check::DocumentProduct,
                Check::TransitiveDependencies,
            ],
            Self::Ntia => &[
                Check::ComponentSupplier,
                Check::ComponentVersion,
                Check::ComponentPurl,
                Check::TopLevelDependencies,
                Check::DocumentAuthor,
                Check::DocumentTimestamp,
            ],
            Self::Cisa => &[
                Check::ComponentSupplier,
                Check::ComponentVersion,
                Check::ComponentPurl,
                Check::ComponentHash,
                Check::ComponentLicense,
                Check::TransitiveDependencies,
                Check::DocumentAuthor,
                Check::DocumentTimestamp,
                Check::DocumentTool,
                Check::DocumentLifecycle,
                Check::DocumentSignature,
            ],
            Self::CertIn => &[
                Check::ComponentVersion,
                Check::ComponentSupplier,
                Check::ComponentLicense,
                Check::ComponentHash,
                Check::ComponentPurl,
                Check::TransitiveDependencies,
                Check::DocumentAuthor,
                Check::DocumentTimestamp,
            ],
            Self::Acn => &[
                Check::ComponentVersion,
                Check::ComponentSupplier,
                Check::ComponentSupplierUrl,
                Check::DocumentProduct,
            ],
        }
    }
}

/// Run one atomic check, returning a message when it fails.
pub fn run_check(check: Check, document: &SbomDocument) -> Option<String> {
    let total = document.components.len();
    let count_failing = |pred: &dyn Fn(&crate::models::Component) -> bool| {
        document.components.iter().filter(|c| pred(c)).count()
    };
    let component_gap = |failing: usize, what: &str| {
        (total > 0 && failing > 0).then(|| format!("{failing} of {total} component(s) {what}"))
    };

    match check {
        Check::ComponentLicense => component_gap(
            count_failing(&|c| c.licenses.iter().all(|l| is_unknown_license(l))),
            "have no known license (omitted from CycloneDX `licenses`).",
        ),
        Check::ComponentSupplier => component_gap(
            count_failing(&|c| c.supplier.is_none()),
            "have no explicit creator/author metadata; `supplier` fell back to the package registry instead of the component creator.",
        ),
        Check::ComponentHash => component_gap(
            count_failing(&|c| c.hashes.is_empty()),
            "have no cryptographic hash.",
        ),
        Check::ComponentSha512 => component_gap(
            count_failing(&|c| {
                !c.hashes
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("SHA-512") || k.eq_ignore_ascii_case("SHA512"))
            }),
            "have no SHA-512 hash (BSI TR-03183-2 requires SHA-512 of the deployable component).",
        ),
        Check::NoEmbeddedVulnerabilities => document
            .raw
            .get("vulnerabilities")
            .and_then(|v| v.as_array())
            .is_some_and(|v| !v.is_empty())
            .then(|| {
                "SBOM embeds vulnerability data; BSI TR-03183-2 requires it in a separate \
                 VEX/CSAF document (use --format vex)."
                    .to_string()
            }),
        Check::ComponentVersion => component_gap(
            count_failing(&|c| c.version.as_deref().is_none_or(|v| v.trim().is_empty())),
            "have no version.",
        ),
        Check::ComponentSupplierUrl => component_gap(
            count_failing(&|c| c.supplier.as_ref().is_none_or(|s| s.url.is_none())),
            "have no supplier/manufacturer URL.",
        ),
        Check::DocumentTool => document
            .metadata
            .tools
            .is_empty()
            .then(|| "SBOM generation tool (name/version) is not recorded.".to_string()),
        Check::DocumentLifecycle => document.metadata.lifecycle.is_none().then(|| {
            "SBOM generation context (lifecycle phase: pre-build/build/post-build) is not stated."
                .to_string()
        }),
        Check::DocumentSignature => (!document.raw.contains_key("signature")).then(|| {
            "SBOM is not digitally signed (use --sbom-sign-key, or sign the file externally, \
             e.g. with cosign)."
                .to_string()
        }),
        Check::ComponentPurl => component_gap(
            count_failing(&|c| c.purl.is_none()),
            "have no Package URL identifier.",
        ),
        Check::DocumentAuthor => document
            .metadata
            .author
            .is_none()
            .then(|| "SBOM author is not set (use --sbom-author).".to_string()),
        Check::DocumentTimestamp => document
            .metadata
            .timestamp
            .is_none()
            .then(|| "SBOM generation timestamp is missing.".to_string()),
        Check::DocumentProduct => (document.metadata.name.is_none()
            || document.metadata.version.is_none())
        .then(|| "described product name or version is missing.".to_string()),
        Check::TopLevelDependencies => (total > 0
            && effective_root_dependencies(document).is_empty())
        .then(|| "root product lists no top-level dependencies.".to_string()),
        Check::TransitiveDependencies => (total > 1
            && document
                .components
                .iter()
                .all(|c| c.dependencies.is_empty()))
        .then(|| {
            "no component lists its own dependencies; the SBOM is not transitive (top-level only)."
                .to_string()
        }),
    }
}

impl Profile {
    /// Every supported profile, in a stable order.
    pub const ALL: [Profile; 6] = [
        Profile::Cra,
        Profile::Bsi,
        Profile::Ntia,
        Profile::Cisa,
        Profile::CertIn,
        Profile::Acn,
    ];

    /// Short identifier matching the `--sbom-profile` value.
    pub fn key(self) -> &'static str {
        match self {
            Self::Cra => "cra",
            Self::Bsi => "bsi",
            Self::Ntia => "ntia",
            Self::Cisa => "cisa",
            Self::CertIn => "certin",
            Self::Acn => "acn",
        }
    }
}

/// Outcome of running one profile against a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileReport {
    /// The profile that was evaluated.
    pub profile: Profile,
    /// Number of checks that passed.
    pub passed: usize,
    /// Total number of checks in the profile.
    pub total: usize,
    /// Messages of the failed checks.
    pub failures: Vec<String>,
}

impl ProfileReport {
    /// Percentage of checks passed (`100` for an empty profile).
    pub fn score(&self) -> u32 {
        (self.passed * 100)
            .checked_div(self.total)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(100)
    }
}

/// Evaluate each profile independently and report passed/total checks.
pub fn profile_reports(document: &SbomDocument, profiles: &[Profile]) -> Vec<ProfileReport> {
    profiles
        .iter()
        .map(|profile| {
            let failures: Vec<String> = profile
                .checks()
                .iter()
                .filter_map(|c| run_check(*c, document))
                .collect();
            let total = profile.checks().len();
            ProfileReport {
                profile: *profile,
                passed: total - failures.len(),
                total,
                failures,
            }
        })
        .collect()
}

/// Run every check of the given profiles, prefixing messages with the profile label.
pub fn compliance_warnings(document: &SbomDocument, profiles: &[Profile]) -> Vec<String> {
    let mut out = Vec::new();
    for profile in profiles {
        for check in profile.checks() {
            if let Some(msg) = run_check(*check, document) {
                out.push(format!("{}: {msg}", profile.label()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Component;

    fn component(name: &str) -> Component {
        serde_json::from_value(serde_json::json!({ "name": name })).expect("component")
    }

    fn doc_with(components: Vec<Component>) -> SbomDocument {
        let mut doc: SbomDocument = serde_json::from_value(serde_json::json!({})).expect("doc");
        doc.components = components;
        doc
    }

    #[test]
    fn hash_check_flags_only_components_without_hashes() {
        let mut hashed = component("a");
        hashed.hashes.insert("SHA-256".into(), "ab".into());
        let doc = doc_with(vec![hashed, component("b")]);
        let msg = run_check(Check::ComponentHash, &doc).expect("should fail");
        assert!(msg.starts_with("1 of 2 component(s)"));
    }

    #[test]
    fn component_checks_ignore_empty_documents() {
        let doc = doc_with(vec![]);
        assert!(run_check(Check::ComponentHash, &doc).is_none());
        assert!(run_check(Check::TopLevelDependencies, &doc).is_none());
    }

    #[test]
    fn transitive_check_requires_some_component_dependencies() {
        let flat = doc_with(vec![component("a"), component("b")]);
        assert!(run_check(Check::TransitiveDependencies, &flat).is_some());
        let mut a = component("a");
        a.dependencies.push("b".into());
        let deep = doc_with(vec![a, component("b")]);
        assert!(run_check(Check::TransitiveDependencies, &deep).is_none());
    }

    #[test]
    fn profiles_prefix_messages_and_cra_is_shallowest() {
        let doc = doc_with(vec![component("a")]);
        let cra = compliance_warnings(&doc, &[Profile::Cra]);
        let bsi = compliance_warnings(&doc, &[Profile::Bsi]);
        assert!(cra.iter().all(|w| w.starts_with("EU CRA: ")));
        assert!(bsi.iter().all(|w| w.starts_with("BSI TR-03183-2: ")));
        assert!(bsi.len() > cra.len());
    }
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    #[test]
    fn every_profile_has_checks_and_unique_labels() {
        let all = [
            Profile::Cra,
            Profile::Bsi,
            Profile::Ntia,
            Profile::Cisa,
            Profile::CertIn,
            Profile::Acn,
        ];
        let labels: std::collections::HashSet<_> = all.iter().map(|p| p.label()).collect();
        assert_eq!(labels.len(), all.len());
        assert!(all.iter().all(|p| !p.checks().is_empty()));
    }
}

#[cfg(test)]
mod lifecycle_signature_tests {
    use super::*;

    #[test]
    fn lifecycle_and_signature_checks() {
        let mut doc = SbomDocument::default();
        assert!(run_check(Check::DocumentLifecycle, &doc).is_some());
        assert!(run_check(Check::DocumentSignature, &doc).is_some());
        doc.metadata.lifecycle = Some("pre-build".into());
        doc.raw.insert(
            "signature".into(),
            serde_json::json!({ "algorithm": "Ed25519" }),
        );
        assert!(run_check(Check::DocumentLifecycle, &doc).is_none());
        assert!(run_check(Check::DocumentSignature, &doc).is_none());
    }

    #[test]
    fn lifecycle_round_trips_through_cyclonedx() {
        let mut doc = SbomDocument::default();
        doc.metadata.lifecycle = Some("post-build".into());
        let json = crate::sbom::serialize_cyclonedx(&doc);
        assert_eq!(json["metadata"]["lifecycles"][0]["phase"], "post-build");
        let parsed = crate::sbom::parse_cyclonedx(json.as_object().expect("object"));
        assert_eq!(parsed.metadata.lifecycle.as_deref(), Some("post-build"));
    }
}

#[cfg(test)]
mod report_tests {
    use super::*;

    #[test]
    fn profile_report_scores_passed_checks() {
        let doc = SbomDocument::default();
        let reports = profile_reports(&doc, &Profile::ALL);
        assert_eq!(reports.len(), Profile::ALL.len());
        for r in &reports {
            assert_eq!(r.passed + r.failures.len(), r.total);
            assert!(r.score() <= 100);
        }
        // An empty document still fails the document-level checks.
        assert!(reports.iter().any(|r| r.score() < 100));
    }

    #[test]
    fn keys_are_unique() {
        let keys: std::collections::HashSet<_> = Profile::ALL.iter().map(|p| p.key()).collect();
        assert_eq!(keys.len(), Profile::ALL.len());
    }
}

#[cfg(test)]
mod bsi_strict_tests {
    use super::*;
    use crate::models::Component;

    fn component(name: &str) -> Component {
        serde_json::from_value(serde_json::json!({ "name": name })).expect("component")
    }

    #[test]
    fn sha512_check_rejects_sha256_only_components() {
        let mut a = component("a");
        a.hashes.insert("SHA-256".into(), "ab".into());
        let mut b = component("b");
        b.hashes.insert("SHA-512".into(), "cd".into());
        let doc = SbomDocument {
            components: vec![a, b],
            ..SbomDocument::default()
        };
        let msg = run_check(Check::ComponentSha512, &doc).expect("a lacks sha-512");
        assert!(msg.starts_with("1 of 2 component(s)"));
    }

    #[test]
    fn embedded_vulnerabilities_are_flagged() {
        let mut doc = SbomDocument::default();
        assert!(run_check(Check::NoEmbeddedVulnerabilities, &doc).is_none());
        doc.raw.insert(
            "vulnerabilities".into(),
            serde_json::json!([{ "id": "CVE-1" }]),
        );
        assert!(run_check(Check::NoEmbeddedVulnerabilities, &doc).is_some());
        doc.raw
            .insert("vulnerabilities".into(), serde_json::json!([]));
        assert!(run_check(Check::NoEmbeddedVulnerabilities, &doc).is_none());
    }
}
