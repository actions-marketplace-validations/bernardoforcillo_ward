# Changelog

All notable changes to this project will be documented here.

## Unreleased

### Fixed
- **`go.mod`** `replace` directives are applied; **`pom.xml`** `${property}` versions are resolved
  and unresolvable ones remain in the SBOM with a recorded reason instead of disappearing;
  **`pnpm-lock.yaml`** no longer lists a package twice; PyPI PURLs use dashes per the PURL spec.

### Added
- **Parser quality gates**: golden-file conformance tests for 12 ecosystems
  (`WARD_UPDATE_GOLDEN=1` regenerates them), a deterministic fuzz suite that mutates every
  fixture and feeds pathological input to every parser, and a scaling benchmark
  (`cargo run --release -p ward-core --example bench_parsers`).
- **Resilient, parallel networking**: transient HTTP failures are retried with backoff; OSV batches,
  advisory lookups and EUVD enrichment run in parallel (`WARD_CONCURRENCY`, default 8); workspace
  scans read projects in parallel and query OSV once for all unique PURLs.
- **Resilient, parallel networking**: transient HTTP failures are retried with backoff; OSV batches,
  advisory lookups and EUVD enrichment run in parallel (`WARD_CONCURRENCY`, default 8); workspace
  scans read projects in parallel and query OSV once for all unique PURLs.
- **`ward` CLI commands**: `scan`, `doctor`, `kev refresh`, and `report --last`
  with `--format {table,json,cyclonedx,spdx,sarif,markdown}`, `--output` (with
  extension-based format inference and explicit rejection of `--format table` +
  `--output`), `--fail-on`, `--offline`, `--allow-partial`, `--workspace`,
  `--enrich {none,nvd}`, `--sync-cloud`, `--quiet`, and `--verbose`.
- **Self-contained native SBOM engine** (`crates/core/src/sbom/native/`), organized
  as one atomic module per language/ecosystem with zero external binaries:
  - Application lockfiles & manifests: `Cargo.lock`, `package-lock.json`,
    `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `uv.lock`,
    `go.mod` (+ `go.sum`), `composer.lock`, `pom.xml`, `gradle.lockfile`,
    `Gemfile.lock`, `packages.lock.json`, `pubspec.lock`, `Package.resolved`,
    `mix.lock`, `Podfile.lock`, `renv.lock`, `Manifest.toml`, `build.zig.zon`,
    `rebar.lock`, `shard.lock`, `cabal.project.freeze`, `cpanfile.snapshot`, and
    `.terraform.lock.hcl`.
  - C/C++ & Embedded / IoT / Arduino: `conan.lock`, `vcpkg.json`, `sketch.yaml`,
    `library.properties`, `platformio.ini`, `dependencies.lock` (ESP-IDF),
    `west.yml` (Zephyr RTOS), and `opkg` (OpenWrt/Yocto).
  - OS package databases: `dpkg` (Debian/Ubuntu), `apk` (Alpine), and `opkg`.
  - Compiled binaries: Go `BuildInfo` and Rust `cargo-auditable`.
  - Container images: Docker `save` tarballs (`.tar`/`.tar.gz`), OCI Image
    Layouts with `.wh.` whiteout semantics, and remote OCI Distribution Spec v2
    registries.
- **Multi-language monorepo scanning (`--workspace`)**: discovers subprojects
  from `Cargo.toml`, `package.json`, `pnpm-workspace.yaml`, `go.work`, and nested
  lockfiles without double-counting components.
- **Composable `ScanPipeline` and provider traits** (`SbomProvider`,
  `AdvisoryProvider`, `ThreatIntelProvider`, `MatchEnricher`) in `ward-core`.
- **Vulnerability matching & caching**: OSV `querybatch` + `/v1/vulns/{id}`
  hydration, CISA KEV catalog matching, optional NVD 2.0 CVSS enrichment, and
  bundled WAL-mode SQLite caching.
- **SBOM completeness for EU CRA / BSI TR-03183-2**: CycloneDX 1.6 `dependencies`
  graph & `bom-ref` emission, cryptographic hashes (`Cargo.lock`, `go.sum`, SRI
  hex for npm/yarn/NuGet, `poetry.lock`/`uv.lock`, `composer.lock`), and SPDX 2.3
  `checksums`, multi-license expressions, and `DESCRIBES`/`DEPENDS_ON`
  relationships.
- **Distribution**: multi-stage `Dockerfile`, `.dockerignore`, and ready-to-use
  GitHub Action (`action.yml` + `scripts/action-entrypoint.sh`).
- **Documentation**: expanded `readme.md` with capability matrix, CLI reference,
  and FAQ.

### Fixed
- **False negatives on OSV errors and offline scans**: network/parse/hydration
  failures and never-cached offline components are now tracked in
  `unverified_components` and fail with exit code `2` unless `--allow-partial` is
  passed.
- **Offline cache staleness**: `--offline` now reuses expired OSV cache entries
  and emits an explicit age warning instead of treating them as clean.
- **CVSS vector scoring**: base scores are now computed directly from OSV CVSS
  v3.0/v3.1 vectors via the `cvss` crate, and GHSA `MODERATE` severity is mapped
  to `MEDIUM`.
