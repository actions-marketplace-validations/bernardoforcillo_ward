# Ward — Self-Contained SBOM Generator & Vulnerability Scanner for EU CRA

**Ward** is an open-source, single-binary Rust **Software Bill of Materials
(SBOM)** generator and **Software Composition Analysis (SCA)** vulnerability
scanner built for **EU Cyber Resilience Act (CRA)** Article 14 readiness,
**BSI TR-03183-2** CycloneDX 1.6 SBOM compliance, and CI/CD supply-chain gating.

Unlike multi-tool pipelines that glue together Syft, a vulnerability scanner,
Docker, and external libraries, Ward ships everything in **one self-contained
executable**:
- **SBOM generation & ingestion**: **CycloneDX 1.6** (with `dependencies` graph,
  cryptographic hashes, and `bsi:component:*` properties — recommended for **BSI
  TR-03183-2**) and **SPDX 2.3** (with `relationships`, `checksums`, and
  multi-license expressions).
- **Vulnerability & exploitation intelligence**: **OSV** batch queries with full
  advisory hydration, **CISA KEV** active-exploitation matching, **ENISA EUVD**
  EU vulnerability & exploitation enrichment (`--enrich euvd`, SQLite-cached),
  **FIRST EPSS** scoring (`--enrich epss`), real **CVSS v3** vector scoring, and
  optional **NVD 2.0** enrichment (`--enrich nvd`).
- **Security & CI outputs**: Terminal tables, normalized JSON, **SARIF 2.1.0**
  (GitHub Code Scanning & GitLab Security), and **Markdown** (PR/MR comments).
- **Zero false negatives on errors**: OSV network failures and hydration errors
  are tracked in `unverified_components` and fail CI with exit code `2` unless
  `--allow-partial` is explicitly passed.
- **Fast local SQLite caching**: Bundled WAL-mode SQLite cache (`~/.ward/cache.db`)
  caches OSV advisories (12h TTL), CISA KEV (24h TTL), and ENISA EUVD (24h TTL).

> **EU CRA compliance note:** Ward prepares machine-readable SBOMs,
> vulnerability evidence, and exploited (CISA KEV / ENISA EUVD) candidate flags
> for EU CRA Article 14 triage. A match is a candidate, not legal awareness.
> Ward is an engineering tool, not legal advice or a compliance certification.

Source repository: [github.com/bernardoforcillo/ward](https://github.com/bernardoforcillo/ward)

## Capability overview

| Capability | Details |
|---|---|
| **SBOM formats** | CycloneDX 1.6 JSON (`bom-ref`, `dependencies`, hashes — recommended for BSI TR-03183-2), SPDX 2.3 JSON (`DESCRIBES`/`DEPENDS_ON` relationships, `checksums`, multi-license expressions) |
| **Security reports** | Terminal table, JSON, **SARIF 2.1.0** (GitHub/GitLab), **Markdown** (PR/MR comments) |
| **Vulnerability feeds** | OSV (`querybatch` + `/v1/vulns/{id}` hydration), CISA KEV catalog, ENISA EUVD (`--enrich euvd`, SQLite-cached), FIRST EPSS (`--enrich epss`), CVSS v3 vector scoring, optional NVD 2.0 (`--enrich nvd`) |
| **Monorepo support** | `--workspace` multi-language discovery (`Cargo.toml`, `package.json`, `pnpm-workspace.yaml`, `go.work`, nested lockfiles) without double-counting |
| **Application ecosystems (25)** | Rust, JS/TS (npm/Yarn/pnpm), Python (pip/Poetry/uv), Go (+ `go.sum`), PHP, Java/Kotlin (Maven/Gradle), Ruby, .NET/NuGet, Dart/Flutter, Swift, Elixir, CocoaPods, R, Julia, Zig, Erlang, Crystal, Haskell, Perl, Terraform |
| **C/C++ & Embedded / IoT (8)** | Conan, vcpkg, Arduino (`sketch.yaml`, `library.properties`), PlatformIO, ESP-IDF, Zephyr RTOS (`west.yml`), OpenWrt/Yocto (`opkg`) |
| **OS & Container images** | `dpkg` (Debian/Ubuntu), `apk` (Alpine), `opkg`, Docker `save` tarballs, OCI Image Layouts (with `.wh.` whiteouts), remote OCI Distribution Spec v2 registries |
| **Compiled binaries** | Go `BuildInfo` and Rust `cargo-auditable` |
| **Caching** | Bundled WAL-mode SQLite cache (`~/.ward/cache.db`) with explicit `--allow-partial` gating |
| **Runtime dependencies** | None (single executable; no Syft, no Docker daemon, no system SQLite or OpenSSL) |
| **License** | `AGPL-3.0-or-later` |

## Why Ward vs. multi-tool SBOM & SCA pipelines

| Dimension | Ward (single Rust binary) | Typical multi-tool pipeline (e.g. Syft + external scanner) |
|---|---|---|
| **Runtime dependencies** | None (bundled SQLite + pure-Rust `rustls`; no Docker daemon or OpenSSL) | Multiple CLIs, container runtime, or language runtimes to pin and update |
| **EU CRA & BSI TR-03183-2** | Built-in CycloneDX 1.6 `bsi:component:*` properties, creator/supplier flags, omitted unknown licenses with `stderr` gap warnings, CISA KEV + ENISA EUVD exploitation gating | Requires custom post-processing scripts and external enrichment glue |
| **Embedded & IoT ecosystems** | Native parsers for Arduino, PlatformIO, ESP-IDF, Zephyr (`west.yml`), Conan, vcpkg, and OpenWrt/Yocto (`opkg`) | Typically focused on cloud/server package managers |
| **Fail-closed partial scans** | Tracks `unverified_components` and exits with code `2` on OSV/hydration errors unless `--allow-partial` is passed | Often silently skips unreachable advisories or exits `0` |
| **Local SQLite caching** | Built-in WAL-mode SQLite cache (`OSV`, `CISA KEV`, `ENISA EUVD`) in a single binary | Requires external cache setup or repeated network calls |

## Quick start

```sh
# Install from source (requires Rust 1.75+)
cargo install --path crates/cli

# Scan the current repository
ward scan .

# Scan a multi-language monorepo without double-counting
ward scan . --workspace

# Generate a CycloneDX 1.6 SBOM (with dependency graph and hashes)
ward scan . --workspace --output sbom.cdx.json

# Generate SARIF 2.1.0 for GitHub Code Scanning / GitLab Security
ward scan . --workspace --output results.sarif

# Generate a Markdown summary for a PR / Merge Request comment
ward scan . --workspace --format markdown --output report.md

# Scan a Docker tarball, OCI layout, or remote OCI image
ward scan image.tar
ward scan alpine:3.20
```

## CI/CD integration

### GitHub Actions (with Code Scanning SARIF upload)

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  ward:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: bernardoforcillo/ward@v0.1.0
        with:
          target: .
          workspace: "true"
          format: sarif
          output: ward.sarif
          fail-on: kev
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ward.sarif
```

### Container image (Docker / Podman)

```sh
docker build -t ward .
docker run --rm -v "$PWD:/work" -w /work ward scan . --workspace
```

## CLI reference

```text
ward scan [TARGET]
  --workspace
  --format {table,json,cyclonedx,spdx,sarif,markdown}
  --output PATH
  --fail-on {none,kev,critical,high}       (default: kev)
  --enrich {none,nvd,epss,euvd,all}        (default: none)
  --allow-partial
  --sbom-author NAME                       (or WARD_SBOM_AUTHOR)
  --sbom-author-email EMAIL                (or WARD_SBOM_AUTHOR_EMAIL)
  --sbom-supplier NAME                     (or WARD_SBOM_SUPPLIER)
  --sbom-supplier-url URL                  (or WARD_SBOM_SUPPLIER_URL)
  --quiet / --verbose

ward doctor
ward kev refresh
ward report --last [--format {table,json,cyclonedx,spdx,sarif,markdown}]
```

### Output format inference for `--output`

When `--output PATH` is passed and `--format` is omitted, Ward infers the
format from the file extension:
- `.sarif`, `.sarif.json` → `sarif`
- `.md`, `.markdown` → `markdown`
- `.cdx.json` → `cyclonedx`
- `.spdx.json` → `spdx`
- `.json` → `json`

Passing `--format table` with `--output` or using an unrecognized extension
without `--format` exits with code `2` rather than silently writing another
format.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Clean scan or findings below `--fail-on` threshold |
| `1` | `--fail-on` threshold met |
| `2` | Configuration, target, cache, or partial/unverified scan error (override partial failure with `--allow-partial`) |

### Environment variables

- **`WARD_HOME`**: state directory (default: `~/.ward`).
- **`WARD_CACHE`**: SQLite cache path (default: `~/.ward/cache.db`, WAL mode; 12h OSV TTL, 24h CISA KEV & ENISA EUVD TTL).
- **`WARD_SBOM_AUTHOR`** & **`WARD_SBOM_AUTHOR_EMAIL`**: default BSI TR-03183-2 SBOM creator/author metadata.
- **`WARD_SBOM_SUPPLIER`** & **`WARD_SBOM_SUPPLIER_URL`**: default BSI TR-03183-2 product supplier/manufacturer metadata.
- **`NVD_API_KEY`**: optional NVD 2.0 API key for `--enrich nvd` or `--enrich all`.

## Supported ecosystems and targets

- **Application lockfiles & manifests:** `Cargo.lock`, `package-lock.json`,
  `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `uv.lock`,
  `go.mod` (+ `go.sum`), `composer.lock`, `pom.xml`, `gradle.lockfile`,
  `Gemfile.lock`, `packages.lock.json`, `pubspec.lock`, `Package.resolved`,
  `mix.lock`, `Podfile.lock`, `renv.lock`, `Manifest.toml` (Julia),
  `build.zig.zon`, `rebar.lock`, `shard.lock`, `cabal.project.freeze`,
  `cpanfile.snapshot`, `.terraform.lock.hcl`.
- **C/C++ & Embedded / IoT / Arduino:** `conan.lock`, `vcpkg.json`,
  `sketch.yaml`, `library.properties`, `platformio.ini`, `dependencies.lock`
  (ESP-IDF), `west.yml` (Zephyr RTOS), `opkg` (OpenWrt/Yocto).
- **OS package databases:** `dpkg` (`/var/lib/dpkg/status`), `apk`
  (`/lib/apk/db/installed`), `opkg` (`/usr/lib/opkg/status`).
- **Compiled binaries:** Go `BuildInfo` and Rust `cargo-auditable`.
- **Container images:** Docker `save` tarballs (`.tar`/`.tar.gz`), OCI Image
  Layouts (`oci-layout` + `index.json`), and remote OCI Distribution Spec v2
  registries.

## Frequently Asked Questions (FAQ)

### How does Ward support EU Cyber Resilience Act (CRA) and BSI TR-03183-2 workflows?
Ward generates CycloneDX 1.6 SBOMs with `bom-ref` identifiers, top-level and
transitive `dependencies`, and cryptographic hashes (`SHA-256`/`SHA-512`/`SHA-1`),
and flags vulnerabilities listed in CISA KEV as EU CRA Article 14 candidates.
For **BSI TR-03183-2 (Germany)**, use `--format cyclonedx` (CycloneDX 1.6), as
TR-03183-2 requires CycloneDX >= 1.4 or SPDX >= 3.0.1.

BSI TR-03183-2 field handling notes:
- **Unknown licenses**: When a lockfile does not declare a license, Ward omits
  the CycloneDX `licenses` field (rather than emitting `NOASSERTION`) and logs a
  missing-license warning on `stderr` so compliance checks can detect gaps.
- **Component supplier vs. creator**: BSI TR-03183-2 expects the component
  creator. When a manifest does not include author/creator metadata, Ward falls
  back to the package registry (e.g. `crates.io`, `npm`, `PyPI`), tags the
  component with `ward:supplier:source = registry-fallback`, and reports the
  fallback on `stderr`.
- **Container image version**: Container scans populate `metadata.component.version`
  from the image tag, OCI annotations, or manifest digest (falling back to
  `/etc/os-release` `VERSION_ID` when present).

### How does Ward prevent false negatives when OSV is down?
If an OSV `querybatch` or advisory hydration request fails, affected components
are recorded in `unverified_components` and Ward exits with code `2` so CI
releases do not pass silently (pass `--allow-partial` to override).

### How does Ward handle ENISA EUVD, CISA KEV, and FIRST EPSS enrichment?
By default, Ward matches OSV advisories against the local **CISA KEV** catalog.
Pass `--enrich euvd`, `--enrich epss`, or `--enrich all` to add **ENISA EUVD**
identifiers/exploitation flags and **FIRST EPSS** probabilities. Both CISA KEV
and ENISA EUVD exploited vulnerabilities are counted under `Exploited (KEV/EUVD)`
and trigger `--fail-on kev`. EUVD lookups are persisted in the local SQLite cache
(24h TTL, including negative hits).

### Does Ward require Syft, Docker, or external tools?
No. Ward includes a pure-Rust SBOM engine (one module per language/ecosystem),
bundled SQLite, pure-Rust TLS, and a native OCI/Docker layer and registry
scanner in a single binary.

### Can Ward scan multi-language monorepos and embedded/Arduino firmware?
Yes. `ward scan . --workspace` discovers subprojects across Rust, Node.js,
Python, Go, Java, PHP, C/C++, Arduino, PlatformIO, ESP-IDF, Zephyr, and other
ecosystems without double-counting components across parent and child folders.

## Architecture

- [`crates/cli`](crates/cli): `ward` executable, argument parsing, unified
  `scan` command, and terminal rendering.
- [`crates/core`](crates/core): composable `ScanPipeline`, provider traits
  (`SbomProvider`, `AdvisoryProvider`, `ThreatIntelProvider`, `MatchEnricher`),
  atomic one-file-per-language `LockfileParser` modules under
  `crates/core/src/sbom/native/`, OSV/KEV/NVD clients, SQLite cache, workspace
  discovery, and CycloneDX/SPDX/SARIF/Markdown formatters.

## Prebuilt releases

Push a version tag such as `v0.1.0` to trigger builds for Linux, macOS, and
Windows. Download the matching archive from the
[GitHub Releases page](https://github.com/bernardoforcillo/ward/releases),
extract it, and put the `ward` executable on your `PATH`.

## Development

Requires Rust 1.75 or newer (`rust-toolchain.toml` selects stable). Run the CI
checks before opening a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

See [contributing.md](contributing.md) for contribution guidelines,
[code_of_conduct.md](code_of_conduct.md) for community expectations,
[support.md](support.md) for help, and [security.md](security.md) for
vulnerability reporting.

## License

This project is licensed under the GNU Affero General Public License, version 3
or (at your option) any later version. See [license.md](license.md) for details.
