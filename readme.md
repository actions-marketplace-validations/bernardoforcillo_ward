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
  **FIRST EPSS** scoring (`--enrich epss`), real **CVSS v3 and v4.0** vector scoring, and
  optional **NVD 2.0** enrichment (`--enrich nvd`).
- **Security & CI outputs**: Terminal tables, normalized JSON, **SARIF 2.1.0**
  (GitHub Code Scanning & GitLab Security), **Markdown** (PR/MR comments), and a
  separate **CycloneDX VEX** document that keeps vulnerability findings out of the
  SBOM inventory.
- **SBOM compliance checks**: atomic requirement checks composed into profiles for
  the **EU CRA**, **BSI TR-03183-2**, **NTIA**, the 2026 **CISA/ANSSI/BSI/CERT-In/ACN**
  minimum elements, **CERT-In**, and the **Italian ACN** procurement guideline
  (`--sbom-profile`, warnings only).
- **Optional signing**: Ed25519 **JSF** signatures for CycloneDX and VEX output
  (`--sbom-sign-key`) and `ward sbom verify`.
- **Zero false negatives on errors**: OSV network failures and hydration errors
  are tracked in `unverified_components` and fail CI with exit code `2` unless
  `--allow-partial` is explicitly passed.
- **Fast local SQLite caching**: Bundled WAL-mode SQLite cache (`~/.ward/cache.db`)
  caches OSV advisories (12h TTL), CISA KEV (24h TTL), and ENISA EUVD (24h TTL).
- **Parallel, resilient networking**: OSV batches, advisory lookups, EUVD lookups and
  workspace projects run in parallel (`WARD_CONCURRENCY`, default 8); transient HTTP
  failures are retried with exponential backoff.

> **EU CRA compliance note:** Ward prepares machine-readable SBOMs,
> vulnerability evidence, and exploited (CISA KEV / ENISA EUVD) candidate flags
> for EU CRA Article 14 triage. A match is a candidate, not legal awareness.
> Ward is an engineering tool, not legal advice or a compliance certification.

Source repository: [github.com/bernardoforcillo/ward](https://github.com/bernardoforcillo/ward)

## Capability overview

| Capability | Details |
|---|---|
| **SBOM formats** | CycloneDX 1.6 JSON (`bom-ref`, `dependencies`, hashes — recommended for BSI TR-03183-2), SPDX 2.3 JSON (`DESCRIBES`/`DEPENDS_ON` relationships, `checksums`, multi-license expressions), **SPDX 3.0.1 JSON-LD** (`--format spdx3`: Core, Software and SimpleLicensing profiles; the version BSI TR-03183-2 v2.1.0 accepts) |
| **Security reports** | Terminal table, JSON, **SARIF 2.1.0** (GitHub/GitLab), **Markdown** (PR/MR comments), **CycloneDX VEX** (vulnerabilities only, linked to the SBOM by serial number), **OpenVEX v0.2.0** (`--format openvex`, readable by Trivy, Grype and Docker Scout), **CSAF 2.0 `csaf_vex`** (`--format csaf-vex`, the advisory format BSI recommends) |
| **Compliance profiles** | `cra`, `bsi`, `ntia`, `cisa`, `certin`, `acn` via `--sbom-profile` (see [SBOM compliance profiles](#sbom-compliance-profiles)) |
| **Signing** | Optional Ed25519 JSF signature on CycloneDX/VEX output, verified with `ward sbom verify` |
| **Vulnerability feeds** | OSV (`querybatch` + `/v1/vulns/{id}` hydration), CISA KEV catalog, ENISA EUVD (`--enrich euvd`, SQLite-cached), FIRST EPSS (`--enrich epss`), CVSS v3 and v4.0 vector scoring, optional NVD 2.0 (`--enrich nvd`) |
| **Monorepo support** | `--workspace` multi-language discovery (`Cargo.toml`, `package.json`, `pnpm-workspace.yaml`, `go.work`, nested lockfiles) without double-counting |
| **Application ecosystems (25)** | Rust, JS/TS (npm/Yarn/pnpm), Python (pip/Poetry/uv), Go (+ `go.sum`), PHP, Java/Kotlin (Maven/Gradle), Ruby, .NET/NuGet, Dart/Flutter, Swift, Elixir, CocoaPods, R, Julia, Zig, Erlang, Crystal, Haskell, Perl, Terraform |
| **C/C++ & Embedded / IoT (8)** | Conan, vcpkg, Arduino (`sketch.yaml`, `library.properties`), PlatformIO, ESP-IDF, Zephyr RTOS (`west.yml`), OpenWrt/Yocto (`opkg`) |
| **OS & Container images** | `dpkg` (Debian/Ubuntu), `apk` (Alpine), `opkg`, installed Python (`*.dist-info`) and npm (`node_modules`) packages, Docker `save` tarballs, OCI Image Layouts (with `.wh.` whiteouts), remote OCI Distribution Spec v2 registries |
| **Compiled binaries** | Go `BuildInfo` (modules, `replace` directives, standard library; streamed so large binaries are covered) and Rust `cargo-auditable` (runtime crates only) |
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
# Install from source (requires Rust 1.89+)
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

# Check the SBOM against one or more compliance profiles (warnings on stderr)
ward scan . --format cyclonedx --output sbom.cdx.json \
  --sbom-profile cra --sbom-profile bsi --sbom-profile cisa

# Emit a signed SBOM and a matching VEX from the same scan, then verify
ward scan . --format cyclonedx --output sbom.cdx.json --sbom-sign-key key.pem
ward report --last --format vex --sbom-sign-key key.pem > vex.json
ward sbom verify sbom.cdx.json --public-key pub.pem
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

To sign `cyclonedx` or `vex` output, store an Ed25519 PKCS#8 PEM private key as a
secret and pass it with the `sbom-sign-key` input:

```yaml
      - uses: bernardoforcillo/ward@v0.1.0
        with:
          format: cyclonedx
          output: sbom.cdx.json
          sbom-sign-key: ${{ secrets.SBOM_SIGNING_KEY }}
```

### Container image (Docker / Podman)

```sh
docker build -t ward .
docker run --rm -v "$PWD:/work" -w /work ward scan . --workspace
```

## CLI reference

```text
ward scan [TARGET]                         (flags are grouped like in `ward scan --help`)
  Input
    --workspace
    --vex-file FILE                        (repeatable; OpenVEX or CycloneDX VEX)
  Output
    --format {table,json,cyclonedx,spdx,spdx3,vex,openvex,csaf-vex,sarif,markdown}
    --output PATH
    --bundle DIR                           (evidence bundle: SBOM + VEX + manifest)
  Signing
    --sbom-sign-key PEM_FILE               (or WARD_SBOM_SIGN_KEY = PEM contents)
    --cdx-version {1.6,1.7}                (default: 1.6; cyclonedx and vex output)
  SBOM metadata
    --sbom-author NAME                     (or WARD_SBOM_AUTHOR)
    --sbom-author-email EMAIL              (or WARD_SBOM_AUTHOR_EMAIL)
    --sbom-supplier NAME                   (or WARD_SBOM_SUPPLIER)
    --sbom-supplier-url URL                (or WARD_SBOM_SUPPLIER_URL)
  Enrichment
    --enrich {none,nvd,epss,euvd,all}      (default: none)
    --license-lookup                       (fill missing licenses from deps.dev)
    --hash-download                        (compute SHA-512 from crates.io / Go proxy archives)
  Policy
    --fail-on {none,kev,kev-overdue,critical,high}  (default: kev)
    --license-deny SPDX[,SPDX...]          (exit 1 on denied licenses, e.g. 'GPL-*,AGPL-*')
    --allow-partial
    --sbom-profile {cra,bsi,ntia,cisa,certin,acn}   (repeatable; warnings only)
  Logging
    --quiet / --verbose

ward doctor
ward kev refresh
ward report --last [--format ...] [--sbom-sign-key PEM_FILE] [--cdx-version {1.6,1.7}]
ward sbom verify FILE [--public-key PUBLIC_KEY_PEM]
ward sbom lint FILE [--sbom-profile {cra,bsi,ntia,cisa,certin,acn}]... [--strict]
```

### Output format inference for `--output`

When `--output PATH` is passed and `--format` is omitted, Ward infers the
format from the file extension:
- `.sarif`, `.sarif.json` → `sarif`
- `.md`, `.markdown` → `markdown`
- `.vex.json` → `vex`
- `.openvex.json` → `openvex`
- `.csaf.json` → `csaf-vex`
- `.cdx.json` → `cyclonedx`
- `.spdx3.json` → `spdx3`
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
- **`WARD_SBOM_SIGN_KEY`**: Ed25519 PKCS#8 PEM private key (the PEM text itself, not a path) used to sign CycloneDX/VEX output.
- **`WARD_HASH_MAX_BYTES`**: per-archive size cap for `--hash-download` (default 64 MiB).
- **`WARD_CONCURRENCY`**: parallel network workers (default `8`, range `1`–`64`).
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
- **Compiled binaries:**
  - *Go* (1.18+ inline `BuildInfo`): module dependencies, with `replace` directives
    resolved to the module that was actually compiled in, `(devel)` modules kept
    visible without a PURL, and the standard library as `pkg:golang/stdlib@x.y.z`.
    Binaries above 32 MiB are streamed with bounded memory instead of skipped.
  - *Rust* (`cargo-auditable`): runtime crates only. Build-only crates and the root
    crate are excluded, and git/local crates are listed without a crates.io PURL.
- **Container images:** Docker `save` tarballs (`.tar`/`.tar.gz`), OCI Image
  Layouts (`oci-layout` + `index.json`), and remote OCI Distribution Spec v2
  registries. Layers contribute OS packages, lockfiles, binaries, and installed
  Python (`*.dist-info/METADATA`) and npm (`node_modules/**/package.json`) packages.

### Known limitations

- **RPM** databases (RHEL, Amazon Linux, Fedora) are not read yet.
- **Vendored or statically linked C/C++ libraries** inside binaries are not detected.
- **Go binaries built before Go 1.18** are only read when under 32 MiB; **Rust
  `cargo-auditable`** data is only searched in binaries under 32 MiB.
- Installed Python/npm packages are read from **container images**, not from arbitrary
  directories such as a local virtualenv.
- Scoped npm packages are emitted as `pkg:npm/@scope/name@x.y.z` (not percent-encoded);
  OSV matches them, but other tools may expect `%40scope`.
- Versions managed by a parent POM/BOM, and unresolvable `${property}` versions, stay in
  the SBOM without a PURL, with the reason recorded; they are skipped for vulnerability
  lookup, so they show up as gaps rather than as clean results.

## SBOM compliance profiles

Each requirement is an independent check; a profile is a named list of checks.
Select profiles with the repeatable `--sbom-profile`. Failed checks are printed as
`warn: <profile>: …` on stderr and **never change the exit code**. Without the flag,
only the legacy BSI license/supplier warnings are shown.

| Profile | Source | Checks |
|---|---|---|
| `cra` | EU Cyber Resilience Act, Annex I Part II | product name and version, top-level dependencies |
| `bsi` | BSI TR-03183-2 | license, supplier, **SHA-512 hash**, **no embedded vulnerabilities**, version, PURL, author, timestamp, product, transitive dependencies |
| `ntia` | NTIA minimum elements (2021) | supplier, version, PURL, top-level dependencies, author, timestamp |
| `cisa` | 2026 Minimum Elements (CISA, NSA, ANSSI, BSI, CERT-In, ACN, METI, ASD and others) | producer, version, PURL, hash, license, transitive dependencies, author, timestamp, tool, generation context, signature |
| `certin` | India CERT-In SBOM guidelines v2.0 (Table 5, 21 data fields) | 9 of the 21 fields: name, version, supplier, license, dependencies, hash, author, timestamp, unique identifier (PURL) |
| `acn` | Italy ACN procurement guideline (Law 90/2024, art. 14) | version, supplier, supplier URL, product |

Ward records the **generation context** as a CycloneDX `metadata.lifecycles` phase:
`pre-build` for lockfile and directory scans, `post-build` for container images.

Not covered because Ward has no field for them: producer country (ACN). Of the 21 CERT-In data
fields, `certin` scores the 9 listed above; vulnerabilities are delivered in the VEX documents, not
the SBOM; and 11 are not scored because Ward cannot fill them from lockfiles: description, origin,
patch status, release date, end-of-life date, criticality, usage restrictions, comments, and the
executable, archive and structured properties. CERT-In's identifier format
(`pkg:supplier/Org/Name@Version`) differs from the ecosystem PURLs Ward emits; the check accepts
any PURL. The ACN one-level depth rule
conflicts with the transitive coverage required elsewhere and is not modeled. Japan
(METI) is not included because its guide could not be verified.

### Licenses (`--license-lookup`, `--license-deny`)

Many lockfiles carry no license data (npm v1, Go, `Cargo.lock`, pip). `--license-lookup` asks the
public [deps.dev](https://deps.dev) API for components that declare none (cargo, npm, PyPI, NuGet,
Go, Maven) and records the answer, which also improves the BSI/CISA license checks. Answers are
cached for 14 days; an unreachable API leaves licenses unknown and adds a warning. deps.dev reports
`non-standard` for licenses it cannot map to SPDX: Ward treats those as unknown.

`--license-deny GPL-*,AGPL-3.0-only` exits 1 when a component's license is on the list. Ids are
compared case-insensitively, a trailing `*` matches a prefix, and `+` suffixes are ignored. For an
SPDX expression, every `OR` alternative must contain a denied license (a permissive alternative
keeps the component allowed), one denied term in an `AND` denies it, and a `WITH` exception does
not lift the denial. Unknown or empty licenses are never denied, so combine the flag with
`--license-lookup` for useful coverage. This is a policy gate, not legal advice.

### SHA-512 hashes (`--hash-download`)

BSI TR-03183-2 requires a SHA-512 per component, but lockfiles mostly carry SHA-256 or nothing.
With `--hash-download`, Ward downloads the package archive and hashes it. Supported: **crates.io**
(`.crate`) and the **Go module proxy** (`.zip`); other ecosystems are left as they are (npm
lockfiles usually carry SHA-512 already). Each archive is downloaded once and cached
permanently in the local cache; downloads run in parallel and are capped by
`WARD_HASH_MAX_BYTES` (default 64 MiB). For crates.io the lockfile's SHA-256 is compared with the
download: a mismatch means the archive is not what the lockfile pinned, so Ward records no hash
and warns. The Go `go.sum` hash is a directory hash and cannot be cross-checked. The scanned
project's own root crate has no registry archive and stays without SHA-512. This is off by
default because it adds network traffic.

### Evidence bundle

`ward scan . --bundle ./evidence` writes, from one scan, `sbom.cdx.json`, `sbom.spdx3.json`,
`vex.cdx.json`, `vex.csaf.json` and a `manifest.json` listing each file's SHA-256, size, the
Ward version, the target and the generation time. Because every file comes from the same
scan, the VEX links match the SBOM serial number. CycloneDX files are signed when a signing
key is set. The bundle is a convenience for assembling the SBOM part of CRA technical
documentation: Ward writes the files locally and does not store, send or archive them, and
the manifest is not itself signed (store it with the files, or sign it with your own tooling).

### CycloneDX 1.7

`--cdx-version 1.7` sets `specVersion` to `1.7` on `cyclonedx` and `vex` output (the default
stays `1.6`). Ward builds one document body for both versions, which validates against the
official 1.6 and 1.7 JSON schemas; it uses none of the 1.7-only additions (citations,
attribution, the cryptography registry), so the switch only changes the declared version.
The version is applied before signing, so signed output stays verifiable.

### SPDX 3.0.1

`--format spdx3` writes an SPDX 3.0.1 JSON-LD graph validated against the official schema.
It contains the creation info (author, tool, timestamp), an `SpdxDocument` with a CC0-1.0 data
license, one `software_Package` per component (PURL, version, SHA-hashes, supplier) plus the
described product, a `dependsOn` relationship per element with dependencies, and one
`hasDeclaredLicense` relationship per known license (each license is its own SPDX expression,
not joined). Limits: only the Core, Software and SimpleLicensing profiles are produced (no
Build, Security, AI or Dataset); `ward sbom lint` still reads CycloneDX only; the JSON-LD
output is checked in CI against both the SPDX 3.0.1 JSON schema and the official SHACL shapes
(no violations on a 732-element graph); and the vulnerability data stays in the VEX formats. `--sbom-sign-key` does not apply to it.

### Scoring an existing SBOM

`ward sbom lint FILE` evaluates any CycloneDX JSON SBOM (not only ones Ward produced)
against every profile, or the ones you pass with `--sbom-profile`, and prints a per-profile
score (checks passed out of total) with the reason for each failure. It exits 0 unless you
pass `--strict`, which exits 1 when any evaluated check fails. The score counts checks, not
components: a profile with 8 checks and 2 failures scores 75% however many components are
affected. Ward's own scans typically fail the BSI SHA-512 check, because most lockfiles only
carry SHA-256 or weaker hashes and Ward does not download packages to compute SHA-512.

## VEX and signatures

**VEX.** `--format vex` writes a CycloneDX 1.6 VEX document containing only the
vulnerability findings (analysis state, severity, CVSS, KEV/EPSS properties). It points
to the SBOM through `externalReferences` (`urn:cdx:<serial>/<version>`), so the SBOM stays
an immutable inventory of one software version, as BSI TR-03183-2 expects. Each scan
produces its own serial number: render the SBOM and the VEX from the **same scan**
(for example `ward scan … && ward report --last --format vex`) so the link matches.

**OpenVEX.** `--format openvex` (or an `.openvex.json` output path) writes an OpenVEX
v0.2.0 document: one statement per vulnerability and status, with `under_investigation`,
`affected` (with an `action_statement`), `not_affected` (with an `impact_statement`) or
`fixed`. It is not signed by Ward; sign it with your own tooling if you need to.

**CSAF.** `--format csaf-vex` (or a `.csaf.json` path) writes a CSAF 2.0 `csaf_vex`
document that validates against the official OASIS JSON schema. Products are identified by
PURL, one vulnerability entry is emitted per CVE (or OSV/EUVD id when no CVE exists), and each
status maps to `known_affected` (with a remediation), `known_not_affected` (with an impact
threat), `fixed` or `under_investigation`. The `publisher` is taken from `--sbom-supplier` or
`--sbom-author`; without either it is `unspecified` with the namespace `urn:ward:unspecified`,
so set one before publishing. Ward neither signs CSAF files (CSAF uses detached OpenPGP
signatures) nor submits them to any platform, and it does not populate CVSS `scores` because
it keeps the base score, not the full vector.

**Consuming VEX.** `ward scan --vex-file FILE` (repeatable) reads an OpenVEX or CycloneDX
VEX file and removes findings it marks `not_affected` (or CycloneDX `false_positive`) for the
**exact component PURL**, ignoring qualifiers. `affected`, `fixed` and `under_investigation`
statements never suppress anything. Each suppression is added to the scan warnings and a
count is printed on stderr, so `--fail-on` and every output reflect the VEX while the
decision stays auditable. A statement for another version of the same package does not match.

**Signing.** `--sbom-sign-key` signs `cyclonedx` and `vex` output with an Ed25519 key,
using a JSF `signature` object over the RFC 8785 canonical form of the document. Generate
a key with OpenSSL 3 (the LibreSSL shipped with macOS does not support Ed25519):

```sh
openssl genpkey -algorithm ed25519 -out key.pem
openssl pkey -in key.pem -pubout -out pub.pem
```

`ward sbom verify FILE` checks the signature against the key embedded in the document,
which proves **integrity only**. Pass `--public-key pub.pem` to also confirm **who**
signed it. Ward does not manage keys; protect `key.pem` or supply it through a secret.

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

### How do I check an SBOM against a country's requirements?
Run `ward scan . --format cyclonedx --sbom-profile <profile>` (repeat the flag for several
profiles). See [SBOM compliance profiles](#sbom-compliance-profiles) for what each profile
checks and which fields Ward cannot yet express.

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

Requires Rust 1.89 or newer (`rust-toolchain.toml` selects stable). Run the CI
checks before opening a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Parser conformance uses golden files under `crates/core/tests/golden/<case>/`. After an
intentional parser change, regenerate them with
`WARD_UPDATE_GOLDEN=1 cargo test -p ward-core --test parsers` and review the diff: they pin
current behavior and are not an independent oracle. The same suite fuzzes every parser with
mutated and pathological input. To check throughput and scaling, run
`cargo run --release -p ward-core --example bench_parsers`.

See [contributing.md](contributing.md) for contribution guidelines,
[code_of_conduct.md](code_of_conduct.md) for community expectations,
[support.md](support.md) for help, and [security.md](security.md) for
vulnerability reporting.

## License

This project is licensed under the GNU Affero General Public License, version 3
or (at your option) any later version. See [license.md](license.md) for details.
