use std::fs;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::tempdir;
use ward_core::cache::Cache;

fn ward_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ward")
}

#[test]
fn help_lists_scan_and_subcommands() {
    let out = Command::new(ward_bin())
        .arg("--help")
        .output()
        .expect("run ward --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("scan"));
    assert!(stdout.contains("doctor"));
    assert!(stdout.contains("kev"));
    assert!(stdout.contains("report"));
}

#[test]
fn scan_with_seeded_kev_match_triggers_fail_on_and_report_last() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("cache.db");
    let cache = Cache::open(&db_path).expect("open cache");

    let purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1";
    cache
        .save_kev_catalog(&json!({
            "vulnerabilities": [{
                "cveID": "CVE-2021-44228",
                "vendorProject": "Apache",
                "product": "Log4j",
                "dateAdded": "2021-12-10"
            }]
        }))
        .expect("save kev");
    cache
        .save_osv(
            purl,
            &[json!({
                "id": "GHSA-jfh8-c2jp-5v3q",
                "aliases": ["CVE-2021-44228"],
                "summary": "Log4Shell",
                "database_specific": { "severity": "CRITICAL" }
            })],
        )
        .expect("save osv");
    drop(cache);

    let cdx_path = dir.path().join("kev.cdx.json");
    fs::write(
        &cdx_path,
        json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{
                "type": "library",
                "name": "log4j-core",
                "version": "2.14.1",
                "purl": purl
            }]
        })
        .to_string(),
    )
    .expect("write cdx");

    // Default --fail-on kev exits 1, stdout stays pure JSON.
    let out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args(["scan", cdx_path.to_str().expect("path"), "--format", "json"])
        .output()
        .expect("run scan json");
    assert_eq!(out.status.code(), Some(1));
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid JSON on stdout");
    assert_eq!(parsed["matches"].as_array().expect("matches").len(), 1);
    assert_eq!(parsed["matches"][0]["in_kev"], true);

    // --fail-on none exits 0 and SPDX format produces valid SPDX 2.3 JSON.
    let spdx_out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            cdx_path.to_str().expect("path"),
            "--format",
            "spdx",
            "--fail-on",
            "none",
            "--quiet",
        ])
        .output()
        .expect("run scan spdx");
    assert_eq!(spdx_out.status.code(), Some(0));
    let spdx: Value = serde_json::from_slice(&spdx_out.stdout).expect("valid SPDX JSON");
    assert_eq!(spdx["spdxVersion"], "SPDX-2.3");

    // `ward report --last --format json` replays the saved scan.
    let report_out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args(["report", "--last", "--format", "json"])
        .output()
        .expect("run report");
    assert_eq!(report_out.status.code(), Some(0));
    let replayed: Value = serde_json::from_slice(&report_out.stdout).expect("valid report JSON");
    assert_eq!(replayed["matches"][0]["cve_id"], "CVE-2021-44228");
}

#[test]
fn report_without_last_and_invalid_kev_action_exit_2() {
    let dir = tempdir().expect("tempdir");

    let rep = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .arg("report")
        .output()
        .expect("run report");
    assert_eq!(rep.status.code(), Some(2));

    let kev = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args(["kev", "bogus"])
        .output()
        .expect("run kev bogus");
    assert_eq!(kev.status.code(), Some(2));
}

#[test]
fn scan_directory_natively_without_syft() {
    let dir = tempdir().expect("tempdir");
    let proj = dir.path().join("project");
    fs::create_dir_all(&proj).expect("mkdir project");
    fs::write(
        proj.join("Cargo.lock"),
        "[[package]]\nname = \"demo-crate\"\nversion = \"0.2.0\"\n",
    )
    .expect("write Cargo.lock");

    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [] }))
        .expect("seed kev");
    cache
        .save_osv("pkg:cargo/demo-crate@0.2.0", &[])
        .expect("seed osv");
    drop(cache);

    let out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            proj.to_str().expect("proj"),
            "--format",
            "json",
            "--quiet",
        ])
        .output()
        .expect("run native dir scan");

    assert_eq!(out.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(
        parsed["sbom"]["components"][0]["purl"],
        "pkg:cargo/demo-crate@0.2.0"
    );
}

#[test]
fn scan_workspace_multilanguage_monorepo_json_and_spdx() {
    let dir = tempdir().expect("tempdir");
    let mono = dir.path().join("mono");
    fs::create_dir_all(mono.join("backend")).expect("mkdir backend");
    fs::create_dir_all(mono.join("frontend")).expect("mkdir frontend");

    fs::write(mono.join("backend/requirements.txt"), "flask==3.0.0\n")
        .expect("write requirements.txt");
    fs::write(
        mono.join("frontend/package-lock.json"),
        json!({
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "frontend", "version": "1.0.0" },
                "node_modules/react": { "version": "18.2.0" }
            }
        })
        .to_string(),
    )
    .expect("write package-lock.json");

    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [] }))
        .expect("seed kev");
    cache
        .save_osv("pkg:pypi/flask@3.0.0", &[])
        .expect("seed flask");
    cache
        .save_osv("pkg:npm/react@18.2.0", &[])
        .expect("seed react");
    drop(cache);

    let json_out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            mono.to_str().expect("mono"),
            "--workspace",
            "--format",
            "json",
            "--quiet",
        ])
        .output()
        .expect("run workspace json");
    assert_eq!(json_out.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&json_out.stdout).expect("valid workspace JSON");
    assert_eq!(parsed["summary"]["project_count"], 2);
    assert_eq!(parsed["summary"]["total_components"], 2);

    let spdx_out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            mono.to_str().expect("mono"),
            "--workspace",
            "--format",
            "spdx",
            "--quiet",
        ])
        .output()
        .expect("run workspace spdx");
    assert_eq!(spdx_out.status.code(), Some(0));
    let spdx: Value = serde_json::from_slice(&spdx_out.stdout).expect("valid workspace SPDX");
    assert_eq!(spdx["spdxVersion"], "SPDX-2.3");
    // 1 root package + 2 workspace components
    assert_eq!(spdx["packages"].as_array().expect("packages").len(), 3);
    assert!(
        !spdx["relationships"]
            .as_array()
            .expect("relationships")
            .is_empty()
    );
}

#[test]
fn scan_sarif_markdown_and_output_extension_inference() {
    let dir = tempdir().expect("tempdir");
    let proj = dir.path().join("proj");
    fs::create_dir_all(&proj).expect("mkdir proj");
    fs::write(
        proj.join("Cargo.lock"),
        "[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n",
    )
    .expect("Cargo.lock");

    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [] }))
        .expect("seed kev");
    cache
        .save_osv(
            "pkg:cargo/demo@1.0.0",
            &[json!({
                "id": "RUSTSEC-2026-0001",
                "aliases": ["CVE-2026-1234"],
                "summary": "Demo vuln",
                "severity": [{
                    "type": "CVSS_V3",
                    "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
                }]
            })],
        )
        .expect("seed osv");
    drop(cache);

    // 1. --output report.sarif infers SARIF 2.1.0 automatically when --format is omitted
    let sarif_path = dir.path().join("report.sarif");
    let sarif_out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            proj.to_str().expect("proj"),
            "--fail-on",
            "none",
            "--output",
            sarif_path.to_str().expect("sarif_path"),
            "--quiet",
        ])
        .output()
        .expect("run inferred sarif");
    assert_eq!(sarif_out.status.code(), Some(0));
    let sarif: Value = serde_json::from_str(&fs::read_to_string(&sarif_path).expect("read sarif"))
        .expect("valid SARIF JSON");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "CVE-2026-1234");

    // 2. --format markdown renders Markdown table on stdout
    let md_out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            proj.to_str().expect("proj"),
            "--fail-on",
            "none",
            "--format",
            "markdown",
            "--quiet",
        ])
        .output()
        .expect("run markdown");
    assert_eq!(md_out.status.code(), Some(0));
    let md_text = String::from_utf8_lossy(&md_out.stdout);
    assert!(md_text.contains("| demo | 1.0.0 | CVE-2026-1234 | HIGH |"));

    // 3. --output with unknown extension and no --format exits 2
    let bad_ext = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            proj.to_str().expect("proj"),
            "--output",
            dir.path().join("out.txt").to_str().expect("txt"),
        ])
        .output()
        .expect("run unknown ext");
    assert_eq!(bad_ext.status.code(), Some(2));

    // 4. Explicit --format table with --output exits 2 (no silent JSON fallback)
    let bad_table = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            proj.to_str().expect("proj"),
            "--format",
            "table",
            "--output",
            dir.path().join("out.json").to_str().expect("json"),
        ])
        .output()
        .expect("run table + output");
    assert_eq!(bad_table.status.code(), Some(2));
}

#[test]
fn completion_banner_shows_total_matches_and_bsi_warnings_on_cyclonedx() {
    let dir = tempdir().expect("tempdir");
    let proj = dir.path().join("proj");
    fs::create_dir_all(&proj).expect("mkdir proj");
    fs::write(
        proj.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n",
    )
    .expect("write Cargo.lock");

    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [] }))
        .expect("save kev");
    cache
        .save_osv(
            "pkg:cargo/demo@1.0.0",
            &[
                json!({
                    "id": "GHSA-aaaa-bbbb-cccc",
                    "aliases": ["CVE-2026-1001"],
                    "summary": "High issue",
                    "database_specific": { "severity": "HIGH" }
                }),
                json!({
                    "id": "GHSA-dddd-eeee-ffff",
                    "aliases": ["CVE-2026-1002"],
                    "summary": "Medium issue",
                    "database_specific": { "severity": "MEDIUM" }
                }),
            ],
        )
        .expect("save osv");
    drop(cache);

    // Table mode: completion banner reports both total matches and 0 critical.
    let table_out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args(["scan", proj.to_str().expect("proj"), "--fail-on", "none"])
        .output()
        .expect("run table scan");
    assert_eq!(table_out.status.code(), Some(0));
    let table_stdout = String::from_utf8_lossy(&table_out.stdout);
    assert!(
        table_stdout.contains("[+] Scan complete: 2 matches, 0 critical."),
        "unexpected table stdout: {table_stdout}"
    );

    // CycloneDX mode: stdout is pure JSON without NOASSERTION licenses,
    // stderr reports missing BSI license & registry-fallback supplier warnings + completion banner.
    let cdx_out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            proj.to_str().expect("proj"),
            "--fail-on",
            "none",
            "--format",
            "cyclonedx",
        ])
        .output()
        .expect("run cyclonedx scan");
    assert_eq!(cdx_out.status.code(), Some(0));
    let cdx: Value = serde_json::from_slice(&cdx_out.stdout).expect("valid CycloneDX JSON");
    assert!(cdx["components"][0].get("licenses").is_none());
    let cdx_stderr = String::from_utf8_lossy(&cdx_out.stderr);
    assert!(
        cdx_stderr.contains("have no known license"),
        "missing license warning on stderr: {cdx_stderr}"
    );
    assert!(
        cdx_stderr.contains("fell back to the package registry"),
        "missing supplier fallback warning on stderr: {cdx_stderr}"
    );
    assert!(
        cdx_stderr.contains("[+] Scan complete: 2 matches, 0 critical."),
        "missing completion banner on stderr: {cdx_stderr}"
    );
}

#[test]
fn lint_sbom_scores_profiles_and_strict_fails_on_gaps() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("bom.cdx.json");
    fs::write(
        &path,
        json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": { "component": { "type": "application", "name": "app", "version": "1.0.0" } },
            "components": [{ "type": "library", "name": "left-pad", "version": "1.3.0",
                             "purl": "pkg:npm/left-pad@1.3.0" }]
        })
        .to_string(),
    )
    .expect("write sbom");

    let ok = Command::new(ward_bin())
        .args(["sbom", "lint"])
        .arg(&path)
        .output()
        .expect("run lint-sbom");
    assert!(ok.status.success());
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(stdout.contains("cra"), "{stdout}");
    assert!(stdout.contains("checks"), "{stdout}");
    assert!(stdout.contains("no SHA-512 hash"), "{stdout}");

    let strict = Command::new(ward_bin())
        .args(["sbom", "lint", "--strict", "--sbom-profile", "bsi"])
        .arg(&path)
        .output()
        .expect("run lint-sbom --strict");
    assert_eq!(strict.status.code(), Some(1));

    let missing = Command::new(ward_bin())
        .args(["sbom", "lint", "/definitely/not/here.json"])
        .output()
        .expect("run lint-sbom missing");
    assert_eq!(missing.status.code(), Some(2));
}

#[test]
fn license_deny_uses_looked_up_licenses_and_respects_or_alternatives() {
    let dir = tempdir().expect("tempdir");
    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [] }))
        .expect("save kev");
    let seed = |purl: &str, license: &str| {
        cache.save_osv(purl, &[]).expect("save osv");
        cache
            .save_licenses(purl, &[license.to_string()])
            .expect("save licenses");
    };
    seed("pkg:npm/copyleft@1.0.0", "AGPL-3.0-only");
    seed("pkg:npm/dual@1.0.0", "MIT OR AGPL-3.0-only");
    drop(cache);

    let write_sbom = |name: &str, purl_name: &str| {
        let path = dir.path().join(name);
        fs::write(
            &path,
            json!({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "components": [{ "type": "library", "name": purl_name, "version": "1.0.0",
                                 "purl": format!("pkg:npm/{purl_name}@1.0.0") }]
            })
            .to_string(),
        )
        .expect("write sbom");
        path
    };
    let run = |path: &std::path::Path, extra: &[&str]| {
        Command::new(ward_bin())
            .env("WARD_HOME", dir.path())
            .args(["scan"])
            .arg(path)
            .args(["--fail-on", "none"])
            .args(extra)
            .output()
            .expect("run scan")
    };

    let copyleft = write_sbom("a.cdx.json", "copyleft");
    let denied = run(&copyleft, &["--license-lookup", "--license-deny", "agpl-*"]);
    assert_eq!(denied.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&denied.stderr).contains("license denied"));

    // Without the lookup the license is unknown, so nothing is denied.
    assert!(
        run(&copyleft, &["--license-deny", "agpl-*"])
            .status
            .success()
    );

    // One permissive OR alternative keeps the dual-licensed component allowed.
    let dual = write_sbom("b.cdx.json", "dual");
    assert!(
        run(&dual, &["--license-lookup", "--license-deny", "agpl-*"])
            .status
            .success()
    );
}
