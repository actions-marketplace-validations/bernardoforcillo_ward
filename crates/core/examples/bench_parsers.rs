//! Parser throughput benchmark on synthetic lockfiles of growing size.
//!
//! Run with `cargo run --release -p ward-core --example bench_parsers`.
//! The "scaling" column is the log-log slope between consecutive sizes: ~1.0 is linear,
//! values clearly above ~1.3 indicate super-linear (e.g. quadratic) behavior.

use std::path::Path;
use std::time::Instant;

use ward_core::sbom::{NativeSbomScanner, cyclonedx_to_spdx, serialize_cyclonedx};

const SIZES: [usize; 3] = [2_000, 8_000, 32_000];

/// A benchmark case: display name, generator, and the lockfile name that selects the parser.
type Case = (&'static str, fn(usize) -> String, &'static str);

fn cargo_lock(n: usize) -> String {
    let mut s = String::from("version = 3\n\n");
    for i in 0..n {
        s.push_str(&format!(
            "[[package]]\nname = \"crate-{i}\"\nversion = \"1.{}.{}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{:064x}\"\ndependencies = [\n \"crate-{}\",\n]\n\n",
            i % 50,
            i % 9,
            i,
            (i + 1) % n
        ));
    }
    s
}

fn package_lock(n: usize) -> String {
    let mut s = String::from(
        "{\"name\":\"bench\",\"lockfileVersion\":3,\"packages\":{\"\":{\"name\":\"bench\"}",
    );
    for i in 0..n {
        s.push_str(&format!(
            ",\"node_modules/pkg-{i}\":{{\"version\":\"1.{}.0\",\"resolved\":\"https://registry.npmjs.org/pkg-{i}/-/pkg-{i}-1.0.0.tgz\",\"integrity\":\"sha512-AAAA{i}\",\"license\":\"MIT\",\"dependencies\":{{\"pkg-{}\":\"^1.0.0\"}}}}",
            i % 40,
            (i + 1) % n
        ));
    }
    s.push_str("}}");
    s
}

fn yarn_lock(n: usize) -> String {
    let mut s = String::from("# yarn lockfile v1\n\n");
    for i in 0..n {
        s.push_str(&format!(
            "pkg-{i}@^1.0.0:\n  version \"1.{}.0\"\n  resolved \"https://registry.yarnpkg.com/pkg-{i}/-/pkg-{i}-1.0.0.tgz#abc{i}\"\n  integrity sha512-AAAA{i}\n  dependencies:\n    pkg-{} \"^1.0.0\"\n\n",
            i % 40,
            (i + 1) % n
        ));
    }
    s
}

fn requirements(n: usize) -> String {
    (0..n)
        .map(|i| format!("package-{i}==1.{}.0\n", i % 40))
        .collect()
}

fn composer_lock(n: usize) -> String {
    let pkgs: Vec<String> = (0..n)
        .map(|i| {
            format!(
                "{{\"name\":\"vendor/pkg-{i}\",\"version\":\"1.{}.0\",\"license\":[\"MIT\"],\"require\":{{\"vendor/pkg-{}\":\"^1.0\"}}}}",
                i % 40,
                (i + 1) % n
            )
        })
        .collect();
    format!("{{\"packages\":[{}],\"packages-dev\":[]}}", pkgs.join(","))
}

fn main() {
    let scanner = NativeSbomScanner::with_default_parsers();
    let cases: [Case; 5] = [
        ("Cargo.lock", cargo_lock, "Cargo.lock"),
        ("package-lock.json", package_lock, "package-lock.json"),
        ("yarn.lock", yarn_lock, "yarn.lock"),
        ("requirements.txt", requirements, "requirements.txt"),
        ("composer.lock", composer_lock, "composer.lock"),
    ];

    println!(
        "{:<20} {:>8} {:>10} {:>12} {:>9}",
        "lockfile", "packages", "ms", "us/package", "scaling"
    );
    for (name, generate, file) in cases {
        let parser = scanner
            .parsers()
            .iter()
            .find(|p| p.matches(Path::new(file)))
            .unwrap_or_else(|| panic!("no parser for {file}"));
        let mut previous: Option<(usize, f64)> = None;
        for &n in &SIZES {
            let content = generate(n);
            let started = Instant::now();
            let components = parser.parse(&content);
            let ms = started.elapsed().as_secs_f64() * 1000.0;
            let scaling = previous.map_or_else(
                || "-".to_string(),
                |(pn, pms)| format!("{:.2}", (ms / pms).ln() / (n as f64 / pn as f64).ln()),
            );
            println!(
                "{name:<20} {:>8} {ms:>10.1} {:>12.2} {scaling:>9}",
                components.len(),
                ms * 1000.0 / n as f64
            );
            previous = Some((n, ms));
        }
    }

    println!();
    println!(
        "End-to-end SBOM build (scan + dedup + dependency graph) and serialization, Cargo.lock:"
    );
    println!(
        "{:>8} {:>10} {:>12} {:>10} {:>9}",
        "packages", "scan ms", "cyclonedx ms", "spdx ms", "scaling"
    );
    let mut previous: Option<(usize, f64)> = None;
    for &n in &SIZES {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("Cargo.lock"), cargo_lock(n)).expect("write");
        let started = Instant::now();
        let doc = scanner.scan_path(dir.path()).expect("scan");
        let scan_ms = started.elapsed().as_secs_f64() * 1000.0;
        let started = Instant::now();
        let cdx = serialize_cyclonedx(&doc);
        let cdx_ms = started.elapsed().as_secs_f64() * 1000.0;
        let started = Instant::now();
        let spdx = cyclonedx_to_spdx(&doc);
        let spdx_ms = started.elapsed().as_secs_f64() * 1000.0;
        std::hint::black_box((&cdx, &spdx));
        let total = scan_ms + cdx_ms + spdx_ms;
        let scaling = previous.map_or_else(
            || "-".to_string(),
            |(pn, pt)| format!("{:.2}", (total / pt).ln() / (n as f64 / pn as f64).ln()),
        );
        println!("{n:>8} {scan_ms:>10.1} {cdx_ms:>12.1} {spdx_ms:>10.1} {scaling:>9}");
        previous = Some((n, total));
    }
}
