//! Scan scope: which parts of a context directory take part in a scan.
//!
//! Like a Docker build context, a scan has a root directory. A [`Scope`] narrows it with exclusion
//! globs (from `--exclude` and a `.wardignore` file at the root) and an optional list of selected
//! projects of a monorepo. Globs are root-relative and `/`-separated:
//!
//! - a pattern without `/` (`fixtures`, `*.bak`) matches a directory of that name at any depth;
//! - a pattern with `/` (`apps/legacy`, `docs/**/examples`) is anchored at the root;
//! - `*` and `?` stay inside one path segment, `**` crosses segments.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Name of the ignore file read from the context root.
pub const IGNORE_FILE: &str = ".wardignore";

/// Directories never worth walking while expanding exclusion globs.
const HEAVY_DIRS: [&str; 4] = [".git", "node_modules", "target", ".venv"];

/// Exclusions and project selection for one scan.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    /// Exclusion globs, relative to the context root.
    pub exclude: Vec<String>,
    /// Selected projects of a monorepo, by name or root-relative path (empty = all).
    pub projects: Vec<String>,
}

impl Scope {
    /// Append the patterns of `<root>/.wardignore` (one per line; `#` comments and blanks skipped;
    /// `!` negations are not supported and are ignored). Returns the number of patterns added.
    pub fn load_ignore_file(&mut self, root: &Path) -> usize {
        let Ok(text) = fs::read_to_string(root.join(IGNORE_FILE)) else {
            return 0;
        };
        let before = self.exclude.len();
        self.exclude.extend(
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
                .map(ToString::to_string),
        );
        self.exclude.len() - before
    }

    /// Whether the scope changes nothing.
    pub fn is_empty(&self) -> bool {
        self.exclude.is_empty() && self.projects.is_empty()
    }

    /// Whether the root-relative directory `rel` is excluded.
    pub fn is_excluded(&self, rel: &str) -> bool {
        let segments: Vec<&str> = rel
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        !segments.is_empty()
            && self
                .exclude
                .iter()
                .any(|pat| pattern_matches(pat, &segments))
    }

    /// Every directory under `root` that the exclusion globs match (their subtrees are not walked).
    pub fn excluded_dirs(&self, root: &Path) -> HashSet<PathBuf> {
        let mut out = HashSet::new();
        if self.exclude.is_empty() {
            return out;
        }
        self.collect_excluded(root, root, &mut out);
        out
    }

    fn collect_excluded(&self, root: &Path, dir: &Path, out: &mut HashSet<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let name = entry.file_name();
            if HEAVY_DIRS.contains(&name.to_string_lossy().as_ref()) {
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            if self.is_excluded(&rel) {
                out.insert(path);
            } else {
                self.collect_excluded(root, &path, out);
            }
        }
    }

    /// Whether a project (by display `name` and root-relative `path`) is selected.
    pub fn selects(&self, name: &str, path: &str) -> bool {
        if self.projects.is_empty() {
            return true;
        }
        let path = path.trim_start_matches("./").trim_end_matches('/');
        self.projects.iter().any(|sel| {
            let sel = sel.trim_start_matches("./").trim_end_matches('/');
            sel == name || sel == path
        })
    }
}

fn pattern_matches(pattern: &str, segments: &[&str]) -> bool {
    let pattern = pattern.trim().trim_start_matches("./");
    let anchored = pattern.starts_with('/') || pattern.trim_end_matches('/').contains('/');
    let pattern = pattern.trim_matches('/');
    if pattern.is_empty() {
        return false;
    }
    let pat: Vec<&str> = pattern.split('/').collect();
    if anchored {
        match_segments(&pat, segments)
    } else {
        // A bare name matches the directory itself at any depth.
        segments.last().is_some_and(|last| glob(pat[0], last))
    }
}

/// Match `pat` segments against `path` segments; `**` consumes zero or more segments.
fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    match (pat.first(), path.first()) {
        (None, None) => true,
        (Some(&"**"), _) => {
            match_segments(&pat[1..], path) || (!path.is_empty() && match_segments(pat, &path[1..]))
        }
        (Some(p), Some(s)) if glob(p, s) => match_segments(&pat[1..], &path[1..]),
        _ => false,
    }
}

/// Match one path segment against a glob with `*` and `?`.
fn glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(patterns: &[&str]) -> Scope {
        Scope {
            exclude: patterns.iter().map(ToString::to_string).collect(),
            projects: Vec::new(),
        }
    }

    #[test]
    fn bare_names_match_at_any_depth_and_slashed_patterns_are_anchored() {
        let s = scope(&["fixtures", "apps/legacy", "docs/**/examples", "*.bak"]);
        assert!(s.is_excluded("fixtures"));
        assert!(s.is_excluded("a/b/fixtures"));
        assert!(s.is_excluded("apps/legacy"));
        assert!(!s.is_excluded("x/apps/legacy"));
        assert!(s.is_excluded("docs/a/b/examples"));
        assert!(s.is_excluded("docs/examples"));
        assert!(s.is_excluded("old.bak"));
        assert!(!s.is_excluded("apps/web"));
        assert!(!s.is_excluded("."));
    }

    #[test]
    fn selection_matches_name_or_relative_path() {
        let s = Scope {
            exclude: Vec::new(),
            projects: vec!["web".into(), "./services/api/".into()],
        };
        assert!(s.selects("web", "apps/web"));
        assert!(s.selects("api", "services/api"));
        assert!(!s.selects("worker", "services/worker"));
        assert!(Scope::default().selects("anything", "any/where"));
    }

    #[test]
    fn expands_globs_to_concrete_directories_without_descending_into_them() {
        let dir = tempfile::tempdir().expect("tempdir");
        for d in ["a/fixtures/deep", "b/keep", "fixtures"] {
            fs::create_dir_all(dir.path().join(d)).expect("mkdir");
        }
        let found = scope(&["fixtures"]).excluded_dirs(dir.path());
        assert_eq!(found.len(), 2);
        assert!(found.contains(&dir.path().join("a/fixtures")));
        assert!(!found.contains(&dir.path().join("a/fixtures/deep")));
    }

    #[test]
    fn ignore_file_skips_comments_blanks_and_negations() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(
            dir.path().join(IGNORE_FILE),
            "# comment\n\nvendor\n!keep\n  third_party/legacy  \n",
        )
        .expect("write");
        let mut s = Scope::default();
        assert_eq!(s.load_ignore_file(dir.path()), 2);
        assert_eq!(s.exclude, ["vendor", "third_party/legacy"]);
    }
}
