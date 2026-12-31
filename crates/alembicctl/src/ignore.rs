//! Minimal hierarchical `.gitignore` and `--exclude` pattern matcher.

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
struct Rule {
    base_dir: String,
    pattern: String,
    segments: Vec<String>,
    negated: bool,
    dir_only: bool,
    anchored: bool,
}

impl Rule {
    fn parse(base_dir: &str, raw_line: &str) -> Option<Self> {
        let mut line = raw_line.trim_end_matches('\r');
        // Strip trailing unescaped spaces.
        while line.ends_with(' ') && !line.ends_with("\\ ") {
            line = &line[..line.len() - 1];
        }
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        let line = if let Some(rest) = line.strip_prefix("\\#") {
            rest
        } else {
            line
        };

        let (negated, mut rest) = if let Some(r) = line.strip_prefix('!') {
            (true, r)
        } else if let Some(r) = line.strip_prefix("\\!") {
            (false, r)
        } else {
            (false, line)
        };
        if rest.is_empty() {
            return None;
        }

        let dir_only = rest.ends_with('/');
        if dir_only {
            rest = rest.trim_end_matches('/');
        }
        if rest.is_empty() {
            return None;
        }

        let anchored = if let Some(stripped) = rest.strip_prefix('/') {
            rest = stripped;
            true
        } else {
            rest.contains('/')
        };
        if rest.is_empty() {
            return None;
        }

        // Collapse consecutive `**` segments once at parse time to avoid redundant backtracking.
        let mut segments = Vec::new();
        for seg in rest.split('/') {
            if seg == "**" && segments.last().is_some_and(|s: &String| s == "**") {
                continue;
            }
            segments.push(seg.to_string());
        }

        Some(Self {
            base_dir: base_dir.to_string(),
            pattern: rest.to_string(),
            segments,
            negated,
            dir_only,
            anchored,
        })
    }

    fn matches(&self, rel_path: &str, is_dir: bool) -> bool {
        if self.dir_only && !is_dir {
            return false;
        }
        let scoped = if self.base_dir.is_empty() {
            rel_path
        } else if let Some(rest) = rel_path
            .strip_prefix(&self.base_dir)
            .and_then(|s| s.strip_prefix('/'))
        {
            rest
        } else {
            return false;
        };
        if self.anchored {
            match_segments(&self.segments, scoped)
        } else {
            let basename = scoped.rsplit('/').next().unwrap_or(scoped);
            glob_match_segment(&self.pattern, basename) || match_segments(&self.segments, scoped)
        }
    }
}

/// Hierarchical `.gitignore` + CLI `--exclude` matcher evaluated in last-match-wins order.
#[derive(Debug, Clone, Default)]
pub struct IgnoreMatcher {
    rules: Vec<Rule>,
}

impl IgnoreMatcher {
    pub fn from_excludes(excludes: &[String]) -> Self {
        let mut m = Self::default();
        for pat in excludes {
            if let Some(rule) = Rule::parse("", pat) {
                m.rules.push(rule);
            }
        }
        m
    }

    pub fn push_gitignore_str(&mut self, base_dir: &str, content: &str) {
        for line in content.lines() {
            if let Some(rule) = Rule::parse(base_dir, line) {
                self.rules.push(rule);
            }
        }
    }

    /// Load `<dir>/.gitignore` if it exists as a regular non-symlink file, returning the
    /// number of rules pushed so callers can truncate back when leaving `dir`.
    pub fn push_gitignore_file(&mut self, dir: &Path, base_dir: &str) -> usize {
        let start = self.rules.len();
        let path = dir.join(".gitignore");
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return start;
        };
        if !meta.file_type().is_file() {
            return start;
        }
        if let Ok(content) = fs::read_to_string(&path) {
            self.push_gitignore_str(base_dir, &content);
        }
        start
    }

    pub fn truncate(&mut self, saved_len: usize) {
        self.rules.truncate(saved_len);
    }

    /// Return `true` if `rel_path` (relative to import root, `/`-separated) should be excluded.
    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        let mut ignored = false;
        for rule in &self.rules {
            if rule.matches(rel_path, is_dir) {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

/// Iterative two-pointer globstar matcher (O(P * S), zero recursion or heap allocation).
fn match_segments(pat: &[String], rel_path: &str) -> bool {
    let mut path_segs: Vec<&str> = Vec::with_capacity(8);
    path_segs.extend(rel_path.split('/'));
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < path_segs.len() {
        if pi < pat.len() && pat[pi] == "**" {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < pat.len() && glob_match_segment(&pat[pi], path_segs[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == "**" {
        pi += 1;
    }
    pi == pat.len()
}

fn glob_match_segment(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        return glob_match_bytes(pattern.as_bytes(), text.as_bytes());
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn glob_match_bytes(p: &[u8], t: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gitignore_rules_support_comments_negation_dirs_anchors_and_globstar() {
        let mut m = IgnoreMatcher::default();
        m.push_gitignore_str(
            "",
            "\
# comment
target/
*.log
!important.log
/root-only.txt
**/cache
",
        );

        assert!(m.is_ignored("target", true));
        assert!(!m.is_ignored("target", false));
        assert!(m.is_ignored("app.log", false));
        assert!(m.is_ignored("sub/debug.log", false));
        assert!(!m.is_ignored("important.log", false));
        assert!(!m.is_ignored("sub/important.log", false));
        assert!(m.is_ignored("root-only.txt", false));
        assert!(!m.is_ignored("sub/root-only.txt", false));
        assert!(m.is_ignored("cache", true));
        assert!(m.is_ignored("a/b/cache", true));
        assert!(m.is_ignored("a/cache", false));

        // Nested .gitignore scoped to `sub/`.
        let saved = m.rules.len();
        m.push_gitignore_str("sub", "*.tmp\n!keep.tmp\n");
        assert!(m.is_ignored("sub/x.tmp", false));
        assert!(!m.is_ignored("sub/keep.tmp", false));
        assert!(!m.is_ignored("other/x.tmp", false));
        m.truncate(saved);
        assert!(!m.is_ignored("sub/x.tmp", false));
    }

    #[test]
    fn cli_excludes_work_and_respect_question_mark() {
        let m = IgnoreMatcher::from_excludes(&[".git/".into(), "secret?.env".into()]);
        assert!(m.is_ignored(".git", true));
        assert!(m.is_ignored("secret1.env", false));
        assert!(m.is_ignored("sub/secreta.env", false));
        assert!(!m.is_ignored("secret10.env", false));
    }

    #[test]
    fn globstar_matching_stays_linear_on_adversarial_pattern() {
        let m = IgnoreMatcher::from_excludes(&["**/**/**/**/**/**/**/**/**/nomatch".into()]);
        let deep = "a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z";
        let start = std::time::Instant::now();
        assert!(!m.is_ignored(deep, false));
        assert!(
            start.elapsed() < std::time::Duration::from_millis(10),
            "globstar matching took {:?}",
            start.elapsed()
        );
    }
}
