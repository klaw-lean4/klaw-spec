use regex::Regex;
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

struct Rule {
    name: &'static str,
    re: Regex,
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    vec![
        Rule {
            name: "private-ipv4",
            re: Regex::new(
                r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b",
            )
            .unwrap(),
        },
        Rule {
            name: "server-data-path",
            re: Regex::new(r#"(?:^|[\s'"(=])(/data/[A-Za-z0-9_./-]+)"#).unwrap(),
        },
        Rule {
            name: "tailscale-host",
            re: Regex::new(r"\btail[0-9a-f]{4,}\.ts\.net\b").unwrap(),
        },
        Rule {
            name: "github-token",
            re: Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")
                .unwrap(),
        },
        Rule {
            name: "aws-key",
            re: Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap(),
        },
        Rule {
            name: "api-secret-key",
            re: Regex::new(r"\bsk-[A-Za-z0-9_-]{20,}\b").unwrap(),
        },
        Rule {
            name: "oc-api-key",
            re: Regex::new(r"(?i)\bOC=[A-Za-z0-9._-]{4,}").unwrap(),
        },
        Rule {
            name: "personal-email",
            re: Regex::new(r"\b[A-Za-z0-9._%+-]+@(?:gmail|naver|daum|hanmail|kakao|outlook|hotmail|yahoo)\.[A-Za-z]{2,}\b")
                .unwrap(),
        },
    ]
});

// Local-pattern test isolation, propagated from klaw-lean4 #984: unit tests
// must not depend on the operator's HOME pattern file or on
// KLAW_SENSITIVE_PATTERNS, so a broken or strict local file cannot make
// unrelated tests fail (or silently pass) on one machine only.
#[cfg(test)]
thread_local! {
    static IGNORE_ENV_LOCAL_PATTERNS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) struct LocalPatternsGuard(bool);

#[cfg(test)]
impl Drop for LocalPatternsGuard {
    fn drop(&mut self) {
        IGNORE_ENV_LOCAL_PATTERNS.with(|c| c.set(self.0));
    }
}

#[cfg(test)]
pub(crate) fn isolate_local_patterns() -> LocalPatternsGuard {
    let prev = IGNORE_ENV_LOCAL_PATTERNS.with(|c| {
        let p = c.get();
        c.set(true);
        p
    });
    LocalPatternsGuard(prev)
}

#[cfg(test)]
pub(crate) fn with_isolated_local_patterns<R>(f: impl FnOnce() -> R) -> R {
    let _guard = isolate_local_patterns();
    f()
}

/// Load server-specific local patterns (one regex per line, `#` comments and
/// blank lines ignored, matched case-insensitively), mirroring the
/// klaw-lean4 sensitive_guard semantics propagated by #984.
///
/// Resolution order: explicit path, then `KLAW_SENSITIVE_PATTERNS`, then
/// `$HOME/.config/klaw/sensitive-patterns.txt` under the passed `home`.
/// Absence of the unconfigured default file means "not configured" and is
/// not an error; a configured file that is missing/unreadable, or a line
/// that is not a valid regex, is returned as a blocking error so callers
/// fail closed instead of silently scanning without the local rules.
fn local_patterns(explicit: Option<&Path>, home: &Path) -> (Vec<(String, Regex)>, Vec<String>) {
    #[cfg(test)]
    if explicit.is_none() && IGNORE_ENV_LOCAL_PATTERNS.with(|c| c.get()) {
        return (Vec::new(), Vec::new());
    }
    let (path, configured) = match explicit {
        Some(p) => (p.to_path_buf(), true),
        None => match std::env::var("KLAW_SENSITIVE_PATTERNS") {
            Ok(v) if !v.is_empty() => (PathBuf::from(v), true),
            _ => (home.join(".config/klaw/sensitive-patterns.txt"), false),
        },
    };
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("sensitive-patterns.txt")
        .to_string();
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !configured => {
            return (Vec::new(), Vec::new());
        }
        Err(e) => {
            return (
                Vec::new(),
                vec![format!(
                    "cannot read local sensitive-patterns list ({fname}): {e}"
                )],
            )
        }
    };
    let mut out = Vec::new();
    let mut errs = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match Regex::new(&format!("(?i){line}")) {
            Ok(rx) => out.push((format!("local-pattern ({fname}:{})", idx + 1), rx)),
            Err(e) => errs.push(format!(
                "local sensitive-patterns regex error ({fname}:{}): {e}",
                idx + 1
            )),
        }
    }
    (out, errs)
}

fn scan_text_inner(text: &str, local: &[(String, Regex)]) -> Vec<String> {
    let mut hits = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        for rule in RULES.iter() {
            if let Some(m) = rule.re.find(line) {
                hits.push(format!(
                    "line {}: [{}] matched {:?}",
                    idx + 1,
                    rule.name,
                    m.as_str().trim()
                ));
            }
        }
        for (name, rx) in local {
            if rx.is_match(line) {
                // Never echo the matched text: it is exactly the
                // server-specific string the pattern exists to keep private.
                hits.push(format!("line {}: [{name}] matched (redacted)", idx + 1));
            }
        }
    }
    hits
}

/// Scan with an explicit home / pattern file. The passed `home` is the one
/// consulted for the default pattern file; the process `HOME` is only read
/// at the `scan_text` boundary (klaw-lean4 #984 passed-home fix).
fn scan_text_with(text: &str, home: &Path, explicit: Option<&Path>) -> Vec<String> {
    let (patterns, mut hits) = local_patterns(explicit, home);
    hits.extend(scan_text_inner(text, &patterns));
    hits
}

pub fn scan_text(text: &str) -> Vec<String> {
    let home = std::env::var("HOME").map(PathBuf::from).unwrap_or_default();
    scan_text_with(text, &home, None)
}

/// Validate the local pattern file on its own (klaw-lean4 #984
/// `--check-patterns`), so operators can check it separately from unit
/// tests and scans.
pub fn check_patterns(explicit: Option<&Path>) -> i32 {
    let home = std::env::var("HOME").map(PathBuf::from).unwrap_or_default();
    check_patterns_in(explicit, &home)
}

fn check_patterns_in(explicit: Option<&Path>, home: &Path) -> i32 {
    let (patterns, errs) = local_patterns(explicit, home);
    if errs.is_empty() {
        println!("patterns OK ({} loaded)", patterns.len());
        0
    } else {
        for e in errs {
            eprintln!("FAIL: {e}");
        }
        1
    }
}

pub fn run_scan(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("usage: klaw-gov sensitive-scan [--diff | --all-files | --text <str>]");
        return 2;
    }

    match args[0].as_str() {
        "--text" => {
            let text = args.get(1).map(String::as_str).unwrap_or("");
            let hits = scan_text(text);
            if hits.is_empty() {
                println!("sensitive-scan OK");
                0
            } else {
                for h in hits {
                    eprintln!("SENSITIVE: {h}");
                }
                1
            }
        }
        "--diff" => {
            let out = Command::new("git").args(["diff", "--cached", "-U0"]).output();
            let text = match out {
                Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
                Err(e) => {
                    eprintln!("sensitive-scan: git diff failed: {e}");
                    return 1;
                }
            };
            let added: String = text
                .lines()
                .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
                .collect::<Vec<_>>()
                .join("\n");
            let hits = scan_text(&added);
            if hits.is_empty() {
                println!("sensitive-scan --diff OK");
                0
            } else {
                for h in hits {
                    eprintln!("SENSITIVE: {h}");
                }
                1
            }
        }
        "--all-files" => {
            // Load local patterns once for the whole tree; a broken or
            // unreadable configured pattern file fails the scan closed
            // instead of scanning without the local rules.
            let home = std::env::var("HOME").map(PathBuf::from).unwrap_or_default();
            let (patterns, errs) = local_patterns(None, &home);
            if !errs.is_empty() {
                for e in errs {
                    eprintln!("SENSITIVE: {e}");
                }
                return 1;
            }
            let mut total_hits = Vec::new();
            let mut files_checked = 0usize;
            walk_dir(
                Path::new("."),
                &mut files_checked,
                &mut total_hits,
                &patterns,
            );
            if total_hits.is_empty() {
                println!("sensitive-scan --all-files OK ({files_checked} files)");
                0
            } else {
                for h in total_hits {
                    eprintln!("SENSITIVE: {h}");
                }
                1
            }
        }
        other => {
            eprintln!("sensitive-scan: unknown flag {other}");
            2
        }
    }
}

fn walk_dir(dir: &Path, count: &mut usize, hits: &mut Vec<String>, local: &[(String, Regex)]) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == ".git" || name_str == "target" || name_str == "node_modules" {
            continue;
        }
        if path.is_dir() {
            walk_dir(&path, count, hits, local);
        } else if path.is_file() {
            if let Ok(content) = fs::read_to_string(&path) {
                *count += 1;
                for h in scan_text_inner(&content, local) {
                    hits.push(format!("{}: {h}", path.display()));
                }
            }
        }
    }
}

/// PreToolUse hook mode: reads JSON from stdin, fails closed with exit code 2 on error or sensitive match.
/// `sensitive-guard --check-patterns [path]` validates the local pattern file instead (klaw-lean4 #984).
pub fn run_guard(args: &[String]) -> i32 {
    if let Some(pos) = args.iter().position(|a| a == "--check-patterns") {
        let explicit = args.get(pos + 1).map(Path::new);
        return check_patterns(explicit);
    }
    if !args.is_empty() {
        eprintln!("usage: klaw-gov sensitive-guard [--check-patterns [path]]");
        return 2;
    }
    let mut buf = String::new();
    if std::io::stdin().read_to_string(&mut buf).is_err() {
        eprintln!("sensitive-guard: failed to read stdin");
        return 2;
    }
    let val: Value = match serde_json::from_str(&buf) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("sensitive-guard: invalid JSON input: {e}");
            return 2;
        }
    };
    let serialized = val.to_string();
    let hits = scan_text(&serialized);
    if hits.is_empty() {
        0
    } else {
        for h in hits {
            eprintln!("BLOCKED by sensitive-guard: {h}");
        }
        2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("klaw_gov_sg_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn env_patterns_set() -> bool {
        std::env::var("KLAW_SENSITIVE_PATTERNS")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    }

    #[test]
    fn ignores_rust_paths_and_file_lines() {
        with_isolated_local_patterns(|| {
            let code = "use std::collections::BTreeMap;\n// crates/klaw-spec/src/lib.rs:42\n";
            assert!(scan_text(code).is_empty());
        });
    }

    #[test]
    fn catches_private_ip_and_token() {
        with_isolated_local_patterns(|| {
            let ip = ["10", "0", "0", "1"].join(".");
            let tok = ["ghp", "abcdefghijklmnopqrstuvwxyz123456"].join("_");
            assert!(!scan_text(&ip).is_empty());
            assert!(!scan_text(&tok).is_empty());
        });
    }

    #[test]
    fn local_patterns_block_matching_text_and_pass_clean_text() {
        // INV-10 pair: a configured local pattern blocks matching text
        // (case-insensitively, without echoing the matched string) while
        // clean text still passes; comments/blank lines are ignored.
        let home = temp_dir("local_block");
        let cfg = home.join(".config/klaw");
        fs::create_dir_all(&cfg).unwrap();
        fs::write(
            cfg.join("sensitive-patterns.txt"),
            "# operator patterns\n\ninternal-host-example\n",
        )
        .unwrap();

        // When KLAW_SENSITIVE_PATTERNS is set it takes precedence over the
        // passed home's default file, so only assert the home-file
        // behaviour when it is unset (same guard as klaw-lean4 #984).
        if !env_patterns_set() {
            let hits = scan_text_with("deploy to INTERNAL-HOST-EXAMPLE now", &home, None);
            assert_eq!(hits.len(), 1, "local pattern must block: {hits:?}");
            assert!(
                hits[0].contains("local-pattern") && hits[0].contains("redacted"),
                "hit must name the rule without leaking the match: {hits:?}"
            );
            assert!(
                !hits[0].to_lowercase().contains("internal-host-example"),
                "hit must not echo the matched string: {hits:?}"
            );
            assert!(
                scan_text_with("deploy to the build host now", &home, None).is_empty(),
                "clean text must pass with local patterns configured"
            );
        }

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn scan_uses_passed_home_not_env_and_respects_explicit_patterns() {
        // klaw-lean4 #984 regression, INV-10 pair: a broken pattern file
        // under the passed home (or given explicitly) blocks even clean
        // text, while test isolation ignores the home/env file so unit
        // tests stay independent of the operator's machine.
        let home = temp_dir("home_iso");
        let cfg = home.join(".config/klaw");
        fs::create_dir_all(&cfg).unwrap();
        let bad_file = cfg.join("sensitive-patterns.txt");
        // Python re accepts look-behind; Rust regex rejects it.
        fs::write(&bad_file, "(?<![\\w-])example-user@\n").unwrap();

        let explicit_hits = scan_text_with("clean text", &home, Some(&bad_file));
        assert!(
            explicit_hits.iter().any(|h| h.contains("regex error")),
            "explicit invalid regex must be reported: {explicit_hits:?}"
        );

        if !env_patterns_set() {
            let passed_home_hits = scan_text_with("clean text", &home, None);
            assert!(
                passed_home_hits.iter().any(|h| h.contains("regex error")),
                "scan must read the pattern file from the passed home: {passed_home_hits:?}"
            );
        }

        let isolated_hits =
            with_isolated_local_patterns(|| scan_text_with("clean text", &home, None));
        assert!(
            isolated_hits.is_empty(),
            "isolated scan must ignore env/home pattern file: {isolated_hits:?}"
        );

        // Explicit patterns still apply under isolation.
        let good_file = home.join("good-patterns.txt");
        fs::write(&good_file, "internal-host-example\n").unwrap();
        let explicit_block = with_isolated_local_patterns(|| {
            scan_text_with("see internal-host-example", &home, Some(&good_file))
        });
        assert!(
            !explicit_block.is_empty(),
            "explicit pattern must block under isolation: {explicit_block:?}"
        );
        let explicit_pass = with_isolated_local_patterns(|| {
            scan_text_with("see the build host", &home, Some(&good_file))
        });
        assert!(
            explicit_pass.is_empty(),
            "explicit pattern must pass clean text: {explicit_pass:?}"
        );

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn check_patterns_reports_broken_and_missing_configured_files() {
        // INV-10 pair for --check-patterns: valid and unconfigured-absent
        // pass; broken and configured-but-missing fail.
        let home = temp_dir("check_patterns");
        let good = home.join("good.txt");
        fs::write(&good, "# comment\ninternal-host-example\n").unwrap();
        assert_eq!(check_patterns_in(Some(&good), &home), 0);

        let bad = home.join("bad.txt");
        fs::write(&bad, "(?<![\\w-])example-user@\n").unwrap();
        assert_eq!(check_patterns_in(Some(&bad), &home), 1);

        let missing = home.join("missing.txt");
        assert_eq!(check_patterns_in(Some(&missing), &home), 1);

        if !env_patterns_set() {
            // No default file under this home: unconfigured, not an error.
            assert_eq!(check_patterns_in(None, &home), 0);
        }

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn claude_settings_matcher_covers_mixed_case_github_tools_and_blank_attribution() {
        // klaw-lean4 #994, INV-10 pair: the PreToolUse matcher must catch
        // mixed-case GitHub tool names (otherwise the guard never runs)
        // without catching unrelated tools, and attribution must stay
        // blank for both commit and pr.
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("repo root");
        let text = fs::read_to_string(root.join(".claude/settings.json")).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        let matcher = v["hooks"]["PreToolUse"][0]["matcher"]
            .as_str()
            .expect("matcher string");
        let re = Regex::new(matcher).expect("valid matcher regex");
        for tool in [
            "Bash",
            "mcp__github__create_issue",
            "mcp__GitHub__create_issue",
            "mcp__GITHUB__create_pull_request",
        ] {
            assert!(re.is_match(tool), "matcher {matcher:?} missed {tool}");
        }
        for tool in ["Read", "Write", "mcp__slack__post_message"] {
            assert!(
                !re.is_match(tool),
                "matcher {matcher:?} should not match {tool}"
            );
        }
        assert_eq!(v["attribution"]["commit"], "");
        assert_eq!(v["attribution"]["pr"], "");
        let command = v["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
            .as_str()
            .expect("hook command string");
        assert!(
            command.contains("sensitive-guard"),
            "hook must run the sensitive guard: {command:?}"
        );
    }
}
