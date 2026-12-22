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
            // Empty/absent HOME must not resolve the default pattern file
            // relative to the working directory: checkout contents would
            // then control the gate. Treat as unconfigured.
            _ if home.as_os_str().is_empty() => return (Vec::new(), Vec::new()),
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
    // A UTF-8 BOM would silently disable the first pattern.
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut out = Vec::new();
    let mut errs = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match Regex::new(&format!("(?i){line}")) {
            Ok(rx) => out.push((format!("local-pattern ({fname}:{})", idx + 1), rx)),
            // Never echo the regex error: it embeds the pattern itself,
            // which is exactly what must stay private.
            Err(_) => errs.push(format!(
                "local sensitive-patterns regex error ({fname}:{}): invalid regex (redacted)",
                idx + 1
            )),
        }
    }
    if configured && out.is_empty() && errs.is_empty() {
        // Explicitly configured but zero patterns loaded is a
        // misconfiguration, not a vacuous pass.
        errs.push(format!(
            "local sensitive-patterns list ({fname}) configured but no patterns loaded"
        ));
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
    let valid = matches!(args.len(), 1) && matches!(args[0].as_str(), "--diff" | "--all-files")
        || args.len() == 2 && args[0] == "--text";
    if !valid {
        eprintln!("usage: klaw-gov sensitive-scan [--diff | --all-files | --text <str>]");
        return 2;
    }

    match args[0].as_str() {
        "--text" => {
            let text = args[1].as_str();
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
            let out = Command::new("git")
                .args(["diff", "--cached", "-U0"])
                .output();
            let text = match out {
                Ok(o) => match diff_output_text(o.status.success(), o.status.code(), &o.stdout) {
                    Ok(t) => t,
                    Err(e) => {
                        eprintln!("sensitive-scan: {e}");
                        return 1;
                    }
                },
                Err(e) => {
                    eprintln!("sensitive-scan: git diff failed: {e}");
                    return 1;
                }
            };
            let added = diff_added_text(&text);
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

/// A `git diff` child that exits non-zero (e.g. outside a repository,
/// rc 129 with empty stdout) must fail the scan closed: treating its
/// empty stdout as an empty diff would pass the gate unscanned.
fn diff_output_text(success: bool, code: Option<i32>, stdout: &[u8]) -> Result<String, String> {
    if success {
        Ok(String::from_utf8_lossy(stdout).to_string())
    } else {
        Err(format!(
            "git diff exited with status {} (fail closed)",
            code.map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string())
        ))
    }
}

/// Strip the leading `+` marker from added diff lines so line-start
/// paths and `^...$` local patterns still match (BLK-3).
fn diff_added_text(diff: &str) -> String {
    diff.lines()
        .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
        .map(|l| &l[1..])
        .collect::<Vec<_>>()
        .join("\n")
}

/// Collect decoded strings (keys and values) from a JSON value with real
/// newlines/tabs intact. Scanning re-serialized JSON would escape them
/// and let multiline bodies bypass word-boundary/anchor rules (BLK-1).
/// Only `tool_input` is ever passed here, so envelope metadata
/// (`cwd`/`transcript_path` at the top level) is already excluded by
/// the caller; same-named keys nested inside `tool_input` are tool
/// arguments and must be scanned like any other string.
fn collect_strings(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => items.iter().for_each(|v| collect_strings(v, out)),
        Value::Object(map) => {
            for (k, v) in map {
                out.push(k.clone());
                collect_strings(v, out);
            }
        }
        _ => {}
    }
}

fn is_publish_command(cmd: &str) -> bool {
    // Publish-scoped Bash gating, mirroring klaw-lean4 sensitive_guard:
    // ordinary local commands (cargo test, ls, ...) are not gated.
    static PUBLISH: LazyLock<Regex> = LazyLock::new(|| {
        // Global options before the subcommand (`git -C <path> commit`,
        // `git -c k=v commit`, `gh -R <repo> issue ...`) are valid
        // invocation forms and must not bypass the publish scan.
        Regex::new(
            r"\b(?:gh\s+(?:(?:-R|--repo|--hostname)(?:=\S+|\s+\S+)\s+)*(?:issue|pr|release|gist|discussion|label|api|repo)\b|git\s+(?:(?:-C\s*\S+|-c\s*\S+|--git-dir(?:=\S+|\s+\S+)|--work-tree(?:=\S+|\s+\S+)|--namespace(?:=\S+|\s+\S+)|--exec-path(?:=\S+|\s+\S+)|-p|--paginate|--no-pager|--bare|--literal-pathspecs|--glob-pathspecs|--noglob-pathspecs|--icase-pathspecs|--no-optional-locks)\s+)*(?:commit|tag|notes)\b)",
        )
        .unwrap()
    });
    PUBLISH.is_match(cmd)
}

/// Extract body-file paths from a publish command. Returns
/// (files to inspect, fail_closed) where stdin bodies and command
/// substitutions cannot be inspected and must fail closed.
fn bash_body_files(cmd: &str) -> (Vec<String>, bool) {
    let mut files = Vec::new();
    let mut fail_closed = false;
    if cmd.contains("$(") || cmd.contains('`') {
        fail_closed = true;
    }
    let toks: Vec<&str> = cmd.split_whitespace().collect();
    let mut i = 0;
    while i < toks.len() {
        let tok = toks[i].trim_matches(|c| c == '\'' || c == '"');
        let mut value: Option<String> = None;
        for flag in ["--body-file", "--notes-file", "--file", "--input"] {
            if tok == flag {
                value = toks
                    .get(i + 1)
                    .map(|v| v.trim_matches(|c| c == '\'' || c == '"').to_string());
                i += 1;
                break;
            }
            if let Some(v) = tok.strip_prefix(&format!("{flag}=")) {
                value = Some(v.trim_matches(|c| c == '\'' || c == '"').to_string());
                break;
            }
        }
        // `gh api` field flags: -F/--field reads `@file` values from
        // disk; -f/--raw-field is the raw-string twin. Both spellings
        // (separate token, `--field=...`, attached `-F...`) must have
        // their `@file` bodies inspected.
        let field_value = |v: &str| -> Option<String> {
            let v = v.trim_matches(|c| c == '\'' || c == '"');
            if let Some((_, path)) = v.split_once("=@") {
                Some(path.to_string())
            } else if let Some(path) = v.strip_prefix('@') {
                Some(path.to_string())
            } else {
                None
            }
        };
        if value.is_none() && matches!(tok, "-F" | "-f" | "--field" | "--raw-field") {
            if let Some(v) = toks.get(i + 1) {
                value = field_value(v);
                i += 1;
            }
        }
        if value.is_none() {
            for flag in ["--field=", "--raw-field="] {
                if let Some(rest) = tok.strip_prefix(flag) {
                    value = field_value(rest);
                }
            }
        }
        if value.is_none() {
            for flag in ["-F", "-f"] {
                if let Some(rest) = tok.strip_prefix(flag) {
                    if let Some((_, path)) = rest.split_once("=@") {
                        value = Some(path.to_string());
                    }
                }
            }
        }
        if let Some(path) = value {
            if path == "-" || path.is_empty() {
                fail_closed = true;
            } else {
                files.push(path);
            }
        }
        i += 1;
    }
    (files, fail_closed)
}

/// Guard decision over a decoded hook envelope. Scans only
/// `tool_name` + `tool_input` decoded strings; Bash is publish-scoped
/// with body-file inspection (BLK-1/BLK-2).
fn guard_hits(val: &Value, home: &Path, explicit: Option<&Path>) -> Vec<String> {
    let tool_name = val.get("tool_name").and_then(Value::as_str).unwrap_or("");
    let tool_input = val.get("tool_input").cloned().unwrap_or(Value::Null);
    let mut texts = Vec::new();
    if tool_name == "Bash" {
        let cmd = tool_input
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !is_publish_command(cmd) {
            return Vec::new();
        }
        texts.push(cmd.to_string());
        let (files, fail_closed) = bash_body_files(cmd);
        let mut hits = Vec::new();
        if fail_closed {
            hits.push(
                "publish command body via stdin/command substitution cannot be inspected (fail closed)"
                    .to_string(),
            );
        }
        for f in files {
            match fs::read_to_string(&f) {
                Ok(content) => texts.push(content),
                Err(_) => hits.push(format!(
                    "publish command body file unreadable (fail closed): {f}"
                )),
            }
        }
        for t in &texts {
            hits.extend(scan_text_with(t, home, explicit));
        }
        return hits;
    }
    collect_strings(&tool_input, &mut texts);
    let mut hits = Vec::new();
    for t in &texts {
        hits.extend(scan_text_with(t, home, explicit));
    }
    hits
}

/// PreToolUse hook mode: reads JSON from stdin, fails closed with exit code 2 on error or sensitive match.
/// `sensitive-guard --check-patterns [path]` validates the local pattern file instead (klaw-lean4 #984).
pub fn run_guard(args: &[String]) -> i32 {
    if !args.is_empty() && args[0] == "--check-patterns" {
        if args.len() > 2 {
            eprintln!("usage: klaw-gov sensitive-guard [--check-patterns [path]]");
            return 2;
        }
        return check_patterns(args.get(1).map(Path::new));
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
    let home = std::env::var("HOME").map(PathBuf::from).unwrap_or_default();
    let hits = guard_hits(&val, &home, None);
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

    /// Temp dir addressed by a relative path: tests that embed the
    /// path in a scanned publish command must not depend on TMPDIR
    /// (an operator TMPDIR under a server data path would itself
    /// trip the scanner and fail the clean case).
    fn relative_temp_dir(tag: &str) -> PathBuf {
        let dir = PathBuf::from(format!("target/klaw_gov_sg_{tag}_{}", std::process::id()));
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

    #[test]
    fn guard_scans_decoded_multiline_and_ignores_envelope_metadata() {
        // BLK-1/BLK-2 INV-10 pair: multiline/tab bodies block, clean
        // multiline passes, envelope cwd never blocks local commands.
        with_isolated_local_patterns(|| {
            let tok = ["ghp", "abcdefghijklmnopqrstuvwxyz123456"].join("_");
            let home = Path::new("/nonexistent-home-example");
            let blocked = serde_json::json!({
                "cwd": &["", "data", "example", "klaw-spec"].join("/"),
                "tool_name": "mcp__github__create_issue",
                "tool_input": {"body": format!("header\n{tok}")}
            });
            assert!(!guard_hits(&blocked, home, None).is_empty());
            let tabbed = serde_json::json!({
                "tool_name": "mcp__github__create_issue",
                "tool_input": {"body": format!("\t{tok}")}
            });
            assert!(!guard_hits(&tabbed, home, None).is_empty());
            let clean = serde_json::json!({
                "cwd": &["", "data", "example", "klaw-spec"].join("/"),
                "transcript_path": &["", "data", "example", "transcript.jsonl"].join("/"),
                "tool_name": "Bash",
                "tool_input": {"command": "cargo test --locked --workspace"}
            });
            assert!(guard_hits(&clean, home, None).is_empty());
            let clean_body = serde_json::json!({
                "tool_name": "mcp__github__create_issue",
                "tool_input": {"body": "header\nclean second line"}
            });
            assert!(guard_hits(&clean_body, home, None).is_empty());
        });
    }

    #[test]
    fn guard_publish_body_file_inspected_and_stdin_fails_closed() {
        // BLK-2 INV-10 pair: --body-file contents block, clean file
        // passes, stdin/substitution bodies fail closed.
        with_isolated_local_patterns(|| {
            let dir = relative_temp_dir("body_file");
            let tok = ["ghp", "abcdefghijklmnopqrstuvwxyz123456"].join("_");
            let leak = dir.join("leak.md");
            fs::write(&leak, format!("intro\n{tok}\n")).unwrap();
            let clean = dir.join("clean.md");
            fs::write(&clean, "intro\nclean\n").unwrap();
            let home = Path::new("/nonexistent-home-example");
            let mk = |cmd: String| serde_json::json!({"tool_name": "Bash", "tool_input": {"command": cmd}});
            assert!(!guard_hits(
                &mk(format!(
                    "gh issue create --title t --body-file {}",
                    leak.display()
                )),
                home,
                None
            )
            .is_empty());
            assert!(guard_hits(
                &mk(format!(
                    "gh issue create --title t --body-file {}",
                    clean.display()
                )),
                home,
                None
            )
            .is_empty());
            assert!(
                !guard_hits(&mk("gh pr comment 1 --body-file -".to_string()), home, None)
                    .is_empty()
            );
            assert!(!guard_hits(
                &mk("gh issue create --body \"$(cat x.md)\"".to_string()),
                home,
                None
            )
            .is_empty());
            let _ = fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn diff_added_lines_strip_plus_marker() {
        // BLK-3 INV-10 pair: line-start path and anchored local pattern
        // match after stripping '+', clean added lines pass.
        with_isolated_local_patterns(|| {
            let diff = format!(
                "+++ b/f.txt\n+{}/example/secret\n+clean line\n",
                ["", "data"].join("/")
            );
            let added = diff_added_text(&diff);
            assert_eq!(
                added,
                format!("{}/example/secret\nclean line", ["", "data"].join("/"))
            );
            assert!(!scan_text(&added).is_empty());
            assert!(scan_text(&diff_added_text("+clean\n+also clean\n")).is_empty());
        });
        let dir = temp_dir("diff_anchor");
        let pat = dir.join("p.txt");
        fs::write(&pat, "^secret-host-01$\n").unwrap();
        let added = diff_added_text("+secret-host-01\n");
        assert!(!scan_text_with(&added, &dir, Some(&pat)).is_empty());
        assert!(scan_text_with("other-host", &dir, Some(&pat)).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_rejects_unknown_and_extra_args() {
        // validNB-1: exact arg shapes only.
        assert_eq!(run_guard(&["--foo".into(), "--check-patterns".into()]), 2);
        assert_eq!(
            run_guard(&["--check-patterns".into(), "x.txt".into(), "--extra".into()]),
            2
        );
        assert_eq!(run_scan(&["--text".into()]), 2);
        assert_eq!(
            run_scan(&["--text".into(), "clean".into(), "extra".into()]),
            2
        );
        assert_eq!(run_scan(&["--diff".into(), "extra".into()]), 2);
    }

    #[test]
    fn pattern_file_bom_empty_and_error_redaction() {
        // validNB-3/4/5 INV-10 pairs.
        let dir = temp_dir("bom_empty");
        let bom = dir.join("bom.txt");
        fs::write(&bom, "\u{feff}bom-host-example\nsecond-host-example\n").unwrap();
        assert!(!scan_text_with("see bom-host-example", &dir, Some(&bom)).is_empty());
        assert!(scan_text_with("see clean host", &dir, Some(&bom)).is_empty());

        let empty = dir.join("empty.txt");
        fs::write(&empty, "# only comments\n\n").unwrap();
        assert_eq!(check_patterns_in(Some(&empty), &dir), 1);
        assert!(!scan_text_with("clean", &dir, Some(&empty)).is_empty());

        let bad = dir.join("bad.txt");
        fs::write(&bad, "(?<![\\w-])example-user@\n").unwrap();
        let hits = scan_text_with("clean", &dir, Some(&bad));
        assert!(hits.iter().any(|h| h.contains("regex error")));
        assert!(
            !hits.iter().any(|h| h.contains("example-user")),
            "regex error must not echo pattern: {hits:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_child_failure_fails_closed_not_empty_diff() {
        // BLK-1 INV-10 pair: a failing `git diff` (rc 129, empty
        // stdout) is an error, never an empty/clean diff; a successful
        // child (empty or not) yields its stdout.
        assert!(diff_output_text(false, Some(129), b"").is_err());
        assert!(diff_output_text(false, None, b"partial").is_err());
        assert_eq!(diff_output_text(true, Some(0), b"").unwrap(), "");
        assert_eq!(
            diff_output_text(true, Some(0), b"+clean line\n").unwrap(),
            "+clean line\n"
        );
    }

    #[test]
    fn guard_gh_api_field_file_bodies_inspected() {
        // BLK-2 INV-10 pair: --field/--raw-field `@file` bodies block
        // on a leak in every spelling, clean files pass, stdin fails
        // closed.
        with_isolated_local_patterns(|| {
            let dir = relative_temp_dir("field_file");
            let tok = ["ghp", "abcdefghijklmnopqrstuvwxyz123456"].join("_");
            let leak = dir.join("leak.md");
            fs::write(&leak, format!("intro\n{tok}\n")).unwrap();
            let clean = dir.join("clean.md");
            fs::write(&clean, "intro\nclean\n").unwrap();
            let home = Path::new("/nonexistent-home-example");
            let mk = |cmd: String| serde_json::json!({"tool_name": "Bash", "tool_input": {"command": cmd}});
            for cmd in [
                format!("gh api repos/o/r/issues --field body=@{}", leak.display()),
                format!("gh api repos/o/r/issues --field=body=@{}", leak.display()),
                format!(
                    "gh api repos/o/r/issues --raw-field body=@{}",
                    leak.display()
                ),
                format!("gh api repos/o/r/issues -F body=@{}", leak.display()),
            ] {
                assert!(
                    !guard_hits(&mk(cmd.clone()), home, None).is_empty(),
                    "field file leak must block: {cmd}"
                );
            }
            assert!(guard_hits(
                &mk(format!(
                    "gh api repos/o/r/issues --field body=@{}",
                    clean.display()
                )),
                home,
                None
            )
            .is_empty());
            assert!(guard_hits(
                &mk("gh api repos/o/r/issues --field title=clean".to_string()),
                home,
                None
            )
            .is_empty());
            assert!(
                !guard_hits(
                    &mk("gh api repos/o/r/issues --field body=@-".to_string()),
                    home,
                    None
                )
                .is_empty(),
                "stdin field body must fail closed"
            );
            let _ = fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn publish_command_global_options_do_not_bypass() {
        // BLK-3 INV-10 pair: git/gh global options before the publish
        // subcommand still gate; non-publish subcommands stay ungated.
        for cmd in [
            "git commit -m x",
            "git -C /tmp/example commit -m x",
            "git -C/tmp/example commit -m x",
            "git -c user.name=example commit -m x",
            "git --git-dir=/tmp/example/.git commit -m x",
            "git --work-tree /tmp/example tag v1",
            "git --no-pager -C /tmp/example notes add -m x",
            "gh -R o/r issue create --title t",
            "gh --repo=o/r pr comment 1 --body x",
        ] {
            assert!(is_publish_command(cmd), "must gate: {cmd}");
        }
        for cmd in [
            "git -C /tmp/example status",
            "git -C /tmp/example log --oneline",
            "git diff --cached",
            "gh -R o/r run list",
            "cargo test --locked --workspace",
        ] {
            assert!(!is_publish_command(cmd), "must not gate: {cmd}");
        }
        // End to end: a leak in a `git -C ... commit` message blocks,
        // a clean one passes.
        with_isolated_local_patterns(|| {
            let tok = ["ghp", "abcdefghijklmnopqrstuvwxyz123456"].join("_");
            let home = Path::new("/nonexistent-home-example");
            let mk = |cmd: String| serde_json::json!({"tool_name": "Bash", "tool_input": {"command": cmd}});
            assert!(!guard_hits(
                &mk(format!("git -C /tmp/example commit -m {tok}")),
                home,
                None
            )
            .is_empty());
            assert!(guard_hits(
                &mk("git -C /tmp/example commit -m clean".to_string()),
                home,
                None
            )
            .is_empty());
        });
    }

    #[test]
    fn guard_scans_nested_cwd_and_transcript_path_in_tool_input() {
        // validNB-1 INV-10 pair: envelope cwd/transcript_path are
        // excluded by the caller, but same-named keys nested inside
        // tool_input are tool arguments and must block on a leak
        // while clean nested values pass.
        with_isolated_local_patterns(|| {
            let home = Path::new("/nonexistent-home-example");
            let leak = ["", "data", "example", "secret"].join("/");
            for key in ["cwd", "transcript_path"] {
                let blocked = serde_json::json!({
                    "tool_name": "mcp__github__create_issue",
                    "tool_input": {"body": "clean", "meta": {key: leak}}
                });
                assert!(
                    !guard_hits(&blocked, home, None).is_empty(),
                    "nested {key} leak must block"
                );
                let clean = serde_json::json!({
                    "cwd": leak,
                    "transcript_path": leak,
                    "tool_name": "mcp__github__create_issue",
                    "tool_input": {"body": "clean", "meta": {key: "relative/path"}}
                });
                assert!(
                    guard_hits(&clean, home, None).is_empty(),
                    "envelope {key} and clean nested {key} must pass"
                );
            }
        });
    }

    #[test]
    fn empty_home_never_reads_cwd_relative_patterns() {
        // validNB-2: empty home is unconfigured, not cwd-relative.
        if !env_patterns_set() {
            let hits = scan_text_with("clean text", Path::new(""), None);
            assert!(hits.is_empty(), "empty HOME must be unconfigured: {hits:?}");
        }
    }
}
