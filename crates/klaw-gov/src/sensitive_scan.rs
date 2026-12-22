use regex::Regex;
use serde_json::Value;
use std::ffi::OsStr;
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

const FILE_FLAGS: &[&str] = &["--body-file", "--notes-file", "--file", "--input"];
const FIELD_FLAGS: &[&str] = &["-F", "-f", "--field", "--raw-field"];
const MAX_FILE_READ: u64 = 2_000_000;
const GIT_PUBLISH: &[&str] = &["commit", "tag", "notes"];
const GH_SCOPED_RESOURCES: &[&str] = &[
    "issue",
    "pr",
    "release",
    "gist",
    "discussion",
    "label",
    "repo",
];
const GH_READONLY_ACTIONS: &[&str] = &[
    "view",
    "list",
    "status",
    "checks",
    "diff",
    "checkout",
    "download",
    "verify",
    "verify-asset",
    "clone",
    "sync",
    "gitignore",
    "license",
    "credits",
    "help",
];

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
/// `$HOME/.config/klaw/sensitive-patterns.txt` under the passed `home` (only
/// when `home` is an absolute path). Absence of the unconfigured default file
/// means "not configured" and is not an error; a configured file that is
/// missing/unreadable, or a line that is not a valid regex, is returned as a
/// blocking error so callers fail closed instead of silently scanning without
/// the local rules.
fn local_patterns(explicit: Option<&Path>, home: &Path) -> (Vec<(String, Regex)>, Vec<String>) {
    #[cfg(test)]
    if explicit.is_none() && IGNORE_ENV_LOCAL_PATTERNS.with(|c| c.get()) {
        return (Vec::new(), Vec::new());
    }
    let env_val = std::env::var_os("KLAW_SENSITIVE_PATTERNS");
    local_patterns_from(explicit, env_val.as_deref(), home)
}

fn local_patterns_from(
    explicit: Option<&Path>,
    env_patterns: Option<&OsStr>,
    home: &Path,
) -> (Vec<(String, Regex)>, Vec<String>) {
    let (path, configured) = match explicit {
        Some(p) => (p.to_path_buf(), true),
        None => match env_patterns {
            Some(v) if !v.is_empty() => (PathBuf::from(v), true),
            // Empty, absent, or relative HOME (e.g. `HOME=""` or `HOME="."`)
            // must never resolve the default pattern file relative to the
            // working directory: checkout contents would then control the gate.
            _ if !home.is_absolute() => return (Vec::new(), Vec::new()),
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

#[cfg(test)]
fn scan_text_with_env(
    text: &str,
    home: &Path,
    env_patterns: Option<&OsStr>,
    explicit: Option<&Path>,
) -> Vec<String> {
    let (patterns, mut hits) = local_patterns_from(explicit, env_patterns, home);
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum ShellTok {
    Word(String),
    Op(String),
    Heredoc { body: String, quoted_delim: bool },
}

#[derive(Debug)]
struct ParsedShell {
    toks: Vec<ShellTok>,
    unclosed_quote: bool,
    unquoted_subst: bool,
}

fn has_unquoted_subst_in_heredoc(body: &str) -> bool {
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '`' => return true,
            '$' if chars.peek() == Some(&'(') => return true,
            _ => {}
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShellQuote {
    Single,
    Double,
    AnsiC,
}

fn flush_ansi_bytes(ansi_bytes: &mut Vec<u8>, ansi_nul_seen: bool, cur: &mut String) {
    if ansi_bytes.is_empty() {
        return;
    }
    if !ansi_nul_seen {
        cur.push_str(&String::from_utf8_lossy(ansi_bytes));
    }
    ansi_bytes.clear();
}

/// Quote-, comment-, operator-, ANSI-C (`$'...'`), line-continuation (`\<newline>`),
/// and heredoc-aware POSIX/Bash shell tokenizer.
///
/// Propagated and hardened from `klaw-lean4` `sensitive_guard` (#719/#984/#994):
/// - Single-quoted text (`'...'`) never triggers command-substitution checks,
///   so markdown backticks like `git commit -m 'fix \`klaw-gov\`'` pass cleanly.
/// - ANSI-C quoted strings (`$'...'`) decode `\xHH`, `\NNN`, `\uHHHH`, `\UHHHHHHHH`,
///   `\cX`, and standard C escapes (matching Bash `ansiexpand` NUL truncation) so
///   hex/octal-encoded markers or flags cannot evade inspection.
/// - Unquoted and double-quoted `\<newline>` continuations fold tokens across lines
///   instead of splitting segments prematurely.
/// - Double-quoted apostrophes (`"don't $(...)"`) and word-initial `#` comments
///   do not desynchronize quote tracking.
/// - Unquoted `;`, `&`, `|`, `(`, `)`, `\n`, and redirections (`<`, `>`, `<<`,
///   `<<-`, `<<<`) are split as `ShellTok::Op` tokens so `--body-file clean.md; echo ok`
///   and `gh pr comment 33 -F - < leak.md` parse accurately.
fn parse_shell(cmd: &str) -> ParsedShell {
    let mut toks = Vec::new();
    let mut cur = String::new();
    let mut word_started = false;
    let mut quote: Option<ShellQuote> = None;
    let mut ansi_bytes: Vec<u8> = Vec::new();
    let mut ansi_nul_seen = false;
    let mut unquoted_subst = false;

    let lines: Vec<&str> = cmd.split('\n').collect();
    let mut line_idx = 0usize;
    let mut pending_heredocs: Vec<(String, bool, bool)> = Vec::new();

    while line_idx < lines.len() {
        let line = lines[line_idx];
        let mut chars = line.chars().peekable();
        let mut line_continued = false;
        while let Some(c) = chars.next() {
            match quote {
                Some(ShellQuote::Single) => {
                    if c == '\'' {
                        quote = None;
                    } else {
                        cur.push(c);
                    }
                }
                Some(ShellQuote::AnsiC) => {
                    if c == '\'' {
                        flush_ansi_bytes(&mut ansi_bytes, ansi_nul_seen, &mut cur);
                        ansi_nul_seen = false;
                        quote = None;
                    } else if c == '\\' {
                        match chars.next() {
                            Some('a') => ansi_bytes.push(0x07),
                            Some('b') => ansi_bytes.push(0x08),
                            Some('e' | 'E') => ansi_bytes.push(0x1b),
                            Some('f') => ansi_bytes.push(0x0c),
                            Some('n') => ansi_bytes.push(b'\n'),
                            Some('r') => ansi_bytes.push(b'\r'),
                            Some('t') => ansi_bytes.push(b'\t'),
                            Some('v') => ansi_bytes.push(0x0b),
                            Some(esc @ ('\\' | '\'' | '"' | '?')) => ansi_bytes.push(esc as u8),
                            Some(d @ '0'..='7') => {
                                let mut val = d as u32 - '0' as u32;
                                for _ in 0..2 {
                                    if let Some(&nd) = chars.peek() {
                                        if ('0'..='7').contains(&nd) {
                                            chars.next();
                                            val = (val << 3) | (nd as u32 - '0' as u32);
                                            continue;
                                        }
                                    }
                                    break;
                                }
                                let byte = (val & 0xff) as u8;
                                if byte == 0 {
                                    flush_ansi_bytes(&mut ansi_bytes, ansi_nul_seen, &mut cur);
                                    ansi_nul_seen = true;
                                } else if !ansi_nul_seen {
                                    ansi_bytes.push(byte);
                                }
                            }
                            Some('x') => {
                                let mut val = 0u32;
                                let mut count = 0usize;
                                for _ in 0..2 {
                                    if let Some(&nh) = chars.peek() {
                                        if let Some(d) = nh.to_digit(16) {
                                            chars.next();
                                            val = (val << 4) | d;
                                            count += 1;
                                            continue;
                                        }
                                    }
                                    break;
                                }
                                if count == 0 {
                                    flush_ansi_bytes(&mut ansi_bytes, ansi_nul_seen, &mut cur);
                                    if !ansi_nul_seen {
                                        cur.push_str("\\x");
                                    }
                                } else if (val & 0xff) == 0 {
                                    flush_ansi_bytes(&mut ansi_bytes, ansi_nul_seen, &mut cur);
                                    ansi_nul_seen = true;
                                } else if !ansi_nul_seen {
                                    ansi_bytes.push((val & 0xff) as u8);
                                }
                            }
                            Some(u_kind @ ('u' | 'U')) => {
                                let max_d = if u_kind == 'u' { 4 } else { 8 };
                                let mut val = 0u32;
                                let mut count = 0usize;
                                for _ in 0..max_d {
                                    if let Some(&nh) = chars.peek() {
                                        if let Some(d) = nh.to_digit(16) {
                                            chars.next();
                                            val = (val << 4) | d;
                                            count += 1;
                                            continue;
                                        }
                                    }
                                    break;
                                }
                                flush_ansi_bytes(&mut ansi_bytes, ansi_nul_seen, &mut cur);
                                if count == 0 {
                                    if !ansi_nul_seen {
                                        cur.push('\\');
                                        cur.push(u_kind);
                                    }
                                } else if val == 0 {
                                    ansi_nul_seen = true;
                                } else if !ansi_nul_seen {
                                    cur.push(char::from_u32(val).unwrap_or('\u{FFFD}'));
                                }
                            }
                            Some('c') => match chars.next() {
                                Some(ctrl) => {
                                    if ctrl == '\\' && chars.peek() == Some(&'\\') {
                                        chars.next();
                                    }
                                    let byte = (ctrl as u8) & 0x1f;
                                    if byte == 0 {
                                        flush_ansi_bytes(&mut ansi_bytes, ansi_nul_seen, &mut cur);
                                        ansi_nul_seen = true;
                                    } else if !ansi_nul_seen {
                                        ansi_bytes.push(byte);
                                    }
                                }
                                None => {
                                    flush_ansi_bytes(&mut ansi_bytes, ansi_nul_seen, &mut cur);
                                    if !ansi_nul_seen {
                                        cur.push_str("\\c");
                                    }
                                }
                            },
                            Some(other) => {
                                flush_ansi_bytes(&mut ansi_bytes, ansi_nul_seen, &mut cur);
                                if !ansi_nul_seen {
                                    cur.push('\\');
                                    cur.push(other);
                                }
                            }
                            None => {
                                flush_ansi_bytes(&mut ansi_bytes, ansi_nul_seen, &mut cur);
                                if !ansi_nul_seen {
                                    cur.push('\\');
                                }
                            }
                        }
                    } else {
                        flush_ansi_bytes(&mut ansi_bytes, ansi_nul_seen, &mut cur);
                        if !ansi_nul_seen {
                            cur.push(c);
                        }
                    }
                }
                Some(ShellQuote::Double) => {
                    if c == '"' {
                        quote = None;
                    } else if c == '\\' {
                        if let Some(n) = chars.next() {
                            if !matches!(n, '$' | '`' | '"' | '\\') {
                                cur.push('\\');
                            }
                            cur.push(n);
                        } else if line_idx + 1 < lines.len() {
                            line_continued = true;
                        }
                    } else {
                        if c == '`' || (c == '$' && chars.peek() == Some(&'(')) {
                            unquoted_subst = true;
                        }
                        cur.push(c);
                    }
                }
                None => {
                    if c == '#' && !word_started {
                        // Unquoted word-initial `#` begins a comment through end of line.
                        break;
                    } else if c == '\'' {
                        word_started = true;
                        quote = Some(ShellQuote::Single);
                    } else if c == '"' {
                        word_started = true;
                        quote = Some(ShellQuote::Double);
                    } else if c == '$' && chars.peek() == Some(&'\'') {
                        chars.next();
                        word_started = true;
                        ansi_nul_seen = false;
                        quote = Some(ShellQuote::AnsiC);
                    } else if c == '$' && chars.peek() == Some(&'"') {
                        chars.next();
                        word_started = true;
                        quote = Some(ShellQuote::Double);
                    } else if c == '\\' {
                        if let Some(n) = chars.next() {
                            word_started = true;
                            cur.push(n);
                        } else if line_idx + 1 < lines.len() {
                            line_continued = true;
                        }
                    } else if c.is_whitespace() {
                        if word_started {
                            toks.push(ShellTok::Word(std::mem::take(&mut cur)));
                            word_started = false;
                        }
                    } else if matches!(c, ';' | '&' | '|' | '(' | ')') {
                        if word_started {
                            toks.push(ShellTok::Word(std::mem::take(&mut cur)));
                            word_started = false;
                        }
                        let mut op = String::from(c);
                        if matches!(c, '&' | '|') {
                            while chars.peek() == Some(&c) {
                                op.push(chars.next().unwrap());
                            }
                        }
                        toks.push(ShellTok::Op(op));
                    } else if c == '<' || c == '>' {
                        // Leading numeric fd (e.g. `2>&1`, `0<file`) belongs to the redirection.
                        if word_started {
                            if !cur.is_empty() && cur.bytes().all(|b| b.is_ascii_digit()) {
                                cur.clear();
                            } else {
                                toks.push(ShellTok::Word(std::mem::take(&mut cur)));
                            }
                            word_started = false;
                        }
                        if chars.peek() == Some(&'(') {
                            // Process substitution `<(...)` / `>(...)` cannot be inspected statically.
                            chars.next();
                            unquoted_subst = true;
                            toks.push(ShellTok::Op(format!("{c}(")));
                            continue;
                        }
                        let mut op = String::from(c);
                        if c == '<' && chars.peek() == Some(&'<') {
                            op.push(chars.next().unwrap());
                            if chars.peek() == Some(&'<') {
                                op.push(chars.next().unwrap());
                                toks.push(ShellTok::Op(op));
                                continue;
                            }
                            let strip_tabs = if chars.peek() == Some(&'-') {
                                op.push(chars.next().unwrap());
                                true
                            } else {
                                false
                            };
                            toks.push(ShellTok::Op(op));
                            // Parse heredoc delimiter word on the same line.
                            while let Some(&ws) = chars.peek() {
                                if ws == ' ' || ws == '\t' {
                                    chars.next();
                                } else {
                                    break;
                                }
                            }
                            let mut delim = String::new();
                            let mut delim_quoted = false;
                            let mut dq: Option<char> = None;
                            while let Some(&dc) = chars.peek() {
                                match dq {
                                    Some(qch) => {
                                        chars.next();
                                        if dc == qch {
                                            dq = None;
                                        } else if qch == '"' && dc == '\\' {
                                            if let Some(esc) = chars.next() {
                                                delim.push(esc);
                                            }
                                        } else {
                                            delim.push(dc);
                                        }
                                    }
                                    None => {
                                        if dc.is_whitespace()
                                            || matches!(dc, ';' | '&' | '|' | '<' | '>' | '(' | ')')
                                        {
                                            break;
                                        }
                                        chars.next();
                                        if dc == '$' && matches!(chars.peek(), Some(&'\'') | Some(&'"')) {
                                            let qnext = chars.next().unwrap();
                                            delim_quoted = true;
                                            dq = Some(qnext);
                                        } else if dc == '\'' || dc == '"' {
                                            delim_quoted = true;
                                            dq = Some(dc);
                                        } else if dc == '\\' {
                                            delim_quoted = true;
                                            if let Some(esc) = chars.next() {
                                                delim.push(esc);
                                            }
                                        } else {
                                            delim.push(dc);
                                        }
                                    }
                                }
                            }
                            if dq.is_some() {
                                unquoted_subst = true;
                            }
                            toks.push(ShellTok::Word(delim.clone()));
                            if !delim.is_empty() {
                                pending_heredocs.push((delim, delim_quoted, strip_tabs));
                            }
                            continue;
                        }
                        if (c == '>' && matches!(chars.peek(), Some(&'>') | Some(&'|')))
                            || chars.peek() == Some(&'&')
                        {
                            op.push(chars.next().unwrap());
                        }
                        toks.push(ShellTok::Op(op));
                    } else {
                        word_started = true;
                        if c == '`' || (c == '$' && chars.peek() == Some(&'(')) {
                            unquoted_subst = true;
                        }
                        cur.push(c);
                    }
                }
            }
        }

        if line_idx + 1 < lines.len() {
            if line_continued {
                // POSIX `\<newline>` continuation outside `'...'` / `$'...'`: fold directly into next line.
            } else if let Some(qmode) = quote {
                if qmode == ShellQuote::AnsiC {
                    flush_ansi_bytes(&mut ansi_bytes, ansi_nul_seen, &mut cur);
                    if !ansi_nul_seen {
                        cur.push('\n');
                    }
                } else {
                    cur.push('\n');
                }
            } else {
                if word_started {
                    toks.push(ShellTok::Word(std::mem::take(&mut cur)));
                    word_started = false;
                }
                if !pending_heredocs.is_empty() {
                    let heredocs = std::mem::take(&mut pending_heredocs);
                    for (delim, delim_quoted, strip_tabs) in heredocs {
                        let mut body_lines = Vec::new();
                        let mut closed = false;
                        while line_idx + 1 < lines.len() {
                            line_idx += 1;
                            let hline = lines[line_idx];
                            let cmp = if strip_tabs {
                                hline.trim_start_matches('\t')
                            } else {
                                hline
                            };
                            if cmp == delim {
                                closed = true;
                                break;
                            }
                            body_lines.push(hline);
                        }
                        let body = body_lines.join("\n");
                        if !closed || (!delim_quoted && has_unquoted_subst_in_heredoc(&body)) {
                            unquoted_subst = true;
                        }
                        toks.push(ShellTok::Heredoc {
                            body,
                            quoted_delim: delim_quoted,
                        });
                    }
                }
                toks.push(ShellTok::Op("\n".to_string()));
            }
        }
        line_idx += 1;
    }

    if quote == Some(ShellQuote::AnsiC) {
        flush_ansi_bytes(&mut ansi_bytes, ansi_nul_seen, &mut cur);
    }
    if word_started {
        toks.push(ShellTok::Word(cur));
    }
    if !pending_heredocs.is_empty() {
        unquoted_subst = true;
    }

    ParsedShell {
        toks,
        unclosed_quote: quote.is_some(),
        unquoted_subst,
    }
}

fn command_basename(tok: &str) -> &str {
    tok.rsplit('/').next().unwrap_or(tok)
}

fn is_valid_shell_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn split_shell_assignment(tok: &str) -> Option<(&str, &str)> {
    let (raw_name, val) = tok.split_once('=')?;
    let base = raw_name.strip_suffix('+').unwrap_or(raw_name);
    let ident = match base.split_once('[') {
        Some((id, rest)) if rest.ends_with(']') => id,
        Some(_) => return None,
        None => base,
    };
    is_valid_shell_ident(ident).then_some((ident, val))
}

fn is_env_assignment(tok: &str) -> bool {
    let Some((raw_name, _)) = tok.split_once('=') else {
        return false;
    };
    let base = raw_name.strip_suffix('+').unwrap_or(raw_name);
    is_valid_shell_ident(base)
}

fn is_local_path_env_var(name: &str) -> bool {
    matches!(
        name,
        "PATH"
            | "HOME"
            | "TMPDIR"
            | "PWD"
            | "OLDPWD"
            | "CARGO_TARGET_DIR"
            | "GIT_DIR"
            | "GIT_WORK_TREE"
    )
}

fn record_var_assignment(
    tok: &str,
    texts: &mut Vec<String>,
    assigned_vals: &mut Vec<String>,
) {
    if let Some((ident, val)) = split_shell_assignment(tok) {
        if !is_local_path_env_var(ident) {
            texts.push(val.to_string());
            assigned_vals.push(val.to_string());
        }
    }
}

fn is_separator_op(op: &str) -> bool {
    matches!(op, ";" | "&" | "&&" | "||" | "|" | "|&" | "\n" | "(" | ")")
}

fn is_redirection_op(op: &str) -> bool {
    matches!(
        op,
        "<" | ">" | ">>" | ">|" | "<<" | "<<-" | "<<<" | ">&" | "<&"
    )
}

/// Extract command-argument words from a shell segment together with their
/// indices in `seg`, skipping redirection operators and their target words so
/// leading redirections (e.g. `</dev/null gh pr comment ...`) cannot disguise
/// a publish command.
fn segment_command_words(seg: &[ShellTok]) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < seg.len() {
        match &seg[idx] {
            ShellTok::Op(op) if is_redirection_op(op) => {
                if matches!(seg.get(idx + 1), Some(ShellTok::Word(_))) {
                    idx += 2;
                } else {
                    idx += 1;
                }
            }
            ShellTok::Word(w) => {
                out.push((idx, w.as_str()));
                idx += 1;
            }
            _ => {
                idx += 1;
            }
        }
    }
    out
}

/// Skip `gh` persistent global options (`-R`/`--repo`/`-H`/`--hostname` in
/// separate, `=`, or attached short-flag spellings).
fn skip_gh_global_opts(words: &[&str], mut j: usize) -> usize {
    while j < words.len() {
        let w = words[j];
        if matches!(w, "-R" | "--repo" | "-H" | "--hostname") {
            j += 2;
        } else if w.starts_with("--repo=")
            || w.starts_with("--hostname=")
            || (w.starts_with("-R") && w.len() > 2)
            || (w.starts_with("-H") && w.len() > 2)
        {
            j += 1;
        } else {
            break;
        }
    }
    j
}

/// Skip `git` global options before the subcommand (`-C <dir>`, `-C<dir>`,
/// `-c <k=v>`, `-c<k=v>`, `--git-dir`, `--work-tree`, `--namespace`,
/// `--exec-path`, `--config-env`, and boolean flags).
fn skip_git_global_opts(words: &[&str], mut j: usize) -> usize {
    while j < words.len() {
        let w = words[j];
        if matches!(
            w,
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env"
        ) {
            j += 2;
        } else if w == "--exec-path" {
            if words
                .get(j + 1)
                .is_some_and(|n| n.starts_with('/') || n.starts_with('.'))
            {
                j += 2;
            } else {
                j += 1;
            }
        } else if (w.starts_with("-C") && w.len() > 2)
            || (w.starts_with("-c") && w.len() > 2)
            || w.starts_with("--git-dir=")
            || w.starts_with("--work-tree=")
            || w.starts_with("--namespace=")
            || w.starts_with("--exec-path=")
            || w.starts_with("--config-env=")
            || matches!(
                w,
                "-p"
                    | "-P"
                    | "--paginate"
                    | "--no-pager"
                    | "--no-replace-objects"
                    | "--bare"
                    | "--literal-pathspecs"
                    | "--glob-pathspecs"
                    | "--noglob-pathspecs"
                    | "--icase-pathspecs"
                    | "--no-optional-locks"
                    | "--no-lazy-fetch"
            )
        {
            j += 1;
        } else {
            break;
        }
    }
    j
}

#[derive(Debug, Default)]
struct PrefixScan<'a> {
    cmd_start: usize,
    chdir_ops: Vec<(usize, Option<usize>, &'a str)>,
    assign_indices: Vec<(usize, &'a str, &'a str)>,
    wrapper_strip_indices: Vec<usize>,
    uses_xargs: bool,
}

/// Walk compound-command prefixes (`{`, `}`, `!`, `if`, `then`, `elif`, `else`,
/// `while`, `until`, `do`, `function f {`, `coproc`), inline `K=V`/`K+=V`
/// assignments, and command wrappers (`env`, `sudo`, `timeout`, `nice`,
/// `command`, `builtin`, `exec`, `nohup`, `time`, `stdbuf`, `setsid`, `ionice`,
/// `xargs`) to locate the real invoked program and record wrapper directory /
/// environment effects.
fn scan_cmd_prefix<'a>(cmd_words: &[(usize, &'a str)]) -> PrefixScan<'a> {
    let mut out = PrefixScan::default();
    let mut i = 0usize;
    while i < cmd_words.len() {
        let (seg_i, w) = cmd_words[i];
        if is_env_assignment(w) {
            if let Some((k, v)) = split_shell_assignment(w) {
                out.assign_indices.push((seg_i, k, v));
            }
            i += 1;
            continue;
        }
        if matches!(
            w,
            "{" | "}" | "!" | "then" | "do" | "else" | "if" | "elif" | "while" | "until"
        ) {
            out.wrapper_strip_indices.push(seg_i);
            i += 1;
            continue;
        }
        if w == "function" {
            if cmd_words.get(i + 2).is_some_and(|&(_, t)| t == "{") {
                out.wrapper_strip_indices.push(seg_i);
                out.wrapper_strip_indices.push(cmd_words[i + 1].0);
                out.wrapper_strip_indices.push(cmd_words[i + 2].0);
                i += 3;
                continue;
            }
            if cmd_words.get(i + 1).is_some_and(|&(_, t)| t == "{") {
                out.wrapper_strip_indices.push(seg_i);
                out.wrapper_strip_indices.push(cmd_words[i + 1].0);
                i += 2;
                continue;
            }
        }
        if w == "coproc" {
            out.wrapper_strip_indices.push(seg_i);
            if cmd_words.get(i + 2).is_some_and(|&(_, t)| t == "{") {
                out.wrapper_strip_indices.push(cmd_words[i + 1].0);
                out.wrapper_strip_indices.push(cmd_words[i + 2].0);
                i += 3;
            } else {
                i += 1;
            }
            continue;
        }
        match command_basename(w) {
            "command" | "builtin" | "nohup" | "time" | "setsid" => {
                out.wrapper_strip_indices.push(seg_i);
                i += 1;
                while i < cmd_words.len() && cmd_words[i].1.starts_with('-') {
                    let flag_seg = cmd_words[i].0;
                    let flag = cmd_words[i].1;
                    out.wrapper_strip_indices.push(flag_seg);
                    i += 1;
                    if flag == "--" {
                        break;
                    }
                }
            }
            "exec" => {
                out.wrapper_strip_indices.push(seg_i);
                i += 1;
                while i < cmd_words.len() && cmd_words[i].1.starts_with('-') {
                    let (f_seg, flag) = cmd_words[i];
                    out.wrapper_strip_indices.push(f_seg);
                    if flag == "--" {
                        i += 1;
                        break;
                    }
                    if flag == "-a" {
                        if let Some(&(n_seg, _)) = cmd_words.get(i + 1) {
                            out.wrapper_strip_indices.push(n_seg);
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            }
            "env" => {
                out.wrapper_strip_indices.push(seg_i);
                i += 1;
                while i < cmd_words.len() {
                    let (f_seg, tok) = cmd_words[i];
                    if tok == "--" {
                        out.wrapper_strip_indices.push(f_seg);
                        i += 1;
                        break;
                    }
                    if matches!(tok, "-u" | "--unset" | "-S" | "--split-string" | "-a" | "--argv0")
                    {
                        out.wrapper_strip_indices.push(f_seg);
                        if let Some(&(n_seg, _)) = cmd_words.get(i + 1) {
                            out.wrapper_strip_indices.push(n_seg);
                        }
                        i += 2;
                    } else if matches!(tok, "-C" | "--chdir") {
                        let nxt = cmd_words.get(i + 1).copied();
                        out.chdir_ops.push((
                            f_seg,
                            nxt.map(|(ns, _)| ns),
                            nxt.map(|(_, d)| d).unwrap_or(""),
                        ));
                        i += 2;
                    } else if let Some(dir) = tok
                        .strip_prefix("-C")
                        .filter(|r| !r.is_empty())
                        .or_else(|| tok.strip_prefix("--chdir="))
                    {
                        out.chdir_ops.push((f_seg, None, dir));
                        i += 1;
                    } else if is_env_assignment(tok) {
                        if let Some((k, v)) = split_shell_assignment(tok) {
                            out.assign_indices.push((f_seg, k, v));
                        }
                        i += 1;
                    } else if tok.starts_with('-') {
                        out.wrapper_strip_indices.push(f_seg);
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            "sudo" => {
                out.wrapper_strip_indices.push(seg_i);
                i += 1;
                while i < cmd_words.len() && cmd_words[i].1.starts_with('-') {
                    let (f_seg, flag) = cmd_words[i];
                    if flag == "--" {
                        out.wrapper_strip_indices.push(f_seg);
                        i += 1;
                        break;
                    }
                    if matches!(flag, "-D" | "--chdir") {
                        let nxt = cmd_words.get(i + 1).copied();
                        out.chdir_ops.push((
                            f_seg,
                            nxt.map(|(ns, _)| ns),
                            nxt.map(|(_, d)| d).unwrap_or(""),
                        ));
                        i += 2;
                    } else if let Some(dir) = flag
                        .strip_prefix("-D")
                        .filter(|r| !r.is_empty())
                        .or_else(|| flag.strip_prefix("--chdir="))
                    {
                        out.chdir_ops.push((f_seg, None, dir));
                        i += 1;
                    } else if matches!(
                        flag,
                        "-u"
                            | "--user"
                            | "-g"
                            | "--group"
                            | "-h"
                            | "--host"
                            | "-p"
                            | "--prompt"
                            | "-r"
                            | "--role"
                            | "-t"
                            | "--type"
                            | "-U"
                            | "--other-user"
                            | "-C"
                            | "--close-from"
                            | "-R"
                            | "--chroot"
                            | "-T"
                            | "--command-timeout"
                    ) {
                        out.wrapper_strip_indices.push(f_seg);
                        if let Some(&(n_seg, _)) = cmd_words.get(i + 1) {
                            out.wrapper_strip_indices.push(n_seg);
                        }
                        i += 2;
                    } else {
                        out.wrapper_strip_indices.push(f_seg);
                        i += 1;
                    }
                }
            }
            "timeout" => {
                out.wrapper_strip_indices.push(seg_i);
                i += 1;
                while i < cmd_words.len() && cmd_words[i].1.starts_with('-') {
                    let (f_seg, flag) = cmd_words[i];
                    out.wrapper_strip_indices.push(f_seg);
                    if flag == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(flag, "-s" | "--signal" | "-k" | "--kill-after") {
                        if let Some(&(n_seg, _)) = cmd_words.get(i + 1) {
                            out.wrapper_strip_indices.push(n_seg);
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                // Consume mandatory DURATION operand before COMMAND.
                if let Some(&(dur_seg, _)) = cmd_words.get(i) {
                    out.wrapper_strip_indices.push(dur_seg);
                    i += 1;
                }
            }
            "nice" => {
                out.wrapper_strip_indices.push(seg_i);
                i += 1;
                while i < cmd_words.len() && cmd_words[i].1.starts_with('-') {
                    let (f_seg, flag) = cmd_words[i];
                    out.wrapper_strip_indices.push(f_seg);
                    if flag == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(flag, "-n" | "--adjustment") {
                        if let Some(&(n_seg, _)) = cmd_words.get(i + 1) {
                            out.wrapper_strip_indices.push(n_seg);
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            }
            "stdbuf" => {
                out.wrapper_strip_indices.push(seg_i);
                i += 1;
                while i < cmd_words.len() && cmd_words[i].1.starts_with('-') {
                    let (f_seg, flag) = cmd_words[i];
                    out.wrapper_strip_indices.push(f_seg);
                    if flag == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(flag, "-i" | "--input" | "-o" | "--output" | "-e" | "--error") {
                        if let Some(&(n_seg, _)) = cmd_words.get(i + 1) {
                            out.wrapper_strip_indices.push(n_seg);
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            }
            "ionice" => {
                out.wrapper_strip_indices.push(seg_i);
                i += 1;
                while i < cmd_words.len() && cmd_words[i].1.starts_with('-') {
                    let (f_seg, flag) = cmd_words[i];
                    out.wrapper_strip_indices.push(f_seg);
                    if flag == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(flag, "-c" | "--class" | "-n" | "--classdata" | "-p" | "--pid") {
                        if let Some(&(n_seg, _)) = cmd_words.get(i + 1) {
                            out.wrapper_strip_indices.push(n_seg);
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            }
            "xargs" => {
                out.uses_xargs = true;
                out.wrapper_strip_indices.push(seg_i);
                i += 1;
                while i < cmd_words.len() && cmd_words[i].1.starts_with('-') {
                    let (f_seg, flag) = cmd_words[i];
                    out.wrapper_strip_indices.push(f_seg);
                    if flag == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(
                        flag,
                        "-I"
                            | "-L"
                            | "-n"
                            | "-P"
                            | "-s"
                            | "-d"
                            | "--delimiter"
                            | "-a"
                            | "--arg-file"
                            | "-E"
                            | "-e"
                            | "--max-args"
                            | "--max-procs"
                            | "--max-lines"
                            | "--replace"
                    ) {
                        if let Some(&(n_seg, _)) = cmd_words.get(i + 1) {
                            out.wrapper_strip_indices.push(n_seg);
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            }
            _ => break,
        }
    }
    out.cmd_start = i.min(cmd_words.len());
    out
}

fn find_cmd_start(words: &[&str]) -> usize {
    let pairs: Vec<(usize, &str)> = words.iter().copied().enumerate().collect();
    scan_cmd_prefix(&pairs).cmd_start
}

/// Extract the inline command string when a segment invokes `eval <args...>` or
/// `sh`/`bash`/`dash`/`zsh` `-c <script>` so nested publish invocations cannot
/// hide inside a subshell wrapper.
fn extract_nested_shell_script(words: &[&str], cmd_start: usize) -> Option<String> {
    let prog = command_basename(words.get(cmd_start)?);
    if prog == "eval" {
        let rest = &words[cmd_start + 1..];
        let rest = rest.strip_prefix(&["--"]).unwrap_or(rest);
        if rest.is_empty() {
            return None;
        }
        return Some(rest.join(" "));
    }
    if matches!(prog, "sh" | "bash" | "dash" | "zsh") {
        let mut j = cmd_start + 1;
        while j < words.len() {
            let w = words[j];
            if w == "--" {
                break;
            }
            if matches!(w, "-o" | "+o" | "--rcfile" | "--init-file") {
                j += 2;
                continue;
            }
            if w == "-c" {
                return words.get(j + 1).map(|s| (*s).to_string());
            }
            if w.starts_with('-') && !w.starts_with("--") && w.len() > 1 {
                let bytes = w.as_bytes();
                let mut k = 1usize;
                while k < bytes.len() {
                    if bytes[k] == b'o' {
                        if k + 1 == bytes.len() {
                            j += 1;
                        }
                        break;
                    }
                    if bytes[k] == b'c' {
                        if k + 1 < bytes.len() {
                            return Some(w[k + 1..].to_string());
                        }
                        return words.get(j + 1).map(|s| (*s).to_string());
                    }
                    k += 1;
                }
                j += 1;
                continue;
            }
            if w.starts_with('+') || w.starts_with("--") {
                j += 1;
                continue;
            }
            break;
        }
    }
    None
}

fn segment_is_publish_depth(words: &[&str], depth: usize) -> bool {
    let i = find_cmd_start(words);
    let Some(&prog) = words.get(i) else {
        return false;
    };
    match command_basename(prog) {
        "gh" => {
            let j = skip_gh_global_opts(words, i + 1);
            let Some(&sub) = words.get(j) else {
                return false;
            };
            if sub == "api" {
                return true;
            }
            if GH_SCOPED_RESOURCES.contains(&sub) {
                let k = skip_gh_global_opts(words, j + 1);
                let Some(&act) = words.get(k) else {
                    return false;
                };
                if matches!(act, "-h" | "--help") || GH_READONLY_ACTIONS.contains(&act) {
                    return false;
                }
                return true;
            }
            false
        }
        "git" => {
            let j = skip_git_global_opts(words, i + 1);
            words
                .get(j)
                .is_some_and(|sub| GIT_PUBLISH.contains(sub))
        }
        _ if depth < 4 => extract_nested_shell_script(words, i)
            .is_some_and(|inner| command_has_publish_depth(&inner, depth + 1)),
        _ => false,
    }
}

fn command_has_publish_depth(cmd: &str, depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    let parsed = parse_shell(cmd);
    let mut cur_seg: Vec<ShellTok> = Vec::new();
    for tok in parsed.toks {
        if let ShellTok::Op(ref op) = tok {
            if is_separator_op(op) {
                let cmd_words = segment_command_words(&cur_seg);
                let words: Vec<&str> = cmd_words.iter().map(|&(_, w)| w).collect();
                if segment_is_publish_depth(&words, depth) {
                    return true;
                }
                cur_seg.clear();
                continue;
            }
        }
        cur_seg.push(tok);
    }
    let cmd_words = segment_command_words(&cur_seg);
    let words: Vec<&str> = cmd_words.iter().map(|&(_, w)| w).collect();
    segment_is_publish_depth(&words, depth)
}

#[cfg(test)]
fn is_publish_command(cmd: &str) -> bool {
    command_has_publish_depth(cmd, 0)
}

fn expand_path(path: &str, cwd: &Path, home: &Path, cwd_known: bool) -> Result<PathBuf, String> {
    let p = path.trim();
    if p.is_empty() {
        return Err("publish command body file path is empty (fail closed)".to_string());
    }
    if matches!(p, "-" | "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0") {
        return Err("publish command body via stdin cannot be inspected (fail closed)".to_string());
    }
    if p.starts_with("<(") || p.starts_with(">(") {
        return Err(
            "publish command body via process substitution cannot be inspected (fail closed)"
                .to_string(),
        );
    }
    if p.contains("$(") || p.contains('`') {
        return Err(
            "publish command body path via command substitution cannot be inspected (fail closed)"
                .to_string(),
        );
    }
    let expanded: PathBuf = if let Some(rest) = p.strip_prefix("~/") {
        if !home.is_absolute() {
            return Err(
                "publish command body path uses ~/ without absolute HOME (fail closed)".to_string(),
            );
        }
        home.join(rest)
    } else if p == "~" {
        if !home.is_absolute() {
            return Err(
                "publish command body path uses ~ without absolute HOME (fail closed)".to_string(),
            );
        }
        home.to_path_buf()
    } else if let Some(rest) = p
        .strip_prefix("${HOME}/")
        .or_else(|| p.strip_prefix("$HOME/"))
    {
        if !home.is_absolute() {
            return Err(
                "publish command body path uses $HOME without absolute HOME (fail closed)"
                    .to_string(),
            );
        }
        home.join(rest)
    } else if p.starts_with('~') {
        return Err(
            "publish command body path uses ~user expansion (fail closed)".to_string(),
        );
    } else if p.contains('$') {
        return Err(
            "publish command body path contains shell variable (fail closed)".to_string(),
        );
    } else {
        PathBuf::from(p)
    };
    if expanded.is_absolute() {
        Ok(expanded)
    } else if cwd_known {
        Ok(cwd.join(expanded))
    } else {
        Err("publish command body relative path has unknown working directory (fail closed)".to_string())
    }
}

fn read_file_checked(
    path: &str,
    cwd: &Path,
    home: &Path,
    cwd_known: bool,
) -> (Option<String>, Option<String>) {
    let full = match expand_path(path, cwd, home, cwd_known) {
        Ok(p) => p,
        Err(e) => return (None, Some(e)),
    };
    if full == Path::new("/dev/null") {
        return (None, None);
    }
    let meta = match fs::metadata(&full) {
        Ok(m) => m,
        Err(_) => {
            return (
                None,
                Some("publish command body file unreadable (fail closed)".to_string()),
            )
        }
    };
    if !meta.is_file() {
        return (
            None,
            Some("publish command body path is not a regular file (fail closed)".to_string()),
        );
    }
    let oversized = meta.len() > MAX_FILE_READ;
    let Ok(f) = fs::File::open(&full) else {
        return (
            None,
            Some("publish command body file unreadable (fail closed)".to_string()),
        );
    };
    let mut buf = Vec::new();
    if f.take(MAX_FILE_READ).read_to_end(&mut buf).is_err() {
        return (
            None,
            Some("publish command body file unreadable (fail closed)".to_string()),
        );
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let extra = if oversized {
        Some("publish command body file exceeds 2MB scan cap (fail closed)".to_string())
    } else {
        None
    };
    (Some(text), extra)
}

/// Recognize file-reading flags including Git `parse_options()` prefix
/// abbreviations (`--f`, `--fi`, `--fil`, `--file` across `commit`/`tag`/`notes`,
/// plus `-t` / `--te`..`--template` on `git commit`).
fn is_file_flag(flag: &str, is_git: bool, git_subcmd: &str) -> bool {
    if FILE_FLAGS.contains(&flag) {
        return true;
    }
    if is_git && flag.len() >= 3 && "--file".starts_with(flag) {
        return true;
    }
    if is_git
        && git_subcmd == "commit"
        && (flag == "-t" || (flag.len() >= 4 && "--template".starts_with(flag)))
    {
        return true;
    }
    false
}

/// Parse combined short Git options ending in or containing `-F` (or `-t` on
/// `git commit`), returning `Some(None)` when the file path is in the next
/// token (`-aF msg.txt`) and `Some(Some(rest))` when attached (`-aFmsg.txt`).
fn split_short_git_file_cluster<'a>(
    tok: &'a str,
    is_git: bool,
    git_subcmd: &str,
) -> Option<Option<&'a str>> {
    if !is_git || !tok.starts_with('-') || tok.starts_with("--") || tok.len() <= 2 {
        return None;
    }
    let flags = &tok[1..];
    for (byte_idx, ch) in flags.char_indices() {
        if ch == 'F' || (git_subcmd == "commit" && ch == 't') {
            let rest = &flags[byte_idx + ch.len_utf8()..];
            return Some((!rest.is_empty()).then_some(rest));
        }
        if !matches!(
            ch,
            'a' | 's' | 'v' | 'q' | 'n' | 'e' | 'f' | 'u' | 'i' | 'o'
        ) {
            return None;
        }
    }
    None
}

fn resolve_git_dir_entry(git_dir: &Path) -> Result<PathBuf, ()> {
    let meta = fs::metadata(git_dir).map_err(|_| ())?;
    if meta.is_dir() {
        return Ok(git_dir.to_path_buf());
    }
    if meta.is_file() {
        let raw = fs::read_to_string(git_dir).map_err(|_| ())?;
        let first = raw.lines().next().unwrap_or("").trim();
        if let Some(rest) = first.strip_prefix("gitdir:") {
            let target = Path::new(rest.trim());
            let resolved = if target.is_absolute() {
                target.to_path_buf()
            } else {
                git_dir.parent().ok_or(())?.join(target)
            };
            if fs::metadata(&resolved).is_ok_and(|m| m.is_dir()) {
                return Ok(resolved);
            }
        }
    }
    Err(())
}

fn discover_git_dir(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if let Ok(gd) = resolve_git_dir_entry(&dot_git) {
            return Some(gd);
        }
        cur = dir.parent();
    }
    None
}

fn parse_git_config_value(raw_rhs: &str) -> Result<String, ()> {
    let mut out = String::new();
    let trimmed = raw_rhs.trim_start();
    let had_quote = trimmed.contains('"');
    let mut chars = trimmed.chars();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        if in_quotes {
            match c {
                '"' => in_quotes = false,
                '\\' => match chars.next() {
                    Some(esc @ ('"' | '\\')) => out.push(esc),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('b') => out.push('\u{0008}'),
                    _ => return Err(()),
                },
                _ => out.push(c),
            }
        } else {
            match c {
                '"' => in_quotes = true,
                '#' | ';' => break,
                '\\' => match chars.next() {
                    Some(esc) => out.push(esc),
                    None => return Err(()),
                },
                _ => out.push(c),
            }
        }
    }
    if in_quotes {
        return Err(());
    }
    Ok(if had_quote {
        out
    } else {
        out.trim_end().to_string()
    })
}

fn parse_git_config_core_worktree(content: &str) -> Result<Option<String>, ()> {
    let mut in_plain_core = false;
    let mut found: Option<String> = None;
    for raw_line in content.lines() {
        let mut rest = raw_line.trim();
        if rest.is_empty() || rest.starts_with('#') || rest.starts_with(';') {
            continue;
        }
        if let Some(after_open) = rest.strip_prefix('[') {
            let Some((hdr, tail)) = after_open.split_once(']') else {
                return Err(());
            };
            let hdr_trim = hdr.trim();
            in_plain_core = hdr_trim.eq_ignore_ascii_case("core");
            rest = tail.trim();
            if rest.is_empty() || rest.starts_with('#') || rest.starts_with(';') {
                continue;
            }
        }
        if !in_plain_core {
            continue;
        }
        if let Some((k, v)) = rest.split_once('=') {
            if k.trim().eq_ignore_ascii_case("worktree") {
                found = Some(parse_git_config_value(v)?);
            }
        } else if rest
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("worktree")
        {
            // Valueless boolean `worktree` in `[core]` is invalid in Git.
            return Err(());
        }
    }
    Ok(found)
}

fn read_git_dir_core_worktree(git_dir: &Path) -> Result<Option<PathBuf>, ()> {
    let real_gd = resolve_git_dir_entry(git_dir)?;
    let mut candidate: Option<(PathBuf, String)> = None;

    let commondir_file = real_gd.join("commondir");
    let has_commondir = commondir_file.exists();
    if has_commondir {
        let raw_common = fs::read_to_string(&commondir_file).map_err(|_| ())?;
        let trimmed = raw_common.trim();
        if trimmed.is_empty() {
            return Err(());
        }
        let common_gd = if Path::new(trimmed).is_absolute() {
            PathBuf::from(trimmed)
        } else {
            real_gd.join(trimmed)
        };
        let common_cfg = fs::read_to_string(common_gd.join("config")).map_err(|_| ())?;
        if let Some(v) = parse_git_config_core_worktree(&common_cfg)? {
            candidate = Some((common_gd, v));
        }
    }

    let local_cfg_path = real_gd.join("config");
    if local_cfg_path.exists() || !has_commondir {
        let local_cfg = fs::read_to_string(&local_cfg_path).map_err(|_| ())?;
        if let Some(v) = parse_git_config_core_worktree(&local_cfg)? {
            candidate = Some((real_gd.clone(), v));
        }
    }

    let wt_cfg_path = real_gd.join("config.worktree");
    if wt_cfg_path.exists() {
        let wt_cfg = fs::read_to_string(&wt_cfg_path).map_err(|_| ())?;
        if let Some(v) = parse_git_config_core_worktree(&wt_cfg)? {
            candidate = Some((real_gd.clone(), v));
        }
    }

    let Some((base_gd, raw_wt)) = candidate else {
        return Ok(None);
    };
    let p = Path::new(&raw_wt);
    Ok(Some(if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_gd.join(p)
    }))
}

/// Mirror Git's `setup_work_tree()` + `OPT_FILENAME` (`prefix_filename`) rule:
/// when the current working directory lies inside `work_tree`, Git preserves
/// `prefix` so `-F <rel>` still resolves relative to `cmd_cwd`; when `cmd_cwd`
/// is outside `work_tree`, Git `chdir`s to `work_tree` with `prefix = NULL` so
/// `-F <rel>` resolves relative to `work_tree`.
fn apply_git_work_tree(cmd_cwd: &Path, cmd_cwd_known: bool, wt: &Path) -> (PathBuf, bool) {
    if !cmd_cwd_known {
        return (cmd_cwd.to_path_buf(), false);
    }
    match (fs::canonicalize(cmd_cwd), fs::canonicalize(wt)) {
        (Ok(c_cwd), Ok(c_wt)) => {
            if c_cwd.starts_with(&c_wt) {
                (cmd_cwd.to_path_buf(), true)
            } else {
                (wt.to_path_buf(), true)
            }
        }
        _ => (cmd_cwd.to_path_buf(), false),
    }
}

/// Inspect a `Bash` command across segments:
/// - Returns `None` when no segment is a publish command.
/// - Tracks working-directory changes from `cd`/`pushd`/`popd` across segments,
///   wrapper `env -C`/`--chdir`, and `git` global `-C` / `--work-tree` /
///   `--git-dir` / `-c core.worktree` / `GIT_DIR` / `GIT_WORK_TREE` overrides
///   (strictly before the `git` subcommand, matching Git's `setup_work_tree`
///   prefix preservation for `commit` vs no-worktree `tag`/`notes`) so relative
///   body files and shell `<` input redirections resolve to the exact file the
///   runtime will open (BLK-1).
/// - Strips local filesystem paths passed to `cd`/`pushd`/`env -C`/`git -C`/
///   `--git-dir`/`--work-tree` and `--body-file`/`-F` flags from the scanned
///   command text so clean files under operator/server `TMPDIR` paths pass
///   (BLK-3), while reading and scanning every referenced body file / heredoc /
///   here-string / redirected input file and failing closed on stdin (`-`) or
///   unquoted command substitutions.
fn bash_texts(cmd: &str, base_cwd: &Path, home: &Path) -> Option<(Vec<String>, Vec<String>)> {
    bash_texts_inner(cmd, base_cwd, home, true, 0)
}

fn bash_texts_inner(
    cmd: &str,
    base_cwd: &Path,
    home: &Path,
    initial_cwd_known: bool,
    depth: usize,
) -> Option<(Vec<String>, Vec<String>)> {
    if depth > 4 {
        return Some((
            Vec::new(),
            vec![
                "publish command nesting depth exceeded static inspection limit (fail closed)"
                    .to_string(),
            ],
        ));
    }
    let parsed = parse_shell(cmd);
    let mut segments: Vec<(Vec<ShellTok>, Option<String>)> = Vec::new();
    let mut cur_seg: Vec<ShellTok> = Vec::new();
    for tok in parsed.toks {
        if let ShellTok::Op(ref op) = tok {
            if is_separator_op(op) {
                if !cur_seg.is_empty() {
                    segments.push((std::mem::take(&mut cur_seg), Some(op.clone())));
                }
                continue;
            }
        }
        cur_seg.push(tok);
    }
    if !cur_seg.is_empty() {
        segments.push((cur_seg, None));
    }

    let seg_cmd_words: Vec<Vec<(usize, &str)>> = segments
        .iter()
        .map(|(seg, _)| segment_command_words(seg))
        .collect();

    let seg_is_pub: Vec<bool> = seg_cmd_words
        .iter()
        .map(|cw| {
            let words: Vec<&str> = cw.iter().map(|&(_, w)| w).collect();
            segment_is_publish_depth(&words, depth)
        })
        .collect();

    if !seg_is_pub.iter().any(|&b| b) {
        return None;
    }

    let mut texts: Vec<String> = Vec::new();
    let mut assigned_vals: Vec<String> = Vec::new();
    let mut hits: Vec<String> = Vec::new();
    let mut files: Vec<(String, PathBuf, bool)> = Vec::new();

    if parsed.unclosed_quote || parsed.unquoted_subst {
        hits.push(
            "publish command body via stdin/command substitution cannot be inspected (fail closed)"
                .to_string(),
        );
    }

    let mut shell_cwd = base_cwd.to_path_buf();
    let mut shell_cwd_known = initial_cwd_known;
    let mut in_array_assign = false;

    for (seg_idx, (seg, trailing_op)) in segments.iter().enumerate() {
        let cmd_words = &seg_cmd_words[seg_idx];
        let words_only: Vec<&str> = cmd_words.iter().map(|&(_, w)| w).collect();
        let prefix = scan_cmd_prefix(cmd_words);
        let cmd_start = prefix.cmd_start;
        let prog = words_only
            .get(cmd_start)
            .copied()
            .map(command_basename)
            .unwrap_or("");

        if in_array_assign {
            for &(_, w) in cmd_words {
                texts.push(w.to_string());
                assigned_vals.push(w.to_string());
            }
            if trailing_op.as_deref() == Some(")") {
                in_array_assign = false;
            }
            continue;
        }

        // Track `cd` / `pushd` / `popd` working-directory updates for subsequent segments.
        if prog == "popd" {
            shell_cwd_known = false;
            continue;
        }
        if matches!(prog, "cd" | "pushd") {
            let mut arg_idx = cmd_start + 1;
            while arg_idx < words_only.len() && words_only[arg_idx].starts_with('-') {
                if words_only[arg_idx] == "-" || words_only[arg_idx] == "--" {
                    break;
                }
                arg_idx += 1;
            }
            if words_only.get(arg_idx) == Some(&"--") {
                arg_idx += 1;
            }
            match words_only.get(arg_idx).copied() {
                None => {
                    if prog == "cd" && home.is_absolute() {
                        shell_cwd = home.to_path_buf();
                    } else {
                        shell_cwd_known = false;
                    }
                }
                Some("-") => {
                    shell_cwd_known = false;
                }
                Some(target) => match expand_path(target, &shell_cwd, home, shell_cwd_known) {
                    Ok(p) => {
                        shell_cwd = p;
                    }
                    Err(_) => {
                        shell_cwd_known = false;
                    }
                },
            }
            continue;
        }

        if !seg_is_pub[seg_idx] {
            // Capture inline variable assignments (`K=V`, `K+=V`), declaration builtins
            // (`export`, `declare`, `typeset`, `local`, `readonly`), `for`/`select` lists,
            // `printf -v`, `read` heredocs/here-strings, and array literals `S=(...)`
            // (excluding standard local env path variables) so indirect variable bodies
            // cannot bypass scanning without false-blocking local directory commands.
            for w in &words_only[..cmd_start.min(words_only.len())] {
                record_var_assignment(w, &mut texts, &mut assigned_vals);
            }
            if matches!(prog, "export" | "declare" | "typeset" | "local" | "readonly") {
                for w in &words_only[cmd_start + 1..] {
                    record_var_assignment(w, &mut texts, &mut assigned_vals);
                }
            } else if matches!(prog, "for" | "select") {
                if let Some(in_rel) = words_only[cmd_start + 1..].iter().position(|&w| w == "in") {
                    for &item in &words_only[cmd_start + 1 + in_rel + 1..] {
                        texts.push(item.to_string());
                        assigned_vals.push(item.to_string());
                    }
                }
            } else if prog == "printf" && words_only[cmd_start + 1..].contains(&"-v") {
                for &w in &words_only[cmd_start + 1..] {
                    texts.push(w.to_string());
                }
            }
            if matches!(prog, "read" | "mapfile" | "readarray" | "printf") {
                let mut si = 0usize;
                while si < seg.len() {
                    match &seg[si] {
                        ShellTok::Heredoc { body, .. } => {
                            texts.push(body.clone());
                            assigned_vals.push(body.clone());
                        }
                        ShellTok::Op(op) if op == "<<<" => {
                            if let Some(ShellTok::Word(target)) = seg.get(si + 1) {
                                texts.push(target.clone());
                                assigned_vals.push(target.clone());
                                si += 2;
                                continue;
                            }
                        }
                        ShellTok::Op(op) if op == "<" => {
                            if let Some(ShellTok::Word(target)) = seg.get(si + 1) {
                                files.push((
                                    target.clone(),
                                    shell_cwd.clone(),
                                    shell_cwd_known,
                                ));
                                si += 2;
                                continue;
                            }
                        }
                        _ => {}
                    }
                    si += 1;
                }
            }
            if trailing_op.as_deref() == Some("(")
                && words_only
                    .last()
                    .is_some_and(|w| w.ends_with('=') && split_shell_assignment(w).is_some())
            {
                in_array_assign = true;
            }
            continue;
        }

        let mut cmd_cwd = shell_cwd.clone();
        let mut cmd_cwd_known = shell_cwd_known;
        let mut stripped_seg_indices = std::collections::BTreeSet::new();
        let mut git_dir_env: Option<&str> = None;
        let mut git_wt_env: Option<&str> = None;
        let mut git_dir_flag: Option<&str> = None;
        let mut git_wt_flag: Option<&str> = None;
        let mut git_cfg_wt: Option<&str> = None;

        // Pass 1a: Apply prefix assignments, `env -C/--chdir`, `sudo -D/--chdir`, and `xargs`.
        for &strip_i in &prefix.wrapper_strip_indices {
            stripped_seg_indices.insert(strip_i);
        }
        for &(seg_i, k, v) in &prefix.assign_indices {
            match k {
                "GIT_DIR" => git_dir_env = Some(v),
                "GIT_WORK_TREE" => git_wt_env = Some(v),
                _ if is_local_path_env_var(k) => {}
                _ => {
                    texts.push(v.to_string());
                    assigned_vals.push(v.to_string());
                }
            }
            stripped_seg_indices.insert(seg_i);
        }
        for &(f_seg, nxt_seg_opt, dir) in &prefix.chdir_ops {
            stripped_seg_indices.insert(f_seg);
            if let Some(ns) = nxt_seg_opt {
                stripped_seg_indices.insert(ns);
            }
            if dir.is_empty() && nxt_seg_opt.is_none() {
                cmd_cwd_known = false;
            } else {
                match expand_path(dir, &cmd_cwd, home, cmd_cwd_known) {
                    Ok(p) => cmd_cwd = p,
                    Err(_) => cmd_cwd_known = false,
                }
            }
        }
        if prefix.uses_xargs {
            hits.push(
                "publish command via xargs dynamic arguments cannot be inspected (fail closed)"
                    .to_string(),
            );
        }

        // If the publish segment is a nested shell invocation (`eval` or `sh`/`bash` `-c`),
        // inspect the inner script recursively with the effective wrapper working directory.
        if !matches!(prog, "gh" | "git") {
            if let Some(inner_script) = extract_nested_shell_script(&words_only, cmd_start) {
                if let Some((inner_texts, inner_hits)) =
                    bash_texts_inner(&inner_script, &cmd_cwd, home, cmd_cwd_known, depth + 1)
                {
                    texts.extend(inner_texts);
                    for h in inner_hits {
                        if !hits.contains(&h) {
                            hits.push(h);
                        }
                    }
                }
                // Also scan any redirections / heredocs attached directly to the outer shell command.
                let mut si = 0usize;
                while si < seg.len() {
                    match &seg[si] {
                        ShellTok::Heredoc { body, .. } => texts.push(body.clone()),
                        ShellTok::Op(op) if op == "<" => {
                            if let Some(ShellTok::Word(target)) = seg.get(si + 1) {
                                files.push((
                                    target.clone(),
                                    shell_cwd.clone(),
                                    shell_cwd_known,
                                ));
                                si += 2;
                                continue;
                            }
                        }
                        ShellTok::Op(op) if op == "<<<" => {
                            if let Some(ShellTok::Word(target)) = seg.get(si + 1) {
                                texts.push(target.clone());
                                si += 2;
                                continue;
                            }
                        }
                        _ => {}
                    }
                    si += 1;
                }
                continue;
            }
        }

        let is_git = prog == "git";
        let git_subcmd_pos = if is_git {
            skip_git_global_opts(&words_only, cmd_start + 1)
        } else {
            cmd_start
        };
        let git_subcmd = if is_git {
            words_only.get(git_subcmd_pos).copied().unwrap_or("")
        } else {
            ""
        };
        let cmd_start_seg_idx = cmd_words
            .get(cmd_start)
            .map(|&(si, _)| si)
            .unwrap_or(0);

        // Pass 1b: Inspect `git` global options strictly before `git_subcmd_pos`
        // so subcommand flags like `git commit -C <commit>` are never mistaken
        // for `git -C <dir>`.
        if is_git {
            let global_end = git_subcmd_pos.min(cmd_words.len());
            let mut gw = cmd_start + 1;
            while gw < global_end {
                let (seg_i, w) = cmd_words[gw];
                if w == "-C" {
                    stripped_seg_indices.insert(seg_i);
                    if gw + 1 < global_end {
                        let (nxt_seg_i, dir) = cmd_words[gw + 1];
                        stripped_seg_indices.insert(nxt_seg_i);
                        match expand_path(dir, &cmd_cwd, home, cmd_cwd_known) {
                            Ok(p) => cmd_cwd = p,
                            Err(_) => cmd_cwd_known = false,
                        }
                    } else {
                        cmd_cwd_known = false;
                    }
                    gw += 2;
                    continue;
                }
                if w == "--work-tree" {
                    stripped_seg_indices.insert(seg_i);
                    if gw + 1 < global_end {
                        let (nxt_seg_i, dir) = cmd_words[gw + 1];
                        stripped_seg_indices.insert(nxt_seg_i);
                        git_wt_flag = Some(dir);
                    } else {
                        cmd_cwd_known = false;
                    }
                    gw += 2;
                    continue;
                }
                if w == "--git-dir" {
                    stripped_seg_indices.insert(seg_i);
                    if gw + 1 < global_end {
                        let (nxt_seg_i, dir) = cmd_words[gw + 1];
                        stripped_seg_indices.insert(nxt_seg_i);
                        git_dir_flag = Some(dir);
                    } else {
                        cmd_cwd_known = false;
                    }
                    gw += 2;
                    continue;
                }
                if w == "-c" {
                    if gw + 1 < global_end {
                        let (nxt_seg_i, kv) = cmd_words[gw + 1];
                        if let Some((k, v)) = kv.split_once('=') {
                            if k.trim().eq_ignore_ascii_case("core.worktree") {
                                stripped_seg_indices.insert(seg_i);
                                stripped_seg_indices.insert(nxt_seg_i);
                                git_cfg_wt = Some(v);
                            }
                        }
                    }
                    gw += 2;
                    continue;
                }
                if matches!(w, "--namespace" | "--config-env") {
                    gw += 2;
                    continue;
                }
                if w == "--exec-path"
                    && gw + 1 < global_end
                    && (cmd_words[gw + 1].1.starts_with('/')
                        || cmd_words[gw + 1].1.starts_with('.'))
                {
                    gw += 2;
                    continue;
                }
                if let Some(dir) = w.strip_prefix("-C").filter(|r| !r.is_empty()) {
                    stripped_seg_indices.insert(seg_i);
                    match expand_path(dir, &cmd_cwd, home, cmd_cwd_known) {
                        Ok(p) => cmd_cwd = p,
                        Err(_) => cmd_cwd_known = false,
                    }
                } else if let Some(dir) = w.strip_prefix("--work-tree=") {
                    stripped_seg_indices.insert(seg_i);
                    git_wt_flag = Some(dir);
                } else if let Some(dir) = w.strip_prefix("--git-dir=") {
                    stripped_seg_indices.insert(seg_i);
                    git_dir_flag = Some(dir);
                } else if let Some(kv) = w.strip_prefix("-c").filter(|r| !r.is_empty()) {
                    if let Some((k, v)) = kv.split_once('=') {
                        if k.trim().eq_ignore_ascii_case("core.worktree") {
                            stripped_seg_indices.insert(seg_i);
                            git_cfg_wt = Some(v);
                        }
                    }
                }
                gw += 1;
            }
        }

        // Compute effective working directory for command-level file flags (`-F`, `--file`, etc.).
        // Note: `git commit` runs `setup_work_tree()`, whereas `git tag` and `git notes` do not.
        let (eff_cwd, eff_cwd_known) = if is_git && git_subcmd == "commit" {
            let mut known = cmd_cwd_known;
            let resolved_gd = match git_dir_flag.or(git_dir_env) {
                Some(raw_gd) => match expand_path(raw_gd, &cmd_cwd, home, known) {
                    Ok(p) => Some(p),
                    Err(_) => {
                        known = false;
                        None
                    }
                },
                None => None,
            };

            if let Some(raw_wt) = git_wt_flag.or(git_wt_env) {
                match expand_path(raw_wt, &cmd_cwd, home, known) {
                    Ok(wt) => apply_git_work_tree(&cmd_cwd, known, &wt),
                    Err(_) => (cmd_cwd.clone(), false),
                }
            } else if let Some(raw_cfg_wt) = git_cfg_wt {
                let base_gd = resolved_gd
                    .clone()
                    .or_else(|| known.then(|| discover_git_dir(&cmd_cwd)).flatten());
                let wt_res = match base_gd {
                    Some(gd) => expand_path(raw_cfg_wt, &gd, home, true),
                    None => expand_path(raw_cfg_wt, &cmd_cwd, home, false),
                };
                match wt_res {
                    Ok(wt) => apply_git_work_tree(&cmd_cwd, known, &wt),
                    Err(_) => (cmd_cwd.clone(), false),
                }
            } else if let Some(ref gd) = resolved_gd {
                if !known {
                    (cmd_cwd.clone(), false)
                } else {
                    match read_git_dir_core_worktree(gd) {
                        Ok(Some(wt)) => apply_git_work_tree(&cmd_cwd, known, &wt),
                        Ok(None) => (cmd_cwd.clone(), known),
                        Err(()) => (cmd_cwd.clone(), false),
                    }
                }
            } else {
                (cmd_cwd.clone(), known)
            }
        } else {
            (cmd_cwd.clone(), cmd_cwd_known)
        };

        let mut kept: Vec<String> = Vec::new();
        let mut i = 0usize;
        let mut past_double_dash = false;

        while i < seg.len() {
            if stripped_seg_indices.contains(&i) {
                i += 1;
                continue;
            }
            match &seg[i] {
                ShellTok::Heredoc { body, .. } => {
                    texts.push(body.clone());
                    i += 1;
                }
                ShellTok::Op(op) => {
                    if op == "<" {
                        // Shell input redirections are opened by the parent shell in `shell_cwd`
                        // before `env -C` or `git -C` executes.
                        match seg.get(i + 1) {
                            Some(ShellTok::Word(target)) => {
                                files.push((
                                    target.clone(),
                                    shell_cwd.clone(),
                                    shell_cwd_known,
                                ));
                                i += 2;
                                continue;
                            }
                            _ => {
                                hits.push(
                                    "publish command input redirection missing file path (fail closed)"
                                        .to_string(),
                                );
                            }
                        }
                    } else if op == "<<<" {
                        if let Some(ShellTok::Word(target)) = seg.get(i + 1) {
                            texts.push(target.clone());
                            i += 2;
                            continue;
                        }
                    } else if matches!(op.as_str(), ">" | ">>" | ">|" | ">&" | "<&") {
                        // Skip local output-redirection log file path or fd target.
                        if matches!(seg.get(i + 1), Some(ShellTok::Word(_))) {
                            i += 2;
                            continue;
                        }
                    } else if matches!(op.as_str(), "<<" | "<<-") {
                        // Skip the heredoc delimiter word; body is in ShellTok::Heredoc.
                        if matches!(seg.get(i + 1), Some(ShellTok::Word(_))) {
                            i += 2;
                            continue;
                        }
                    }
                    i += 1;
                }
                ShellTok::Word(w) => {
                    let t = w.as_str();
                    if past_double_dash {
                        kept.push(t.to_string());
                        i += 1;
                        continue;
                    }
                    if t == "--" && i > cmd_start_seg_idx {
                        past_double_dash = true;
                        kept.push(t.to_string());
                        i += 1;
                        continue;
                    }
                    let nxt_word = match seg.get(i + 1) {
                        Some(ShellTok::Word(nw)) if !stripped_seg_indices.contains(&(i + 1)) => {
                            Some(nw.as_str())
                        }
                        _ => None,
                    };

                    // `--body-file <path>` / `--notes-file <path>` / `--file <path>` / `--input <path>`,
                    // Git `parse-options` abbreviations (`--f`, `--fi`, `--fil`), `git commit -t`/`--template`,
                    // and combined short clusters (`git commit -aF <path>` / `-aF<path>`).
                    if is_file_flag(t, is_git, git_subcmd) {
                        if let Some(fp) = nxt_word {
                            files.push((fp.to_string(), eff_cwd.clone(), eff_cwd_known));
                            i += 2;
                        } else {
                            hits.push(
                                "publish command body-file flag missing path (fail closed)"
                                    .to_string(),
                            );
                            i += 1;
                        }
                        continue;
                    }
                    if let Some(attached_opt) = split_short_git_file_cluster(t, is_git, git_subcmd)
                    {
                        match attached_opt {
                            Some(attached_path) => {
                                files.push((
                                    attached_path.to_string(),
                                    eff_cwd.clone(),
                                    eff_cwd_known,
                                ));
                                i += 1;
                            }
                            None => {
                                if let Some(fp) = nxt_word {
                                    files.push((fp.to_string(), eff_cwd.clone(), eff_cwd_known));
                                    i += 2;
                                } else {
                                    hits.push(
                                        "publish command body-file flag missing path (fail closed)"
                                            .to_string(),
                                    );
                                    i += 1;
                                }
                            }
                        }
                        continue;
                    }

                    // `-F` (both `gh` and `git`) and `gh`-only `-f` / `--field` / `--raw-field`
                    // (in `git tag -f -F` / `git notes add -f -F`, `-f` is boolean `--force`
                    // and must NOT consume the following `-F` token!).
                    if t == "-F" || (!is_git && FIELD_FLAGS.contains(&t)) {
                        if let Some(nxt) = nxt_word {
                            if t != "-F" && !nxt.contains('=') && !nxt.starts_with('@') && nxt.starts_with('-') {
                                kept.push(t.to_string());
                                i += 1;
                                continue;
                            }
                            if let Some((k, v)) = nxt.split_once('=') {
                                if let Some(fp) = v.strip_prefix('@') {
                                    files.push((fp.to_string(), eff_cwd.clone(), eff_cwd_known));
                                    kept.push(k.to_string());
                                } else {
                                    kept.push(nxt.to_string());
                                }
                            } else if t == "-F" {
                                // Both `gh pr/issue/release/gist/discussion -F <file|-` and
                                // `git commit/tag/notes -F <file|-` pass a bare path or `-` without `@`.
                                let fp = nxt.strip_prefix('@').unwrap_or(nxt);
                                files.push((fp.to_string(), eff_cwd.clone(), eff_cwd_known));
                            } else if let Some(fp) = nxt.strip_prefix('@') {
                                files.push((fp.to_string(), eff_cwd.clone(), eff_cwd_known));
                            } else {
                                kept.push(nxt.to_string());
                            }
                            i += 2;
                        } else if t == "-F" {
                            hits.push(
                                "publish command -F flag missing path (fail closed)".to_string(),
                            );
                            i += 1;
                        } else {
                            kept.push(t.to_string());
                            i += 1;
                        }
                        continue;
                    }

                    // `--flag=value` spellings (including Git `parse-options` abbreviated `--fil=...`)
                    if let Some((flag, val)) = t.split_once('=') {
                        if is_file_flag(flag, is_git, git_subcmd) {
                            files.push((val.to_string(), eff_cwd.clone(), eff_cwd_known));
                            i += 1;
                            continue;
                        }
                        if flag == "-F" || (!is_git && FIELD_FLAGS.contains(&flag)) {
                            if let Some((k, v)) = val.split_once('=') {
                                if let Some(fp) = v.strip_prefix('@') {
                                    files.push((fp.to_string(), eff_cwd.clone(), eff_cwd_known));
                                    kept.push(k.to_string());
                                } else {
                                    kept.push(val.to_string());
                                }
                            } else if let Some(fp) = val.strip_prefix('@') {
                                files.push((fp.to_string(), eff_cwd.clone(), eff_cwd_known));
                            } else if flag == "-F" {
                                files.push((val.to_string(), eff_cwd.clone(), eff_cwd_known));
                            } else {
                                kept.push(t.to_string());
                            }
                            i += 1;
                            continue;
                        }
                    }

                    // Attached `-F<file>`, `-F-`, `-Fkey=@file`, `-fbody=@file`, plus `git commit -t<file>`
                    if is_git && git_subcmd == "commit" {
                        if let Some(rest) = t.strip_prefix("-t").filter(|r| !r.is_empty()) {
                            files.push((rest.to_string(), eff_cwd.clone(), eff_cwd_known));
                            i += 1;
                            continue;
                        }
                    }
                    if let Some(rest) = t.strip_prefix("-F").filter(|r| !r.is_empty()) {
                        if let Some((k, v)) = rest.split_once('=') {
                            if let Some(fp) = v.strip_prefix('@') {
                                files.push((fp.to_string(), eff_cwd.clone(), eff_cwd_known));
                                kept.push(k.to_string());
                            } else {
                                kept.push(rest.to_string());
                            }
                        } else {
                            files.push((
                                rest.strip_prefix('@').unwrap_or(rest).to_string(),
                                eff_cwd.clone(),
                                eff_cwd_known,
                            ));
                        }
                        i += 1;
                        continue;
                    }
                    if !is_git {
                        if let Some(rest) = t.strip_prefix("-f").filter(|r| !r.is_empty()) {
                            if let Some((k, v)) = rest.split_once('=') {
                                if let Some(fp) = v.strip_prefix('@') {
                                    files.push((fp.to_string(), eff_cwd.clone(), eff_cwd_known));
                                    kept.push(k.to_string());
                                    i += 1;
                                    continue;
                                }
                            }
                        }
                    }

                    kept.push(t.to_string());
                    i += 1;
                }
            }
        }

        if !kept.is_empty() {
            texts.push(kept.join(" "));
        }
    }

    if assigned_vals.len() >= 2 {
        let mut concat = String::new();
        for val in &assigned_vals {
            if concat.len() + val.len() <= 65_536 {
                concat.push_str(val);
            }
        }
        if !concat.is_empty() {
            texts.push(concat);
        }
    }

    for (f, f_cwd, f_cwd_known) in files {
        let (content, err_hit) = read_file_checked(&f, &f_cwd, home, f_cwd_known);
        if let Some(text) = content {
            texts.push(text);
        }
        if let Some(reason) = err_hit {
            if !hits.contains(&reason) {
                hits.push(reason);
            }
        }
    }

    Some((texts, hits))
}

fn resolve_envelope_base_cwd(val: &Value) -> PathBuf {
    let proc_cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    match val.get("cwd").and_then(Value::as_str) {
        Some(c) if !c.trim().is_empty() => {
            let p = Path::new(c);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                proc_cwd.join(p)
            }
        }
        _ => proc_cwd,
    }
}

/// Guard decision over a decoded hook envelope. Scans only `Bash` publish
/// commands (with body-file/stdin/cwd resolution) and GitHub MCP tool inputs
/// (`tool_name` containing `"github"`, case-insensitively).
fn guard_hits(val: &Value, home: &Path, explicit: Option<&Path>) -> Vec<String> {
    let tool_name = val.get("tool_name").and_then(Value::as_str).unwrap_or("");
    let tool_input = val.get("tool_input").cloned().unwrap_or(Value::Null);
    if tool_name == "Bash" {
        let cmd = tool_input
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or("");
        let base_cwd = resolve_envelope_base_cwd(val);
        let Some((texts, mut hits)) = bash_texts(cmd, &base_cwd, home) else {
            return Vec::new();
        };
        for t in &texts {
            hits.extend(scan_text_with(t, home, explicit));
        }
        return hits;
    }
    if !tool_name.to_ascii_lowercase().contains("github") {
        return Vec::new();
    }
    let mut texts = Vec::new();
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

    fn relative_temp_dir(tag: &str) -> PathBuf {
        let dir = PathBuf::from(format!("target/klaw_gov_sg_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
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
        // Non-vacuous INV-10 pair (validNB-2 / M3): calls `scan_text_with_env`
        // with `env_patterns = None` (and empty `Some("")`) so assertions
        // execute unconditionally even when `KLAW_SENSITIVE_PATTERNS` is set
        // in the outer shell environment.
        let home = temp_dir("local_block");
        let cfg = home.join(".config/klaw");
        fs::create_dir_all(&cfg).unwrap();
        fs::write(
            cfg.join("sensitive-patterns.txt"),
            "# operator patterns\n\ninternal-host-example\n",
        )
        .unwrap();

        for env_override in [None, Some(OsStr::new(""))] {
            let hits = scan_text_with_env(
                "deploy to INTERNAL-HOST-EXAMPLE now",
                &home,
                env_override,
                None,
            );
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
                scan_text_with_env("deploy to the build host now", &home, env_override, None)
                    .is_empty(),
                "clean text must pass with local patterns configured"
            );
        }

        // Configured KLAW_SENSITIVE_PATTERNS takes precedence over default HOME file.
        let env_file = home.join("override-patterns.txt");
        fs::write(&env_file, "override-only-token\n").unwrap();
        assert!(
            !scan_text_with_env(
                "see override-only-token",
                &home,
                Some(env_file.as_os_str()),
                None
            )
            .is_empty()
        );
        assert!(
            scan_text_with_env(
                "deploy to INTERNAL-HOST-EXAMPLE now",
                &home,
                Some(env_file.as_os_str()),
                None
            )
            .is_empty()
        );

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn scan_uses_passed_home_not_env_and_respects_explicit_patterns() {
        let home = temp_dir("home_iso");
        let cfg = home.join(".config/klaw");
        fs::create_dir_all(&cfg).unwrap();
        let bad_file = cfg.join("sensitive-patterns.txt");
        fs::write(&bad_file, "(?<![\\w-])example-user@\n").unwrap();

        let explicit_hits = scan_text_with("clean text", &home, Some(&bad_file));
        assert!(
            explicit_hits.iter().any(|h| h.contains("regex error")),
            "explicit invalid regex must be reported: {explicit_hits:?}"
        );

        let passed_home_hits = scan_text_with_env("clean text", &home, None, None);
        assert!(
            passed_home_hits.iter().any(|h| h.contains("regex error")),
            "scan must read the pattern file from the passed home: {passed_home_hits:?}"
        );

        let isolated_hits =
            with_isolated_local_patterns(|| scan_text_with("clean text", &home, None));
        assert!(
            isolated_hits.is_empty(),
            "isolated scan must ignore env/home pattern file: {isolated_hits:?}"
        );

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
        let home = temp_dir("check_patterns");
        let good = home.join("good.txt");
        fs::write(&good, "# comment\ninternal-host-example\n").unwrap();
        assert_eq!(check_patterns_in(Some(&good), &home), 0);

        let bad = home.join("bad.txt");
        fs::write(&bad, "(?<![\\w-])example-user@\n").unwrap();
        assert_eq!(check_patterns_in(Some(&bad), &home), 1);

        let missing = home.join("missing.txt");
        assert_eq!(check_patterns_in(Some(&missing), &home), 1);

        let (_, unconfigured_errs) = local_patterns_from(None, None, &home);
        assert!(unconfigured_errs.is_empty());

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn claude_settings_matcher_covers_mixed_case_github_tools_and_blank_attribution() {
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
                "tool_name": "mcp__GitHub__create_issue",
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
            let non_github_tool = serde_json::json!({
                "tool_name": "Read",
                "tool_input": {"file_path": &["", "data", "example", "file.rs"].join("/")}
            });
            assert!(
                guard_hits(&non_github_tool, home, None).is_empty(),
                "non-GitHub tools must not be blocked on local paths"
            );
            let clean_body = serde_json::json!({
                "tool_name": "mcp__github__create_issue",
                "tool_input": {"body": "header\nclean second line"}
            });
            assert!(guard_hits(&clean_body, home, None).is_empty());
        });
    }

    #[test]
    fn guard_publish_body_file_inspected_and_stdin_fails_closed() {
        with_isolated_local_patterns(|| {
            let dir = relative_temp_dir("body_file");
            let tok = ["ghp", "abcdefghijklmnopqrstuvwxyz123456"].join("_");
            let leak = dir.join("leak.md");
            fs::write(&leak, format!("intro\n{tok}\n")).unwrap();
            let clean = dir.join("clean.md");
            fs::write(&clean, "intro\nclean\n").unwrap();
            let home = Path::new("/nonexistent-home-example");
            let mk =
                |cmd: String| serde_json::json!({"tool_name": "Bash", "tool_input": {"command": cmd}});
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
    fn guard_short_f_heredoc_redirection_and_cwd_cd_resolution() {
        // BLK-1 (B1a..1f, B2a..2b) + BLK-3 (B4a..4c) INV-10 pairs.
        with_isolated_local_patterns(|| {
            let root = temp_dir("blk1_blk3");
            let sub = root.join("sub");
            fs::create_dir_all(&sub).unwrap();
            let tok = ["ghp", "abcdefghijklmnopqrstuvwxyz123456"].join("_");

            let leak = root.join("leak.md");
            fs::write(&leak, format!("secret {tok}\n")).unwrap();
            let clean = root.join("clean.md");
            fs::write(&clean, "completely clean body\n").unwrap();

            // Decoy clean `m.md` in root, leaking `m.md` in `sub`, plus `only_in_scwd.md` in `sub`.
            fs::write(root.join("m.md"), "clean decoy in parent\n").unwrap();
            fs::write(sub.join("m.md"), format!("leaking in sub {tok}\n")).unwrap();
            fs::write(sub.join("only_in_scwd.md"), "clean in sub only\n").unwrap();

            let home = Path::new("/nonexistent-home-example");
            let mk = |cwd: &Path, cmd: String| {
                serde_json::json!({
                    "cwd": cwd.to_string_lossy(),
                    "tool_name": "Bash",
                    "tool_input": {"command": cmd}
                })
            };

            // B1a..1f: bare `-F <file>`, `-F<file>`, `git commit -F`, `-F -` pipe/heredoc/redirection
            for blocked_cmd in [
                format!("gh pr comment 33 -F {}", leak.display()),
                format!("gh pr comment 33 -F{}", leak.display()),
                format!("git commit -F {}", leak.display()),
                format!("git commit -aF {}", leak.display()),
                format!("cat {} | gh pr comment 33 -F -", leak.display()),
                "gh pr comment 33 -F - << 'EOF'\nclean\nEOF".to_string(),
                format!("gh pr comment 33 -F - < {}", leak.display()),
                format!("gh pr comment 33 --body 'ok' << 'EOF'\n{tok}\nEOF"),
            ] {
                assert!(
                    !guard_hits(&mk(&root, blocked_cmd.clone()), home, None).is_empty(),
                    "must block: {blocked_cmd}"
                );
            }

            // Positive clean counterparts for `-F`, `; echo ok` (B4b), single-quoted backticks (B4c),
            // and body-file under simulated `/data/...` local path (B4a).
            for allowed_cmd in [
                format!("gh pr comment 33 -F {}", clean.display()),
                format!("gh pr comment 33 -F{}", clean.display()),
                format!("git commit -F {}", clean.display()),
                format!("gh pr comment 33 --body-file {}; echo ok", clean.display()),
                "git commit -m 'fix: update `klaw-gov` flag'".to_string(),
                "# don't desync on comment apostrophe\ngit commit -m 'clean `code` span'"
                    .to_string(),
            ] {
                let hits = guard_hits(&mk(&root, allowed_cmd.clone()), home, None);
                assert!(hits.is_empty(), "must pass ({allowed_cmd}): {hits:?}");
            }

            // B4a: a clean body file whose path itself matches local-pattern / `/data/...`
            // must pass because the local path argument is not published to GitHub.
            let op_pat = root.join("op-patterns.txt");
            fs::write(
                &op_pat,
                format!("{}\n", regex::escape(&root.to_string_lossy())),
            )
            .unwrap();
            let b4a = mk(
                &root,
                format!("gh pr comment 33 --body-file {}", clean.display()),
            );
            let b4a_hits = guard_hits(&b4a, home, Some(&op_pat));
            assert!(
                b4a_hits.is_empty(),
                "clean body-file under operator path must pass: {b4a_hits:?}"
            );
            let b4a_inline_leak = mk(
                &root,
                format!("gh pr comment 33 --body 'leaking {}'", root.display()),
            );
            assert!(
                !guard_hits(&b4a_inline_leak, home, Some(&op_pat)).is_empty(),
                "inline body leaking operator path must still block"
            );

            // B2a: `cd sub && gh pr comment 33 --body-file m.md` must read `sub/m.md` (leak), not `root/m.md`.
            let b2a = mk(
                &root,
                "cd sub && gh pr comment 33 --body-file m.md".to_string(),
            );
            assert!(
                !guard_hits(&b2a, home, None).is_empty(),
                "cd sub must resolve sub/m.md and block"
            );

            // B2b: envelope `cwd = sub` resolves `only_in_scwd.md` cleanly.
            let b2b = mk(
                &sub,
                "gh pr comment 33 --body-file only_in_scwd.md".to_string(),
            );
            let b2b_hits = guard_hits(&b2b, home, None);
            assert!(
                b2b_hits.is_empty(),
                "envelope cwd relative body file must pass: {b2b_hits:?}"
            );

            let _ = fs::remove_dir_all(&root);
        });
    }

    #[test]
    fn diff_added_lines_strip_plus_marker() {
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
        with_isolated_local_patterns(|| {
            let dir = relative_temp_dir("field_file");
            let tok = ["ghp", "abcdefghijklmnopqrstuvwxyz123456"].join("_");
            let leak = dir.join("leak.md");
            fs::write(&leak, format!("intro\n{tok}\n")).unwrap();
            let clean = dir.join("clean.md");
            fs::write(&clean, "intro\nclean\n").unwrap();
            let home = Path::new("/nonexistent-home-example");
            let mk =
                |cmd: String| serde_json::json!({"tool_name": "Bash", "tool_input": {"command": cmd}});
            for cmd in [
                format!("gh api repos/o/r/issues --field body=@{}", leak.display()),
                format!("gh api repos/o/r/issues --field=body=@{}", leak.display()),
                format!(
                    "gh api repos/o/r/issues --raw-field body=@{}",
                    leak.display()
                ),
                format!("gh api repos/o/r/issues -F body=@{}", leak.display()),
                format!("gh api repos/o/r/issues -Fbody=@{}", leak.display()),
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
    fn publish_command_global_options_and_readonly_subactions() {
        // BLK-2 (B3a..3b) + validNB-4 (NB1) INV-10 pairs:
        // `gh -H`, quoted paths with spaces in `git -C "..."`, and write actions
        // must gate, while read-only `gh pr/issue view|list|status|checks|diff`
        // pipelines stay ungated.
        for cmd in [
            "git commit -m x",
            "git -C /tmp/example commit -m x",
            "git -C/tmp/example commit -m x",
            "git -C \"/tmp/my repo\" commit -m x",
            "git --git-dir=\"/tmp/my repo/.git\" commit -m x",
            "git -c user.name=example commit -m x",
            "git --git-dir=/tmp/example/.git commit -m x",
            "git --work-tree /tmp/example tag v1",
            "git --no-pager -C /tmp/example notes add -m x",
            "gh -R o/r issue create --title t",
            "gh -H github.com issue create -t t -b x",
            "gh -Hgithub.com -Ro/r pr comment 1 --body x",
            "gh --hostname=github.com pr review 1 --comment -b x",
            "gh --repo=o/r pr comment 1 --body x",
            "gh pr -R o/r create --title t --body x",
            "gh repo create o/r --description x",
        ] {
            assert!(is_publish_command(cmd), "must gate: {cmd}");
        }
        for cmd in [
            "git -C /tmp/example status",
            "git -C \"/tmp/my repo\" log --oneline",
            "git diff --cached",
            "gh -R o/r run list",
            "gh pr view 33 --json body | grep '/example'",
            "gh -R o/r pr list --state all",
            "gh pr checks 33",
            "gh pr diff 33",
            "gh issue view 6 --comments",
            "gh issue list -R o/r",
            "gh repo view o/r",
            "cargo test --locked --workspace",
        ] {
            assert!(!is_publish_command(cmd), "must not gate: {cmd}");
        }
        with_isolated_local_patterns(|| {
            let tok = ["ghp", "abcdefghijklmnopqrstuvwxyz123456"].join("_");
            let srv = ["", "data", "example", "probe"].join("/");
            let home = Path::new("/nonexistent-home-example");
            let mk =
                |cmd: String| serde_json::json!({"tool_name": "Bash", "tool_input": {"command": cmd}});
            assert!(!guard_hits(
                &mk(format!("gh -H github.com issue create -t t -b \"{tok}\"")),
                home,
                None
            )
            .is_empty());
            assert!(!guard_hits(
                &mk(format!("git -C \"/tmp/my repo\" commit -m \"{tok}\"")),
                home,
                None
            )
            .is_empty());
            assert!(guard_hits(
                &mk(format!("gh pr view 33 --json body | grep '{srv}'")),
                home,
                None
            )
            .is_empty());
        });
    }

    #[test]
    fn guard_scans_nested_cwd_and_transcript_path_in_tool_input() {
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

    const CHILD_TRAP_MARKER_ENV: &str = "KLAW_GOV_TEST_CHILD_TRAP_HOME";

    #[test]
    fn empty_or_relative_home_never_reads_cwd_relative_patterns() {
        // Non-vacuous INV-10 pair (validNB-2 / M2 + validNB-3 / NB2):
        // Spawns this test binary inside a trap working directory that actually
        // contains `.config/klaw/sensitive-patterns.txt` matching `"clean"`.
        // Removing the `!home.is_absolute()` guard causes the child running in
        // `trap_cwd` to load that trap file and fail this test (`exit != 0`).
        if let Ok(mode) = std::env::var(CHILD_TRAP_MARKER_ENV) {
            let home = PathBuf::from(&mode);
            let hits = local_patterns_from(None, None, &home);
            assert!(
                hits.0.is_empty() && hits.1.is_empty(),
                "non-absolute HOME={mode:?} must not load CWD trap patterns: {hits:?}"
            );
            return;
        }

        let trap_cwd = temp_dir("cwd_trap");
        let trap_cfg = trap_cwd.join(".config/klaw");
        fs::create_dir_all(&trap_cfg).unwrap();
        let trap_file = trap_cfg.join("sensitive-patterns.txt");
        fs::write(&trap_file, "clean\n").unwrap();

        // Positive control: when `trap_cwd` is an absolute HOME, the trap file IS loaded and blocks `"clean text"`.
        assert!(
            !scan_text_with_env("clean text", &trap_cwd, None, None).is_empty(),
            "positive control: absolute trap dir must load pattern file"
        );

        // Negative controls in real `trap_cwd` subprocess for `HOME=""`, `HOME="."`, and `HOME="sub"`.
        fs::create_dir_all(trap_cwd.join("sub/.config/klaw")).unwrap();
        fs::write(
            trap_cwd.join("sub/.config/klaw/sensitive-patterns.txt"),
            "clean\n",
        )
        .unwrap();

        let exe = std::env::current_exe().expect("test binary path");
        for bad_home in ["", ".", "sub"] {
            let out = Command::new(&exe)
                .args([
                    "--exact",
                    "sensitive_scan::tests::empty_or_relative_home_never_reads_cwd_relative_patterns",
                    "--nocapture",
                ])
                .current_dir(&trap_cwd)
                .env(CHILD_TRAP_MARKER_ENV, bad_home)
                .env("HOME", bad_home)
                .env_remove("KLAW_SENSITIVE_PATTERNS")
                .output()
                .expect("spawn child test");
            assert!(
                out.status.success(),
                "HOME={bad_home:?} loaded CWD-relative patterns: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }

        let _ = fs::remove_dir_all(&trap_cwd);
    }

    #[test]
    fn git_dir_work_tree_env_chdir_and_subcommand_boundary_parity() {
        // INV-10 positive & negative controls verifying runtime parity with Git's
        // `setup_work_tree()` + `OPT_FILENAME` resolution (`--git-dir`, `--git-dir=`,
        // `--work-tree`, `--work-tree=`, `-c core.worktree=`, `core.worktree` in
        // `.git/config`, `GIT_DIR`/`GIT_WORK_TREE`, `env -C`/`--chdir`, `popd`,
        // leading redirections, `<` shell-cwd input redirection, and subcommand `-C`).
        with_isolated_local_patterns(|| {
            let td = temp_dir("git_dir_wt_parity");
            let repo = td.join("repo");
            let sub = repo.join("sub");
            let outside = td.join("outside");
            fs::create_dir_all(&sub).unwrap();
            fs::create_dir_all(&outside).unwrap();

            let sh_path = |p: &Path| p.to_string_lossy().replace('\\', "/");
            let repo_s = sh_path(&repo);
            let sub_s = sh_path(&sub);
            let git_dir_s = format!("{repo_s}/.git");

            let run_git = |cwd: &Path, args: &[&str]| {
                let out = Command::new("git")
                    .args(args)
                    .current_dir(cwd)
                    .output()
                    .expect("run git");
                assert!(
                    out.status.success(),
                    "git {args:?} failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            };

            run_git(&td, &["init", &repo_s]);
            run_git(&repo, &["config", "user.name", "Test"]);
            run_git(
                &repo,
                &["config", "user.email", "test@users.noreply.github.com"],
            );
            fs::write(repo.join("tracked.txt"), "v0\n").unwrap();
            run_git(&repo, &["add", "tracked.txt"]);
            run_git(&repo, &["commit", "-m", "init"]);

            let tok = ["ghp", "abcdefghijklmnopqrstuvwxyz123456"].join("_");
            let home = Path::new("/nonexistent-home-example");
            let op_pat = td.join("op-pat.txt");
            fs::write(
                &op_pat,
                format!("{}\n", regex::escape(&sh_path(&td))),
            )
            .unwrap();
            let mk = |cwd: &Path, cmd: String| {
                serde_json::json!({
                    "cwd": cwd.to_string_lossy(),
                    "tool_name": "Bash",
                    "tool_input": {"command": cmd}
                })
            };

            // 1. `--work-tree=<repo>` from inside `repo/sub`: Git preserves `prefix="sub/"`
            //    and reads `repo/sub/msg.txt` (NOT `repo/msg.txt`).
            fs::write(repo.join("msg.txt"), "CLEAN_ROOT_DECOY\n").unwrap();
            fs::write(sub.join("msg.txt"), format!("SUB_SECRET {tok}\n")).unwrap();
            fs::write(outside.join("msg.txt"), "CLEAN_OUTSIDE_DECOY\n").unwrap();

            fs::write(repo.join("tracked.txt"), "v1\n").unwrap();
            run_git(&repo, &["add", "tracked.txt"]);
            run_git(
                &sub,
                &[&format!("--work-tree={repo_s}"), "commit", "-F", "msg.txt"],
            );
            let actual_1 = run_git(&repo, &["log", "-1", "--format=%s"]);
            assert!(
                actual_1.starts_with("SUB_SECRET"),
                "runtime git must read sub/msg.txt: {actual_1}"
            );
            let cmd_1 = format!("git --work-tree=\"{repo_s}\" commit -F msg.txt");
            assert!(
                !guard_hits(&mk(&sub, cmd_1.clone()), home, Some(&op_pat)).is_empty(),
                "must block sub/msg.txt leak under --work-tree=repo from sub"
            );
            fs::write(sub.join("msg.txt"), "CLEAN_SUB\n").unwrap();
            assert!(
                guard_hits(&mk(&sub, cmd_1), home, Some(&op_pat)).is_empty(),
                "clean sub/msg.txt under operator path must pass"
            );

            // 2. `--git-dir=<repo>/.git` from `outside` WITH `core.worktree = <repo>` in `.git/config`:
            //    Git `chdir`s to `<repo>` (`prefix=NULL`) and reads `repo/msg.txt` (NOT `outside/msg.txt`).
            let orig_git_cfg = fs::read_to_string(repo.join(".git/config")).unwrap();
            run_git(&repo, &["config", "core.worktree", &repo_s]);
            fs::write(outside.join("msg.txt"), "CLEAN_OUTSIDE_DECOY\n").unwrap();
            fs::write(repo.join("msg.txt"), format!("REPO_SECRET {tok}\n")).unwrap();

            let host_git_preserves_wt = Command::new("git")
                .args(["config", "--get", "core.worktree"])
                .current_dir(&repo)
                .output()
                .ok()
                .is_some_and(|o| o.status.success());
            if host_git_preserves_wt {
                fs::write(repo.join("tracked.txt"), "v2\n").unwrap();
                run_git(&repo, &["add", "tracked.txt"]);
                run_git(
                    &outside,
                    &[&format!("--git-dir={git_dir_s}"), "commit", "-F", "msg.txt"],
                );
                let actual_2 = run_git(&repo, &["log", "-1", "--format=%s"]);
                if Command::new("git")
                    .args(["config", "--get", "core.worktree"])
                    .current_dir(&repo)
                    .output()
                    .ok()
                    .is_some_and(|o| o.status.success())
                {
                    assert!(
                        actual_2.starts_with("REPO_SECRET"),
                        "runtime git with core.worktree must read repo/msg.txt: {actual_2}"
                    );
                }
            }
            // Write `core.worktree` directly into `.git/config` so sandboxed git wrappers
            // that scrub `core.worktree` during subprocess invocations cannot make the
            // guard assertions below vacuous or environment-dependent.
            fs::write(
                repo.join(".git/config"),
                format!("{orig_git_cfg}\n[core]\n\tworktree = \"{repo_s}\"\n"),
            )
            .unwrap();
            fs::write(outside.join("msg.txt"), "CLEAN_OUTSIDE_DECOY\n").unwrap();
            fs::write(repo.join("msg.txt"), format!("REPO_SECRET {tok}\n")).unwrap();
            for cmd_2 in [
                format!("git --git-dir=\"{git_dir_s}\" commit -F msg.txt"),
                format!("git --git-dir \"{git_dir_s}\" commit -F msg.txt"),
                format!("GIT_DIR=\"{git_dir_s}\" git commit -F msg.txt"),
            ] {
                assert!(
                    !guard_hits(&mk(&outside, cmd_2.clone()), home, Some(&op_pat)).is_empty(),
                    "must block repo/msg.txt leak via core.worktree: {cmd_2}"
                );
            }
            fs::write(repo.join("msg.txt"), "CLEAN_REPO\n").unwrap();
            assert!(
                guard_hits(
                    &mk(&outside, format!("git --git-dir=\"{git_dir_s}\" commit -F msg.txt")),
                    home,
                    Some(&op_pat)
                )
                .is_empty(),
                "clean repo/msg.txt via --git-dir + core.worktree must pass"
            );
            fs::write(repo.join(".git/config"), &orig_git_cfg).unwrap();

            // 3. `git tag` & `git notes` with `--git-dir` + `--work-tree` from `outside`:
            //    Neither subcommand sets `NEED_WORK_TREE`, so Git reads `outside/msg.txt`!
            fs::write(repo.join("msg.txt"), "CLEAN_REPO_DECOY\n").unwrap();
            fs::write(outside.join("msg.txt"), format!("OUTSIDE_TAG_SECRET {tok}\n")).unwrap();
            run_git(
                &outside,
                &[
                    &format!("--git-dir={git_dir_s}"),
                    &format!("--work-tree={repo_s}"),
                    "tag",
                    "-a",
                    "t_parity",
                    "-F",
                    "msg.txt",
                ],
            );
            let actual_tag = run_git(&repo, &["tag", "-l", "-n1", "t_parity"]);
            assert!(
                actual_tag.contains("OUTSIDE_TAG_SECRET"),
                "runtime git tag must read outside/msg.txt: {actual_tag}"
            );
            for cmd_3 in [
                format!(
                    "git --git-dir=\"{git_dir_s}\" --work-tree=\"{repo_s}\" tag -a t2 -F msg.txt"
                ),
                format!(
                    "git --git-dir=\"{git_dir_s}\" --work-tree=\"{repo_s}\" notes add -f -F msg.txt"
                ),
                format!(
                    "git --git-dir=\"{git_dir_s}\" --work-tree=\"{repo_s}\" tag -f -a t2 -F msg.txt"
                ),
                format!(
                    "git --git-dir=\"{git_dir_s}\" --work-tree=\"{repo_s}\" tag -afF msg.txt t2"
                ),
            ] {
                assert!(
                    !guard_hits(&mk(&outside, cmd_3.clone()), home, Some(&op_pat)).is_empty(),
                    "must block outside/msg.txt leak for tag/notes: {cmd_3}"
                );
            }
            fs::write(outside.join("msg.txt"), "CLEAN_OUTSIDE\n").unwrap();
            assert!(
                guard_hits(
                    &mk(
                        &outside,
                        format!(
                            "git --git-dir=\"{git_dir_s}\" --work-tree=\"{repo_s}\" tag -a t2 -F msg.txt"
                        )
                    ),
                    home,
                    Some(&op_pat)
                )
                .is_empty(),
                "clean outside/msg.txt for git tag must pass"
            );

            // 4. Relative `--work-tree=sub` BEFORE `-C <repo>` from `outside`, plus `env -C` / `--chdir`:
            fs::write(repo.join("msg.txt"), "CLEAN_REPO_DECOY\n").unwrap();
            fs::write(outside.join("msg.txt"), "CLEAN_OUTSIDE_DECOY\n").unwrap();
            fs::write(sub.join("msg.txt"), format!("ORDER_SUB_SECRET {tok}\n")).unwrap();
            for cmd_4 in [
                format!("git --work-tree=sub -C \"{repo_s}\" commit -F msg.txt"),
                format!("env -C \"{sub_s}\" git commit -F msg.txt"),
                format!("env --chdir=\"{sub_s}\" git commit -F msg.txt"),
                format!("env --chdir \"{sub_s}\" git commit -F msg.txt"),
                format!("GIT_DIR=\"{git_dir_s}\" GIT_WORK_TREE=\"{sub_s}\" git commit -F msg.txt"),
                format!("git --git-dir=\"{git_dir_s}\" -c core.worktree=\"{sub_s}\" commit -F msg.txt"),
            ] {
                assert!(
                    !guard_hits(&mk(&outside, cmd_4.clone()), home, Some(&op_pat)).is_empty(),
                    "must block sub/msg.txt leak: {cmd_4}"
                );
            }
            fs::write(sub.join("msg.txt"), "CLEAN_SUB_AGAIN\n").unwrap();
            for clean_4 in [
                format!("git --work-tree=sub -C \"{repo_s}\" commit -F msg.txt"),
                format!("env -C \"{sub_s}\" git commit -F msg.txt"),
                format!("env --chdir=\"{sub_s}\" git commit -F msg.txt"),
                format!("env --chdir \"{sub_s}\" git commit -F msg.txt"),
            ] {
                let h = guard_hits(&mk(&outside, clean_4.clone()), home, Some(&op_pat));
                assert!(h.is_empty(), "clean sub/msg.txt must pass ({clean_4}): {h:?}");
            }

            // 5. Subcommand `-C` boundary, `popd` fail-closed, leading redirection, and `<` shell-cwd redirection:
            fs::write(repo.join("msg.txt"), format!("ROOT_SECRET_FOR_SUBCMD_C {tok}\n")).unwrap();
            fs::write(sub.join("msg.txt"), "CLEAN_SUB_DECOY\n").unwrap();
            assert!(
                !guard_hits(
                    &mk(&repo, "git commit -C sub -F msg.txt".to_string()),
                    home,
                    None
                )
                .is_empty(),
                "subcommand `-C sub` after `commit` must NOT chdir to sub/"
            );
            assert!(
                !guard_hits(
                    &mk(&repo, "pushd sub && popd && git commit -F msg.txt".to_string()),
                    home,
                    None
                )
                .is_empty(),
                "popd leaves relative cwd unknown and must fail closed"
            );
            assert!(
                guard_hits(
                    &mk(
                        &repo,
                        format!("pushd sub && popd && git commit -F \"{}\"", sh_path(&sub.join("msg.txt")))
                    ),
                    home,
                    Some(&op_pat)
                )
                .is_empty(),
                "absolute -F path after popd must still pass when clean"
            );
            assert!(
                !guard_hits(
                    &mk(&repo, format!("</dev/null gh pr comment 33 -b \"{tok}\"")),
                    home,
                    None
                )
                .is_empty(),
                "leading redirection before publish command must still gate and block"
            );
            assert!(
                guard_hits(
                    &mk(&repo, "</dev/null gh pr comment 33 -b 'clean note'".to_string()),
                    home,
                    None
                )
                .is_empty(),
                "leading redirection before clean publish command must pass"
            );
            // `< msg.txt` is opened by the parent shell in `repo` (where msg.txt leaks), NOT in `sub` (`git -C sub`).
            assert!(
                !guard_hits(
                    &mk(&repo, "git -C sub tag -a t3 -m ok < msg.txt".to_string()),
                    home,
                    None
                )
                .is_empty(),
                "shell `< msg.txt` must resolve against parent shell_cwd (`repo`), not `git -C sub`"
            );

            let _ = fs::remove_dir_all(&td);
        });
    }

    #[test]
    fn inv10_compound_shells_export_declare_wrappers_git_abbrev_and_ansi_c_quoting() {
        // INV-10 positive & negative controls for Round 2 BLK-1..BLK-4:
        // - BLK-1: compound command boundaries (`{ ...; }`, `if/then/elif/else`, `while/until/do`, `!`, `function`, `case`)
        // - BLK-2: `export`/`declare`/`typeset`/`local`/`readonly`/`+=`/array/`for`/`printf -v`/`read` variable flows
        // - BLK-3: `sudo`, `timeout`, `nice`, `stdbuf`, `setsid`, `ionice`, `xargs`, `bash -c`, `eval` wrappers
        // - BLK-4: Git `parse-options` prefix abbreviations (`--fil`, `--fi`, `--f`, `--templ`, `-aF<path>`),
        //          POSIX `\<newline>` folding, and Bash ANSI-C `$'...'` hex/octal/NUL decoding.
        with_isolated_local_patterns(|| {
            let root = temp_dir("blk1_4_round2");
            let sub = root.join("sub");
            fs::create_dir_all(&sub).unwrap();
            let sh_path = |p: &Path| p.to_string_lossy().replace('\\', "/");
            let root_s = sh_path(&root);
            let sub_s = sh_path(&sub);

            let tok_suffix = "abcdefghijklmnopqrstuvwxyz123456";
            let tok = ["ghp", tok_suffix].join("_");
            let leak = root.join("leak.txt");
            let clean = root.join("clean.txt");
            fs::write(&leak, format!("leaking {tok}\n")).unwrap();
            fs::write(&clean, "clean message body\n").unwrap();
            fs::write(root.join("m.md"), "clean parent decoy\n").unwrap();
            fs::write(sub.join("m.md"), format!("sub secret {tok}\n")).unwrap();
            fs::write(sub.join("sub_clean.md"), "clean in sub\n").unwrap();

            let leak_s = sh_path(&leak);
            let clean_s = sh_path(&clean);
            let op_pat = root.join("op-pat.txt");
            fs::write(
                &op_pat,
                format!("{}\nsecret-local-marker\n", regex::escape(&root_s)),
            )
            .unwrap();
            let home = Path::new("/nonexistent-home-example");
            let mk = |cwd: &Path, cmd: String| {
                serde_json::json!({
                    "cwd": cwd.to_string_lossy(),
                    "tool_name": "Bash",
                    "tool_input": {"command": cmd}
                })
            };

            let blocked_cases: Vec<String> = vec![
                // BLK-1: compound commands & `!`
                "{ gh pr comment 33 -b secret-local-marker; }".to_string(),
                "if true; then gh pr comment 33 -b secret-local-marker; fi".to_string(),
                "if gh pr comment 33 -b secret-local-marker; then true; fi".to_string(),
                "if false; then true; elif gh pr comment 33 -b secret-local-marker; then true; fi"
                    .to_string(),
                "if false; then true; else gh pr comment 33 -b secret-local-marker; fi".to_string(),
                "while true; do gh pr comment 33 -b secret-local-marker; break; done".to_string(),
                "until false; do gh pr comment 33 -b secret-local-marker; break; done".to_string(),
                "! gh pr comment 33 -b secret-local-marker".to_string(),
                "case x in x) gh pr comment 33 -b secret-local-marker ;; esac".to_string(),
                "function pub { gh pr comment 33 -b secret-local-marker; }; pub".to_string(),
                "{ cd sub; gh pr comment 33 -F m.md; }".to_string(),
                // BLK-2: export / declare / typeset / local / readonly / += / array / for / printf -v / read
                "export S=secret-local-marker; gh pr comment 33 -b \"$S\"".to_string(),
                "declare S=secret-local-marker; gh pr comment 33 -b \"$S\"".to_string(),
                "declare -x S=secret-local-marker; gh pr comment 33 -b \"$S\"".to_string(),
                "typeset S=secret-local-marker; gh pr comment 33 -b \"$S\"".to_string(),
                "local S=secret-local-marker; gh pr comment 33 -b \"$S\"".to_string(),
                "readonly S=secret-local-marker; gh pr comment 33 -b \"$S\"".to_string(),
                format!(
                    "S=ghp_{}; S+={}; gh pr comment 33 -b \"$S\"",
                    &tok_suffix[..10],
                    &tok_suffix[10..]
                ),
                "export A=secret-local-; declare B=marker; gh pr comment 33 -b \"$A$B\"".to_string(),
                "S=(secret-local-marker); gh pr comment 33 -b \"${S[0]}\"".to_string(),
                "for S in secret-local-marker; do gh pr comment 33 -b \"$S\"; done".to_string(),
                "printf -v S '%s' secret-local-marker; gh pr comment 33 -b \"$S\"".to_string(),
                "read -r S <<< secret-local-marker; gh pr comment 33 -b \"$S\"".to_string(),
                // BLK-3: sudo / timeout / nice / stdbuf / setsid / ionice / xargs / bash -c / eval
                "sudo gh pr comment 33 -b secret-local-marker".to_string(),
                "sudo -u root -E -- gh pr comment 33 -b secret-local-marker".to_string(),
                format!("sudo -D \"{sub_s}\" git commit -F m.md"),
                "timeout 5 gh pr comment 33 -b secret-local-marker".to_string(),
                "timeout -s KILL -k 2s --foreground 5 gh pr comment 33 -b secret-local-marker"
                    .to_string(),
                "nice gh pr comment 33 -b secret-local-marker".to_string(),
                "nice -n 10 gh pr comment 33 -b secret-local-marker".to_string(),
                "nice -10 gh pr comment 33 -b secret-local-marker".to_string(),
                "sudo timeout 5 nice -n 5 env FOO=1 gh pr comment 33 -b secret-local-marker"
                    .to_string(),
                "stdbuf -oL setsid ionice -c 3 gh pr comment 33 -b secret-local-marker".to_string(),
                "echo secret-local-marker | xargs gh pr comment 33 -b".to_string(),
                "bash -lc 'gh pr comment 33 -b secret-local-marker'".to_string(),
                "eval 'gh pr comment 33 -b secret-local-marker'".to_string(),
                // BLK-4: Git abbreviated options, attached -aF<path>, \<newline>, and ANSI-C $'...'
                format!("git commit --fil=\"{leak_s}\""),
                format!("git commit --fil \"{leak_s}\""),
                format!("git tag -a v1 --fi=\"{leak_s}\""),
                format!("git notes append --f=\"{leak_s}\""),
                format!("git commit -t \"{leak_s}\""),
                format!("git commit --templ=\"{leak_s}\""),
                format!("git commit -aF\"{leak_s}\""),
                "gh pr comment 33 -b $'\\x73\\x65\\x63\\x72\\x65\\x74-local-marker'".to_string(),
                "gh pr comment 33 -b $'\\061\\071\\062\\056\\061\\066\\070\\056\\061\\056\\063'"
                    .to_string(),
                format!("gh pr comment 33 -b ghp_$'\\x00hidden'{tok_suffix}"),
                "$'\\x67\\x68' pr comment 33 -b secret-local-marker".to_string(),
                "gh \\\npr comment 33 -b secret-local-marker".to_string(),
                format!("git commit --fi\\\nle=\"{leak_s}\""),
            ];

            for cmd in &blocked_cases {
                assert!(
                    !guard_hits(&mk(&root, cmd.clone()), home, Some(&op_pat)).is_empty(),
                    "must block bypass variant: {cmd}"
                );
            }

            let allowed_cases: Vec<String> = vec![
                // Clean counterparts for BLK-1..BLK-4 (including operator-path file stripping & read-only queries)
                "{ gh pr comment 33 -b 'clean note'; }".to_string(),
                "if true; then gh pr comment 33 -b 'clean note'; fi".to_string(),
                "while true; do gh pr comment 33 -b 'clean note'; break; done".to_string(),
                "! gh pr comment 33 -b 'clean note'".to_string(),
                format!("{{ gh pr view 33 --json body | grep '{root_s}'; }}"),
                "export S='clean note'; gh pr comment 33 -b \"$S\"".to_string(),
                "declare -x S='clean note'; gh pr comment 33 -b \"$S\"".to_string(),
                "local S='clean'; readonly R='ok'; gh pr comment 33 -b \"$S $R\"".to_string(),
                "for S in clean1 clean2; do gh pr comment 33 -b \"$S\"; done".to_string(),
                format!("export TMPDIR=\"{root_s}\"; gh pr comment 33 -F \"{clean_s}\""),
                "sudo gh pr comment 33 -b 'clean note'".to_string(),
                format!("sudo -D \"{sub_s}\" git commit -F sub_clean.md"),
                "timeout 5 gh pr comment 33 -b 'clean note'".to_string(),
                format!("timeout -s TERM 5 nice -n 10 gh pr comment 33 -F \"{clean_s}\""),
                format!("sudo timeout 5 gh pr view 33 --json body | grep '{root_s}'"),
                "bash -c 'cargo test --locked'".to_string(),
                "echo clean | xargs grep foo".to_string(),
                format!("git commit --fil=\"{clean_s}\""),
                format!("git commit --fil \"{clean_s}\""),
                format!("git tag -a v1 --fi=\"{clean_s}\""),
                format!("git notes append --f=\"{clean_s}\""),
                format!("git commit -t \"{clean_s}\""),
                format!("git commit --templ=\"{clean_s}\""),
                format!("git commit -aF\"{clean_s}\""),
                "gh pr comment 33 -b $'clean line 1\\nclean line 2'".to_string(),
                "gh \\\npr comment 33 -b 'clean continued line'".to_string(),
            ];

            for cmd in &allowed_cases {
                let hits = guard_hits(&mk(&root, cmd.clone()), home, Some(&op_pat));
                assert!(
                    hits.is_empty(),
                    "clean counterpart must pass without over-blocking ({cmd}): {hits:?}"
                );
            }

            let _ = fs::remove_dir_all(&root);
        });
    }
}
