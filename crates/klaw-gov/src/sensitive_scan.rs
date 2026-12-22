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

/// Quote-, comment-, operator-, and heredoc-aware POSIX shell tokenizer.
///
/// Propagated and hardened from `klaw-lean4` `sensitive_guard` (#719/#984/#994):
/// - Single-quoted text (`'...'`) never triggers command-substitution checks,
///   so markdown backticks like `git commit -m 'fix \`klaw-gov\`'` pass cleanly.
/// - Double-quoted apostrophes (`"don't $(...)"`) and word-initial `#` comments
///   do not desynchronize quote tracking.
/// - Unquoted `;`, `&`, `|`, `(`, `)`, `\n`, and redirections (`<`, `>`, `<<`,
///   `<<-`, `<<<`) are split as `ShellTok::Op` tokens so `--body-file clean.md; echo ok`
///   and `gh pr comment 33 -F - < leak.md` parse accurately.
fn parse_shell(cmd: &str) -> ParsedShell {
    let mut toks = Vec::new();
    let mut cur = String::new();
    let mut word_started = false;
    let mut quote: Option<char> = None;
    let mut unquoted_subst = false;

    let lines: Vec<&str> = cmd.split('\n').collect();
    let mut line_idx = 0usize;
    let mut pending_heredocs: Vec<(String, bool, bool)> = Vec::new();

    while line_idx < lines.len() {
        let line = lines[line_idx];
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            match quote {
                Some('\'') => {
                    if c == '\'' {
                        quote = None;
                    } else {
                        cur.push(c);
                    }
                }
                Some('"') => {
                    if c == '"' {
                        quote = None;
                    } else if c == '\\' {
                        if let Some(n) = chars.next() {
                            cur.push(n);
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
                    } else if c == '\'' || c == '"' {
                        word_started = true;
                        quote = Some(c);
                    } else if c == '\\' {
                        word_started = true;
                        if let Some(n) = chars.next() {
                            cur.push(n);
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
                                        if dc == '\'' || dc == '"' {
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
                _ => {}
            }
        }

        if line_idx + 1 < lines.len() {
            if quote.is_some() {
                cur.push('\n');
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

fn is_env_assignment(tok: &str) -> bool {
    let Some((name, _)) = tok.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_separator_op(op: &str) -> bool {
    matches!(op, ";" | "&" | "&&" | "||" | "|" | "|&" | "\n" | "(" | ")")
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

fn find_cmd_start(words: &[&str]) -> usize {
    let mut i = 0;
    while i < words.len() {
        let w = words[i];
        if is_env_assignment(w) {
            i += 1;
            continue;
        }
        match command_basename(w) {
            "command" | "builtin" | "exec" | "nohup" | "time" => {
                i += 1;
                while i < words.len() && words[i].starts_with('-') {
                    i += 1;
                }
            }
            "env" => {
                i += 1;
                while i < words.len() {
                    if words[i] == "-u" || words[i] == "--unset" || words[i] == "-C" {
                        i += 2;
                    } else if words[i].starts_with('-') || is_env_assignment(words[i]) {
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    i
}

fn segment_is_publish(words: &[&str]) -> bool {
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
        _ => false,
    }
}

#[cfg(test)]
fn is_publish_command(cmd: &str) -> bool {
    let parsed = parse_shell(cmd);
    let mut seg_words: Vec<&str> = Vec::new();
    for tok in &parsed.toks {
        match tok {
            ShellTok::Word(w) => seg_words.push(w.as_str()),
            ShellTok::Op(op) if is_separator_op(op) => {
                if segment_is_publish(&seg_words) {
                    return true;
                }
                seg_words.clear();
            }
            _ => {}
        }
    }
    segment_is_publish(&seg_words)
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

fn is_short_git_f_cluster(tok: &str, is_git: bool) -> bool {
    if !is_git || !tok.starts_with('-') || tok.starts_with("--") || tok.len() <= 2 {
        return false;
    }
    let flags = &tok[1..];
    flags.ends_with('F')
        && flags[..flags.len() - 1]
            .chars()
            .all(|c| matches!(c, 'a' | 's' | 'v' | 'q' | 'n' | 'e'))
}

/// Inspect a `Bash` command across segments:
/// - Returns `None` when no segment is a publish command.
/// - Tracks working-directory changes from `cd`/`pushd` across segments and
///   per-command `git -C` / `--work-tree` overrides so relative body files
///   resolve to the exact file the shell will read (BLK-1).
/// - Strips local filesystem paths passed to `cd`/`pushd`/`git -C`/`--git-dir`/
///   `--work-tree` and `--body-file`/`-F` flags from the scanned command text
///   so clean files under operator/server `TMPDIR` paths pass (BLK-3), while
///   reading and scanning every referenced body file / heredoc / redirected
///   input file and failing closed on stdin (`-`) or unquoted command
///   substitutions.
fn bash_texts(cmd: &str, base_cwd: &Path, home: &Path) -> Option<(Vec<String>, Vec<String>)> {
    let parsed = parse_shell(cmd);
    let mut segments: Vec<Vec<ShellTok>> = Vec::new();
    let mut cur_seg: Vec<ShellTok> = Vec::new();
    for tok in parsed.toks {
        if let ShellTok::Op(ref op) = tok {
            if is_separator_op(op) {
                if !cur_seg.is_empty() {
                    segments.push(std::mem::take(&mut cur_seg));
                }
                continue;
            }
        }
        cur_seg.push(tok);
    }
    if !cur_seg.is_empty() {
        segments.push(cur_seg);
    }

    let seg_is_pub: Vec<bool> = segments
        .iter()
        .map(|seg| {
            let words: Vec<&str> = seg
                .iter()
                .filter_map(|t| match t {
                    ShellTok::Word(w) => Some(w.as_str()),
                    _ => None,
                })
                .collect();
            segment_is_publish(&words)
        })
        .collect();

    if !seg_is_pub.iter().any(|&b| b) {
        return None;
    }

    let mut texts: Vec<String> = Vec::new();
    let mut hits: Vec<String> = Vec::new();
    let mut files: Vec<(String, PathBuf, bool)> = Vec::new();

    if parsed.unclosed_quote || parsed.unquoted_subst {
        hits.push(
            "publish command body via stdin/command substitution cannot be inspected (fail closed)"
                .to_string(),
        );
    }

    let mut shell_cwd = base_cwd.to_path_buf();
    let mut shell_cwd_known = true;

    for (seg_idx, seg) in segments.iter().enumerate() {
        let words_only: Vec<&str> = seg
            .iter()
            .filter_map(|t| match t {
                ShellTok::Word(w) => Some(w.as_str()),
                _ => None,
            })
            .collect();
        let cmd_start = find_cmd_start(&words_only);
        let prog = words_only
            .get(cmd_start)
            .copied()
            .map(command_basename)
            .unwrap_or("");

        // Track `cd` / `pushd` working-directory updates for subsequent segments.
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
            // Capture inline variable assignments (excluding standard local env
            // path variables) so `SECRET=... && gh pr comment -b "$SECRET"` is
            // still scanned without false-blocking local directory commands.
            for w in &words_only[..cmd_start.min(words_only.len())] {
                if let Some((k, v)) = w.split_once('=') {
                    if !matches!(
                        k,
                        "PATH"
                            | "HOME"
                            | "TMPDIR"
                            | "PWD"
                            | "OLDPWD"
                            | "CARGO_TARGET_DIR"
                            | "GIT_DIR"
                            | "GIT_WORK_TREE"
                    ) {
                        texts.push(v.to_string());
                    }
                }
            }
            continue;
        }

        let is_git = prog == "git";
        let mut eff_cwd = shell_cwd.clone();
        let mut eff_cwd_known = shell_cwd_known;
        let mut kept: Vec<String> = Vec::new();
        let mut i = 0usize;

        while i < seg.len() {
            match &seg[i] {
                ShellTok::Heredoc { body, .. } => {
                    texts.push(body.clone());
                    i += 1;
                }
                ShellTok::Op(op) => {
                    if op == "<" {
                        match seg.get(i + 1) {
                            Some(ShellTok::Word(target)) => {
                                files.push((
                                    target.clone(),
                                    eff_cwd.clone(),
                                    eff_cwd_known,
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
                    } else if matches!(op.as_str(), ">" | ">>" | ">|") {
                        // Skip local output-redirection log file path.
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
                    let nxt_word = match seg.get(i + 1) {
                        Some(ShellTok::Word(nw)) => Some(nw.as_str()),
                        _ => None,
                    };

                    // Strip `git -C` / `--work-tree` / `--git-dir` local paths while updating `eff_cwd`.
                    if is_git && (t == "-C" || t == "--work-tree") {
                        if let Some(dir) = nxt_word {
                            match expand_path(dir, &eff_cwd, home, eff_cwd_known) {
                                Ok(p) => eff_cwd = p,
                                Err(_) => eff_cwd_known = false,
                            }
                            i += 2;
                            continue;
                        }
                    }
                    if is_git && t == "--git-dir" && nxt_word.is_some() {
                        i += 2;
                        continue;
                    }
                    if is_git {
                        if let Some(dir) = t
                            .strip_prefix("-C")
                            .filter(|r| !r.is_empty())
                            .or_else(|| t.strip_prefix("--work-tree="))
                        {
                            match expand_path(dir, &eff_cwd, home, eff_cwd_known) {
                                Ok(p) => eff_cwd = p,
                                Err(_) => eff_cwd_known = false,
                            }
                            i += 1;
                            continue;
                        }
                        if t.starts_with("--git-dir=") {
                            i += 1;
                            continue;
                        }
                    }

                    // `--body-file <path>` / `--notes-file <path>` / `--file <path>` / `--input <path>`
                    // plus `git commit -aF <path>` combined short flags.
                    if FILE_FLAGS.contains(&t) || is_short_git_f_cluster(t, is_git) {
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

                    // `-F` / `-f` / `--field` / `--raw-field`
                    if FIELD_FLAGS.contains(&t) {
                        if let Some(nxt) = nxt_word {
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

                    // `--flag=value` spellings
                    if let Some((flag, val)) = t.split_once('=') {
                        if FILE_FLAGS.contains(&flag) {
                            files.push((val.to_string(), eff_cwd.clone(), eff_cwd_known));
                            i += 1;
                            continue;
                        }
                        if FIELD_FLAGS.contains(&flag) {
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

                    // Attached `-F<file>`, `-F-`, `-Fkey=@file`, `-fbody=@file`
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

                    kept.push(t.to_string());
                    i += 1;
                }
            }
        }

        if !kept.is_empty() {
            texts.push(kept.join(" "));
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
}
