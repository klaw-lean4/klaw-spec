use regex::Regex;
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::Path;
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

pub fn scan_text(text: &str) -> Vec<String> {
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
    }
    hits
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
            let mut total_hits = Vec::new();
            let mut files_checked = 0usize;
            walk_dir(Path::new("."), &mut files_checked, &mut total_hits);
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

fn walk_dir(dir: &Path, count: &mut usize, hits: &mut Vec<String>) {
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
            walk_dir(&path, count, hits);
        } else if path.is_file() {
            if let Ok(content) = fs::read_to_string(&path) {
                *count += 1;
                for h in scan_text(&content) {
                    hits.push(format!("{}: {h}", path.display()));
                }
            }
        }
    }
}

/// PreToolUse hook mode: reads JSON from stdin, fails closed with exit code 2 on error or sensitive match.
pub fn run_guard() -> i32 {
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

    #[test]
    fn ignores_rust_paths_and_file_lines() {
        let code = "use std::collections::BTreeMap;\n// crates/klaw-spec/src/lib.rs:42\n";
        assert!(scan_text(code).is_empty());
    }

    #[test]
    fn catches_private_ip_and_token() {
        let ip = ["10", "0", "0", "1"].join(".");
        let tok = ["ghp", "abcdefghijklmnopqrstuvwxyz123456"].join("_");
        assert!(!scan_text(&ip).is_empty());
        assert!(!scan_text(&tok).is_empty());
    }
}
