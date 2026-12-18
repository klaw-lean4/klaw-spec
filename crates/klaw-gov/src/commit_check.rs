use regex::Regex;
use std::process::Command;
use std::sync::LazyLock;

static CONVENTIONAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(feat|fix|refactor|spec|perf|test|docs|ci|ops|chore)(\([a-z0-9_./-]+\))?(!)?: .+")
        .unwrap()
});

static BANNED_EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(@anthropic\.com|@openai\.com|noreply@anthropic\.com|localhost\.localdomain|example\.com)$")
        .unwrap()
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub commit: String,
    pub message: String,
}

pub fn check_commit(
    commit: &str,
    author_name: &str,
    author_email: &str,
    subject: &str,
    body: &str,
) -> Vec<Violation> {
    let mut violations = Vec::new();
    let short = &commit[..commit.len().min(12)];

    if !subject.starts_with("Merge ") && !CONVENTIONAL_RE.is_match(subject) {
        violations.push(Violation {
            commit: short.to_string(),
            message: format!(
                "subject must follow `type(scope): summary` (allowed: feat|fix|refactor|spec|perf|test|docs|ci|ops|chore): {subject:?}"
            ),
        });
    }

    if author_email.trim().is_empty() || BANNED_EMAIL_RE.is_match(author_email.trim()) {
        violations.push(Violation {
            commit: short.to_string(),
            message: format!("banned or empty author email: {author_email:?}"),
        });
    }

    if author_name.contains("(klaw agent)") {
        let has_session = body
            .lines()
            .any(|l| l.trim_start().starts_with("Agent-Session:"));
        let has_verified = body
            .lines()
            .any(|l| l.trim_start().starts_with("Verified-By:"));
        if !has_session {
            violations.push(Violation {
                commit: short.to_string(),
                message: "agent commit missing required `Agent-Session:` trailer".to_string(),
            });
        }
        if !has_verified {
            violations.push(Violation {
                commit: short.to_string(),
                message: "agent commit missing required `Verified-By:` trailer".to_string(),
            });
        }
    }

    violations
}

pub fn run(args: &[String]) -> i32 {
    let mut base: Option<String> = None;
    let mut head = "HEAD".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--base" if i + 1 < args.len() => {
                base = Some(args[i + 1].clone());
                i += 2;
            }
            "--head" if i + 1 < args.len() => {
                head = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }

    let range = match base {
        Some(b) if !b.is_empty() && b != "0000000000000000000000000000000000000000" => {
            format!("{b}..{head}")
        }
        _ => head,
    };

    let output = Command::new("git")
        .args(["log", "--format=%H%x1f%an%x1f%ae%x1f%s%x1f%b%x1e", &range])
        .output();

    let output = match output {
        Ok(o) if o.status.success() => o,
        Ok(o) => {
            eprintln!(
                "commit-check: git log failed: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            return 1;
        }
        Err(e) => {
            eprintln!("commit-check: failed to run git: {e}");
            return 1;
        }
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut all_violations = Vec::new();
    let mut checked = 0usize;

    for rec in stdout.split('\x1e') {
        let rec = rec.trim();
        if rec.is_empty() {
            continue;
        }
        let parts: Vec<&str> = rec.splitn(5, '\x1f').collect();
        if parts.len() < 4 {
            continue;
        }
        let body = if parts.len() == 5 { parts[4] } else { "" };
        checked += 1;
        all_violations.extend(check_commit(parts[0], parts[1], parts[2], parts[3], body));
    }

    if all_violations.is_empty() {
        println!("commit-check OK ({checked} commits checked)");
        0
    } else {
        for v in &all_violations {
            eprintln!("FAIL [{}]: {}", v.commit, v.message);
        }
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_agent_commit() {
        let v = check_commit(
            "abcdef123456",
            "Antigravity (klaw agent)",
            "38514329+srain0626@users.noreply.github.com",
            "feat(spec): add v1 contracts",
            "Agent-Session: antigravity/test\nVerified-By: bash scripts/check.sh\n",
        );
        assert!(v.is_empty(), "{v:?}");
    }

    #[test]
    fn rejects_agent_commit_without_trailers() {
        let v = check_commit(
            "abcdef123456",
            "Antigravity (klaw agent)",
            "38514329+srain0626@users.noreply.github.com",
            "feat(spec): add v1 contracts",
            "no trailers here",
        );
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn rejects_invalid_type() {
        let v = check_commit(
            "abcdef123456",
            "Human Dev",
            "dev@users.noreply.github.com",
            "wip: something",
            "",
        );
        assert_eq!(v.len(), 1);
    }
}
