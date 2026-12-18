use regex::Regex;
use serde_json::Value;
use std::fs;
use std::sync::LazyLock;

static ISSUE_LINK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(Fixes|Refs)\s+#\d+").unwrap());

const REQUIRED_SECTIONS: &[&str] = &[
    "## Summary",
    "## Motivation",
    "## Changes",
    "## Verification",
    "## Risk",
    "## Checklist",
];

pub fn validate_pr(body: &str, labels: &[String]) -> Vec<String> {
    let mut errors = Vec::new();
    for sec in REQUIRED_SECTIONS {
        if !body.contains(sec) {
            errors.push(format!("PR body missing required section `{sec}`"));
        }
    }
    if !ISSUE_LINK_RE.is_match(body) {
        errors.push("PR body missing issue reference (`Fixes #<n>` or `Refs #<n>`)".to_string());
    }
    let has_mission = labels
        .iter()
        .any(|l| l.starts_with("mission:") || l == "spec" || l == "governance" || l == "import");
    if !has_mission {
        errors.push("PR missing mission label (e.g. `mission:*`, `spec`, `governance`)".to_string());
    }
    errors
}

pub fn run(args: &[String]) -> i32 {
    let mut event_path: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--event" && i + 1 < args.len() {
            event_path = Some(args[i + 1].clone());
            i += 2;
        } else {
            i += 1;
        }
    }

    let Some(path) = event_path else {
        println!("pr-check SKIP (no --event path provided)");
        return 0;
    };

    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("pr-check: failed to read {path}: {e}");
            return 1;
        }
    };

    let val: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("pr-check: invalid JSON in {path}: {e}");
            return 1;
        }
    };

    let Some(pr) = val.get("pull_request") else {
        println!("pr-check SKIP (not a pull_request event)");
        return 0;
    };

    let body = pr.get("body").and_then(|v| v.as_str()).unwrap_or("");
    let labels: Vec<String> = pr
        .get("labels")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|l| l.get("name").and_then(|n| n.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let errors = validate_pr(body, &labels);
    if errors.is_empty() {
        println!("pr-check OK");
        0
    } else {
        for e in errors {
            eprintln!("FAIL: {e}");
        }
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_complete_pr() {
        let body = "## Summary\nx\n## Motivation\ny\n## Changes\nz\n## Verification\nok\n## Risk\nlow\n## Checklist\n- [x]\nRefs #1\n";
        let labels = vec!["mission:spec".to_string()];
        assert!(validate_pr(body, &labels).is_empty());
    }
}
