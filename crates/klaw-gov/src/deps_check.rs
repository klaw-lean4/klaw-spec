use regex::Regex;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

static GIT_DEP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"git\s*=\s*"([^"]+)"([^}\n]*)"#).unwrap());
static TAG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"tag\s*=\s*"([^"]+)""#).unwrap());
static REV_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"rev\s*=\s*"([^"]+)""#).unwrap());
static BRANCH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"branch\s*=\s*"([^"]+)""#).unwrap());

pub fn check_root(root: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    let mut repo_tags: BTreeMap<String, String> = BTreeMap::new();
    let mut manifests = Vec::new();
    collect_cargo_tomls(root, &mut manifests);

    for path in manifests {
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        for cap in GIT_DEP_RE.captures_iter(&content) {
            let repo = cap[1].to_string();
            let rest = &cap[2];
            if BRANCH_RE.is_match(rest) {
                errors.push(format!(
                    "{}: git dep `{repo}` uses forbidden `branch =` pin",
                    path.display()
                ));
            }
            let tag = TAG_RE.captures(rest).map(|c| c[1].to_string());
            let has_rev = REV_RE.is_match(rest);
            if tag.is_none() && !has_rev {
                errors.push(format!(
                    "{}: git dep `{repo}` must specify `tag =` or `rev =`",
                    path.display()
                ));
            }
            if let Some(t) = tag {
                if let Some(prev) = repo_tags.get(&repo) {
                    if prev != &t {
                        errors.push(format!(
                            "{}: git dep `{repo}` tag `{t}` mismatches earlier tag `{prev}`",
                            path.display()
                        ));
                    }
                } else {
                    repo_tags.insert(repo, t);
                }
            }
        }
    }
    errors
}

fn collect_cargo_tomls(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == ".git" || name_str == "target" {
            continue;
        }
        if path.is_dir() {
            collect_cargo_tomls(&path, out);
        } else if name_str == "Cargo.toml" {
            out.push(path);
        }
    }
}

pub fn run() -> i32 {
    let errors = check_root(Path::new("."));
    if errors.is_empty() {
        println!("deps-check OK");
        0
    } else {
        for e in errors {
            eprintln!("FAIL: {e}");
        }
        1
    }
}
