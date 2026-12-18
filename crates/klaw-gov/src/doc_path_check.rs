use regex::Regex;
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

static MD_LINK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[[^\]]+\]\(([^)#\s]+)(?:#[^)]+)?\)").unwrap());

pub fn check_root(root: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    let mut md_files = Vec::new();
    collect_docs(root, root, &mut md_files);

    for file in md_files {
        let Ok(content) = fs::read_to_string(&file) else {
            continue;
        };
        let parent = file.parent().unwrap_or(root);
        for cap in MD_LINK_RE.captures_iter(&content) {
            let target = &cap[1];
            if target.starts_with("http://")
                || target.starts_with("https://")
                || target.starts_with("mailto:")
            {
                continue;
            }
            let resolved = if target.starts_with('/') {
                root.join(target.trim_start_matches('/'))
            } else {
                parent.join(target)
            };
            if !resolved.exists() {
                errors.push(format!(
                    "{}: broken link target `{target}`",
                    file.strip_prefix(root).unwrap_or(&file).display()
                ));
            }
        }
    }
    errors
}

fn collect_docs(root: &Path, dir: &Path, out: &mut Vec<std::path::PathBuf>) {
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
        let rel = path.strip_prefix(root).unwrap_or(&path);
        if rel.starts_with("docs/history") {
            continue;
        }
        if path.is_dir() {
            collect_docs(root, &path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("md") {
            out.push(path);
        }
    }
}

pub fn run() -> i32 {
    let errors = check_root(Path::new("."));
    if errors.is_empty() {
        println!("doc-path-check OK");
        0
    } else {
        for e in errors {
            eprintln!("FAIL: {e}");
        }
        1
    }
}
