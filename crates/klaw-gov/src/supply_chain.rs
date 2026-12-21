//! 공급망·워크플로·매니페스트 고정 검사 (`INV-03`, `INV-06`, `INV-08`, `INV-10`, #21).
//!
//! `klaw-gov supply-chain-check [--root DIR]`
//! 1. `.github/workflows/*.{yml,yaml}`: 모든 원격 액션 `uses:` 가 40자 소문자 16진 커밋 SHA 로 고정되고,
//!    최상위 `permissions:` 에 최소 권한(`contents: read`, 쓰기·`write-all` 금지)이 선언되어 있다.
//! 2. `.github/dependabot.yml`: `version: 2`, `cargo`(`/` · `rustcrypto-digest` 그룹 `sha2`+`md-5`) 및
//!    `github-actions`(`/`), `target-branch: "develop"`, `interval: "weekly"`, 자동 병합 키 부재.
//! 3. 루트 `Cargo.toml`(`[workspace]` `resolver = "2"`, `[workspace.dependencies]`,
//!    `[profile.release]` `overflow-checks = true` · `debug-assertions = true`),
//!    루트 `Cargo.lock`(멤버 죽은 `Cargo.lock` 금지), `rust-toolchain.toml` 3단 버전 채널 고정.
//! 4. 각 멤버 `crates/*/Cargo.toml`: `publish = false`, `rust-version`(툴체인 이하), `autobins = false`,
//!    명시 타깃(`[lib]` 또는 `[[bin]]` 실존 파일 경로), `description`·`license`, 피처 통합 일치 및 git 고정.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const ROOT_RELEASE_CHECKS: &[&str] = &["overflow-checks", "debug-assertions"];

#[derive(Debug, Clone, PartialEq)]
enum TomlVal {
    Str(String),
    Bool(bool),
    Int(i64),
    Array(Vec<TomlVal>),
    Table(BTreeMap<String, TomlVal>),
}

#[derive(Debug, Default)]
struct TomlDoc {
    sections: BTreeMap<String, BTreeMap<String, TomlVal>>,
    array_sections: BTreeMap<String, Vec<BTreeMap<String, TomlVal>>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DepSpec {
    workspace: bool,
    default_features: bool,
    features: BTreeSet<String>,
    git: Option<String>,
    tag: Option<String>,
    rev: Option<String>,
    branch: Option<String>,
}

impl Default for DepSpec {
    fn default() -> Self {
        Self {
            workspace: false,
            default_features: true,
            features: BTreeSet::new(),
            git: None,
            tag: None,
            rev: None,
            branch: None,
        }
    }
}

#[derive(Debug, Clone)]
struct LockPkg {
    source: Option<String>,
}

fn strip_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if q == '"' && ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == '#' {
            return &line[..i];
        }
    }
    line
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev_ws = true;
    for (i, ch) in line.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if q == '"' && ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
            prev_ws = false;
            continue;
        } else if ch == '#' && prev_ws {
            return &line[..i];
        }
        prev_ws = ch.is_whitespace();
    }
    line
}

fn unquote_yaml_scalar(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn balanced(s: &str) -> bool {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in s.chars() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if q == '"' && ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
        } else {
            match ch {
                '"' | '\'' => quote = Some(ch),
                '[' | '{' => depth += 1,
                ']' | '}' => {
                    depth -= 1;
                    if depth < 0 {
                        return false;
                    }
                }
                _ => {}
            }
        }
    }
    depth == 0 && quote.is_none()
}

fn split_key_val(s: &str) -> Option<(&str, &str)> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if q == '"' && ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == '=' {
            return Some((&s[..i], &s[i + 1..]));
        }
    }
    None
}

fn split_top_level(s: &str, sep: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in s.chars() {
        if let Some(q) = quote {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if q == '"' && ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
            cur.push(ch);
        } else if ch == '[' || ch == '{' {
            depth += 1;
            cur.push(ch);
        } else if ch == ']' || ch == '}' {
            depth -= 1;
            cur.push(ch);
        } else if ch == sep && depth == 0 {
            parts.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() || !parts.is_empty() {
        parts.push(cur.trim().to_string());
    }
    parts
}

fn parse_string(s: &str) -> Result<String, String> {
    let t = s.trim();
    if let Some(inner) = t.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')) {
        if inner.contains('\'') {
            return Err(format!("unclosed single-quoted TOML string: {t}"));
        }
        return Ok(inner.to_string());
    }
    let Some(inner) = t.strip_prefix('"').and_then(|x| x.strip_suffix('"')) else {
        return Err(format!("unclosed quoted TOML string: {t}"));
    };
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => return Err("unterminated string escape".to_string()),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_value(s: &str) -> Result<TomlVal, String> {
    let t = s.trim();
    if t.starts_with('"') || t.starts_with('\'') {
        return Ok(TomlVal::Str(parse_string(t)?));
    }
    if t == "true" {
        return Ok(TomlVal::Bool(true));
    }
    if t == "false" {
        return Ok(TomlVal::Bool(false));
    }
    if let Some(inner) = t.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        let mut items = Vec::new();
        for part in split_top_level(inner, ',') {
            if part.is_empty() {
                continue;
            }
            items.push(parse_value(&part)?);
        }
        return Ok(TomlVal::Array(items));
    }
    if let Some(inner) = t.strip_prefix('{').and_then(|x| x.strip_suffix('}')) {
        let mut table = BTreeMap::new();
        for part in split_top_level(inner, ',') {
            if part.is_empty() {
                continue;
            }
            let Some((k, v)) = split_key_val(&part) else {
                return Err(format!("inline table entry missing `=`: {part}"));
            };
            table.insert(k.trim().to_string(), parse_value(v)?);
        }
        return Ok(TomlVal::Table(table));
    }
    if let Ok(i) = t.parse::<i64>() {
        return Ok(TomlVal::Int(i));
    }
    Err(format!("unsupported TOML value: {t}"))
}

enum ActiveSection {
    Regular(String),
    ArrayItem(String, usize),
}

fn parse_manifest(text: &str) -> Result<TomlDoc, String> {
    let lines: Vec<&str> = text.lines().collect();
    let mut doc = TomlDoc::default();
    let mut current = ActiveSection::Regular(String::new());
    let mut i = 0usize;
    while i < lines.len() {
        let line = strip_comment(lines[i]).trim().to_string();
        i += 1;
        if line.is_empty() {
            continue;
        }
        if line.starts_with("[[") {
            if !line.ends_with("]]") {
                return Err(format!("unclosed array-of-tables header: {line}"));
            }
            let name = line[2..line.len() - 2].trim().to_string();
            let list = doc.array_sections.entry(name.clone()).or_default();
            list.push(BTreeMap::new());
            current = ActiveSection::ArrayItem(name, list.len() - 1);
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') {
                return Err(format!("unclosed table header: {line}"));
            }
            current = ActiveSection::Regular(line[1..line.len() - 1].trim().to_string());
            continue;
        }
        let Some((key, val)) = split_key_val(&line) else {
            return Err(format!("expected `key = value`: {line}"));
        };
        let mut val_text = val.trim().to_string();
        while !balanced(&val_text) {
            if i >= lines.len() {
                return Err(format!("unclosed multi-line value for `{}`", key.trim()));
            }
            val_text.push(' ');
            val_text.push_str(strip_comment(lines[i]).trim());
            i += 1;
        }
        let parsed = parse_value(&val_text)?;
        match &current {
            ActiveSection::Regular(sec) => {
                doc.sections
                    .entry(sec.clone())
                    .or_default()
                    .insert(key.trim().to_string(), parsed);
            }
            ActiveSection::ArrayItem(sec, idx) => {
                if let Some(list) = doc.array_sections.get_mut(sec) {
                    if let Some(item) = list.get_mut(*idx) {
                        item.insert(key.trim().to_string(), parsed);
                    }
                }
            }
        }
    }
    Ok(doc)
}

fn parse_lock(text: &str) -> Vec<LockPkg> {
    let mut out: Vec<LockPkg> = Vec::new();
    let mut in_package = false;
    for raw in text.lines() {
        let line = strip_comment(raw).trim();
        if line == "[[package]]" {
            out.push(LockPkg { source: None });
            in_package = true;
            continue;
        } else if line.starts_with('[') {
            in_package = false;
            continue;
        }
        if !in_package {
            continue;
        }
        let Some(pkg) = out.last_mut() else {
            continue;
        };
        let Some((key, val)) = split_key_val(line) else {
            continue;
        };
        if key.trim() == "source" {
            if let Ok(s) = parse_string(val.trim()) {
                pkg.source = Some(s);
            }
        }
    }
    out
}

fn val_str(v: &TomlVal) -> Option<&str> {
    match v {
        TomlVal::Str(s) => Some(s),
        _ => None,
    }
}

fn str_field<'a>(doc: &'a TomlDoc, section: &str, key: &str) -> Option<&'a str> {
    doc.sections
        .get(section)
        .and_then(|s| s.get(key))
        .and_then(val_str)
}

fn bool_field(doc: &TomlDoc, section: &str, key: &str) -> Option<bool> {
    match doc.sections.get(section).and_then(|s| s.get(key)) {
        Some(TomlVal::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn package_str_or_workspace<'a>(
    member: &'a TomlDoc,
    root: Option<&'a TomlDoc>,
    key: &str,
) -> Option<&'a str> {
    if let Some(s) = str_field(member, "package", key) {
        return Some(s);
    }
    let inherited = bool_field(member, "package", &format!("{key}.workspace")) == Some(true)
        || match member.sections.get("package").and_then(|s| s.get(key)) {
            Some(TomlVal::Table(t)) => matches!(t.get("workspace"), Some(TomlVal::Bool(true))),
            _ => false,
        };
    if inherited {
        root.and_then(|r| str_field(r, "workspace.package", key))
    } else {
        None
    }
}

fn dep_spec_from_table(table: &BTreeMap<String, TomlVal>) -> Result<DepSpec, String> {
    let mut spec = DepSpec::default();
    for (key, val) in table {
        match key.as_str() {
            "workspace" => match val {
                TomlVal::Bool(b) => spec.workspace = *b,
                _ => return Err("`workspace` must be boolean".to_string()),
            },
            "default-features" => match val {
                TomlVal::Bool(b) => spec.default_features = *b,
                _ => return Err("`default-features` must be boolean".to_string()),
            },
            "features" => match val {
                TomlVal::Array(items) => {
                    for item in items {
                        match item {
                            TomlVal::Str(s) => {
                                spec.features.insert(s.clone());
                            }
                            _ => return Err("`features` entry must be string".to_string()),
                        }
                    }
                }
                _ => return Err("`features` must be array".to_string()),
            },
            "git" => spec.git = Some(val_str(val).ok_or("`git` must be string")?.to_string()),
            "tag" => spec.tag = Some(val_str(val).ok_or("`tag` must be string")?.to_string()),
            "rev" => spec.rev = Some(val_str(val).ok_or("`rev` must be string")?.to_string()),
            "branch" => {
                spec.branch = Some(val_str(val).ok_or("`branch` must be string")?.to_string())
            }
            _ => {}
        }
    }
    Ok(spec)
}

fn collect_deps(doc: &TomlDoc, section: &str) -> Result<BTreeMap<String, DepSpec>, String> {
    let mut raw: BTreeMap<String, BTreeMap<String, TomlVal>> = BTreeMap::new();
    for (sec, entries) in &doc.sections {
        if sec == section {
            for (key, val) in entries {
                if let Some((name, field)) = key.split_once('.') {
                    raw.entry(name.trim().to_string())
                        .or_default()
                        .insert(field.trim().to_string(), val.clone());
                    continue;
                }
                match val {
                    TomlVal::Str(_) => {
                        raw.entry(key.clone()).or_default();
                    }
                    TomlVal::Table(t) => {
                        raw.entry(key.clone()).or_default().extend(t.clone());
                    }
                    _ => return Err(format!("{section}.{key} must be string or table")),
                }
            }
        } else if let Some(rest) = sec.strip_prefix(&format!("{section}.")) {
            raw.entry(rest.trim().to_string())
                .or_default()
                .extend(entries.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
    }
    let mut out = BTreeMap::new();
    for (name, table) in raw {
        out.insert(name, dep_spec_from_table(&table)?);
    }
    Ok(out)
}

fn normalize_url(url: &str) -> String {
    let mut u = url.trim().trim_end_matches('/').to_string();
    if let Some(stripped) = u.strip_suffix(".git") {
        u = stripped.to_string();
    }
    u
}

fn parse_git_source(source: &str) -> Option<(String, Option<String>, Option<String>)> {
    let rest = source.strip_prefix("git+")?;
    let (before_frag, frag) = match rest.split_once('#') {
        Some((b, f)) => (b, Some(f.to_string())),
        None => (rest, None),
    };
    let (url, query) = match before_frag.split_once('?') {
        Some((u, q)) => (u, Some(q)),
        None => (before_frag, None),
    };
    let mut tag = None;
    let mut rev = frag;
    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                match k {
                    "tag" => tag = Some(v.to_string()),
                    "rev" => rev = Some(v.to_string()),
                    _ => {}
                }
            }
        }
    }
    Some((normalize_url(url), tag, rev.filter(|s| !s.is_empty())))
}

fn rel_path(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let s = rel.to_string_lossy().replace('\\', "/");
    if s.is_empty() {
        ".".to_string()
    } else {
        s
    }
}

fn parse_semver_3(s: &str) -> Option<(u64, u64, u64)> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    Some((
        parts[0].parse().ok()?,
        parts[1].parse().ok()?,
        parts[2].parse().ok()?,
    ))
}

fn parse_rust_version(s: &str) -> Option<(u64, u64, u64)> {
    let parts: Vec<&str> = s.split('.').collect();
    match parts.len() {
        2 if !parts[0].is_empty() && !parts[1].is_empty() => {
            Some((parts[0].parse().ok()?, parts[1].parse().ok()?, 0))
        }
        3 if parts.iter().all(|p| !p.is_empty()) => Some((
            parts[0].parse().ok()?,
            parts[1].parse().ok()?,
            parts[2].parse().ok()?,
        )),
        _ => None,
    }
}

fn is_lower_hex_n(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && !s.bytes().all(|b| b == b'0')
}

fn is_yaml_block_scalar_header(val: &str) -> bool {
    let t = val.trim();
    let Some(first) = t.chars().next() else {
        return false;
    };
    if first != '|' && first != '>' {
        return false;
    }
    t[1..]
        .chars()
        .all(|c| c == '+' || c == '-' || c.is_ascii_digit())
}

fn validate_action_uses_ref(rel: &str, line_no: usize, raw_ref: &str, errs: &mut Vec<String>) {
    let val = unquote_yaml_scalar(raw_ref);
    let val = val.trim();
    if val.is_empty() {
        errs.push(format!("{rel}:{line_no}: empty `uses:` target"));
        return;
    }
    if val.starts_with("./") {
        if val.contains('@') {
            errs.push(format!(
                "{rel}:{line_no}: local action `{val}` must not specify `@ref`"
            ));
        }
        return;
    }
    if let Some(docker_rest) = val.strip_prefix("docker://") {
        let ok = docker_rest
            .rsplit_once("@sha256:")
            .is_some_and(|(img, digest)| !img.is_empty() && is_lower_hex_n(digest, 64));
        if !ok {
            errs.push(format!(
                "{rel}:{line_no}: docker action `{val}` must pin `@sha256:<64-lowercase-hex>`"
            ));
        }
        return;
    }
    let Some((action_path, git_ref)) = val.rsplit_once('@') else {
        errs.push(format!(
            "{rel}:{line_no}: remote action `{val}` missing `@<40-char-commit-sha>`"
        ));
        return;
    };
    let segs: Vec<&str> = action_path.split('/').collect();
    if segs.len() < 2 || segs.iter().any(|s| s.is_empty()) {
        errs.push(format!(
            "{rel}:{line_no}: invalid remote action path `{action_path}` in `{val}`"
        ));
        return;
    }
    if !is_lower_hex_n(git_ref, 40) {
        errs.push(format!(
            "{rel}:{line_no}: action `{val}` uses unpinned or invalid ref `{git_ref}` (must be 40-char lowercase commit SHA)"
        ));
    }
}

fn check_workflow_file(root: &Path, path: &Path, errs: &mut Vec<String>) {
    let rel = rel_path(root, path);
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            errs.push(format!("{rel}: failed to read workflow: {e}"));
            return;
        }
    };

    let mut block_scalar_indent: Option<usize> = None;
    let mut pending_uses_indent: Option<(usize, usize)> = None;
    let mut in_top_permissions = false;
    let mut saw_top_permissions = false;
    let mut top_contents_read = false;
    let mut uses_count = 0usize;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();
        if raw_line.contains('\t') && raw_line.trim_start().starts_with('\t') {
            errs.push(format!(
                "{rel}:{line_no}: YAML tab indentation is not allowed"
            ));
            continue;
        }

        if let Some(base_indent) = block_scalar_indent {
            if raw_line.trim().is_empty() || indent > base_indent {
                continue;
            }
            block_scalar_indent = None;
        }

        let clean = strip_yaml_comment(raw_line).trim_end();
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some((u_indent, u_line)) = pending_uses_indent {
            if indent > u_indent && !trimmed.starts_with('-') && !trimmed.contains(": ") {
                uses_count += 1;
                validate_action_uses_ref(&rel, line_no, trimmed, errs);
                pending_uses_indent = None;
                continue;
            } else {
                errs.push(format!(
                    "{rel}:{u_line}: `uses:` missing action reference on following indented line"
                ));
                pending_uses_indent = None;
            }
        }

        if indent == 0 {
            in_top_permissions = false;
            if let Some(rest) = trimmed.strip_prefix("permissions:") {
                saw_top_permissions = true;
                let scalar = unquote_yaml_scalar(rest);
                let scalar = scalar.trim();
                if scalar.is_empty() {
                    in_top_permissions = true;
                } else {
                    errs.push(format!(
                        "{rel}:{line_no}: top-level `permissions: {scalar}` is forbidden (declare `contents: read` mapping)"
                    ));
                }
            }
        } else if in_top_permissions {
            if let Some((k, v)) = trimmed.split_once(':') {
                let perm_key = k.trim();
                let perm_val = unquote_yaml_scalar(v);
                let perm_val = perm_val.trim();
                if perm_key == "contents" && perm_val == "read" {
                    top_contents_read = true;
                } else if perm_val != "read" && perm_val != "none" {
                    errs.push(format!(
                        "{rel}:{line_no}: top-level permission `{perm_key}: {perm_val}` exceeds least-privilege `read`/`none`"
                    ));
                }
            }
        }

        let mut key_indent = indent;
        let candidate = if let Some(after_dash) = trimmed.strip_prefix('-') {
            let ws = after_dash.len() - after_dash.trim_start().len();
            if ws > 0 {
                key_indent = indent + 1 + ws;
                after_dash.trim_start()
            } else {
                trimmed
            }
        } else {
            trimmed
        };

        if let Some((k, v)) = candidate.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if is_yaml_block_scalar_header(val) {
                if key == "uses" {
                    errs.push(format!(
                        "{rel}:{line_no}: block scalar `uses: {val}` is forbidden"
                    ));
                }
                block_scalar_indent = Some(key_indent);
                continue;
            }
            if key == "uses" {
                if val.is_empty() {
                    pending_uses_indent = Some((key_indent, line_no));
                } else {
                    uses_count += 1;
                    validate_action_uses_ref(&rel, line_no, val, errs);
                }
            }
        }
    }

    if let Some((_, u_line)) = pending_uses_indent {
        errs.push(format!("{rel}:{u_line}: trailing `uses:` without value"));
    }
    if !saw_top_permissions || !top_contents_read {
        errs.push(format!(
            "{rel}: missing top-level `permissions:` with `contents: read`"
        ));
    }
    if uses_count == 0 {
        errs.push(format!(
            "{rel}: workflow contains zero `uses:` steps (vacuous workflow check rejected)"
        ));
    }
}

fn check_workflows(root: &Path, errs: &mut Vec<String>) {
    let wf_dir = root.join(".github").join("workflows");
    let rd = match fs::read_dir(&wf_dir) {
        Ok(r) => r,
        Err(e) => {
            errs.push(format!(".github/workflows 디렉터리를 읽지 못함: {e}"));
            return;
        }
    };
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in rd {
        match entry {
            Ok(ent) => {
                let p = ent.path();
                match fs::metadata(&p) {
                    Ok(meta) if meta.is_file() => {
                        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
                        if ext == "yml" || ext == "yaml" {
                            files.push(p);
                        }
                    }
                    Ok(_) => {}
                    Err(e) => errs.push(format!(
                        ".github/workflows 항목 메타데이터 읽기 실패 ({}): {e}",
                        rel_path(root, &p)
                    )),
                }
            }
            Err(e) => errs.push(format!(".github/workflows 항목 읽기 실패: {e}")),
        }
    }
    files.sort();
    if files.is_empty() {
        errs.push(".github/workflows 에 워크플로 파일(*.yml/*.yaml)이 없음".to_string());
        return;
    }
    for f in &files {
        check_workflow_file(root, f, errs);
    }
}

#[derive(Default)]
struct DependabotEntry {
    ecosystem: String,
    directory: String,
    target_branch: String,
    interval: String,
    groups: BTreeMap<String, BTreeSet<String>>,
}

fn check_dependabot(root: &Path, errs: &mut Vec<String>) {
    let alt = root.join(".github").join("dependabot.yaml");
    if alt.exists() {
        errs.push(
            ".github/dependabot.yaml 대신 정준 경로 `.github/dependabot.yml` 만 사용해야 함"
                .to_string(),
        );
    }
    let path = root.join(".github").join("dependabot.yml");
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            errs.push(format!(".github/dependabot.yml 을 읽지 못함: {e}"));
            return;
        }
    };

    let mut version_ok = false;
    let mut in_updates = false;
    let mut entries: Vec<DependabotEntry> = Vec::new();
    let mut in_schedule = false;
    let mut schedule_indent = 0usize;
    let mut in_groups = false;
    let mut groups_indent = 0usize;
    let mut cur_group: Option<(String, usize)> = None;
    let mut in_patterns = false;
    let mut patterns_indent = 0usize;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let clean = strip_yaml_comment(raw_line).trim_end();
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = clean.len() - clean.trim_start_matches(' ').len();
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("auto-merge") || lower.contains("automerge") {
            errs.push(format!(
                ".github/dependabot.yml:{line_no}: forbidden auto-merge setting `{trimmed}`"
            ));
        }

        if indent == 0 {
            in_updates = false;
            in_schedule = false;
            in_groups = false;
            cur_group = None;
            in_patterns = false;
            if let Some((k, v)) = trimmed.split_once(':') {
                match k.trim() {
                    "version" if unquote_yaml_scalar(v).trim() == "2" => version_ok = true,
                    "updates" if v.trim().is_empty() => in_updates = true,
                    _ => {}
                }
            }
            continue;
        }
        if !in_updates {
            continue;
        }

        if let Some(after_dash) = trimmed.strip_prefix('-') {
            let item = after_dash.trim_start();
            if let Some((k, v)) = item.split_once(':') {
                if k.trim() == "package-ecosystem" {
                    entries.push(DependabotEntry {
                        ecosystem: unquote_yaml_scalar(v),
                        ..DependabotEntry::default()
                    });
                    in_schedule = false;
                    in_groups = false;
                    cur_group = None;
                    in_patterns = false;
                    continue;
                }
            }
            if in_patterns && indent > patterns_indent {
                if let (Some(ent), Some((gname, _))) = (entries.last_mut(), cur_group.as_ref()) {
                    let pat = unquote_yaml_scalar(item);
                    if !pat.is_empty() {
                        ent.groups.entry(gname.clone()).or_default().insert(pat);
                    }
                }
                continue;
            }
        }

        if in_patterns && indent <= patterns_indent {
            in_patterns = false;
        }
        if let Some((_, g_indent)) = cur_group {
            if indent <= g_indent {
                cur_group = None;
            }
        }
        if in_groups && indent <= groups_indent {
            in_groups = false;
        }
        if in_schedule && indent <= schedule_indent {
            in_schedule = false;
        }

        let Some(ent) = entries.last_mut() else {
            continue;
        };
        let Some((k, v)) = trimmed.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = unquote_yaml_scalar(v);

        if in_schedule && indent > schedule_indent {
            if key == "interval" {
                ent.interval = val;
            }
            continue;
        }
        if in_groups && indent > groups_indent {
            if cur_group.is_none() && val.is_empty() {
                cur_group = Some((key.to_string(), indent));
                ent.groups.entry(key.to_string()).or_default();
            } else if cur_group.is_some() && key == "patterns" && val.is_empty() {
                in_patterns = true;
                patterns_indent = indent;
            }
            continue;
        }

        match key {
            "directory" => ent.directory = val,
            "target-branch" => ent.target_branch = val,
            "schedule" if val.is_empty() => {
                in_schedule = true;
                schedule_indent = indent;
            }
            "groups" if val.is_empty() => {
                in_groups = true;
                groups_indent = indent;
            }
            _ => {}
        }
    }

    if !version_ok {
        errs.push(".github/dependabot.yml 에 `version: 2` 가 없음".to_string());
    }

    for req_eco in ["cargo", "github-actions"] {
        let matched: Vec<&DependabotEntry> =
            entries.iter().filter(|e| e.ecosystem == req_eco).collect();
        if matched.is_empty() {
            errs.push(format!(
                ".github/dependabot.yml 에 `package-ecosystem: \"{req_eco}\"` 항목이 없음"
            ));
            continue;
        }
        let Some(root_ent) = matched.iter().find(|e| e.directory == "/") else {
            errs.push(format!(
                ".github/dependabot.yml `{req_eco}` 항목에 `directory: \"/\"` 가 없음"
            ));
            continue;
        };
        if root_ent.target_branch != "develop" {
            errs.push(format!(
                ".github/dependabot.yml `{req_eco}` 항목의 `target-branch` 가 `\"develop\"` 이 아님 ({:?})",
                root_ent.target_branch
            ));
        }
        if root_ent.interval != "weekly" {
            errs.push(format!(
                ".github/dependabot.yml `{req_eco}` 항목의 `schedule.interval` 이 `\"weekly\"` 가 아님 ({:?})",
                root_ent.interval
            ));
        }
        if req_eco == "cargo" {
            let pats = root_ent.groups.get("rustcrypto-digest");
            let has_group = pats.is_some_and(|s| s.contains("sha2") && s.contains("md-5"));
            if !has_group {
                errs.push(
                    ".github/dependabot.yml `cargo` 항목에 `rustcrypto-digest` 그룹(`sha2`, `md-5`)이 없음"
                        .to_string(),
                );
            }
        }
    }
}

pub fn check_root(root: &Path) -> Vec<String> {
    let mut errs: Vec<String> = Vec::new();

    check_workflows(root, &mut errs);
    check_dependabot(root, &mut errs);

    let root_doc = match fs::read_to_string(root.join("Cargo.toml")) {
        Ok(text) => match parse_manifest(&text) {
            Ok(doc) => Some(doc),
            Err(e) => {
                errs.push(format!("루트 Cargo.toml 파싱 실패: {e}"));
                None
            }
        },
        Err(e) => {
            errs.push(format!("루트 Cargo.toml 을 읽지 못함: {e}"));
            None
        }
    };

    let mut ws_deps: BTreeMap<String, DepSpec> = BTreeMap::new();
    if let Some(doc) = &root_doc {
        if !doc.sections.contains_key("workspace") {
            errs.push("루트 Cargo.toml 에 [workspace] 가 없음".to_string());
        } else if str_field(doc, "workspace", "resolver") != Some("2") {
            errs.push("루트 Cargo.toml [workspace] 에 `resolver = \"2\"` 가 없음".to_string());
        }
        if !doc.sections.contains_key("workspace.dependencies")
            && !doc
                .sections
                .keys()
                .any(|k| k.starts_with("workspace.dependencies."))
        {
            errs.push("루트 Cargo.toml 에 [workspace.dependencies] 가 없음".to_string());
        }
        match collect_deps(doc, "workspace.dependencies") {
            Ok(deps) => ws_deps = deps,
            Err(e) => errs.push(format!("[workspace.dependencies] 파싱 실패: {e}")),
        }
        for key in ROOT_RELEASE_CHECKS {
            if bool_field(doc, "profile.release", key) != Some(true) {
                errs.push(format!(
                    "루트 Cargo.toml [profile.release] 에 `{key} = true` 가 없음"
                ));
            }
        }
    }

    let lock_pkgs = match fs::read_to_string(root.join("Cargo.lock")) {
        Ok(text) => {
            let pkgs = parse_lock(&text);
            if pkgs.is_empty() {
                errs.push("워크스페이스 루트 Cargo.lock 에 [[package]] 항목이 없음".to_string());
            }
            pkgs
        }
        Err(_) => {
            errs.push("워크스페이스 루트 Cargo.lock 이 없음".to_string());
            Vec::new()
        }
    };

    let mut toolchain_ver: Option<(u64, u64, u64)> = None;
    match fs::read_to_string(root.join("rust-toolchain.toml")) {
        Ok(text) => match parse_manifest(&text) {
            Ok(doc) => {
                let channel = str_field(&doc, "toolchain", "channel").unwrap_or("").trim();
                match parse_semver_3(channel) {
                    Some(v) => toolchain_ver = Some(v),
                    None => errs.push(format!(
                        "rust-toolchain.toml 의 channel `{channel}` 이 정확한 `MAJOR.MINOR.PATCH` 고정이 아님"
                    )),
                }
            }
            Err(e) => errs.push(format!("rust-toolchain.toml 파싱 실패: {e}")),
        },
        Err(_) => errs.push("rust-toolchain.toml 없음".to_string()),
    }

    let crates_dir = root.join("crates");
    let mut member_dirs: Vec<PathBuf> = Vec::new();
    match fs::read_dir(&crates_dir) {
        Ok(rd) => {
            for entry in rd {
                match entry {
                    Ok(e) => {
                        let p = e.path();
                        match fs::metadata(&p) {
                            Ok(meta) if meta.is_dir() => member_dirs.push(p),
                            Ok(_) => {}
                            Err(err) => {
                                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("?");
                                errs.push(format!(
                                    "crates/ 항목 메타데이터 읽기 실패 ({name}): {err}"
                                ));
                            }
                        }
                    }
                    Err(e) => errs.push(format!("crates/ 디렉터리 항목 읽기 실패: {e}")),
                }
            }
            member_dirs.sort();
        }
        Err(_) => errs.push("crates/ 디렉터리가 없음".to_string()),
    }
    if member_dirs.is_empty() && crates_dir.is_dir() {
        errs.push("crates/* 워크스페이스 멤버가 없음".to_string());
    }

    let mut member_deps: BTreeMap<String, Vec<(String, DepSpec)>> = BTreeMap::new();
    let mut git_refs: Vec<(String, String, Option<String>, Option<String>)> = Vec::new();

    for dir in &member_dirs {
        let rel = rel_path(root, dir);
        if dir.join("Cargo.lock").exists() {
            errs.push(format!(
                "워크스페이스 멤버의 죽은 Cargo.lock 이 남아 있음: {rel}/Cargo.lock"
            ));
        }
        let manifest_path = dir.join("Cargo.toml");
        let text = match fs::read_to_string(&manifest_path) {
            Ok(t) => t,
            Err(_) => {
                errs.push(format!("{rel}/Cargo.toml 이 없음"));
                continue;
            }
        };
        let doc = match parse_manifest(&text) {
            Ok(d) => d,
            Err(e) => {
                errs.push(format!("{rel}/Cargo.toml 파싱 실패: {e}"));
                continue;
            }
        };

        let name = str_field(&doc, "package", "name")
            .map(String::from)
            .unwrap_or_else(|| rel.clone());

        if bool_field(&doc, "package", "publish") != Some(false) {
            errs.push(format!("{rel}: 패키지 {name} 에 `publish = false` 가 없음"));
        }

        let rv_raw = package_str_or_workspace(&doc, root_doc.as_ref(), "rust-version")
            .unwrap_or("")
            .trim();
        match parse_rust_version(rv_raw) {
            Some(rv) => {
                if let Some(tv) = toolchain_ver {
                    if rv > tv {
                        errs.push(format!(
                            "{rel}: 패키지 {name} 의 rust-version `{rv_raw}` 가 툴체인 채널보다 높음"
                        ));
                    }
                }
            }
            None => errs.push(format!(
                "{rel}: 패키지 {name} 에 유효한 `rust-version` 이 없음 ({rv_raw:?})"
            )),
        }

        for field in ["description", "license"] {
            if package_str_or_workspace(&doc, root_doc.as_ref(), field)
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                errs.push(format!("{rel}: 패키지 {name} 에 `{field}` 가 없음"));
            }
        }

        if bool_field(&doc, "package", "autobins") != Some(false) {
            errs.push(format!(
                "{rel}: 패키지 {name} 에 `autobins = false` 가 없음"
            ));
        }

        let has_lib = doc.sections.contains_key("lib");
        let bins = doc.array_sections.get("bin").cloned().unwrap_or_default();
        if !has_lib && bins.is_empty() {
            errs.push(format!(
                "{rel}: 패키지 {name} 에 명시 타깃(`[lib]` 또는 `[[bin]]`)이 없음"
            ));
        }
        if has_lib {
            let lib_path = str_field(&doc, "lib", "path").unwrap_or("").trim();
            if lib_path.is_empty() {
                errs.push(format!(
                    "{rel}: 패키지 {name} `[lib]` 에 명시 `path` 가 없음"
                ));
            } else if !dir.join(lib_path).is_file() {
                errs.push(format!(
                    "{rel}: 패키지 {name} `[lib]` 경로 `{lib_path}` 파일이 없음"
                ));
            }
        }
        for (b_idx, bin_tbl) in bins.iter().enumerate() {
            let b_name = bin_tbl.get("name").and_then(val_str).unwrap_or("").trim();
            let b_path = bin_tbl.get("path").and_then(val_str).unwrap_or("").trim();
            if b_name.is_empty() || b_path.is_empty() {
                errs.push(format!(
                    "{rel}: 패키지 {name} `[[bin]]` #{b_idx} 에 `name` 또는 `path` 가 없음"
                ));
            } else if !dir.join(b_path).is_file() {
                errs.push(format!(
                    "{rel}: 패키지 {name} `[[bin]]` `{b_name}` 경로 `{b_path}` 파일이 없음"
                ));
            }
        }

        for dep_sec in ["dependencies", "dev-dependencies", "build-dependencies"] {
            let deps = match collect_deps(&doc, dep_sec) {
                Ok(d) => d,
                Err(e) => {
                    errs.push(format!("{rel}: [{dep_sec}] 파싱 실패: {e}"));
                    continue;
                }
            };
            for (dep, spec) in deps {
                let effective = if spec.workspace {
                    match ws_deps.get(&dep) {
                        Some(base) => {
                            let mut merged = base.clone();
                            merged.features.extend(spec.features.iter().cloned());
                            merged
                        }
                        None => {
                            errs.push(format!(
                                "{rel}: {dep} 이 `workspace = true` 인데 [workspace.dependencies] 에 없음"
                            ));
                            spec.clone()
                        }
                    }
                } else {
                    spec.clone()
                };

                if let Some(git) = &effective.git {
                    if let Some(branch) = &effective.branch {
                        errs.push(format!(
                            "{rel}: git 의존성 {dep} 이 가변 `branch = \"{branch}\"` 로 고정됨"
                        ));
                    }
                    if effective.tag.is_none() && effective.rev.is_none() {
                        errs.push(format!(
                            "{rel}: git 의존성 {dep} 에 `tag` 또는 `rev` 가 없음"
                        ));
                    }
                    if effective.tag.is_some() && effective.rev.is_some() {
                        errs.push(format!(
                            "{rel}: git 의존성 {dep} 에 `tag` 와 `rev` 가 함께 있음"
                        ));
                    }
                    git_refs.push((
                        rel.clone(),
                        normalize_url(git),
                        effective.tag.clone(),
                        effective.rev.clone(),
                    ));
                }

                member_deps
                    .entry(dep)
                    .or_default()
                    .push((format!("{rel} ({name})"), effective));
            }
        }
    }

    for (dep, decls) in &member_deps {
        let sig = |spec: &DepSpec| -> String {
            let features: Vec<&str> = spec.features.iter().map(String::as_str).collect();
            format!(
                "default-features={} features=[{}]",
                spec.default_features,
                features.join(", ")
            )
        };
        let first = sig(&decls[0].1);
        if decls.iter().any(|(_, s)| sig(s) != first) {
            let parts: Vec<String> = decls
                .iter()
                .map(|(who, s)| format!("{who}: {}", sig(s)))
                .collect();
            errs.push(format!(
                "의존성 {dep} 의 피처 선언이 크레이트마다 다름: {}",
                parts.join(" / ")
            ));
        }
    }

    let mut seen_ref: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();
    for (rel, url, tag, rev) in &git_refs {
        let entry = seen_ref
            .entry(url.clone())
            .or_insert_with(|| (tag.clone(), rev.clone()));
        if &entry.0 != tag || &entry.1 != rev {
            errs.push(format!(
                "{rel}: git 의존성 {url} 의 고정({tag:?}/{rev:?})이 다른 선언({:?}/{:?})과 다름",
                entry.0, entry.1
            ));
        }
    }
    for (url, (tag, rev)) in &seen_ref {
        let matched: Vec<&LockPkg> = lock_pkgs
            .iter()
            .filter(|p| {
                p.source
                    .as_deref()
                    .and_then(parse_git_source)
                    .is_some_and(|(u, _, _)| &u == url)
            })
            .collect();
        if matched.is_empty() {
            errs.push(format!("Cargo.lock 에 git 의존성 {url} 항목이 없음"));
            continue;
        }
        let mut lock_tag: Option<String> = None;
        let mut lock_revs: BTreeSet<String> = BTreeSet::new();
        for p in &matched {
            if let Some((_, t, r)) = p.source.as_deref().and_then(parse_git_source) {
                if t.is_some() {
                    lock_tag = t;
                }
                if let Some(r) = r {
                    lock_revs.insert(r);
                }
            }
        }
        if let Some(tag) = tag {
            if lock_tag.as_deref() != Some(tag.as_str()) {
                errs.push(format!(
                    "Cargo.lock 의 {url} 태그({lock_tag:?})가 선언한 태그({tag})와 다름"
                ));
            }
        }
        if lock_revs.len() != 1 {
            errs.push(format!(
                "Cargo.lock 의 {url} 커밋이 하나로 고정되지 않음: {lock_revs:?}"
            ));
            continue;
        }
        let locked_rev = lock_revs.into_iter().next().unwrap_or_default();
        if let Some(rev) = rev {
            if !locked_rev.starts_with(rev) {
                errs.push(format!(
                    "Cargo.lock 의 {url} 커밋({locked_rev})이 선언한 rev({rev})와 다름"
                ));
            }
        }
    }

    for (dep, spec) in &ws_deps {
        if let Some(git) = &spec.git {
            if spec.tag.is_none() && spec.rev.is_none() {
                errs.push(format!(
                    "[workspace.dependencies] {dep} ({git}) 에 `tag` 또는 `rev` 가 없음"
                ));
            }
            if spec.branch.is_some() {
                errs.push(format!(
                    "[workspace.dependencies] {dep} 이 가변 `branch` 로 고정됨"
                ));
            }
        }
    }

    errs
}

fn usage() {
    eprintln!("usage: klaw-gov supply-chain-check [--root DIR]");
}

pub fn run(args: &[String]) -> i32 {
    let mut root = PathBuf::from(".");
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("supply-chain-check: missing value after `--root`");
                    usage();
                    return 2;
                };
                root = PathBuf::from(v);
            }
            "-h" | "--help" => {
                usage();
                return 0;
            }
            other => {
                eprintln!("supply-chain-check: unknown argument `{other}`");
                usage();
                return 2;
            }
        }
        i += 1;
    }

    let errs = check_root(&root);
    if errs.is_empty() {
        println!("SUPPLY CHAIN OK");
        0
    } else {
        for e in &errs {
            eprintln!("FAIL: {e}");
        }
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    const CHECKOUT_SHA: &str = "11d5960a326750d5838078e36cf38b85af677262";
    const TOOLCHAIN_SHA: &str = "166cdcfd11aee3cb47222f9ddb555ce30ddb9659";
    const CACHE_SHA: &str = "d1527c8f67ef9af357290475d4af4b0fab8f12e0";

    struct TempRepo {
        root: PathBuf,
    }

    impl Drop for TempRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn write_file(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }

    fn valid_ci_yml() -> String {
        format!(
            "name: CI\n\non:\n  push:\n    branches: [develop, main]\n\npermissions:\n  contents: read\n\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@{CHECKOUT_SHA} # v4\n      - uses: actions-rust-lang/setup-rust-toolchain@{TOOLCHAIN_SHA} # v1\n      - uses: Swatinem/rust-cache@{CACHE_SHA} # v2\n      - name: Check\n        run: |\n          echo \"uses: actions/checkout@v4 inside shell script must be ignored\"\n          bash scripts/check.sh\n"
        )
    }

    fn valid_dependabot_yml() -> &'static str {
        "version: 2\nupdates:\n  - package-ecosystem: \"cargo\"\n    directory: \"/\"\n    target-branch: \"develop\"\n    schedule:\n      interval: \"weekly\"\n    groups:\n      rustcrypto-digest:\n        patterns:\n          - \"sha2\"\n          - \"md-5\"\n  - package-ecosystem: \"github-actions\"\n    directory: \"/\"\n    target-branch: \"develop\"\n    schedule:\n      interval: \"weekly\"\n"
    }

    fn valid_root_cargo() -> &'static str {
        "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"2\"\n\n[workspace.package]\nversion = \"0.1.0\"\nedition = \"2021\"\nlicense = \"Apache-2.0\"\n\n[workspace.dependencies]\nserde = { version = \"1\", features = [\"derive\"] }\nsha2 = \"0.10\"\n\n[profile.release]\noverflow-checks = true\ndebug-assertions = true\n"
    }

    fn valid_bin_member(name: &str) -> String {
        format!(
            "[package]\nname = \"{name}\"\nversion.workspace = true\nedition.workspace = true\nrust-version = \"1.100\"\npublish = false\nlicense.workspace = true\ndescription = \"gov test crate\"\nautobins = false\n\n[[bin]]\nname = \"{name}\"\npath = \"src/main.rs\"\n\n[dependencies]\nserde.workspace = true\n"
        )
    }

    fn valid_lib_member(name: &str) -> String {
        format!(
            "[package]\nname = \"{name}\"\nversion.workspace = true\nedition.workspace = true\nrust-version = \"1.100\"\npublish = false\nlicense.workspace = true\ndescription = \"spec test crate\"\nautobins = false\n\n[lib]\nname = \"klaw_spec_fixture\"\npath = \"src/lib.rs\"\n\n[dependencies]\nserde.workspace = true\nsha2.workspace = true\n"
        )
    }

    fn valid_fixture(tag: &str) -> TempRepo {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "klaw_spec_supply_21_{tag}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        write_file(&root, ".github/workflows/ci.yml", &valid_ci_yml());
        write_file(&root, ".github/dependabot.yml", valid_dependabot_yml());
        write_file(&root, "Cargo.toml", valid_root_cargo());
        write_file(
            &root,
            "Cargo.lock",
            "version = 3\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n",
        );
        write_file(
            &root,
            "rust-toolchain.toml",
            "[toolchain]\nchannel = \"1.100.1\"\ncomponents = [\"rustfmt\", \"clippy\"]\n",
        );
        write_file(&root, "crates/a/Cargo.toml", &valid_bin_member("a"));
        write_file(&root, "crates/a/src/main.rs", "fn main() {}\n");
        write_file(&root, "crates/b/Cargo.toml", &valid_lib_member("b"));
        write_file(&root, "crates/b/src/lib.rs", "pub fn ok() {}\n");
        TempRepo { root }
    }

    fn has_err(errs: &[String], needles: &[&str]) -> bool {
        errs.iter().any(|e| needles.iter().all(|n| e.contains(n)))
    }

    #[test]
    fn inv10_positive_live_repository_passes() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let errs = check_root(&repo_root);
        assert!(
            errs.is_empty(),
            "current klaw-spec repository must pass supply-chain-check: {errs:?}"
        );
    }

    #[test]
    fn inv10_positive_clean_fixture_passes() {
        let repo = valid_fixture("clean");
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_mutable_workflow_tags_and_bad_shas_fail() {
        let repo = valid_fixture("wf_tags");
        for bad_ref in [
            "actions/checkout@v4",
            "actions/checkout@master",
            "actions/checkout@main",
            "actions/checkout@11d5960",
            "actions/checkout@11D5960A326750D5838078E36CF38B85AF677262",
            "actions/checkout@0000000000000000000000000000000000000000",
        ] {
            let yml = valid_ci_yml().replace(&format!("actions/checkout@{CHECKOUT_SHA}"), bad_ref);
            write_file(&repo.root, ".github/workflows/ci.yml", &yml);
            let errs = check_root(&repo.root);
            assert!(
                has_err(
                    &errs,
                    &[".github/workflows/ci.yml", "unpinned or invalid ref"]
                ),
                "mutable or malformed action ref `{bad_ref}` must fail: {errs:?}"
            );
        }

        let multiline_bypass = valid_ci_yml().replace(
            &format!("- uses: actions/checkout@{CHECKOUT_SHA} # v4"),
            "- uses:\n          actions/checkout@v4",
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &multiline_bypass);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &[".github/workflows/ci.yml", "unpinned or invalid ref"]
            ),
            "multi-line uses bypass must fail: {errs:?}"
        );

        write_file(
            &repo.root,
            ".github/workflows/ci.yml",
            "name: Empty\non: [push]\npermissions:\n  contents: read\njobs:\n  noop:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
        );
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["zero `uses:` steps"]),
            "vacuous workflow without uses must fail: {errs:?}"
        );

        write_file(&repo.root, ".github/workflows/ci.yml", &valid_ci_yml());
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_missing_or_excessive_workflow_permissions_fail() {
        let repo = valid_fixture("wf_perms");
        let no_perms = valid_ci_yml().replace("permissions:\n  contents: read\n\n", "");
        write_file(&repo.root, ".github/workflows/ci.yml", &no_perms);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["missing top-level `permissions:`"]),
            "{errs:?}"
        );

        let write_all =
            valid_ci_yml().replace("permissions:\n  contents: read", "permissions: write-all");
        write_file(&repo.root, ".github/workflows/ci.yml", &write_all);
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["write-all", "forbidden"]), "{errs:?}");

        let write_contents = valid_ci_yml().replace("contents: read", "contents: write");
        write_file(&repo.root, ".github/workflows/ci.yml", &write_contents);
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["exceeds least-privilege"]), "{errs:?}");

        write_file(&repo.root, ".github/workflows/ci.yml", &valid_ci_yml());
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_dependabot_missing_wrong_branch_group_or_automerge_fail() {
        let repo = valid_fixture("dependabot");

        fs::remove_file(repo.root.join(".github/dependabot.yml")).unwrap();
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &[".github/dependabot.yml"]), "{errs:?}");

        let wrong_branch = valid_dependabot_yml().replace("\"develop\"", "\"main\"");
        write_file(&repo.root, ".github/dependabot.yml", &wrong_branch);
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["target-branch", "develop"]), "{errs:?}");

        let no_group = valid_dependabot_yml().replace("          - \"md-5\"\n", "");
        write_file(&repo.root, ".github/dependabot.yml", &no_group);
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["rustcrypto-digest"]), "{errs:?}");

        let with_automerge = format!("{}\n# policy\nauto-merge: true\n", valid_dependabot_yml());
        write_file(&repo.root, ".github/dependabot.yml", &with_automerge);
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["forbidden auto-merge"]), "{errs:?}");

        write_file(&repo.root, ".github/dependabot.yml", valid_dependabot_yml());
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_manifest_profile_and_member_supply_chain_keys_fail() {
        let repo = valid_fixture("manifests");

        write_file(
            &repo.root,
            "Cargo.toml",
            &valid_root_cargo().replace("overflow-checks = true\n", ""),
        );
        assert!(has_err(
            &check_root(&repo.root),
            &["profile.release", "overflow-checks = true"]
        ));

        write_file(
            &repo.root,
            "Cargo.toml",
            &valid_root_cargo().replace("debug-assertions = true", "debug-assertions = false"),
        );
        assert!(has_err(
            &check_root(&repo.root),
            &["profile.release", "debug-assertions = true"]
        ));
        write_file(&repo.root, "Cargo.toml", valid_root_cargo());

        write_file(
            &repo.root,
            "rust-toolchain.toml",
            "[toolchain]\nchannel = \"stable\"\n",
        );
        assert!(has_err(
            &check_root(&repo.root),
            &["rust-toolchain.toml", "MAJOR.MINOR.PATCH"]
        ));
        write_file(
            &repo.root,
            "rust-toolchain.toml",
            "[toolchain]\nchannel = \"1.100.1\"\n",
        );

        write_file(
            &repo.root,
            "crates/a/Cargo.toml",
            &valid_bin_member("a").replace("publish = false\n", ""),
        );
        assert!(has_err(
            &check_root(&repo.root),
            &["crates/a", "publish = false"]
        ));

        write_file(
            &repo.root,
            "crates/a/Cargo.toml",
            &valid_bin_member("a").replace("rust-version = \"1.100\"\n", ""),
        );
        assert!(has_err(
            &check_root(&repo.root),
            &["crates/a", "rust-version"]
        ));

        write_file(
            &repo.root,
            "crates/a/Cargo.toml",
            &valid_bin_member("a").replace("autobins = false\n", ""),
        );
        assert!(has_err(
            &check_root(&repo.root),
            &["crates/a", "autobins = false"]
        ));

        write_file(
            &repo.root,
            "crates/b/Cargo.toml",
            &valid_lib_member("b").replace(
                "[lib]\nname = \"klaw_spec_fixture\"\npath = \"src/lib.rs\"\n",
                "",
            ),
        );
        assert!(has_err(&check_root(&repo.root), &["crates/b", "명시 타깃"]));
        write_file(&repo.root, "crates/b/Cargo.toml", &valid_lib_member("b"));

        write_file(&repo.root, "crates/a/Cargo.toml", &valid_bin_member("a"));
        write_file(&repo.root, "crates/a/Cargo.lock", "version = 3\n");
        assert!(has_err(
            &check_root(&repo.root),
            &["죽은 Cargo.lock", "crates/a/Cargo.lock"]
        ));
        fs::remove_file(repo.root.join("crates/a/Cargo.lock")).unwrap();

        write_file(
            &repo.root,
            "crates/a/Cargo.toml",
            &valid_bin_member("a").replace("serde.workspace = true", "serde = \"1\""),
        );
        assert!(has_err(&check_root(&repo.root), &["serde", "피처 선언이"]));

        write_file(&repo.root, "crates/a/Cargo.toml", &valid_bin_member("a"));
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }
}
