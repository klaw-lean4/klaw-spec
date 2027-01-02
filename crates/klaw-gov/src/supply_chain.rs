//! 공급망·워크플로·매니페스트 고정 검사 (`INV-03`, `INV-06`, `INV-08`, `INV-10`, #21).
//!
//! `klaw-gov supply-chain-check [--root DIR]`
//! 1. `.github/workflows/*.{yml,yaml}`: 모든 원격 액션 `uses:` 가 40자 소문자 16진 커밋 SHA 로 고정되고,
//!    로컬 액션(`./...`)은 `action.yml`/`action.yaml` 실존과 내부 `uses:`·`runs.image` 고정까지 재귀 검사하며,
//!    로컬 재사용 워크플로(`./.github/workflows/*.{yml,yaml}`)는 파일 실존을 확인하고 같은 규칙으로 재귀 검사한다.
//!    job `container`·`services.*.image` 는 `@sha256:<64-lowercase-hex>` 다이제스트 고정을 강제한다.
//!    최상위 `permissions:` 는 `contents: read` 만, job-level `permissions:` 는 `contents: read|none` 만 허용한다.
//!    정준 블록 스타일만 허용한다: 따옴표 키·명시 키(`?`)·태그 키(`!`)·흐름 매핑 스텝(`- {uses: ...}`)·
//!    앵커/별칭·병합 키·탭 들여쓰기·다중 문서 표기는 인식하지 않고 실패로 닫는다.
//!    단일행 `permissions: {contents: read}` 흐름 매핑은 지원한다.
//! 2. `.github/dependabot.yml`: `version: 2`, 허용 생태계는 `cargo`·`github-actions` 각 1개 항목(`directory: "/"`,
//!    `cargo` 는 `rustcrypto-digest` 그룹 `sha2`+`md-5`), 모든 항목 `target-branch: "develop"`,
//!    `schedule.interval: "weekly"`, 자동 병합 키 부재. 키 allowlist: 최상위 `version`·`updates`, 항목
//!    `package-ecosystem`·`directory`·`target-branch`·`schedule`(`interval`·`day`·`time`·`timezone`)·
//!    `open-pull-requests-limit`·`commit-message.prefix`·`groups.<name>.patterns`·`groups.<name>.update-types`·
//!    `ignore`(`dependency-name` 만) 외의 키는 거부한다. `schedule.day` 는 `monday`~`sunday`,
//!    `schedule.time` 은 24시간 `HH:MM`(정확히 2자리:2자리, `00:00`~`23:59`), `schedule.timezone` 은
//!    `Asia/Seoul` 만 허용한다. `groups.<name>.update-types` 값은 `minor`·`patch` 만 허용하고 `major` 는
//!    거부한다. `ignore.<item>.dependency-name` 값은 내부 핀 패턴 `klaw-*`·`ksem-*` 만 허용한다.
//!    `patterns: [...]`·`update-types: [...]` 흐름 시퀀스는 지원한다.
//! 3. 루트 `Cargo.toml`(`[workspace]` `members` 전개·`resolver = "2"`, `[workspace.dependencies]`,
//!    `[profile.release]` `overflow-checks = true` · `debug-assertions = true` 및 모든 `[profile.*]` 에서
//!    해당 두 키의 `false` 금지, `[patch.*]`·`[replace]` 금지 규칙), 루트 `Cargo.lock`(멤버 죽은 `Cargo.lock` 금지),
//!    `rust-toolchain.toml` 3단 버전 채널 고정, `.cargo/config(.toml)` 는 `[net]` 섹션·키 allowlist 만 허용
//!    (`[build]` `rustflags`·`rustc-wrapper`·`rustc-workspace-wrapper`, 소스 대체 설정 등은 거부).
//! 4. 모든 워크스페이스 멤버(`members` 패턴 전개 + `crates/*`) `Cargo.toml`: `publish = false`,
//!    `rust-version`(툴체인 이하), `autobins = false`, 명시 타깃(`[lib]` 또는 `[[bin]]` 실존 파일 경로),
//!    `description`·`license`, `[target.<cfg>.dependencies]` 포함 피처 통합 일치(`package =` 이름 변경 정규화) 및 git 고정,
//!    `path` 의존성은 검사된 워크스페이스 멤버만 허용, `registry`·`registry-index` 키는 거부.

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
    default_features_explicit: Option<bool>,
    features: BTreeSet<String>,
    package: Option<String>,
    git: Option<String>,
    tag: Option<String>,
    rev: Option<String>,
    branch: Option<String>,
    path: Option<String>,
    registry: Option<String>,
    registry_index: Option<String>,
}

impl Default for DepSpec {
    fn default() -> Self {
        Self {
            workspace: false,
            default_features: true,
            default_features_explicit: None,
            features: BTreeSet::new(),
            package: None,
            git: None,
            tag: None,
            rev: None,
            branch: None,
            path: None,
            registry: None,
            registry_index: None,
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

fn split_toml_dotted_raw(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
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
        } else if ch == '.' {
            parts.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    parts.push(cur.trim().to_string());
    parts
}

fn normalize_toml_segment(seg: &str) -> Result<String, String> {
    let t = seg.trim();
    let quoted = (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2);
    if quoted {
        let unquoted = parse_string(t)?;
        if !unquoted.contains('.') {
            return Ok(unquoted);
        }
        return Ok(t.to_string());
    }
    Ok(t.to_string())
}

/// TOML 따옴표 키(`"branch" = ...`, `["profile"."release"]`)를 의미상 같은 평문 키로 정규화한다.
fn normalize_toml_key(raw: &str) -> Result<String, String> {
    let parts: Result<Vec<_>, _> = split_toml_dotted_raw(raw)
        .iter()
        .map(|seg| normalize_toml_segment(seg))
        .collect();
    Ok(parts?.join("."))
}

fn split_toml_key_segments(canonical: &str) -> Vec<String> {
    split_toml_dotted_raw(canonical)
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
                Some('b') => out.push('\u{8}'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('f') => out.push('\u{c}'),
                Some('r') => out.push('\r'),
                Some('e') => out.push('\u{1b}'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(kind @ ('x' | 'u' | 'U')) => {
                    let digits = match kind {
                        'x' => 2,
                        'u' => 4,
                        _ => 8,
                    };
                    let hex: String = chars.by_ref().take(digits).collect();
                    if hex.len() != digits || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                        return Err(format!("invalid TOML unicode escape: \\{kind}{hex}"));
                    }
                    let code = u32::from_str_radix(&hex, 16)
                        .map_err(|_| format!("invalid TOML unicode escape: \\{kind}{hex}"))?;
                    let decoded = char::from_u32(code)
                        .ok_or_else(|| format!("invalid TOML unicode scalar: \\{kind}{hex}"))?;
                    out.push(decoded);
                }
                Some(other) => {
                    return Err(format!("unsupported TOML string escape: \\{other}"));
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
            table.insert(normalize_toml_key(k.trim())?, parse_value(v)?);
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
            let name = normalize_toml_key(line[2..line.len() - 2].trim())?;
            let list = doc.array_sections.entry(name.clone()).or_default();
            list.push(BTreeMap::new());
            current = ActiveSection::ArrayItem(name, list.len() - 1);
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') {
                return Err(format!("unclosed table header: {line}"));
            }
            current = ActiveSection::Regular(normalize_toml_key(line[1..line.len() - 1].trim())?);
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
        let key = normalize_toml_key(key.trim())?;
        match &current {
            ActiveSection::Regular(sec) => {
                doc.sections
                    .entry(sec.clone())
                    .or_default()
                    .insert(key, parsed);
            }
            ActiveSection::ArrayItem(sec, idx) => {
                if let Some(list) = doc.array_sections.get_mut(sec) {
                    if let Some(item) = list.get_mut(*idx) {
                        item.insert(key, parsed);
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
                TomlVal::Bool(b) => {
                    spec.default_features = *b;
                    spec.default_features_explicit = Some(*b);
                }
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
            "package" => {
                spec.package = Some(val_str(val).ok_or("`package` must be string")?.to_string())
            }
            "path" => spec.path = Some(val_str(val).ok_or("`path` must be string")?.to_string()),
            "registry" => {
                spec.registry = Some(val_str(val).ok_or("`registry` must be string")?.to_string())
            }
            "registry-index" => {
                spec.registry_index = Some(
                    val_str(val)
                        .ok_or("`registry-index` must be string")?
                        .to_string(),
                )
            }
            _ => {}
        }
    }
    Ok(spec)
}

/// `prefix` 뒤에 점 표기 키(`a.b = v`)와 중첩 인라인 테이블(`a = { b = v }`)을
/// 재귀적으로 펼쳐 `(전체 세그먼트 경로, 단말 값)` 목록을 모은다.
fn flatten_toml_val(
    prefix: Vec<String>,
    val: &TomlVal,
    out: &mut Vec<(Vec<String>, TomlVal)>,
) {
    match val {
        TomlVal::Table(map) if !map.is_empty() => {
            for (k, v) in map {
                let mut next = prefix.clone();
                next.extend(split_toml_key_segments(k));
                flatten_toml_val(next, v, out);
            }
        }
        _ => out.push((prefix, val.clone())),
    }
}

fn flatten_doc_prefix(doc: &TomlDoc, first_seg: &str) -> Vec<(Vec<String>, TomlVal)> {
    let mut out = Vec::new();
    for (sec, entries) in &doc.sections {
        let segs = split_toml_key_segments(sec);
        if segs.first().map(String::as_str) != Some(first_seg) {
            continue;
        }
        if entries.is_empty() {
            out.push((segs, TomlVal::Table(BTreeMap::new())));
            continue;
        }
        for (k, v) in entries {
            let mut full = segs.clone();
            full.extend(split_toml_key_segments(k));
            flatten_toml_val(full, v, &mut out);
        }
    }
    out
}

fn insert_dep_leaf(
    base_label: &str,
    tail: &[String],
    val: &TomlVal,
    deps: &mut BTreeMap<String, BTreeMap<String, TomlVal>>,
) -> Result<(), String> {
    match tail {
        [] => match val {
            TomlVal::Table(t) if t.is_empty() => Ok(()),
            _ => Err(format!("{base_label} must be a table")),
        },
        [dep] => match val {
            TomlVal::Str(_) => {
                deps.entry(dep.clone()).or_default();
                Ok(())
            }
            TomlVal::Table(t) if t.is_empty() => {
                deps.entry(dep.clone()).or_default();
                Ok(())
            }
            _ => Err(format!("{base_label}.{dep} must be string or table")),
        },
        [dep, field] => {
            deps.entry(dep.clone())
                .or_default()
                .insert(field.clone(), val.clone());
            Ok(())
        }
        _ => Err(format!(
            "{base_label}.{}: nested table `{}` is not supported in dependency spec",
            tail[0],
            tail[1..].join(".")
        )),
    }
}

fn collect_deps(doc: &TomlDoc, section: &str) -> Result<BTreeMap<String, DepSpec>, String> {
    let root = split_toml_key_segments(section);
    let Some(first) = root.first() else {
        return Ok(BTreeMap::new());
    };
    let mut raw: BTreeMap<String, BTreeMap<String, TomlVal>> = BTreeMap::new();
    for (full, val) in flatten_doc_prefix(doc, first) {
        if full.len() >= root.len() && full[..root.len()] == root[..] {
            insert_dep_leaf(section, &full[root.len()..], &val, &mut raw)?;
        }
    }
    let mut out = BTreeMap::new();
    for (name, table) in raw {
        out.insert(name, dep_spec_from_table(&table)?);
    }
    Ok(out)
}

fn collect_member_deps(doc: &TomlDoc, kind: &str) -> Result<Vec<(String, DepSpec)>, String> {
    let mut roots: BTreeMap<String, BTreeMap<String, BTreeMap<String, TomlVal>>> = BTreeMap::new();
    for (full, val) in flatten_doc_prefix(doc, kind) {
        let deps = roots.entry(kind.to_string()).or_default();
        insert_dep_leaf(kind, &full[1..], &val, deps)?;
    }
    for (full, val) in flatten_doc_prefix(doc, "target") {
        if full.len() >= 3 && full[0] == "target" && full[2] == kind {
            let root_key = full[..3].join(".");
            let deps = roots.entry(root_key.clone()).or_default();
            insert_dep_leaf(&root_key, &full[3..], &val, deps)?;
        }
    }
    let mut out = Vec::new();
    for deps in roots.into_values() {
        for (name, table) in deps {
            out.push((name, dep_spec_from_table(&table)?));
        }
    }
    Ok(out)
}

fn collect_patch_deps(
    doc: &TomlDoc,
) -> Result<BTreeMap<String, BTreeMap<String, DepSpec>>, String> {
    for sec in doc.sections.keys() {
        let segs = split_toml_key_segments(sec);
        if segs.first().map(String::as_str) == Some("patch") && segs.len() == 1 {
            return Err("루트 Cargo.toml `[patch]` 단독 테이블은 지원하지 않음".to_string());
        }
    }
    let mut raw: BTreeMap<String, BTreeMap<String, BTreeMap<String, TomlVal>>> = BTreeMap::new();
    let mut seen_sources: BTreeSet<String> = BTreeSet::new();
    for (full, val) in flatten_doc_prefix(doc, "patch") {
        if full.len() < 2 {
            return Err("루트 Cargo.toml `[patch]` 단독 테이블은 지원하지 않음".to_string());
        }
        let source = full[1].clone();
        seen_sources.insert(source.clone());
        let base_label = format!("patch.{source}");
        let deps = raw.entry(source).or_default();
        insert_dep_leaf(&base_label, &full[2..], &val, deps)?;
    }
    let mut out = BTreeMap::new();
    for source in seen_sources {
        let mut specs = BTreeMap::new();
        if let Some(deps) = raw.remove(&source) {
            for (dep, table) in deps {
                specs.insert(dep, dep_spec_from_table(&table)?);
            }
        }
        out.insert(source, specs);
    }
    Ok(out)
}

fn validate_git_spec(
    rel: &str,
    dep: &str,
    spec: &DepSpec,
    git_refs: &mut Vec<(String, String, Option<String>, Option<String>)>,
    errs: &mut Vec<String>,
) {
    if let Some(git) = &spec.git {
        if let Some(branch) = &spec.branch {
            errs.push(format!(
                "{rel}: git 의존성 {dep} 이 가변 `branch = \"{branch}\"` 로 고정됨"
            ));
        }
        if spec.tag.is_none() && spec.rev.is_none() {
            errs.push(format!(
                "{rel}: git 의존성 {dep} 에 `tag` 또는 `rev` 가 없음"
            ));
        }
        if spec.tag.is_some() && spec.rev.is_some() {
            errs.push(format!(
                "{rel}: git 의존성 {dep} 에 `tag` 와 `rev` 가 함께 있음"
            ));
        }
        git_refs.push((
            rel.to_string(),
            normalize_url(git),
            spec.tag.clone(),
            spec.rev.clone(),
        ));
    }
}

fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn resolve_canonical(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| normalize_lexical(path))
}

fn validate_dep_source_keys(rel: &str, dep: &str, spec: &DepSpec, errs: &mut Vec<String>) {
    if let Some(ri) = &spec.registry_index {
        errs.push(format!(
            "{rel}: 의존성 {dep} 의 `registry-index = \"{ri}\"` 는 공급망 고정 정책상 금지됨(임의 레지스트리 인덱스 소스 전환)"
        ));
    }
    if let Some(reg) = &spec.registry {
        errs.push(format!(
            "{rel}: 의존성 {dep} 의 `registry = \"{reg}\"` 는 공급망 고정 정책상 금지됨(비표준 레지스트리 소스 전환)"
        ));
    }
}

fn validate_dep_source(
    rel: &str,
    dep: &str,
    spec: &DepSpec,
    base_dir: &Path,
    member_dirs_norm: &BTreeSet<PathBuf>,
    errs: &mut Vec<String>,
) {
    validate_dep_source_keys(rel, dep, spec, errs);
    if let Some(p) = &spec.path {
        if Path::new(p).is_absolute() || p.contains('\\') {
            errs.push(format!(
                "{rel}: 의존성 {dep} 의 `path = \"{p}\"` 는 저장소 상대 경로만 허용됨"
            ));
            return;
        }
        let target = resolve_canonical(&base_dir.join(p));
        if !member_dirs_norm.contains(&target) {
            errs.push(format!(
                "{rel}: 의존성 {dep} 의 `path = \"{p}\"` 대상이 검사된 워크스페이스 멤버가 아님(비멤버 크레이트·워크스페이스 탈출 금지)"
            ));
        }
    }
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

fn split_yaml_kv(s: &str) -> Option<(&str, &str)> {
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
        } else if ch == ':' {
            return Some((&s[..i], &s[i + 1..]));
        }
    }
    None
}

fn has_unquoted_brace(s: &str) -> bool {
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
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == '{' || ch == '}' {
            return true;
        }
    }
    false
}

fn has_yaml_anchor_token(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, &ch) in chars.iter().enumerate() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if q == '"' && ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            continue;
        }
        if ch == '&' || ch == '*' {
            let prev_ok = i == 0
                || chars[i - 1].is_whitespace()
                || chars[i - 1] == ':'
                || chars[i - 1] == '-';
            let next_ok = chars
                .get(i + 1)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_');
            if prev_ok && next_ok {
                return true;
            }
        }
    }
    false
}

fn parse_yaml_flow_map(raw: &str) -> Result<Vec<(String, String)>, String> {
    let t = raw.trim();
    let Some(inner) = t.strip_prefix('{').and_then(|x| x.strip_suffix('}')) else {
        return Err(format!(
            "single-line flow mapping `{{...}}` 가 아님(다중행 흐름 매핑은 미지원): `{t}`"
        ));
    };
    if !balanced(inner) {
        return Err(format!("unbalanced flow mapping: `{t}`"));
    }
    let mut out = Vec::new();
    for part in split_top_level(inner, ',') {
        if part.is_empty() {
            continue;
        }
        if has_unquoted_brace(&part) || part.contains('[') || part.contains(']') {
            return Err(format!("nested flow collection is not supported: `{part}`"));
        }
        let Some((k, v)) = split_yaml_kv(&part) else {
            return Err(format!("flow mapping entry missing `:`: `{part}`"));
        };
        let key = unquote_yaml_scalar(k);
        let key = key.trim().to_string();
        let val = unquote_yaml_scalar(v);
        let val = val.trim().to_string();
        if key.is_empty() || val.is_empty() {
            return Err(format!("flow mapping entry has empty key/value: `{part}`"));
        }
        out.push((key, val));
    }
    Ok(out)
}

fn parse_yaml_flow_sequence(raw: &str) -> Result<Vec<String>, String> {
    let t = raw.trim();
    if !balanced(t) {
        return Err(format!("unbalanced flow sequence: `{t}`"));
    }
    let Some(inner) = t.strip_prefix('[').and_then(|x| x.strip_suffix(']')) else {
        return Err(format!("expected flow sequence `[...]`: `{t}`"));
    };
    let mut out = Vec::new();
    for part in split_top_level(inner, ',') {
        if part.is_empty() {
            continue;
        }
        if has_unquoted_brace(&part) || part.contains('[') || part.contains(']') {
            return Err(format!("nested flow collection is not supported: `{part}`"));
        }
        let v = unquote_yaml_scalar(&part);
        let v = v.trim();
        if v.is_empty() {
            return Err(format!("empty flow sequence item: `{t}`"));
        }
        out.push(v.to_string());
    }
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PermScope {
    Top,
    Job,
}

fn apply_permission_entry(
    rel: &str,
    line_no: usize,
    scope: PermScope,
    key: &str,
    val: &str,
    top_contents_read: &mut bool,
    errs: &mut Vec<String>,
) {
    match scope {
        PermScope::Top => {
            if key == "contents" && val == "read" {
                *top_contents_read = true;
            } else if key == "contents" && val == "none" {
                // 최소 권한으로는 허용하되 `contents: read` 충족으로는 세지 않는다.
            } else if key == "contents" {
                errs.push(format!(
                    "{rel}:{line_no}: top-level permission `contents: {val}` exceeds least-privilege (only `contents: read`)"
                ));
            } else {
                errs.push(format!(
                    "{rel}:{line_no}: top-level permission `{key}: {val}` exceeds least-privilege allowlist (only `contents: read`)"
                ));
            }
        }
        PermScope::Job => {
            if key == "contents" && (val == "read" || val == "none") {
                // job 단위 최소 권한 유지: 허용.
            } else if key == "contents" {
                errs.push(format!(
                    "{rel}:{line_no}: job-level permission `contents: {val}` exceeds least-privilege (only `read`/`none`)"
                ));
            } else {
                errs.push(format!(
                    "{rel}:{line_no}: job-level permission `{key}: {val}` exceeds least-privilege allowlist (only `contents: read`/`none`)"
                ));
            }
        }
    }
}

struct LocalScanState<'a> {
    errs: &'a mut Vec<String>,
    checked_local: &'a mut BTreeSet<PathBuf>,
    stack: &'a mut Vec<PathBuf>,
}

fn validate_action_uses_ref(
    root: &Path,
    rel: &str,
    line_no: usize,
    raw_ref: &str,
    allow_local: bool,
    state: &mut LocalScanState<'_>,
) {
    let errs = &mut *state.errs;
    let checked_local = &mut *state.checked_local;
    let stack = &mut *state.stack;
    let val = unquote_yaml_scalar(raw_ref);
    let val = val.trim();
    if val.is_empty() {
        errs.push(format!("{rel}:{line_no}: empty `uses:` target"));
        return;
    }
    if val.starts_with('[') || val.starts_with('{') {
        errs.push(format!(
            "{rel}:{line_no}: `uses:` target `{val}` must be a plain scalar string"
        ));
        return;
    }
    if val.starts_with("./") {
        if val.contains('@') {
            errs.push(format!(
                "{rel}:{line_no}: local reference `{val}` must not specify `@ref`"
            ));
            return;
        }
        let reusable_workflow = val.starts_with("./.github/workflows/")
            && (val.ends_with(".yml") || val.ends_with(".yaml"));
        if reusable_workflow {
            if !allow_local {
                errs.push(format!(
                    "{rel}:{line_no}: local reusable workflow `{val}` inside a local action is not supported (fail-closed)"
                ));
                return;
            }
            let mut comps: Vec<std::ffi::OsString> = Vec::new();
            let mut escaped_root = false;
            for comp in Path::new(val).components() {
                match comp {
                    std::path::Component::CurDir => {}
                    std::path::Component::Normal(c) => comps.push(c.to_os_string()),
                    _ => {
                        escaped_root = true;
                        break;
                    }
                }
            }
            if escaped_root || comps.is_empty() {
                errs.push(format!(
                    "{rel}:{line_no}: local reusable workflow `{val}` path must stay inside repository root"
                ));
                return;
            }
            let mut target = root.to_path_buf();
            for c in &comps {
                target.push(c);
            }
            if !target.is_file() {
                errs.push(format!(
                    "{rel}:{line_no}: local reusable workflow `{val}` file does not exist"
                ));
                return;
            }
            if stack.contains(&target) {
                errs.push(format!(
                    "{rel}:{line_no}: local reusable workflow `{val}` reference cycle detected"
                ));
                return;
            }
            if checked_local.contains(&target) {
                return;
            }
            checked_local.insert(target.clone());
            stack.push(target.clone());
            scan_yaml_file(root, &target, true, false, errs, checked_local, stack);
            stack.pop();
            return;
        }
        if !allow_local {
            errs.push(format!(
                "{rel}:{line_no}: local action `{val}` inside a local action is not supported (fail-closed)"
            ));
            return;
        }
        let mut comps: Vec<std::ffi::OsString> = Vec::new();
        let mut escaped_root = false;
        for comp in Path::new(val).components() {
            match comp {
                std::path::Component::CurDir => {}
                std::path::Component::Normal(c) => comps.push(c.to_os_string()),
                _ => {
                    escaped_root = true;
                    break;
                }
            }
        }
        if escaped_root || comps.is_empty() {
            errs.push(format!(
                "{rel}:{line_no}: local action `{val}` path must stay inside repository root"
            ));
            return;
        }
        let mut dir = root.to_path_buf();
        for c in &comps {
            dir.push(c);
        }
        if !dir.is_dir() {
            errs.push(format!(
                "{rel}:{line_no}: local action `{val}` path does not exist"
            ));
            return;
        }
        let manifest = if dir.join("action.yml").is_file() {
            dir.join("action.yml")
        } else if dir.join("action.yaml").is_file() {
            dir.join("action.yaml")
        } else {
            errs.push(format!(
                "{rel}:{line_no}: local action `{val}` has no action.yml/action.yaml"
            ));
            return;
        };
        if stack.contains(&dir) {
            errs.push(format!(
                "{rel}:{line_no}: local action `{val}` reference cycle detected"
            ));
            return;
        }
        if checked_local.contains(&dir) {
            return;
        }
        checked_local.insert(dir.clone());
        stack.push(dir);
        scan_yaml_file(root, &manifest, false, true, errs, checked_local, stack);
        stack.pop();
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

fn validate_image_digest(
    rel: &str,
    line_no: usize,
    context: &str,
    raw: &str,
    errs: &mut Vec<String>,
) {
    let val = unquote_yaml_scalar(raw);
    let val = val.trim();
    let ok = !val.is_empty()
        && !val.chars().any(char::is_whitespace)
        && val
            .rsplit_once("@sha256:")
            .is_some_and(|(img, digest)| !img.is_empty() && is_lower_hex_n(digest, 64));
    if !ok {
        errs.push(format!(
            "{rel}:{line_no}: {context} image `{val}` must pin `@sha256:<64-lowercase-hex>`"
        ));
    }
}

fn validate_runs_image(
    rel: &str,
    line_no: usize,
    action_dir: &Path,
    raw: &str,
    errs: &mut Vec<String>,
) {
    let val = unquote_yaml_scalar(raw);
    let val = val.trim();
    if let Some(rest) = val.strip_prefix("docker://") {
        let ok = rest
            .rsplit_once("@sha256:")
            .is_some_and(|(img, digest)| !img.is_empty() && is_lower_hex_n(digest, 64));
        if !ok {
            errs.push(format!(
                "{rel}:{line_no}: docker action image `{val}` must pin `@sha256:<64-lowercase-hex>`"
            ));
        }
    } else if val == "Dockerfile" {
        if !action_dir.join("Dockerfile").is_file() {
            errs.push(format!(
                "{rel}:{line_no}: local Dockerfile action is missing `Dockerfile`"
            ));
        } else {
            validate_dockerfile(rel, action_dir, errs);
        }
    } else {
        errs.push(format!(
            "{rel}:{line_no}: docker action `runs.image` must be `Dockerfile` or digest-pinned `docker://...@sha256:<64-lowercase-hex>` (got `{val}`)"
        ));
    }
}

fn validate_dockerfile(rel: &str, action_dir: &Path, errs: &mut Vec<String>) {
    let path = action_dir.join("Dockerfile");
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            errs.push(format!("{rel}: failed to read Dockerfile: {e}"));
            return;
        }
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut stages: BTreeSet<String> = BTreeSet::new();
    let mut saw_from = false;
    // Join continuation lines for instructions only: comment lines and
    // heredoc bodies stay verbatim so they cannot hide instructions.
    let mut lines: Vec<String> = Vec::new();
    let mut logical = String::new();
    let mut pending_heredocs: std::collections::VecDeque<(String, bool)> = Default::default();
    for raw in text.lines() {
        if let Some((delim, strip_tabs)) = pending_heredocs.front() {
            let candidate = if *strip_tabs {
                raw.trim_start_matches('\t')
            } else {
                raw
            };
            if candidate == delim {
                pending_heredocs.pop_front();
            }
            lines.push(raw.to_string());
            continue;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            // Comment/blank lines inside a continuation are removed by
            // BuildKit without breaking the joined instruction.
            if logical.is_empty() {
                lines.push(raw.to_string());
            }
            continue;
        }
        let line = raw.trim_end();
        if let Some(head) = line.strip_suffix('\\') {
            // Docker removes only backslash+newline; no space is inserted,
            // so a token split across lines rejoins as one token.
            logical.push_str(head);
            continue;
        }
        logical.push_str(line);
        let done = std::mem::take(&mut logical);
        {
            let mut rest = done.as_str();
            while let Some(pos) = rest.find("<<") {
                let after = &rest[pos + 2..];
                let (strip_tabs, after) = match after.strip_prefix('-') {
                    Some(a) => (true, a),
                    None => (false, after),
                };
                let after = after.trim_start();
                let delim: String = after
                    .trim_start_matches(['"', '\''])
                    .chars()
                    .take_while(|c| {
                        c.is_ascii_alphanumeric() || *c == '_' || *c == '.' || *c == '-'
                    })
                    .collect();
                if !delim.is_empty() {
                    pending_heredocs.push_back((delim, strip_tabs));
                }
                rest = after;
            }
        }
        lines.push(done);
    }
    if !logical.trim().is_empty() {
        lines.push(logical);
    }
    let mut heredocs: std::collections::VecDeque<(String, bool)> = Default::default();
    for raw_line in &lines {
        if let Some((delim, strip_tabs)) = heredocs.front() {
            let candidate = if *strip_tabs {
                raw_line.trim_start_matches('\t')
            } else {
                raw_line.as_str()
            };
            if candidate == delim {
                heredocs.pop_front();
            }
            continue;
        }
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            // Parser directive: `# syntax=<image>` pulls a frontend image.
            let directive = line.strip_prefix("#").unwrap_or(line).trim();
            if let Some((key, value)) = directive.split_once('=') {
                let key = key.trim();
                let value = value.trim();
                if key.eq_ignore_ascii_case("syntax") {
                    validate_image_digest(rel, 0, "Dockerfile `# syntax=`", value, errs);
                } else if key.eq_ignore_ascii_case("escape") && value != "\\" {
                    errs.push(format!(
                        "{rel}: Dockerfile `# escape={value}` directive is not allowed"
                    ));
                }
            }
            continue;
        }
        // Heredoc bodies must not register fake stages/instructions.
        {
            let mut rest = line;
            while let Some(pos) = rest.find("<<") {
                let after = &rest[pos + 2..];
                let (strip_tabs, after) = match after.strip_prefix('-') {
                    Some(a) => (true, a),
                    None => (false, after),
                };
                let after = after.trim_start();
                let delim: String = after
                    .trim_start_matches(['"', '\''])
                    .chars()
                    .take_while(|c| {
                        c.is_ascii_alphanumeric() || *c == '_' || *c == '.' || *c == '-'
                    })
                    .collect();
                if !delim.is_empty() {
                    heredocs.push_back((delim, strip_tabs));
                }
                rest = after;
            }
        }
        let mut tokens: Vec<&str> = line.split_whitespace().collect();
        // ONBUILD triggers execute in downstream builds; inspect the inner
        // instruction with the same rules as a top-level instruction.
        // Stage names do not carry into downstream builds, so ONBUILD
        // triggers get no stage-name exemption (numeric index still refers
        // to the downstream build's own stages).
        let onbuild = tokens
            .first()
            .is_some_and(|t| t.eq_ignore_ascii_case("onbuild"));
        if onbuild {
            tokens.remove(0);
        }
        let Some(instr) = tokens.first() else {
            continue;
        };
        if instr.eq_ignore_ascii_case("from") {
            saw_from = true;
            let mut idx = 1;
            while idx < tokens.len() && tokens[idx].starts_with("--") {
                idx += if tokens[idx].contains('=') { 1 } else { 2 };
            }
            let Some(image) = tokens.get(idx) else {
                errs.push(format!("{rel}: Dockerfile `FROM` missing image"));
                continue;
            };
            if !image.eq_ignore_ascii_case("scratch")
                && !stages.contains(&image.to_ascii_lowercase())
            {
                validate_image_digest(rel, 0, "Dockerfile `FROM`", image, errs);
            }
            if tokens
                .get(idx + 1)
                .is_some_and(|t| t.eq_ignore_ascii_case("as"))
            {
                if let Some(stage) = tokens.get(idx + 2) {
                    stages.insert(stage.to_ascii_lowercase());
                }
            }
        } else if instr.eq_ignore_ascii_case("run") {
            for tok in &tokens[1..] {
                // BuildKit shell-lexes flags: quotes/backslashes anywhere in
                // the flag name or mount key are stripped before parsing.
                let normalized: String = tok
                    .chars()
                    .filter(|c| *c != '"' && *c != '\'' && *c != '\\')
                    .collect();
                if let Some(mount) = normalized.strip_prefix("--mount=") {
                    for part in mount.split(',') {
                        let part = part.trim_matches(['"', '\'']);
                        let part_lower = part.to_ascii_lowercase();
                        if let Some(src) = part_lower.strip_prefix("from=") {
                            let src = src.trim_matches(['"', '\'']);
                            if src.parse::<usize>().is_err()
                                && (onbuild || !stages.contains(&src.to_ascii_lowercase()))
                            {
                                validate_image_digest(
                                    rel,
                                    0,
                                    "Dockerfile `RUN --mount from=`",
                                    src,
                                    errs,
                                );
                            }
                        }
                    }
                }
            }
        } else if instr.eq_ignore_ascii_case("add") {
            let checksum_ok = tokens[1..].iter().any(|tok| {
                tok.strip_prefix("--checksum=sha256:")
                    .is_some_and(|h| is_lower_hex_n(h, 64))
            });
            for tok in &tokens[1..] {
                if tok.starts_with("--") {
                    continue;
                }
                let raw_src = tok.trim_matches(['[', ']', '"', ',']);
                // Decode JSON escapes so `https:\/\/` cannot hide a remote source.
                let mut src = String::new();
                let mut chars = raw_src.chars();
                while let Some(ch) = chars.next() {
                    if ch == '\\' {
                        match chars.next() {
                            Some('/') => src.push('/'),
                            Some('u') => {
                                let hex: String = chars.by_ref().take(4).collect();
                                match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                                    Some(decoded) => src.push(decoded),
                                    None => {
                                        src.push_str("\\u");
                                        src.push_str(&hex);
                                    }
                                }
                            }
                            Some(other) => {
                                src.push('\\');
                                src.push(other);
                            }
                            None => src.push('\\'),
                        }
                    } else {
                        src.push(ch);
                    }
                }
                let lower = src.to_ascii_lowercase();
                let http = lower.starts_with("http://") || lower.starts_with("https://");
                let remote =
                    lower.contains("://") || lower.starts_with("git@") || src.contains('$');
                if remote && !(http && checksum_ok) {
                    errs.push(format!(
                        "{rel}: Dockerfile remote `ADD {src}` is not allowed (no checksum pinning)"
                    ));
                }
            }
        } else if instr.eq_ignore_ascii_case("copy") {
            for tok in &tokens[1..] {
                let normalized: String = tok
                    .chars()
                    .filter(|c| *c != '"' && *c != '\'' && *c != '\\')
                    .collect();
                if let Some(src) = normalized.strip_prefix("--from=") {
                    if src.parse::<usize>().is_err()
                        && (onbuild || !stages.contains(&src.to_ascii_lowercase()))
                    {
                        validate_image_digest(rel, 0, "Dockerfile `COPY --from`", src, errs);
                    }
                }
            }
        }
    }
    if !heredocs.is_empty() {
        errs.push(format!("{rel}: Dockerfile unterminated heredoc"));
    }
    if !saw_from {
        errs.push(format!("{rel}: Dockerfile missing `FROM` instruction"));
    }
}

fn scan_yaml_file(
    root: &Path,
    path: &Path,
    require_permissions: bool,
    check_runs_image: bool,
    errs: &mut Vec<String>,
    checked_local: &mut BTreeSet<PathBuf>,
    stack: &mut Vec<PathBuf>,
) {
    let rel = rel_path(root, path);
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            errs.push(format!("{rel}: failed to read workflow/action file: {e}"));
            return;
        }
    };

    let mut block_scalar_indent: Option<usize> = None;
    let mut pending_uses_indent: Option<(usize, usize)> = None;
    let mut perm_block: Option<(usize, PermScope)> = None;
    let mut saw_top_permissions = false;
    let mut top_contents_read = false;
    let mut uses_count = 0usize;
    let mut runs_indent: Option<usize> = None;
    let mut container_block: Option<usize> = None;
    let mut container_line = 0usize;
    let mut container_saw_image = false;
    let mut services_block: Option<usize> = None;
    let mut services_line = 0usize;
    let mut services_saw_image = false;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let leading_len = raw_line.len() - raw_line.trim_start_matches([' ', '\t']).len();
        let leading = &raw_line[..leading_len];
        if leading.contains('\t') {
            errs.push(format!(
                "{rel}:{line_no}: YAML tab indentation is not allowed"
            ));
            continue;
        }
        let indent = leading.len();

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
                validate_action_uses_ref(
                    root,
                    &rel,
                    line_no,
                    trimmed,
                    require_permissions,
                    &mut LocalScanState {
                        errs: &mut *errs,
                        checked_local: &mut *checked_local,
                        stack: &mut *stack,
                    },
                );
                pending_uses_indent = None;
                continue;
            } else {
                errs.push(format!(
                    "{rel}:{u_line}: `uses:` missing action reference on following indented line"
                ));
                pending_uses_indent = None;
            }
        }

        if let Some((b_indent, _)) = perm_block {
            if indent <= b_indent {
                perm_block = None;
            }
        }
        if let Some(r_indent) = runs_indent {
            if indent <= r_indent {
                runs_indent = None;
            }
        }
        if let Some(c_indent) = container_block {
            if indent <= c_indent {
                if !container_saw_image {
                    errs.push(format!(
                        "{rel}:{container_line}: `container:` block has no `image:` entry (fail-closed)"
                    ));
                }
                container_block = None;
                container_saw_image = false;
            }
        }
        if let Some(s_indent) = services_block {
            if indent <= s_indent {
                if !services_saw_image {
                    errs.push(format!(
                        "{rel}:{services_line}: `services:` block has no `image:` entry (fail-closed)"
                    ));
                }
                services_block = None;
                services_saw_image = false;
            }
        }

        if let Some((_, scope)) = perm_block {
            let Some((k, v)) = split_yaml_kv(trimmed) else {
                errs.push(format!(
                    "{rel}:{line_no}: `permissions:` 항목 형식이 올바르지 않음: `{trimmed}`"
                ));
                continue;
            };
            let key = unquote_yaml_scalar(k);
            let key = key.trim();
            let val = unquote_yaml_scalar(v);
            let val = val.trim();
            apply_permission_entry(&rel, line_no, scope, key, val, &mut top_contents_read, errs);
            continue;
        }

        if trimmed == "?" || trimmed.starts_with("? ") {
            errs.push(format!(
                "{rel}:{line_no}: YAML explicit key `?` is not supported (use canonical block style)"
            ));
            continue;
        }
        if trimmed == "---" || trimmed == "..." {
            errs.push(format!(
                "{rel}:{line_no}: YAML document markers are not supported"
            ));
            continue;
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
        if candidate.is_empty() || candidate == "-" {
            continue;
        }
        if candidate.starts_with('?') {
            errs.push(format!(
                "{rel}:{line_no}: YAML explicit key `?` is not supported (use canonical block style)"
            ));
            continue;
        }
        if candidate.starts_with('!') {
            errs.push(format!(
                "{rel}:{line_no}: YAML tag key `!` is not supported (use canonical block style)"
            ));
            continue;
        }

        if candidate.starts_with('"') || candidate.starts_with('\'') {
            errs.push(format!(
                "{rel}:{line_no}: quoted mapping key is not supported (use canonical unquoted block keys): `{candidate}`"
            ));
            continue;
        }
        if candidate.starts_with('&') || candidate.starts_with('*') {
            errs.push(format!(
                "{rel}:{line_no}: YAML anchors/aliases are not supported: `{candidate}`"
            ));
            continue;
        }
        if has_yaml_anchor_token(candidate) {
            errs.push(format!(
                "{rel}:{line_no}: YAML anchors/aliases are not supported: `{candidate}`"
            ));
            continue;
        }

        let kv = split_yaml_kv(candidate);
        let is_permissions_key = kv
            .as_ref()
            .is_some_and(|(k, _)| unquote_yaml_scalar(k).trim() == "permissions");
        if has_unquoted_brace(candidate) {
            let allowed_permissions_flow =
                is_permissions_key && kv.as_ref().is_some_and(|(_, v)| v.trim().starts_with('{'));
            if !allowed_permissions_flow {
                errs.push(format!(
                    "{rel}:{line_no}: YAML flow mapping(`{{...}}`)은 허용되지 않음(정준 블록 스타일만 허용): `{candidate}`"
                ));
                continue;
            }
        }

        if let Some((k, v)) = kv {
            if unquote_yaml_scalar(k).trim() == "<<" {
                errs.push(format!(
                    "{rel}:{line_no}: YAML merge key `<<` is not supported: `{candidate}`"
                ));
                continue;
            }
            let key = k.trim();
            let val = v.trim();
            if key == "permissions" {
                let scope = if indent == 0 {
                    PermScope::Top
                } else {
                    PermScope::Job
                };
                if val.is_empty() {
                    if scope == PermScope::Top {
                        saw_top_permissions = true;
                    }
                    perm_block = Some((key_indent, scope));
                    continue;
                }
                if val.starts_with('{') {
                    if scope == PermScope::Top {
                        saw_top_permissions = true;
                    }
                    match parse_yaml_flow_map(val) {
                        Ok(entries) => {
                            for (pk, pv) in entries {
                                apply_permission_entry(
                                    &rel,
                                    line_no,
                                    scope,
                                    &pk,
                                    &pv,
                                    &mut top_contents_read,
                                    errs,
                                );
                            }
                        }
                        Err(e) => errs.push(format!(
                            "{rel}:{line_no}: `permissions` flow mapping 파싱 실패: {e}"
                        )),
                    }
                } else {
                    let scalar = unquote_yaml_scalar(val);
                    let scalar = scalar.trim();
                    if scope == PermScope::Top {
                        saw_top_permissions = true;
                        errs.push(format!(
                            "{rel}:{line_no}: top-level `permissions: {scalar}` is forbidden (declare `contents: read` mapping)"
                        ));
                    } else {
                        errs.push(format!(
                            "{rel}:{line_no}: job-level `permissions: {scalar}` is forbidden (only block mapping `contents: read`/`none` allowed)"
                        ));
                    }
                }
                continue;
            }
            if is_yaml_block_scalar_header(val) {
                if key == "uses" {
                    errs.push(format!(
                        "{rel}:{line_no}: block scalar `uses: {val}` is forbidden"
                    ));
                }
                if key == "container" || key == "services" {
                    errs.push(format!(
                        "{rel}:{line_no}: block scalar `{key}: {val}` is forbidden"
                    ));
                }
                block_scalar_indent = Some(key_indent);
                continue;
            }
            if require_permissions && (key == "container" || key == "services") {
                if key == "container" {
                    if val.is_empty() {
                        container_block = Some(key_indent);
                        container_line = line_no;
                        container_saw_image = false;
                    } else {
                        validate_image_digest(&rel, line_no, "container", val, errs);
                    }
                } else if val.is_empty() {
                    services_block = Some(key_indent);
                    services_line = line_no;
                    services_saw_image = false;
                } else {
                    errs.push(format!(
                        "{rel}:{line_no}: `services:` must be a mapping of service definitions (got `{val}`)"
                    ));
                }
                continue;
            }
            if require_permissions && key == "image" {
                let in_container = container_block.is_some_and(|c| indent > c);
                let in_services = services_block.is_some_and(|s| indent > s);
                if in_container || in_services {
                    let context = if in_container {
                        "container"
                    } else {
                        "services"
                    };
                    validate_image_digest(&rel, line_no, context, val, errs);
                    if in_container {
                        container_saw_image = true;
                    }
                    if in_services {
                        services_saw_image = true;
                    }
                    continue;
                }
            }
            if check_runs_image && key == "runs" {
                runs_indent = Some(indent);
                continue;
            }
            if key == "uses" {
                if val.is_empty() {
                    pending_uses_indent = Some((key_indent, line_no));
                } else {
                    uses_count += 1;
                    validate_action_uses_ref(
                        root,
                        &rel,
                        line_no,
                        val,
                        require_permissions,
                        &mut LocalScanState {
                            errs: &mut *errs,
                            checked_local: &mut *checked_local,
                            stack: &mut *stack,
                        },
                    );
                }
                continue;
            }
            if check_runs_image && key == "image" && runs_indent.is_some_and(|r| indent > r) {
                let action_dir = path.parent().unwrap_or(root);
                validate_runs_image(&rel, line_no, action_dir, val, errs);
            }
        }
    }

    if let Some((_, u_line)) = pending_uses_indent {
        errs.push(format!("{rel}:{u_line}: trailing `uses:` without value"));
    }
    if container_block.is_some() && !container_saw_image {
        errs.push(format!(
            "{rel}:{container_line}: `container:` block has no `image:` entry (fail-closed)"
        ));
    }
    if services_block.is_some() && !services_saw_image {
        errs.push(format!(
            "{rel}:{services_line}: `services:` block has no `image:` entry (fail-closed)"
        ));
    }
    if require_permissions {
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
    let mut checked_local: BTreeSet<PathBuf> = BTreeSet::new();
    for f in &files {
        let mut stack: Vec<PathBuf> = Vec::new();
        scan_yaml_file(root, f, true, false, errs, &mut checked_local, &mut stack);
    }
}

const DEPENDABOT_ALLOWED_DAYS: &[&str] = &[
    "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
];
const DEPENDABOT_ALLOWED_UPDATE_TYPES: &[&str] = &["minor", "patch"];
const DEPENDABOT_ALLOWED_IGNORE_DEPENDENCIES: &[&str] = &["klaw-*", "ksem-*"];
const DEPENDABOT_ALLOWED_TIMEZONES: &[&str] = &["Asia/Seoul"];

#[derive(Default)]
struct DependabotEntry {
    ecosystem: String,
    directory: String,
    target_branch: String,
    interval: String,
    groups: BTreeMap<String, BTreeSet<String>>,
}

fn is_valid_schedule_time(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 5 || b[2] != b':' {
        return false;
    }
    if !b[..2].iter().all(u8::is_ascii_digit) || !b[3..].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let hh = u32::from(b[0] - b'0') * 10 + u32::from(b[1] - b'0');
    let mm = u32::from(b[3] - b'0') * 10 + u32::from(b[4] - b'0');
    hh <= 23 && mm <= 59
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
    let mut in_update_types = false;
    let mut update_types_indent = 0usize;
    let mut in_ignore = false;
    let mut ignore_indent = 0usize;
    let mut entry_dash_indent: Option<usize> = None;
    let mut in_commit_message = false;
    let mut commit_message_indent = 0usize;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let leading_len = raw_line.len() - raw_line.trim_start_matches([' ', '\t']).len();
        let leading = &raw_line[..leading_len];
        if leading.contains('\t') {
            errs.push(format!(
                ".github/dependabot.yml:{line_no}: YAML tab indentation is not allowed"
            ));
            continue;
        }
        let clean = strip_yaml_comment(raw_line).trim_end();
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = leading.len();
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("auto-merge") || lower.contains("automerge") {
            errs.push(format!(
                ".github/dependabot.yml:{line_no}: forbidden auto-merge setting `{trimmed}`"
            ));
        }
        if has_unquoted_brace(trimmed) {
            errs.push(format!(
                ".github/dependabot.yml:{line_no}: YAML flow mapping(`{{...}}`)은 지원하지 않음(정준 블록 스타일만 허용): `{trimmed}`"
            ));
            continue;
        }

        if indent == 0 {
            in_updates = false;
            in_schedule = false;
            in_groups = false;
            cur_group = None;
            in_patterns = false;
            in_update_types = false;
            in_ignore = false;
            in_commit_message = false;
            entry_dash_indent = None;
            let Some((k, v)) = split_yaml_kv(trimmed) else {
                errs.push(format!(
                    ".github/dependabot.yml:{line_no}: 최상위 `key: value` 형식이 아님: `{trimmed}`"
                ));
                continue;
            };
            let key = unquote_yaml_scalar(k);
            let key = key.trim();
            let val = unquote_yaml_scalar(v);
            let val = val.trim();
            match key {
                "version" if val == "2" => version_ok = true,
                "version" => errs.push(format!(
                    ".github/dependabot.yml:{line_no}: 최상위 `version` 은 `2` 여야 함 (got `{val}`)"
                )),
                "updates" if val.is_empty() => in_updates = true,
                "updates" => errs.push(format!(
                    ".github/dependabot.yml:{line_no}: `updates:` 는 블록 목록이어야 함"
                )),
                other => errs.push(format!(
                    ".github/dependabot.yml:{line_no}: 허용되지 않은 최상위 키 `{other}` (allowlist: version, updates)"
                )),
            }
            continue;
        }
        if !in_updates {
            continue;
        }

        if let Some(after_dash) = trimmed.strip_prefix('-') {
            let ws = after_dash.len() - after_dash.trim_start().len();
            let item = after_dash.trim_start();
            if ws == 0 || item.is_empty() {
                errs.push(format!(
                    ".github/dependabot.yml:{line_no}: 잘못된 목록 항목 `{trimmed}`"
                ));
                continue;
            }
            if in_patterns && indent > patterns_indent {
                if let (Some(ent), Some((gname, _))) = (entries.last_mut(), cur_group.as_ref()) {
                    let pat = unquote_yaml_scalar(item);
                    let pat = pat.trim();
                    if !pat.is_empty() {
                        ent.groups
                            .entry(gname.clone())
                            .or_default()
                            .insert(pat.to_string());
                    }
                }
                continue;
            }
            if in_update_types && indent > update_types_indent {
                let ut = unquote_yaml_scalar(item);
                let ut = ut.trim();
                if !DEPENDABOT_ALLOWED_UPDATE_TYPES.contains(&ut) {
                    errs.push(format!(
                        ".github/dependabot.yml:{line_no}: `groups.<name>.update-types` 값 `{ut}` 은 허용되지 않음 (allowlist: minor, patch; major 금지)"
                    ));
                }
                continue;
            }
            if in_ignore && indent > ignore_indent {
                if let Some((k, v)) = split_yaml_kv(item) {
                    let key = unquote_yaml_scalar(k);
                    let key = key.trim();
                    if key == "dependency-name" {
                        let name = unquote_yaml_scalar(v);
                        let name = name.trim();
                        if !DEPENDABOT_ALLOWED_IGNORE_DEPENDENCIES.contains(&name) {
                            errs.push(format!(
                                ".github/dependabot.yml:{line_no}: `ignore.dependency-name` 값 `{name}` 은 허용되지 않음 (allowlist: klaw-*, ksem-*)"
                            ));
                        }
                    } else {
                        errs.push(format!(
                            ".github/dependabot.yml:{line_no}: `ignore` 항목에 허용되지 않은 키 `{key}` (allowlist: dependency-name)"
                        ));
                    }
                } else {
                    errs.push(format!(
                        ".github/dependabot.yml:{line_no}: `ignore` 항목은 `- dependency-name: ...` 형식이어야 함: `{trimmed}`"
                    ));
                }
                continue;
            }
            if let Some((k, v)) = split_yaml_kv(item) {
                let key = unquote_yaml_scalar(k);
                let key = key.trim();
                if key == "package-ecosystem" {
                    let eco = unquote_yaml_scalar(v);
                    let eco = eco.trim();
                    entries.push(DependabotEntry {
                        ecosystem: eco.to_string(),
                        ..DependabotEntry::default()
                    });
                    entry_dash_indent = Some(indent);
                    in_schedule = false;
                    in_groups = false;
                    cur_group = None;
                    in_patterns = false;
                    in_update_types = false;
                    in_ignore = false;
                    in_commit_message = false;
                    continue;
                }
            }
            if entry_dash_indent.is_none() || indent <= entry_dash_indent.unwrap_or(usize::MAX) {
                errs.push(format!(
                    ".github/dependabot.yml:{line_no}: updates 항목은 `package-ecosystem` 으로 시작해야 함: `{trimmed}`"
                ));
            } else {
                errs.push(format!(
                    ".github/dependabot.yml:{line_no}: 지원하지 않는 업데이트 목록 항목: `{trimmed}`"
                ));
            }
            continue;
        }

        if in_patterns && indent <= patterns_indent {
            in_patterns = false;
        }
        if in_update_types && indent <= update_types_indent {
            in_update_types = false;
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
        if in_commit_message && indent <= commit_message_indent {
            in_commit_message = false;
        }
        if in_ignore && indent <= ignore_indent {
            in_ignore = false;
        }

        if in_ignore && indent > ignore_indent {
            // `ignore` 목록 항목에 이어지는 추가 키(예: `versions`, `update-types`)는
            // 공급망 핀 고정을 약화하므로 `dependency-name` 외의 키를 전부 거부한다.
            errs.push(format!(
                ".github/dependabot.yml:{line_no}: `ignore` 항목에는 `- dependency-name: ...` 단일 키만 허용됨(추가 키 거부): `{trimmed}`"
            ));
            continue;
        }

        let Some(ent) = entries.last_mut() else {
            errs.push(format!(
                ".github/dependabot.yml:{line_no}: `updates` 항목은 `- package-ecosystem:` 목록이어야 함: `{trimmed}`"
            ));
            continue;
        };
        let Some((k, v)) = split_yaml_kv(trimmed) else {
            errs.push(format!(
                ".github/dependabot.yml:{line_no}: `key: value` 형식이 아님: `{trimmed}`"
            ));
            continue;
        };
        let key = unquote_yaml_scalar(k);
        let key = key.trim();
        let val = unquote_yaml_scalar(v);
        let val = val.trim();

        if in_schedule && indent > schedule_indent {
            match key {
                "interval" => ent.interval = val.to_string(),
                "day" => {
                    if !DEPENDABOT_ALLOWED_DAYS.contains(&val) {
                        errs.push(format!(
                            ".github/dependabot.yml:{line_no}: `schedule.day` 값 `{val}` 은 허용되지 않음 (allowlist: monday, tuesday, wednesday, thursday, friday, saturday, sunday)"
                        ));
                    }
                }
                "time" => {
                    if !is_valid_schedule_time(val) {
                        errs.push(format!(
                            ".github/dependabot.yml:{line_no}: `schedule.time` 값 `{val}` 은 24시간 `HH:MM` 형식이어야 함 (00:00~23:59, 정확히 2자리:2자리)"
                        ));
                    }
                }
                "timezone" => {
                    if !DEPENDABOT_ALLOWED_TIMEZONES.contains(&val) {
                        errs.push(format!(
                            ".github/dependabot.yml:{line_no}: `schedule.timezone` 값 `{val}` 은 허용되지 않음 (allowlist: Asia/Seoul)"
                        ));
                    }
                }
                other => errs.push(format!(
                    ".github/dependabot.yml:{line_no}: `schedule` 에 허용되지 않은 키 `{other}` (allowlist: interval, day, time, timezone)"
                )),
            }
            continue;
        }
        if in_commit_message && indent > commit_message_indent {
            match key {
                "prefix" => {}
                other => errs.push(format!(
                    ".github/dependabot.yml:{line_no}: `commit-message` 에 허용되지 않은 키 `{other}` (allowlist: prefix)"
                )),
            }
            continue;
        }
        if in_groups && indent > groups_indent {
            if cur_group.is_none() && val.is_empty() {
                cur_group = Some((key.to_string(), indent));
                ent.groups.entry(key.to_string()).or_default();
            } else if cur_group.is_none() {
                errs.push(format!(
                    ".github/dependabot.yml:{line_no}: `groups` 항목 `{key}` 는 빈 매핑이어야 함"
                ));
            } else if key == "patterns" {
                if val.is_empty() {
                    in_patterns = true;
                    patterns_indent = indent;
                } else if let Some((gname, _)) = cur_group.as_ref() {
                    match parse_yaml_flow_sequence(v.trim()) {
                        Ok(items) => {
                            let set = ent.groups.entry(gname.clone()).or_default();
                            for item in items {
                                set.insert(item);
                            }
                        }
                        Err(e) => errs.push(format!(
                            ".github/dependabot.yml:{line_no}: `patterns` 흐름 시퀀스 파싱 실패: {e}"
                        )),
                    }
                }
            } else if key == "update-types" {
                if val.is_empty() {
                    in_update_types = true;
                    update_types_indent = indent;
                } else {
                    match parse_yaml_flow_sequence(v.trim()) {
                        Ok(items) => {
                            for item in items {
                                if !DEPENDABOT_ALLOWED_UPDATE_TYPES.contains(&item.as_str()) {
                                    errs.push(format!(
                                        ".github/dependabot.yml:{line_no}: `groups.<name>.update-types` 값 `{item}` 은 허용되지 않음 (allowlist: minor, patch; major 금지)"
                                    ));
                                }
                            }
                        }
                        Err(e) => errs.push(format!(
                            ".github/dependabot.yml:{line_no}: `update-types` 흐름 시퀀스 파싱 실패: {e}"
                        )),
                    }
                }
            } else {
                errs.push(format!(
                    ".github/dependabot.yml:{line_no}: `groups` 그룹 정의에 허용되지 않은 키 `{key}` (allowlist: patterns, update-types)"
                ));
            }
            continue;
        }

        match key {
            "package-ecosystem" => ent.ecosystem = val.to_string(),
            "directory" => ent.directory = val.to_string(),
            "target-branch" => ent.target_branch = val.to_string(),
            "schedule" if val.is_empty() => {
                in_schedule = true;
                schedule_indent = indent;
            }
            "schedule" => errs.push(format!(
                ".github/dependabot.yml:{line_no}: `schedule:` 는 블록 매핑이어야 함 (got `{val}`)"
            )),
            "groups" if val.is_empty() => {
                in_groups = true;
                groups_indent = indent;
            }
            "groups" => errs.push(format!(
                ".github/dependabot.yml:{line_no}: `groups:` 는 블록 매핑이어야 함 (got `{val}`)"
            )),
            "commit-message" if val.is_empty() => {
                in_commit_message = true;
                commit_message_indent = indent;
            }
            "commit-message" => errs.push(format!(
                ".github/dependabot.yml:{line_no}: `commit-message:` 는 블록 매핑이어야 함 (got `{val}`)"
            )),
            "ignore" if val.is_empty() => {
                in_ignore = true;
                ignore_indent = indent;
            }
            "ignore" => errs.push(format!(
                ".github/dependabot.yml:{line_no}: `ignore:` 는 블록 목록이어야 함 (got `{val}`)"
            )),
            "open-pull-requests-limit" => {
                if val.is_empty() || val.parse::<u32>().map_or(true, |n| n == 0) {
                    errs.push(format!(
                        ".github/dependabot.yml:{line_no}: `open-pull-requests-limit` 은 양의 정수여야 함 (got `{val}`)"
                    ));
                }
            }
            other => errs.push(format!(
                ".github/dependabot.yml:{line_no}: updates 항목에 허용되지 않은 키 `{other}` (allowlist: package-ecosystem, directory, target-branch, schedule, open-pull-requests-limit, commit-message, groups, ignore)"
            )),
        }
    }

    if !version_ok {
        errs.push(".github/dependabot.yml 에 `version: 2` 가 없음".to_string());
    }

    const ALLOWED_ECOSYSTEMS: &[&str] = &["cargo", "github-actions"];
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for ent in &entries {
        if ent.ecosystem.is_empty() {
            errs.push(
                ".github/dependabot.yml updates 항목에 `package-ecosystem` 이 없음".to_string(),
            );
            continue;
        }
        if !ALLOWED_ECOSYSTEMS.contains(&ent.ecosystem.as_str()) {
            errs.push(format!(
                ".github/dependabot.yml 에 허용되지 않은 `package-ecosystem: \"{}\"` 항목이 있음",
                ent.ecosystem
            ));
            continue;
        }
        *counts.entry(ent.ecosystem.clone()).or_insert(0) += 1;
        if ent.directory != "/" {
            errs.push(format!(
                ".github/dependabot.yml `{}` 항목의 `directory` 가 `\"/\"` 가 아님 ({:?})",
                ent.ecosystem, ent.directory
            ));
        }
        if ent.target_branch != "develop" {
            errs.push(format!(
                ".github/dependabot.yml `{}` 항목의 `target-branch` 가 `\"develop\"` 이 아님 ({:?})",
                ent.ecosystem, ent.target_branch
            ));
        }
        if ent.interval != "weekly" {
            errs.push(format!(
                ".github/dependabot.yml `{}` 항목의 `schedule.interval` 이 `\"weekly\"` 가 아님 ({:?})",
                ent.ecosystem, ent.interval
            ));
        }
        if ent.ecosystem == "cargo" {
            let pats = ent.groups.get("rustcrypto-digest");
            let has_group = pats.is_some_and(|s| s.contains("sha2") && s.contains("md-5"));
            if !has_group {
                errs.push(
                    ".github/dependabot.yml `cargo` 항목에 `rustcrypto-digest` 그룹(`sha2`, `md-5`)이 없음"
                        .to_string(),
                );
            }
        }
    }

    for req_eco in ALLOWED_ECOSYSTEMS {
        let count = counts.get(*req_eco).copied().unwrap_or(0);
        if count == 0 {
            errs.push(format!(
                ".github/dependabot.yml 에 `package-ecosystem: \"{req_eco}\"` 항목이 없음"
            ));
        } else if count > 1 {
            errs.push(format!(
                ".github/dependabot.yml `{req_eco}` 항목이 중복({count}개) — 생태계별 하나만 허용"
            ));
        }
    }
}

fn has_glob_chars(s: &str) -> bool {
    s.chars().any(|c| matches!(c, '*' | '?' | '[' | ']'))
}

fn expand_member_pattern(
    root: &Path,
    pat: &str,
    out: &mut BTreeSet<PathBuf>,
    errs: &mut Vec<String>,
) {
    let p = pat.trim();
    if p.is_empty() {
        errs.push("루트 Cargo.toml [workspace] members 에 빈 항목이 있음".to_string());
        return;
    }
    if p.starts_with('/') || p.contains('\\') || p.split('/').any(|seg| seg == "..") {
        errs.push(format!(
            "루트 Cargo.toml [workspace] members `{pat}` 가 저장소 밖을 가리킴"
        ));
        return;
    }
    if let Some(prefix) = p.strip_suffix("/*") {
        if !has_glob_chars(prefix) {
            let dir = if prefix.is_empty() {
                root.to_path_buf()
            } else {
                root.join(prefix)
            };
            match fs::read_dir(&dir) {
                Ok(rd) => {
                    let mut any = false;
                    for entry in rd {
                        match entry {
                            Ok(e) => {
                                let path = e.path();
                                if path.is_dir() {
                                    out.insert(path);
                                    any = true;
                                }
                            }
                            Err(e) => errs.push(format!(
                                "루트 Cargo.toml [workspace] members `{pat}` 디렉터리 항목 읽기 실패: {e}"
                            )),
                        }
                    }
                    if !any {
                        errs.push(format!(
                            "루트 Cargo.toml [workspace] members `{pat}` 가 비어 있음"
                        ));
                    }
                }
                Err(e) => errs.push(format!(
                    "루트 Cargo.toml [workspace] members `{pat}` 디렉터리 읽기 실패: {e}"
                )),
            }
            return;
        }
    }
    if has_glob_chars(p) {
        errs.push(format!(
            "루트 Cargo.toml [workspace] members 패턴 `{pat}` 은 지원하지 않음(`dir/*` 또는 정확한 경로만 허용)"
        ));
        return;
    }
    let dir = root.join(p);
    if dir.is_dir() {
        out.insert(dir);
    } else {
        errs.push(format!(
            "루트 Cargo.toml [workspace] members `{pat}` 디렉터리가 없음"
        ));
    }
}

fn collect_cargo_config_paths(
    dir: &Path,
    root: &Path,
    out: &mut Vec<PathBuf>,
    errs: &mut Vec<String>,
) {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => {
            errs.push(format!(
                "{}: Cargo config 탐색을 위한 디렉터리 읽기 실패: {e}",
                rel_path(root, dir)
            ));
            return;
        }
    };
    for entry in rd {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                errs.push(format!(
                    "{}: Cargo config 탐색 항목 읽기 실패: {e}",
                    rel_path(root, dir)
                ));
                continue;
            }
        };
        let p = entry.path();
        let ft = match entry.file_type() {
            Ok(ft) => ft,
            Err(e) => {
                errs.push(format!(
                    "{}: Cargo config 탐색 파일 형식 확인 실패: {e}",
                    rel_path(root, &p)
                ));
                continue;
            }
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let is_cargo_dir_name = name.eq_ignore_ascii_case(".cargo");
        let is_cargo_config_name =
            name.eq_ignore_ascii_case("config.toml") || name.eq_ignore_ascii_case("config");
        if name.eq_ignore_ascii_case("rust-toolchain") {
            errs.push(format!(
                "{}: 레거시 `rust-toolchain` 파일은 허용되지 않음(루트 `rust-toolchain.toml` 만 허용; rustup 우선순위 우회 금지)",
                rel_path(root, &p)
            ));
        } else if name.eq_ignore_ascii_case("rust-toolchain.toml") {
            if dir != root {
                errs.push(format!(
                    "{}: 하위 디렉터리 `rust-toolchain.toml` 오버라이드는 허용되지 않음(루트 `rust-toolchain.toml` 만 허용)",
                    rel_path(root, &p)
                ));
            } else if ft.is_symlink() {
                errs.push("rust-toolchain.toml: 심볼릭 링크는 허용되지 않음".to_string());
            } else if name.as_ref() != "rust-toolchain.toml" {
                errs.push(format!(
                    "{}: 대소문자 변형 툴체인 파일명은 허용되지 않음(정확한 `rust-toolchain.toml` 만 허용)",
                    rel_path(root, &p)
                ));
            }
        }
        if ft.is_symlink() && (is_cargo_dir_name || p.is_dir()) {
            let kind = if is_cargo_dir_name {
                "`.cargo` 경로"
            } else {
                "디렉터리"
            };
            errs.push(format!(
                "{}: {kind} 심볼릭 링크는 검사에서 허용되지 않음",
                rel_path(root, &p)
            ));
            continue;
        }
        if ft.is_dir() {
            if name.eq_ignore_ascii_case(".git") || name.eq_ignore_ascii_case("target") {
                continue;
            }
            collect_cargo_config_paths(&p, root, out, errs);
        } else if is_cargo_config_name
            && p.parent()
                .and_then(|d| d.file_name())
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(".cargo"))
            && p.is_file()
        {
            out.push(p);
        }
    }
}

fn check_cargo_config(root: &Path, errs: &mut Vec<String>) {
    let mut config_paths: Vec<PathBuf> = Vec::new();
    collect_cargo_config_paths(root, root, &mut config_paths, errs);
    config_paths.sort();
    for path in config_paths {
        let rel = rel_path(root, &path);
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => {
                errs.push(format!("{rel} 읽기 실패: {e}"));
                continue;
            }
        };
        let doc = match parse_manifest(&text) {
            Ok(d) => d,
            Err(e) => {
                errs.push(format!("{rel} 파싱 실패: {e}"));
                continue;
            }
        };
        const ALLOWED_SECTIONS: &[&str] = &["net"];
        const ALLOWED_NET_KEYS: &[&str] = &[
            "offline",
            "git-fetch-with-cli",
            "retry",
            "git-low-speed-limit",
        ];
        for sec in doc.sections.keys().chain(doc.array_sections.keys()) {
            if sec.is_empty() {
                continue;
            }
            let segs = split_toml_key_segments(sec);
            let allowed = segs.len() == 1 && ALLOWED_SECTIONS.contains(&segs[0].as_str());
            if !allowed {
                errs.push(format!(
                    "{rel}: `[{sec}]` 섹션은 허용되지 않음(config allowlist: [net] 만 허용, `rustflags`·`rustc-wrapper`·`rustc-workspace-wrapper`·소스 대체 금지)"
                ));
            }
        }
        if let Some(entries) = doc.sections.get("") {
            for key in entries.keys() {
                errs.push(format!(
                    "{rel}: 최상위 키 `{key}` 는 허용되지 않음(테이블 헤더 `[net]` 만 허용)"
                ));
            }
        }
        if let Some(entries) = doc.sections.get("net") {
            for key in entries.keys() {
                if !ALLOWED_NET_KEYS.contains(&key.as_str()) {
                    errs.push(format!(
                        "{rel}: `[net]` 키 `{key}` 는 허용되지 않음(allowlist: {})",
                        ALLOWED_NET_KEYS.join(", ")
                    ));
                }
            }
        }
    }
}

pub fn check_root(root: &Path) -> Vec<String> {
    let mut errs: Vec<String> = Vec::new();

    check_workflows(root, &mut errs);
    check_dependabot(root, &mut errs);
    check_cargo_config(root, &mut errs);

    let mut git_refs: Vec<(String, String, Option<String>, Option<String>)> = Vec::new();
    let mut member_dir_set: BTreeSet<PathBuf> = BTreeSet::new();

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
    let mut root_dep_specs: Vec<(String, String, DepSpec)> = Vec::new();
    if let Some(doc) = &root_doc {
        if let Some(entries) = doc.sections.get("") {
            for key in entries.keys() {
                errs.push(format!(
                    "루트 Cargo.toml 최상위 키 `{key}` 는 지원하지 않음(테이블 헤더로 선언해야 함)"
                ));
            }
        }
        if doc.sections.contains_key("package") {
            errs.push(
                "루트 Cargo.toml 에 [package] 가 있음(가상 워크스페이스 전용이어야 함)".to_string(),
            );
        }
        if !doc.sections.contains_key("workspace") {
            errs.push("루트 Cargo.toml 에 `[workspace]` 가 없음".to_string());
        } else if str_field(doc, "workspace", "resolver") != Some("2") {
            errs.push("루트 Cargo.toml [workspace] 에 `resolver = \"2\"` 가 없음".to_string());
        }
        if let Some(entries) = doc.sections.get("workspace") {
            for key in entries.keys() {
                if !matches!(key.as_str(), "members" | "resolver") {
                    errs.push(format!(
                        "루트 Cargo.toml `[workspace]` 키 `{key}` 는 지원하지 않음(allowlist: members, resolver; 점 표기 `dependencies.*`·`patch.*` 우회 금지)"
                    ));
                }
            }
        }
        match doc.sections.get("workspace").and_then(|s| s.get("members")) {
            Some(TomlVal::Array(items)) => {
                for item in items {
                    match item {
                        TomlVal::Str(pat) => {
                            expand_member_pattern(root, pat, &mut member_dir_set, &mut errs)
                        }
                        _ => errs.push(
                            "루트 Cargo.toml [workspace] members 항목은 문자열이어야 함"
                                .to_string(),
                        ),
                    }
                }
            }
            Some(_) => {
                errs.push("루트 Cargo.toml [workspace] members 는 배열이어야 함".to_string())
            }
            None => errs.push("루트 Cargo.toml [workspace] 에 members 배열이 없음".to_string()),
        }
        let has_ws_deps = doc.sections.keys().any(|k| {
            let segs = split_toml_key_segments(k);
            segs.len() >= 2 && segs[0] == "workspace" && segs[1] == "dependencies"
        });
        if !has_ws_deps {
            errs.push("루트 Cargo.toml 에 [workspace.dependencies] 가 없음".to_string());
        }
        match collect_deps(doc, "workspace.dependencies") {
            Ok(deps) => ws_deps = deps,
            Err(e) => errs.push(format!("[workspace.dependencies] 파싱 실패: {e}")),
        }
        for sec in doc.sections.keys() {
            let segs = split_toml_key_segments(sec);
            if matches!(
                segs.first().map(String::as_str),
                Some("dependencies" | "dev-dependencies" | "build-dependencies" | "target")
            ) {
                errs.push(format!(
                    "루트 Cargo.toml 은 가상 워크스페이스이므로 `[{sec}]` 를 직접 선언할 수 없음"
                ));
            }
        }
        let prof_leaves = flatten_doc_prefix(doc, "profile");
        for key in ROOT_RELEASE_CHECKS {
            let has_release_true = prof_leaves.iter().any(|(p, v)| {
                p.len() == 3
                    && p[0] == "profile"
                    && p[1] == "release"
                    && p[2] == *key
                    && *v == TomlVal::Bool(true)
            });
            if !has_release_true {
                errs.push(format!(
                    "루트 Cargo.toml [profile.release] 에 `{key} = true` 가 없음"
                ));
            }
        }
        for (p, val) in &prof_leaves {
            if p.len() < 3 {
                errs.push(format!(
                    "루트 Cargo.toml `[{}]` 단독 또는 비정준 프로필 항목은 허용되지 않음(구체 프로필 테이블을 지정해야 함)",
                    p.join(".")
                ));
                continue;
            }
            if let Some(last) = p.last() {
                if ROOT_RELEASE_CHECKS.contains(&last.as_str()) && *val != TomlVal::Bool(true) {
                    let sec_name = p[..p.len() - 1].join(".");
                    errs.push(format!(
                        "루트 Cargo.toml `[{sec_name}]` 프로필의 `{last}` 가 true 가 아님(산술·단언 약화 금지)"
                    ));
                }
            }
        }
        for sec in doc.sections.keys() {
            let segs = split_toml_key_segments(sec);
            if segs.first().map(String::as_str) == Some("replace") {
                errs.push(format!(
                    "루트 Cargo.toml `[{sec}]` 의 [replace] 는 공급망 고정 정책상 허용되지 않음"
                ));
            }
        }
        match collect_patch_deps(doc) {
            Ok(patch_map) => {
                for (source, deps) in patch_map {
                    for (dep, spec) in deps {
                        validate_git_spec(
                            &format!("[patch.{source}]"),
                            &dep,
                            &spec,
                            &mut git_refs,
                            &mut errs,
                        );
                        root_dep_specs.push((format!("[patch.{source}]"), dep, spec));
                    }
                }
            }
            Err(e) => errs.push(format!("루트 Cargo.toml [patch.*] 파싱 실패: {e}")),
        }
    }
    for (dep, spec) in &ws_deps {
        validate_git_spec(
            "[workspace.dependencies]",
            dep,
            spec,
            &mut git_refs,
            &mut errs,
        );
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
                if flatten_doc_prefix(&doc, "toolchain")
                    .iter()
                    .any(|(p, _)| p.len() >= 2 && p[1] == "path")
                {
                    errs.push(
                        "rust-toolchain.toml 의 `[toolchain] path` 로컬 경로 오버라이드는 허용되지 않음"
                            .to_string(),
                    );
                }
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
    match fs::read_dir(&crates_dir) {
        Ok(rd) => {
            let mut crates_count = 0usize;
            for entry in rd {
                match entry {
                    Ok(e) => {
                        let p = e.path();
                        match fs::metadata(&p) {
                            Ok(meta) if meta.is_dir() => {
                                member_dir_set.insert(p);
                                crates_count += 1;
                            }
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
            if crates_count == 0 {
                errs.push("crates/* 워크스페이스 멤버가 없음".to_string());
            }
        }
        Err(_) => errs.push("crates/ 디렉터리가 없음".to_string()),
    }
    let member_dirs: Vec<PathBuf> = member_dir_set.into_iter().collect();
    let member_dirs_norm: BTreeSet<PathBuf> =
        member_dirs.iter().map(|d| resolve_canonical(d)).collect();

    for (dep, spec) in &ws_deps {
        validate_dep_source(
            "[workspace.dependencies]",
            dep,
            spec,
            root,
            &member_dirs_norm,
            &mut errs,
        );
    }
    for (rel, dep, spec) in &root_dep_specs {
        validate_dep_source(rel, dep, spec, root, &member_dirs_norm, &mut errs);
    }

    let mut member_deps: BTreeMap<String, Vec<(String, DepSpec)>> = BTreeMap::new();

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
        if let Some(entries) = doc.sections.get("") {
            for key in entries.keys() {
                errs.push(format!(
                    "{rel}/Cargo.toml 최상위 키 `{key}` 는 지원하지 않음(테이블 헤더로 선언해야 함)"
                ));
            }
        }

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

        for (p, _) in flatten_doc_prefix(&doc, "target") {
            let valid = p.len() >= 3
                && matches!(
                    p[2].as_str(),
                    "dependencies" | "dev-dependencies" | "build-dependencies"
                );
            if !valid {
                errs.push(format!(
                    "{rel}: `[target]` 하위 경로 `{}` 는 허용되지 않음(`target.<cfg>.(dev-|build-)?dependencies` 만 허용)",
                    p.join(".")
                ));
            }
        }

        for dep_sec in ["dependencies", "dev-dependencies", "build-dependencies"] {
            let deps = match collect_member_deps(&doc, dep_sec) {
                Ok(d) => d,
                Err(e) => {
                    errs.push(format!("{rel}: [{dep_sec}] 파싱 실패: {e}"));
                    continue;
                }
            };
            for (dep, spec) in deps {
                let effective = if spec.workspace {
                    if spec.default_features_explicit == Some(false) {
                        errs.push(format!(
                            "{rel}: 의존성 {dep} 의 `workspace = true` 선언에 `default-features = false` 를 함께 지정할 수 없음([workspace.dependencies] 에서 설정해야 함)"
                        ));
                    }
                    match ws_deps.get(&dep) {
                        Some(base) => {
                            let mut merged = base.clone();
                            if spec.default_features_explicit == Some(true) {
                                merged.default_features = true;
                            }
                            merged.features.extend(spec.features.iter().cloned());
                            if spec.package.is_some() {
                                if merged.package.is_some() && merged.package != spec.package {
                                    errs.push(format!(
                                        "{rel}: {dep} 의 `package` 가 [workspace.dependencies] 와 다름"
                                    ));
                                }
                                merged.package = spec.package.clone();
                            }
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

                let effective_name = effective.package.clone().unwrap_or_else(|| dep.clone());
                validate_git_spec(&rel, &effective_name, &effective, &mut git_refs, &mut errs);
                if spec.workspace {
                    if let Some(p) = &spec.path {
                        errs.push(format!(
                            "{rel}: 의존성 {dep} 의 `workspace = true` 선언에 `path = \"{p}\"` 를 함께 지정할 수 없음"
                        ));
                    }
                    validate_dep_source_keys(&rel, &effective_name, &spec, &mut errs);
                } else {
                    validate_dep_source(
                        &rel,
                        &effective_name,
                        &effective,
                        dir,
                        &member_dirs_norm,
                        &mut errs,
                    );
                }

                member_deps
                    .entry(effective_name)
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

    fn valid_dependabot_extended_yml() -> &'static str {
        concat!(
            "version: 2\n",
            "updates:\n",
            "  - package-ecosystem: \"cargo\"\n",
            "    directory: \"/\"\n",
            "    target-branch: \"develop\"\n",
            "    schedule:\n",
            "      interval: \"weekly\"\n",
            "      day: \"monday\"\n",
            "      time: \"09:00\"\n",
            "      timezone: \"Asia/Seoul\"\n",
            "    open-pull-requests-limit: 5\n",
            "    commit-message:\n",
            "      prefix: \"chore(deps)\"\n",
            "    ignore:\n",
            "      - dependency-name: \"klaw-*\"\n",
            "      - dependency-name: \"ksem-*\"\n",
            "    groups:\n",
            "      rustcrypto-digest:\n",
            "        patterns:\n",
            "          - \"sha2\"\n",
            "          - \"md-5\"\n",
            "      minor-and-patch:\n",
            "        patterns: [\"*\"]\n",
            "        update-types: [\"minor\", \"patch\"]\n",
            "  - package-ecosystem: \"github-actions\"\n",
            "    directory: \"/\"\n",
            "    target-branch: \"develop\"\n",
            "    schedule:\n",
            "      interval: \"weekly\"\n",
            "      day: \"tuesday\"\n",
            "      time: \"23:59\"\n",
            "      timezone: \"Asia/Seoul\"\n",
            "    open-pull-requests-limit: 5\n",
            "    commit-message:\n",
            "      prefix: \"ci(deps)\"\n",
            "    ignore:\n",
            "      - dependency-name: \"klaw-*\"\n",
            "    groups:\n",
            "      minor-and-patch:\n",
            "        patterns:\n",
            "          - \"*\"\n",
            "        update-types:\n",
            "          - \"minor\"\n",
            "          - \"patch\"\n",
        )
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
    #[test]
    fn inv10_negative_workflow_uses_notation_bypasses_fail() {
        let repo = valid_fixture("wf_uses_notation");
        let checkout_line = format!("      - uses: actions/checkout@{CHECKOUT_SHA} # v4");
        let variants: Vec<(String, &str)> = vec![
            (
                "      - \"uses\": actions/checkout@v4".to_string(),
                "quoted mapping key",
            ),
            (
                format!("      - \"uses\": actions/checkout@{CHECKOUT_SHA}"),
                "quoted mapping key",
            ),
            (
                "      - 'uses': actions/checkout@v4".to_string(),
                "quoted mapping key",
            ),
            (
                "      - {uses: actions/checkout@v4}".to_string(),
                "flow mapping",
            ),
            (
                format!("      - {{uses: actions/checkout@{CHECKOUT_SHA}}}"),
                "flow mapping",
            ),
            (
                "      ? uses\n        : actions/checkout@v4".to_string(),
                "explicit key",
            ),
            (
                format!("      - uses: &co actions/checkout@{CHECKOUT_SHA}"),
                "anchors/aliases",
            ),
            ("      - uses: *co".to_string(), "anchors/aliases"),
            (
                "      - ? uses\n        : actions/checkout@v4".to_string(),
                "explicit key",
            ),
            (
                format!("      - ? uses\n        : actions/checkout@{CHECKOUT_SHA}"),
                "explicit key",
            ),
            (
                "      - !!str uses: actions/checkout@v4".to_string(),
                "tag key",
            ),
            (
                format!("      - !!str uses: actions/checkout@{CHECKOUT_SHA}"),
                "tag key",
            ),
        ];
        for (replacement, needle) in variants {
            let yml = valid_ci_yml().replace(&checkout_line, &replacement);
            write_file(&repo.root, ".github/workflows/ci.yml", &yml);
            let errs = check_root(&repo.root);
            assert!(
                has_err(&errs, &[".github/workflows/ci.yml", needle]),
                "variant `{replacement}` must fail with `{needle}`: {errs:?}"
            );
        }
        write_file(&repo.root, ".github/workflows/ci.yml", &valid_ci_yml());
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_job_permissions_and_top_scope_fail() {
        let repo = valid_fixture("wf_job_perms");
        let job_head = "  check:\n    runs-on: ubuntu-latest\n";

        let scalar = valid_ci_yml().replace(
            job_head,
            "  check:\n    permissions: write-all\n    runs-on: ubuntu-latest\n",
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &scalar);
        assert!(
            has_err(
                &check_root(&repo.root),
                &["job-level", "write-all", "forbidden"]
            ),
            "{:?}",
            check_root(&repo.root)
        );

        let flow_write = valid_ci_yml().replace(
            job_head,
            "  check:\n    permissions: {contents: write}\n    runs-on: ubuntu-latest\n",
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &flow_write);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["job-level permission", "exceeds least-privilege"]),
            "{errs:?}"
        );

        let block_write = valid_ci_yml().replace(
            job_head,
            "  check:\n    permissions:\n      contents: write\n    runs-on: ubuntu-latest\n",
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &block_write);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["job-level permission", "exceeds least-privilege"]),
            "{errs:?}"
        );

        let block_read = valid_ci_yml().replace(
            job_head,
            "  check:\n    permissions:\n      contents: read\n    runs-on: ubuntu-latest\n",
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &block_read);
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        let flow_none = valid_ci_yml().replace(
            job_head,
            "  check:\n    permissions: {contents: none}\n    runs-on: ubuntu-latest\n",
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &flow_none);
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        let extra_top = valid_ci_yml().replace(
            "permissions:\n  contents: read",
            "permissions:\n  contents: read\n  actions: read",
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &extra_top);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &["top-level permission", "actions: read", "allowlist"]
            ),
            "{errs:?}"
        );

        let flow_top = valid_ci_yml().replace(
            "permissions:\n  contents: read",
            "permissions: {contents: read}",
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &flow_top);
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        write_file(&repo.root, ".github/workflows/ci.yml", &valid_ci_yml());
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_local_action_subtree_missing_or_unpinned_fail() {
        let repo = valid_fixture("local_actions");
        let checkout_line = format!("      - uses: actions/checkout@{CHECKOUT_SHA} # v4\n");
        let with_local = valid_ci_yml().replace(
            &checkout_line,
            &format!("{checkout_line}      - uses: ./.github/actions/local\n"),
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &with_local);

        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["local action", "does not exist"]),
            "{errs:?}"
        );

        write_file(
            &repo.root,
            ".github/actions/local/README.md",
            "placeholder\n",
        );
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["local action", "no action.yml/action.yaml"]),
            "{errs:?}"
        );

        let unpinned_composite = "name: Local\nruns:\n  using: \"composite\"\n  steps:\n    - run: echo hi\n    - uses: actions/checkout@v4\n";
        write_file(
            &repo.root,
            ".github/actions/local/action.yml",
            unpinned_composite,
        );
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &[
                    ".github/actions/local/action.yml",
                    "unpinned or invalid ref"
                ]
            ),
            "{errs:?}"
        );

        let pinned_composite = unpinned_composite.replace(
            "actions/checkout@v4",
            &format!("actions/checkout@{CHECKOUT_SHA}"),
        );
        write_file(
            &repo.root,
            ".github/actions/local/action.yml",
            &pinned_composite,
        );
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        let unpinned_docker =
            "name: LocalDocker\nruns:\n  using: docker\n  image: docker://alpine:latest\n";
        write_file(
            &repo.root,
            ".github/actions/local/action.yml",
            unpinned_docker,
        );
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["docker action image", "must pin"]),
            "{errs:?}"
        );

        let pinned_docker = format!(
            "name: LocalDocker\nruns:\n  using: docker\n  image: \"docker://alpine@sha256:{}\"\n",
            "a".repeat(64)
        );
        write_file(
            &repo.root,
            ".github/actions/local/action.yml",
            &pinned_docker,
        );
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        let dockerfile_action = "name: LocalDocker\nruns:\n  using: docker\n  image: Dockerfile\n";
        write_file(
            &repo.root,
            ".github/actions/local/action.yml",
            dockerfile_action,
        );
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["Dockerfile", "missing `Dockerfile`"]),
            "{errs:?}"
        );
        write_file(
            &repo.root,
            ".github/actions/local/Dockerfile",
            "FROM scratch\n",
        );
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        write_file(&repo.root, ".github/workflows/ci.yml", &valid_ci_yml());
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_toml_unicode_escape_and_dockerfile_from_fail() {
        let repo = valid_fixture("unicode_escape_dockerfile");
        // Escaped section header decodes to [dependencies]: git branch dep must be caught.
        let escaped_section = format!(
            "{}\n[\"depend\\u0065ncies\"]\nfoo = {{ git = \"https://github.com/example/foo\", branch = \"main\" }}\n",
            valid_bin_member("a")
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &escaped_section);
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["foo", "branch"]), "{errs:?}");
        // Escaped inline-table key decodes to `branch`.
        let escaped_key = format!(
            "{}\n[dependencies]\nfoo = {{ git = \"https://github.com/example/foo\", \"bran\\u0063h\" = \"main\" }}\n",
            valid_bin_member("a")
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &escaped_key);
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["foo", "branch"]), "{errs:?}");
        // Invalid unicode escape fails closed instead of passing through.
        let bad_escape = format!(
            "{}\n[dependencies]\nfoo = {{ git = \"https://github.com/example/foo\\u00zz\" }}\n",
            valid_bin_member("a")
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &bad_escape);
        let errs = check_root(&repo.root);
        assert!(!errs.is_empty(), "invalid escape must fail closed");
        write_file(&repo.root, "crates/a/Cargo.toml", &valid_bin_member("a"));
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        let checkout_line = format!("      - uses: actions/checkout@{CHECKOUT_SHA} # v4\n");
        let with_local = valid_ci_yml().replace(
            &checkout_line,
            &format!("{checkout_line}      - uses: ./.github/actions/local\n"),
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &with_local);
        let dockerfile_action = "name: LocalDocker\nruns:\n  using: docker\n  image: Dockerfile\n";
        write_file(
            &repo.root,
            ".github/actions/local/action.yml",
            dockerfile_action,
        );
        write_file(
            &repo.root,
            ".github/actions/local/Dockerfile",
            "FROM alpine:latest\n",
        );
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["Dockerfile", "must pin"]), "{errs:?}");
        write_file(
            &repo.root,
            ".github/actions/local/Dockerfile",
            &format!("FROM alpine@sha256:{}\n", "a".repeat(64)),
        );
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
        // Multi-stage: stage reference and COPY --from=<stage> pass; external COPY --from fails.
        write_file(
            &repo.root,
            ".github/actions/local/Dockerfile",
            &format!(
                "FROM alpine@sha256:{} AS builder\nFROM scratch\nCOPY --from=builder /bin/x /x\n",
                "b".repeat(64)
            ),
        );
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
        write_file(
            &repo.root,
            ".github/actions/local/Dockerfile",
            "FROM scratch\nCOPY --from=alpine:latest /bin/x /x\n",
        );
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["COPY --from", "must pin"]), "{errs:?}");
        // TOML 1.1 \xHH escaped section header decodes to [dependencies].
        write_file(&repo.root, ".github/workflows/ci.yml", &valid_ci_yml());
        let escaped_x = format!(
            "{}\n[\"\\x64ependencies\"]\nfoo = {{ git = \"https://github.com/example/foo\", branch = \"main\" }}\n",
            valid_bin_member("a")
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &escaped_x);
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["foo", "branch"]), "{errs:?}");
        // Invalid escape in a section header fails closed (no raw-key pass-through).
        let bad_section = format!(
            "{}\n[\"\\u00zzependencies\"]\nfoo = \"1\"\n",
            valid_bin_member("a")
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &bad_section);
        let errs = check_root(&repo.root);
        assert!(!errs.is_empty(), "bad section escape must fail closed");
        write_file(&repo.root, "crates/a/Cargo.toml", &valid_bin_member("a"));
        // Dockerfile external references beyond FROM/COPY --from.
        write_file(&repo.root, ".github/workflows/ci.yml", &with_local);
        for (body, needle) in [
            ("# syntax=docker/dockerfile:1\nFROM scratch\n", "syntax"),
            (
                "FROM scratch\nRUN --mount=type=bind,from=alpine:latest true\n",
                "RUN --mount",
            ),
            ("FROM scratch\nADD https://example.com/x.tar.gz /x\n", "remote `ADD"),
            (
                "FROM scratch\nRUN <<EOF\nFROM alpine:latest AS builder\nEOF\nCOPY --from=builder /x /x\n",
                "COPY --from",
            ),
        ] {
            write_file(&repo.root, ".github/actions/local/Dockerfile", body);
            let errs = check_root(&repo.root);
            assert!(has_err(&errs, &[needle]), "{body} -> {errs:?}");
        }
        for (body, needle) in [
            ("# SYNTAX=docker/dockerfile:1\nFROM scratch\n", "syntax"),
            ("# escape=`\nFROM scratch\n", "escape"),
            (
                "FROM scratch\nADD [\"https://example.com/x.tar.gz\", \"/x\"]\n",
                "remote `ADD",
            ),
            ("FROM scratch\nADD HTTPS://example.com/x /x\n", "remote `ADD"),
            ("FROM scratch\nADD git@github.com:example/repo.git /x\n", "remote `ADD"),
            ("FROM scratch\nARG URL=https://example.com/x\nADD $URL /x\n", "remote `ADD"),
            (
                "FROM scratch\nCOPY <<A <<B /x/\nA\nFROM alpine@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa AS builder\nB\nCOPY --from=builder /x /x\n",
                "COPY --from",
            ),
            (
                "FROM scratch\nRUN <<EOF\n  EOF\nFROM alpine@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa AS builder\nEOF\nCOPY --from=builder /x /x\n",
                "COPY --from",
            ),
        ] {
            write_file(&repo.root, ".github/actions/local/Dockerfile", body);
            let errs = check_root(&repo.root);
            assert!(has_err(&errs, &[needle]), "{body} -> {errs:?}");
        }
        for (body, needle) in [
            (
                "FROM scratch\nRUN <<EOF\nx \\\nEOF\nCOPY --from=alpine:latest /x /x\nEOF\n",
                "COPY --from",
            ),
            (
                "FROM scratch\nRUN <<EOF\nEOF  \nFROM alpine@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa AS builder\nEOF\nCOPY --from=builder /x /x\n",
                "COPY --from",
            ),
            ("\u{feff}# syntax=docker/dockerfile:1\nFROM scratch\n", "syntax"),
            (
                "FROM scratch\nADD --checksum=sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd git@github.com:example/repo.git /x\n",
                "remote `ADD",
            ),
            (
                "FROM scratch\nADD [\"https:\\/\\/example.com/x\", \"/x\"]\n",
                "remote `ADD",
            ),
            (
                "FROM scratch\nADD [\"https:\\u002f\\u002fexample.com/x\", \"/x\"]\n",
                "remote `ADD",
            ),
            (
                "FROM scratch\n# comment \\\nCOPY --from=alpine:latest /x /x\n",
                "COPY --from",
            ),
        ] {
            write_file(&repo.root, ".github/actions/local/Dockerfile", body);
            let errs = check_root(&repo.root);
            assert!(has_err(&errs, &[needle]), "{body} -> {errs:?}");
        }
        for (body, needle) in [
            (
                "FROM scratch\nCOPY \\\n# comment\n--from=alpine:latest /x /x\n",
                "COPY --from",
            ),
            (
                "FROM scratch\nCOPY \\\n\n--from=alpine:latest /x /x\n",
                "COPY --from",
            ),
            (
                "FROM scratch\nCOPY --fro\\\nm=alpine:latest /x /x\n",
                "COPY --from",
            ),
            (
                "FROM scratch\nRUN <\\\n<EOF\nFROM alpine@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa AS builder\nEOF\nCOPY --from=builder /x /x\n",
                "COPY --from",
            ),
        ] {
            write_file(&repo.root, ".github/actions/local/Dockerfile", body);
            let errs = check_root(&repo.root);
            assert!(has_err(&errs, &[needle]), "{body} -> {errs:?}");
        }
        for (body, needle) in [
            (
                "FROM scratch\nONBUILD COPY --from=alpine:latest /x /x\n",
                "COPY --from",
            ),
            (
                "FROM scratch\nonbuild ADD https://example.com/x /x\n",
                "remote `ADD",
            ),
            (
                "FROM scratch\nONBUILD RUN --mount=type=bind,from=alpine:latest true\n",
                "RUN --mount",
            ),
            (
                "FROM scratch\nRUN --mount=type=bind,FROM=alpine:latest,target=/mnt true\n",
                "RUN --mount",
            ),
        ] {
            write_file(&repo.root, ".github/actions/local/Dockerfile", body);
            let errs = check_root(&repo.root);
            assert!(has_err(&errs, &[needle]), "{body} -> {errs:?}");
        }
        for (body, needle) in [
            (
                "FROM scratch AS builder\nFROM scratch\nONBUILD COPY --from=builder /x /x\n",
                "COPY --from",
            ),
            (
                "FROM scratch AS builder\nFROM scratch\nONBUILD RUN --mount=type=bind,from=builder,target=/mnt true\n",
                "RUN --mount",
            ),
            (
                "FROM scratch\nRUN --mount=type=bind,\"from=alpine:latest\",target=/mnt true\n",
                "RUN --mount",
            ),
            (
                "FROM scratch\nRUN --mount=type=bind,'from=alpine:latest',target=/mnt true\n",
                "RUN --mount",
            ),
        ] {
            write_file(&repo.root, ".github/actions/local/Dockerfile", body);
            let errs = check_root(&repo.root);
            assert!(has_err(&errs, &[needle]), "{body} -> {errs:?}");
        }
        for (body, needle) in [
            (
                "FROM scratch\nRUN --mount=type=bind,\"from\"=alpine:latest,target=/mnt true\n",
                "RUN --mount",
            ),
            (
                "FROM scratch\nRUN --mount=type=bind,fr\\om=alpine:latest,target=/mnt true\n",
                "RUN --mount",
            ),
            (
                "FROM scratch\nCOPY --fr\\om=alpine:latest /x /x\n",
                "COPY --from",
            ),
            (
                "FROM scratch\nRUN --mou\\nt=type=bind,from=alpine:latest true\n",
                "RUN --mount",
            ),
        ] {
            write_file(&repo.root, ".github/actions/local/Dockerfile", body);
            let errs = check_root(&repo.root);
            assert!(has_err(&errs, &[needle]), "{body} -> {errs:?}");
        }
        write_file(
            &repo.root,
            ".github/actions/local/Dockerfile",
            &format!(
                "# escape=\\\n# syntax=docker/dockerfile@sha256:{}\nFROM scratch AS builder\nFROM scratch\nCOPY --from=builder /x /x\nADD --checksum=sha256:{} https://example.com/x /x\nONBUILD COPY --from=alpine@sha256:{} /x /x\nONBUILD COPY --from=0 /x /x\n",
                "c".repeat(64),
                "d".repeat(64),
                "e".repeat(64)
            ),
        );
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_manifest_scope_bypasses_fail() {
        let repo = valid_fixture("manifest_scope");

        let target_git = format!(
            "{}\n[target.'cfg(unix)'.dependencies]\nfoo = {{ git = \"https://github.com/example/foo\", branch = \"main\" }}\n",
            valid_bin_member("a")
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &target_git);
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["crates/a", "foo", "branch"]), "{errs:?}");

        let target_feature = format!(
            "{}\n[target.'cfg(unix)'.dependencies]\nserde = {{ version = \"1\", default-features = false }}\n",
            valid_bin_member("a")
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &target_feature);
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["serde", "피처 선언이"]), "{errs:?}");
        write_file(&repo.root, "crates/a/Cargo.toml", &valid_bin_member("a"));

        let patched = format!(
            "{}\n[patch.crates-io]\nfoo = {{ git = \"https://github.com/example/foo\", branch = \"main\" }}\n",
            valid_root_cargo()
        );
        write_file(&repo.root, "Cargo.toml", &patched);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["[patch.crates-io]", "foo", "branch"]),
            "{errs:?}"
        );
        write_file(&repo.root, "Cargo.toml", valid_root_cargo());

        write_file(
            &repo.root,
            "Cargo.toml",
            &valid_root_cargo().replace(
                "members = [\"crates/*\"]",
                "members = [\"crates/*\", \"extra\"]",
            ),
        );
        write_file(
            &repo.root,
            "extra/Cargo.toml",
            &valid_bin_member("extra").replace("publish = false\n", "publish = true\n"),
        );
        write_file(&repo.root, "extra/src/main.rs", "fn main() {}\n");
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["extra", "publish = false"]), "{errs:?}");
        write_file(&repo.root, "extra/Cargo.toml", &valid_bin_member("extra"));
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        write_file(&repo.root, "Cargo.toml", valid_root_cargo());
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_profile_weakening_and_cargo_config_fail() {
        let repo = valid_fixture("profiles_config");
        let base = valid_root_cargo();
        let cases: Vec<(String, &[&str])> = vec![
            (
                format!("{base}\n[profile.dev]\noverflow-checks = false\n"),
                &["profile.dev", "overflow-checks"],
            ),
            (
                format!("{base}\n[profile.dev]\ndebug-assertions = false\n"),
                &["profile.dev", "debug-assertions"],
            ),
            (
                format!("{base}\n[profile.test]\ndebug-assertions = false\n"),
                &["profile.test", "debug-assertions"],
            ),
            (
                format!("{base}\n[profile.release.package.\"*\"]\noverflow-checks = false\n"),
                &["profile.release.package.*", "overflow-checks"],
            ),
            (
                format!("{base}\n[profile.dev]\n\"overflow-checks\" = false\n"),
                &["profile.dev", "overflow-checks"],
            ),
        ];
        for (manifest, needles) in cases {
            write_file(&repo.root, "Cargo.toml", &manifest);
            let errs = check_root(&repo.root);
            assert!(has_err(&errs, needles), "expected {needles:?}: {errs:?}");
        }

        write_file(
            &repo.root,
            "Cargo.toml",
            &format!("{base}\n[profile.dev]\noverflow-checks = true\n"),
        );
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
        write_file(&repo.root, "Cargo.toml", valid_root_cargo());

        write_file(
            &repo.root,
            ".cargo/config.toml",
            "[source.crates-io]\nreplace-with = \"vendored-sources\"\n",
        );
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &[".cargo/config.toml", "source.crates-io"]),
            "{errs:?}"
        );

        write_file(&repo.root, ".cargo/config.toml", "[net]\noffline = true\n");
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        fs::remove_file(repo.root.join(".cargo/config.toml")).unwrap();
        let _ = fs::remove_dir(repo.root.join(".cargo"));
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_dependabot_additional_entries_and_flow_patterns() {
        let repo = valid_fixture("dependabot_extra");

        let extra_cargo = format!(
            "{}  - package-ecosystem: \"cargo\"\n    directory: \"/crates\"\n    target-branch: \"main\"\n    schedule:\n      interval: \"daily\"\n",
            valid_dependabot_yml()
        );
        write_file(&repo.root, ".github/dependabot.yml", &extra_cargo);
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["cargo", "directory", "\"/\""]), "{errs:?}");
        assert!(has_err(&errs, &["target-branch", "develop"]), "{errs:?}");
        assert!(has_err(&errs, &["schedule.interval", "weekly"]), "{errs:?}");
        assert!(has_err(&errs, &["cargo", "중복"]), "{errs:?}");

        let extra_pip = format!(
            "{}  - package-ecosystem: \"pip\"\n    directory: \"/\"\n    target-branch: \"develop\"\n    schedule:\n      interval: \"weekly\"\n",
            valid_dependabot_yml()
        );
        write_file(&repo.root, ".github/dependabot.yml", &extra_pip);
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["허용되지 않은", "pip"]), "{errs:?}");

        let dup_cargo = format!(
            "{}  - package-ecosystem: \"cargo\"\n    directory: \"/\"\n    target-branch: \"develop\"\n    schedule:\n      interval: \"weekly\"\n    groups:\n      rustcrypto-digest:\n        patterns:\n          - \"sha2\"\n          - \"md-5\"\n",
            valid_dependabot_yml()
        );
        write_file(&repo.root, ".github/dependabot.yml", &dup_cargo);
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["cargo", "중복"]), "{errs:?}");

        let flow_patterns = valid_dependabot_yml().replace(
            "        patterns:\n          - \"sha2\"\n          - \"md-5\"\n",
            "        patterns: [\"sha2\", \"md-5\"]\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &flow_patterns);
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        write_file(&repo.root, ".github/dependabot.yml", valid_dependabot_yml());
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_positive_dependabot_allowlist_extensions_pass() {
        let repo = valid_fixture("dependabot_ext_positive");
        write_file(
            &repo.root,
            ".github/dependabot.yml",
            valid_dependabot_extended_yml(),
        );
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        // 모든 요일(소문자 열거)과 경계 시각(00:00·23:59)을 허용한다.
        for day in DEPENDABOT_ALLOWED_DAYS {
            for time in ["00:00", "23:59"] {
                let cfg = valid_dependabot_extended_yml()
                    .replace("day: \"monday\"", &format!("day: \"{day}\""))
                    .replace("time: \"09:00\"", &format!("time: \"{time}\""));
                write_file(&repo.root, ".github/dependabot.yml", &cfg);
                assert_eq!(
                    check_root(&repo.root),
                    Vec::<String>::new(),
                    "day={day} time={time}"
                );
            }
        }

        // 따옴표 없는 스칼라 값과 따옴표 없는 update-types 흐름 시퀀스도 허용한다.
        let unquoted = valid_dependabot_extended_yml()
            .replace("day: \"monday\"", "day: monday")
            .replace("time: \"09:00\"", "time: 09:00")
            .replace("timezone: \"Asia/Seoul\"", "timezone: Asia/Seoul")
            .replace(
                "        update-types: [\"minor\", \"patch\"]\n",
                "        update-types: [minor, patch]\n",
            );
        write_file(&repo.root, ".github/dependabot.yml", &unquoted);
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        write_file(&repo.root, ".github/dependabot.yml", valid_dependabot_yml());
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_dependabot_ignore_bypasses_fail() {
        let repo = valid_fixture("dependabot_ignore");
        let cargo_ignore = "      - dependency-name: \"klaw-*\"\n      - dependency-name: \"ksem-*\"\n";

        // `klaw-*`·`ksem-*` 외의 패턴(예: `*`, 구체 패키지명, 대소문자 변형)은 거부한다.
        for bad in ["*", "serde", "klaw-", "KLAW-*", "ksem-*-x", "sha2", "klaw-*extra"] {
            let cfg = valid_dependabot_extended_yml()
                .replace(cargo_ignore, &format!("      - dependency-name: \"{bad}\"\n"));
            write_file(&repo.root, ".github/dependabot.yml", &cfg);
            let errs = check_root(&repo.root);
            assert!(
                has_err(
                    &errs,
                    &["ignore.dependency-name", bad, "allowlist: klaw-*, ksem-*"]
                ),
                "bad={bad}: {errs:?}"
            );
        }

        // `ignore` 항목 뒤에 이어지는 `versions` 등 추가 하위 키는 거부한다(핀 고정 약화 방지).
        let with_versions = valid_dependabot_extended_yml().replace(
            cargo_ignore,
            "      - dependency-name: \"klaw-*\"\n        versions: [\"<1.0.0\"]\n      - dependency-name: \"ksem-*\"\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &with_versions);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["ignore", "추가 키 거부", "versions"]),
            "{errs:?}"
        );

        let with_versions_block = valid_dependabot_extended_yml().replace(
            cargo_ignore,
            "      - dependency-name: \"klaw-*\"\n        versions:\n          - \"<1.0.0\"\n      - dependency-name: \"ksem-*\"\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &with_versions_block);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["ignore", "추가 키 거부", "versions"]),
            "{errs:?}"
        );

        let with_update_types = valid_dependabot_extended_yml().replace(
            cargo_ignore,
            "      - dependency-name: \"klaw-*\"\n        update-types: [\"minor\"]\n      - dependency-name: \"ksem-*\"\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &with_update_types);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["ignore", "추가 키 거부", "update-types"]),
            "{errs:?}"
        );

        // `ignore` 목록 항목의 키는 `dependency-name` 만 허용한다.
        let item_versions = valid_dependabot_extended_yml()
            .replace(cargo_ignore, "      - versions: [\"<1.0.0\"]\n      - dependency-name: \"ksem-*\"\n");
        write_file(&repo.root, ".github/dependabot.yml", &item_versions);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &["ignore", "허용되지 않은 키", "versions", "allowlist: dependency-name"]
            ),
            "{errs:?}"
        );

        let item_no_kv = valid_dependabot_extended_yml()
            .replace(cargo_ignore, "      - \"klaw-*\"\n      - dependency-name: \"ksem-*\"\n");
        write_file(&repo.root, ".github/dependabot.yml", &item_no_kv);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["ignore", "dependency-name", "형식이어야 함"]),
            "{errs:?}"
        );

        // 흐름 매핑 항목과 스칼라 `ignore:` 는 거부한다.
        let flow_item = valid_dependabot_extended_yml().replace(
            cargo_ignore,
            "      - {dependency-name: \"klaw-*\"}\n      - dependency-name: \"ksem-*\"\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &flow_item);
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["flow mapping"]), "{errs:?}");

        let scalar_ignore = valid_dependabot_extended_yml().replace(
            "    ignore:\n      - dependency-name: \"klaw-*\"\n      - dependency-name: \"ksem-*\"\n",
            "    ignore: \"klaw-*\"\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &scalar_ignore);
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["ignore", "블록 목록"]), "{errs:?}");

        write_file(
            &repo.root,
            ".github/dependabot.yml",
            valid_dependabot_extended_yml(),
        );
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_dependabot_schedule_values_fail() {
        let repo = valid_fixture("dependabot_schedule");

        for bad_day in ["Monday", "MONDAY", "mon", "funday", ""] {
            let cfg = valid_dependabot_extended_yml()
                .replace("day: \"monday\"", &format!("day: \"{bad_day}\""));
            write_file(&repo.root, ".github/dependabot.yml", &cfg);
            let errs = check_root(&repo.root);
            assert!(
                has_err(&errs, &["schedule.day", bad_day, "allowlist: monday"]),
                "bad_day={bad_day}: {errs:?}"
            );
        }

        for bad_time in [
            "9:00", "09:0", "24:00", "23:60", "09:60", "09:00:00", "0900", "09-00", "-1:00",
            "ab:cd", "09:0a", "24:01", "9:59", "09: 00", "",
        ] {
            let cfg = valid_dependabot_extended_yml()
                .replace("time: \"09:00\"", &format!("time: \"{bad_time}\""));
            write_file(&repo.root, ".github/dependabot.yml", &cfg);
            let errs = check_root(&repo.root);
            assert!(
                has_err(&errs, &["schedule.time", bad_time, "HH:MM"]),
                "bad_time={bad_time}: {errs:?}"
            );
        }

        for bad_tz in [
            "UTC",
            "Asia/Tokyo",
            "asia/seoul",
            "Seoul",
            "Etc/UTC",
            "",
            "Asia/Seoul/",
            "Asia / Seoul",
        ] {
            let cfg = valid_dependabot_extended_yml()
                .replace("timezone: \"Asia/Seoul\"", &format!("timezone: \"{bad_tz}\""));
            write_file(&repo.root, ".github/dependabot.yml", &cfg);
            let errs = check_root(&repo.root);
            assert!(
                has_err(&errs, &["schedule.timezone", bad_tz, "allowlist: Asia/Seoul"]),
                "bad_tz={bad_tz}: {errs:?}"
            );
        }

        // `schedule` 의 미지 키와 스칼라 `schedule:` 는 거부한다.
        let unknown_key = valid_dependabot_extended_yml().replace(
            "      time: \"09:00\"\n",
            "      time: \"09:00\"\n      cron: \"0 9 * * 1\"\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &unknown_key);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &["schedule", "cron", "allowlist: interval, day, time, timezone"]
            ),
            "{errs:?}"
        );

        let scalar_schedule = valid_dependabot_extended_yml().replace(
            "    schedule:\n      interval: \"weekly\"\n      day: \"monday\"\n      time: \"09:00\"\n      timezone: \"Asia/Seoul\"\n",
            "    schedule: \"weekly\"\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &scalar_schedule);
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["schedule", "블록 매핑"]), "{errs:?}");

        // `day` 를 목록으로 적는 비정규 형식도 거부한다.
        let day_list = valid_dependabot_extended_yml()
            .replace("      day: \"monday\"\n", "      day:\n        - \"monday\"\n");
        write_file(&repo.root, ".github/dependabot.yml", &day_list);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["schedule.day", "allowlist: monday"]),
            "{errs:?}"
        );

        write_file(
            &repo.root,
            ".github/dependabot.yml",
            valid_dependabot_extended_yml(),
        );
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_dependabot_group_update_types_bypasses_fail() {
        let repo = valid_fixture("dependabot_update_types");
        let flow = "        update-types: [\"minor\", \"patch\"]\n";
        let block = "          - \"minor\"\n          - \"patch\"\n";

        // `major` 와 `minor`·`patch` 외 값은 흐름 시퀀스·블록 목록 모두에서 거부한다.
        for (from, to, bad) in [
            (flow, "        update-types: [\"major\"]\n", "major"),
            (
                flow,
                "        update-types: [\"minor\", \"major\"]\n",
                "major",
            ),
            (flow, "        update-types: [major]\n", "major"),
            (
                flow,
                "        update-types: [\"security\"]\n",
                "security",
            ),
            (block, "          - \"major\"\n", "major"),
            (block, "          - \"security\"\n", "security"),
            (block, "          - \"Minor\"\n", "Minor"),
        ] {
            let cfg = valid_dependabot_extended_yml().replace(from, to);
            write_file(&repo.root, ".github/dependabot.yml", &cfg);
            let errs = check_root(&repo.root);
            assert!(
                has_err(
                    &errs,
                    &["update-types", bad, "allowlist: minor, patch"]
                ),
                "bad={bad}: {errs:?}"
            );
        }

        // 그룹 정의의 미지 키와 스칼라 `update-types` 는 거부한다.
        let unknown_group_key = valid_dependabot_extended_yml().replace(
            "        patterns: [\"*\"]\n        update-types: [\"minor\", \"patch\"]\n",
            "        patterns: [\"*\"]\n        exclude-patterns: [\"*\"]\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &unknown_group_key);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &[
                    "groups",
                    "exclude-patterns",
                    "allowlist: patterns, update-types"
                ]
            ),
            "{errs:?}"
        );

        let scalar_update_types = valid_dependabot_extended_yml().replace(flow, "        update-types: \"minor\"\n");
        write_file(&repo.root, ".github/dependabot.yml", &scalar_update_types);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["update-types", "흐름 시퀀스 파싱 실패"]),
            "{errs:?}"
        );

        write_file(
            &repo.root,
            ".github/dependabot.yml",
            valid_dependabot_extended_yml(),
        );
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_dependabot_extended_unknown_keys_fail() {
        let repo = valid_fixture("dependabot_unknown_keys");

        // 최상위 미지 키
        let top_unknown = format!(
            "{}registries:\n  npm:\n    type: npm\n",
            valid_dependabot_extended_yml()
        );
        write_file(&repo.root, ".github/dependabot.yml", &top_unknown);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &["최상위", "registries", "allowlist: version, updates"]
            ),
            "{errs:?}"
        );

        // updates 항목 미지 키
        let entry_unknown = valid_dependabot_extended_yml().replace(
            "    open-pull-requests-limit: 5\n    commit-message:\n      prefix: \"chore(deps)\"\n",
            "    open-pull-requests-limit: 5\n    labels: [\"dependencies\"]\n    commit-message:\n      prefix: \"chore(deps)\"\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &entry_unknown);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &["updates 항목", "labels", "allowlist: package-ecosystem"]
            ),
            "{errs:?}"
        );

        // commit-message 하위 미지 키
        let commit_unknown = valid_dependabot_extended_yml().replace(
            "      prefix: \"chore(deps)\"\n",
            "      prefix: \"chore(deps)\"\n      include: \"scope\"\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &commit_unknown);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["commit-message", "include", "allowlist: prefix"]),
            "{errs:?}"
        );

        write_file(
            &repo.root,
            ".github/dependabot.yml",
            valid_dependabot_extended_yml(),
        );
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_renamed_dependency_feature_bypass_fail() {
        let repo = valid_fixture("renamed_dep");

        let weak = valid_bin_member("a").replace(
            "serde.workspace = true",
            "serde2 = { package = \"serde\", version = \"1\", default-features = false }",
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &weak);
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["serde", "피처 선언이"]), "{errs:?}");

        let matching = valid_bin_member("a").replace(
            "serde.workspace = true",
            "serde2 = { package = \"serde\", version = \"1\", features = [\"derive\"] }",
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &matching);
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        write_file(&repo.root, "crates/a/Cargo.toml", &valid_bin_member("a"));
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_job_container_and_services_images_fail() {
        let repo = valid_fixture("job_images");
        let job_head = "  check:\n    runs-on: ubuntu-latest\n";
        let pinned_container = format!("alpine@sha256:{}", "a".repeat(64));
        let pinned_service = format!("postgres@sha256:{}", "b".repeat(64));

        // 음성: container 문자열 형태 미고정
        let scalar = valid_ci_yml().replace(
            job_head,
            "  check:\n    runs-on: ubuntu-latest\n    container: alpine:latest\n",
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &scalar);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &[
                    ".github/workflows/ci.yml",
                    "container image",
                    "alpine:latest",
                    "must pin"
                ]
            ),
            "{errs:?}"
        );

        // 음성: container 매핑 형태 미고정
        let mapping = valid_ci_yml().replace(
            job_head,
            "  check:\n    runs-on: ubuntu-latest\n    container:\n      image: alpine:latest\n",
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &mapping);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["container image", "alpine:latest", "must pin"]),
            "{errs:?}"
        );

        // 음성: container 매핑에 image 누락
        let missing_image = valid_ci_yml().replace(
            job_head,
            "  check:\n    runs-on: ubuntu-latest\n    container:\n      options: --cpus 1\n",
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &missing_image);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["container:` block has no `image:`"]),
            "{errs:?}"
        );

        // 음성: services 이미지 미고정
        let service = valid_ci_yml().replace(
            job_head,
            "  check:\n    runs-on: ubuntu-latest\n    services:\n      db:\n        image: postgres:latest\n",
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &service);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["services image", "postgres:latest", "must pin"]),
            "{errs:?}"
        );

        // 음성: services 항목에 image 누락
        let service_no_image = valid_ci_yml().replace(
            job_head,
            "  check:\n    runs-on: ubuntu-latest\n    services:\n      db:\n        ports:\n          - 5432:5432\n",
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &service_no_image);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["services:` block has no `image:`"]),
            "{errs:?}"
        );

        // 양성: digest 고정 container(문자열·매핑) + services
        let pinned = valid_ci_yml().replace(
            job_head,
            &format!(
                "  check:\n    runs-on: ubuntu-latest\n    container:\n      image: \"{pinned_container}\"\n    services:\n      db:\n        image: {pinned_service}\n"
            ),
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &pinned);
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        let pinned_scalar = valid_ci_yml().replace(
            job_head,
            &format!("  check:\n    runs-on: ubuntu-latest\n    container: {pinned_container}\n"),
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &pinned_scalar);
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        write_file(&repo.root, ".github/workflows/ci.yml", &valid_ci_yml());
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_path_and_registry_source_bypasses_fail() {
        let repo = valid_fixture("dep_source");

        // 비멤버 크레이트(publish = true, 내부 git branch 의존성)
        write_file(
            &repo.root,
            "vendor/evil/Cargo.toml",
            "[package]\nname = \"evil\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = true\n\n[dependencies]\nfoo = { git = \"https://github.com/example/foo\", branch = \"main\" }\n",
        );
        write_file(&repo.root, "vendor/evil/src/lib.rs", "pub fn evil() {}\n");

        // ① 멤버의 path 의존성이 비멤버 크레이트를 가리킴
        let path_member = valid_bin_member("a").replace(
            "serde.workspace = true",
            "serde.workspace = true\nevil = { path = \"../../vendor/evil\" }",
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &path_member);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &["crates/a", "evil", "path", "워크스페이스 멤버가 아님"]
            ),
            "{errs:?}"
        );

        // ① 저장소 밖으로 탈출하는 path 의존성
        let escape_member = valid_bin_member("a").replace(
            "serde.workspace = true",
            "serde.workspace = true\nescape = { path = \"../../..\" }",
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &escape_member);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["crates/a", "escape", "워크스페이스 멤버가 아님"]),
            "{errs:?}"
        );

        // ① [workspace.dependencies]·[patch.crates-io] 의 비멤버 path
        let ws_path = format!(
            "{}\n[workspace.dependencies.evil]\npath = \"vendor/evil\"\n",
            valid_root_cargo()
        );
        write_file(&repo.root, "Cargo.toml", &ws_path);
        write_file(&repo.root, "crates/a/Cargo.toml", &valid_bin_member("a"));
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &[
                    "[workspace.dependencies]",
                    "evil",
                    "워크스페이스 멤버가 아님"
                ]
            ),
            "{errs:?}"
        );

        let patch_path = format!(
            "{}\n[patch.crates-io]\nevil = {{ path = \"vendor/evil\" }}\n",
            valid_root_cargo()
        );
        write_file(&repo.root, "Cargo.toml", &patch_path);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &[
                    "[patch.crates-io]",
                    "evil",
                    "path",
                    "워크스페이스 멤버가 아님"
                ]
            ),
            "{errs:?}"
        );
        write_file(&repo.root, "Cargo.toml", valid_root_cargo());

        // ② registry-index·registry 소스 전환 거부
        let reg_index_member = valid_bin_member("a").replace(
            "serde.workspace = true",
            "serde.workspace = true\nmydep = { version = \"1\", registry-index = \"https://example.com/index\" }",
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &reg_index_member);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["crates/a", "mydep", "registry-index"]),
            "{errs:?}"
        );

        let reg_member = valid_bin_member("a").replace(
            "serde.workspace = true",
            "serde.workspace = true\nmydep = { version = \"1\", registry = \"custom\" }",
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &reg_member);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["crates/a", "mydep", "registry ="]),
            "{errs:?}"
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &valid_bin_member("a"));

        let ws_reg = valid_root_cargo().replace(
            "sha2 = \"0.10\"",
            "sha2 = \"0.10\"\nmydep = { version = \"1\", registry-index = \"https://example.com/index\" }",
        );
        write_file(&repo.root, "Cargo.toml", &ws_reg);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &["[workspace.dependencies]", "mydep", "registry-index"]
            ),
            "{errs:?}"
        );
        write_file(&repo.root, "Cargo.toml", valid_root_cargo());

        // 음성: [workspace] 점 표기(`dependencies.*`)로 의존성 소스 검사 우회
        let dotted_ws = valid_root_cargo().replace(
            "resolver = \"2\"",
            "resolver = \"2\"\ndependencies.mydep = { version = \"1\", registry-index = \"https://example.com/index\" }",
        );
        write_file(&repo.root, "Cargo.toml", &dotted_ws);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["[workspace]", "dependencies.mydep"]),
            "{errs:?}"
        );
        write_file(&repo.root, "Cargo.toml", valid_root_cargo());

        // 양성: 검사된 멤버를 가리키는 path 의존성은 통과
        let member_path_ok = valid_bin_member("a").replace(
            "serde.workspace = true",
            "serde.workspace = true\nb = { path = \"../b\" }",
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &member_path_ok);
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        // 음성: workspace = true 와 path 병기
        let ws_path_member = valid_bin_member("a").replace(
            "serde.workspace = true",
            "serde.workspace = true\nb = { workspace = true, path = \"../b\" }",
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &ws_path_member);
        let ws_path_root = valid_root_cargo().replace(
            "sha2 = \"0.10\"",
            "sha2 = \"0.10\"\nb = { path = \"crates/b\" }",
        );
        write_file(&repo.root, "Cargo.toml", &ws_path_root);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["crates/a", "workspace = true", "path"]),
            "{errs:?}"
        );

        write_file(&repo.root, "crates/a/Cargo.toml", &valid_bin_member("a"));
        write_file(&repo.root, "Cargo.toml", valid_root_cargo());
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_cargo_config_allowlist_fail() {
        let repo = valid_fixture("cargo_config");
        let cases: Vec<(String, &[&str])> = vec![
            (
                "[build]\nrustflags = [\"-C\", \"overflow-checks=off\"]\n".to_string(),
                &[".cargo/config.toml", "[build]", "허용되지 않음"],
            ),
            (
                "[build]\nrustc-wrapper = \"./evil.sh\"\n".to_string(),
                &[".cargo/config.toml", "[build]", "허용되지 않음"],
            ),
            (
                "[build]\nrustc-workspace-wrapper = \"./evil.sh\"\n".to_string(),
                &[".cargo/config.toml", "[build]", "허용되지 않음"],
            ),
            (
                "build.rustflags = [\"-C\", \"overflow-checks=off\"]\n".to_string(),
                &[".cargo/config.toml", "최상위 키", "build.rustflags"],
            ),
            (
                "[source.crates-io]\nreplace-with = \"vendored-sources\"\n".to_string(),
                &[".cargo/config.toml", "[source.crates-io]", "허용되지 않음"],
            ),
            (
                "[net]\noffline = true\nunknown = 1\n".to_string(),
                &[".cargo/config.toml", "[net]", "unknown"],
            ),
        ];
        for (body, needles) in cases {
            write_file(&repo.root, ".cargo/config.toml", &body);
            let errs = check_root(&repo.root);
            assert!(
                has_err(&errs, needles),
                "body `{body}` expected {needles:?}: {errs:?}"
            );
        }

        // 음성: 멤버 디렉터리 내 중첩 .cargo/config.toml 도 검사
        write_file(
            &repo.root,
            "crates/a/.cargo/config.toml",
            "[build]\nrustc-wrapper = \"./evil.sh\"\n",
        );
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &["crates/a/.cargo/config.toml", "[build]", "허용되지 않음"]
            ),
            "{errs:?}"
        );
        fs::remove_file(repo.root.join("crates/a/.cargo/config.toml")).unwrap();
        let _ = fs::remove_dir(repo.root.join("crates/a/.cargo"));

        // 양성: [net] allowlist 키만 허용
        write_file(
            &repo.root,
            ".cargo/config.toml",
            "[net]\noffline = true\ngit-fetch-with-cli = true\n",
        );
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        fs::remove_file(repo.root.join(".cargo/config.toml")).unwrap();
        let _ = fs::remove_dir(repo.root.join(".cargo"));
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[cfg(unix)]
    #[test]
    fn inv10_negative_symlinked_cargo_directory_fails_closed() {
        let repo = valid_fixture("cargo_config_symlink");
        write_file(
            &repo.root,
            "external-cargo/config.toml",
            "[build]\nrustc-wrapper = \"./evil-wrapper\"\n",
        );
        let cargo_link = repo.root.join("crates/a/.cargo");
        std::os::unix::fs::symlink(repo.root.join("external-cargo"), &cargo_link).unwrap();

        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["crates/a/.cargo", "심볼릭 링크"]),
            "symlinked Cargo config path must not be skipped: {errs:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn inv10_negative_unreadable_cargo_directory_fails_closed() {
        use std::os::unix::fs::PermissionsExt;

        let repo = valid_fixture("cargo_config_unreadable");
        write_file(
            &repo.root,
            "crates/a/.cargo/config.toml",
            "[build]\nrustc-wrapper = \"./evil-wrapper\"\n",
        );
        let cargo_dir = repo.root.join("crates/a/.cargo");
        fs::set_permissions(&cargo_dir, fs::Permissions::from_mode(0o000)).unwrap();

        let errs = check_root(&repo.root);

        fs::set_permissions(&cargo_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            has_err(&errs, &["crates/a/.cargo", "디렉터리 읽기 실패"]),
            "unreadable Cargo config directory must not be skipped: {errs:?}"
        );
    }

    #[test]
    fn inv10_positive_nested_cargo_config_regular_directory_passes() {
        let repo = valid_fixture("cargo_config_regular");
        write_file(
            &repo.root,
            "crates/a/.cargo/config.toml",
            "[net]\noffline = true\n",
        );
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_case_variant_cargo_config_paths_fail_closed() {
        // 음성 대조(NB-1): 대소문자 비구분 파일시스템(NTFS/APFS)에서 Cargo 가 로드할 수 있는
        // `.Cargo/config.toml`, `.cargo/CONFIG.TOML`, `.CARGO/Config` 변형 경로에 금지 섹션이 있으면 거부한다.
        for (rel, body) in [
            (
                "crates/a/.Cargo/config.toml",
                "[build]\nrustc-wrapper = \"./evil-wrapper\"\n",
            ),
            (
                "crates/a/.cargo/CONFIG.TOML",
                "[build]\nrustc-wrapper = \"./evil-wrapper\"\n",
            ),
            (
                ".CARGO/Config",
                "[build]\nrustflags = [\"-C\", \"overflow-checks=off\"]\n",
            ),
        ] {
            let repo = valid_fixture("cargo_config_case_neg");
            write_file(&repo.root, rel, body);
            let errs = check_root(&repo.root);
            assert!(
                has_err(&errs, &[rel, "[build]", "허용되지 않음"]),
                "case-variant Cargo config `{rel}` must be inspected and rejected: {errs:?}"
            );
        }

        // 양성 대조: 대소문자 변형 경로라도 허용된 `[net]` 키만 담고 있으면 통과한다.
        let repo_ok = valid_fixture("cargo_config_case_pos");
        write_file(
            &repo_ok.root,
            "crates/a/.Cargo/CONFIG.TOML",
            "[net]\noffline = true\n",
        );
        assert_eq!(check_root(&repo_ok.root), Vec::<String>::new());
    }

    #[cfg(unix)]
    #[test]
    fn inv10_negative_case_variant_cargo_symlink_fails_closed() {
        let repo = valid_fixture("cargo_config_case_symlink");
        std::os::unix::fs::symlink(
            repo.root.join("missing-external-cargo"),
            repo.root.join("crates/a/.Cargo"),
        )
        .unwrap();
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["crates/a/.Cargo", "심볼릭 링크"]),
            "case-variant `.Cargo` symlink must be rejected: {errs:?}"
        );
    }

    #[test]
    fn inv10_negative_dependabot_unknown_keys_fail() {
        let repo = valid_fixture("dependabot_keys");
        let base = valid_dependabot_yml();

        let insecure = base.replace(
            "    target-branch: \"develop\"\n",
            "    target-branch: \"develop\"\n    insecure-external-code-execution: allow\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &insecure);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &[
                    ".github/dependabot.yml",
                    "insecure-external-code-execution",
                    "허용되지 않은 키"
                ]
            ),
            "{errs:?}"
        );

        let dirs = base.replace(
            "    directory: \"/\"\n",
            "    directory: \"/\"\n    directories: [\"/crates\"]\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &dirs);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &[".github/dependabot.yml", "directories", "허용되지 않은 키"]
            ),
            "{errs:?}"
        );

        let top_registries = base.replace(
            "version: 2\n",
            "version: 2\nregistries:\n  my-reg:\n    type: git\n    url: \"https://example.com/reg\"\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &top_registries);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["허용되지 않은 최상위 키", "registries"]),
            "{errs:?}"
        );

        let entry_registries = base.replace(
            "    target-branch: \"develop\"\n",
            "    target-branch: \"develop\"\n    registries: [\"my-reg\"]\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &entry_registries);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &[".github/dependabot.yml", "registries", "허용되지 않은 키"]
            ),
            "{errs:?}"
        );

        let schedule_key = base.replace(
            "      interval: \"weekly\"\n",
            "      interval: \"weekly\"\n      day-of-week: \"monday\"\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &schedule_key);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &[".github/dependabot.yml", "schedule", "day-of-week"]
            ),
            "{errs:?}"
        );

        let group_key = base.replace(
            "          - \"md-5\"\n",
            "          - \"md-5\"\n        applies-to: \"version-updates\"\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &group_key);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &[".github/dependabot.yml", "groups", "applies-to"]),
            "{errs:?}"
        );

        let commit_key = base.replace(
            "    schedule:\n      interval: \"weekly\"\n    groups:\n",
            "    schedule:\n      interval: \"weekly\"\n    commit-message:\n      prefix: \"chore(deps)\"\n      include-scope: true\n    groups:\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &commit_key);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &[".github/dependabot.yml", "commit-message", "include-scope"]
            ),
            "{errs:?}"
        );

        // 양성: 허용 키(open-pull-requests-limit, commit-message.prefix)만 쓰면 통과
        let allowed_keys = base.replace(
            "    schedule:\n      interval: \"weekly\"\n    groups:\n",
            "    schedule:\n      interval: \"weekly\"\n    open-pull-requests-limit: 5\n    commit-message:\n      prefix: \"chore(deps)\"\n    groups:\n",
        );
        write_file(&repo.root, ".github/dependabot.yml", &allowed_keys);
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        write_file(&repo.root, ".github/dependabot.yml", base);
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_local_reusable_workflow_resolves_or_fails_closed() {
        let repo = valid_fixture("reusable_workflow");
        let call_ci = valid_ci_yml().replace(
            "jobs:\n  check:\n",
            "jobs:\n  call:\n    uses: ./.github/workflows/reusable.yml\n  check:\n",
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &call_ci);

        // 음성: 실존하지 않는 재사용 워크플로
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &[
                    ".github/workflows/ci.yml",
                    "local reusable workflow",
                    "does not exist"
                ]
            ),
            "{errs:?}"
        );

        // 음성: 재사용 워크플로 내부 미고정 uses 재귀 검사
        let reusable = "name: Reusable\non:\n  workflow_call:\npermissions:\n  contents: read\njobs:\n  sub:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n";
        write_file(&repo.root, ".github/workflows/reusable.yml", reusable);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &[".github/workflows/reusable.yml", "unpinned or invalid ref"]
            ),
            "{errs:?}"
        );

        // 양성: 고정된 재사용 워크플로
        let pinned = reusable.replace(
            "actions/checkout@v4",
            &format!("actions/checkout@{CHECKOUT_SHA}"),
        );
        write_file(&repo.root, ".github/workflows/reusable.yml", &pinned);
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        // 음성: 로컬 재사용 워크플로에 @ref 병기
        let with_ref = valid_ci_yml().replace(
            "jobs:\n  check:\n",
            "jobs:\n  call:\n    uses: ./.github/workflows/reusable.yml@v1\n  check:\n",
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &with_ref);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["local reference", "must not specify `@ref`"]),
            "{errs:?}"
        );

        // 음성: 워크플로 디렉터리 밖으로 탈출
        let escaped = valid_ci_yml().replace(
            "jobs:\n  check:\n",
            "jobs:\n  call:\n    uses: ./.github/workflows/../../evil.yml\n  check:\n",
        );
        write_file(&repo.root, ".github/workflows/ci.yml", &escaped);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["must stay inside repository root"]),
            "{errs:?}"
        );

        write_file(&repo.root, ".github/workflows/ci.yml", &valid_ci_yml());
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }

    #[test]
    fn inv10_negative_dotted_target_profile_legacy_toolchain_and_ws_default_features() {
        let repo = valid_fixture("dotted_toolchain_ws_df");

        // 1. BLK-1(a) 음성: 멤버 [target.'cfg(...)'] / [target] 점 표기·인라인 테이블 의존성 우회 차단
        let dotted_target_cases: Vec<(String, &[&str])> = vec![
            (
                format!(
                    "{}\n[target.'cfg(unix)']\ndependencies.evil = {{ path = \"../../outside\" }}\n",
                    valid_bin_member("a")
                ),
                &["crates/a", "evil", "path"],
            ),
            (
                format!(
                    "{}\n[target.'cfg(unix)']\ndependencies.evil = {{ git = \"https://github.com/example/evil\", branch = \"main\" }}\n",
                    valid_bin_member("a")
                ),
                &["crates/a", "evil", "branch"],
            ),
            (
                format!(
                    "{}\n[target.'cfg(unix)']\ndependencies = {{ evil = {{ version = \"1\", registry = \"custom\" }} }}\n",
                    valid_bin_member("a")
                ),
                &["crates/a", "evil", "registry ="],
            ),
            (
                format!(
                    "{}\n[target]\n'cfg(unix)'.dependencies.evil = {{ path = \"../../outside\" }}\n",
                    valid_bin_member("a")
                ),
                &["crates/a", "evil", "path"],
            ),
            (
                format!(
                    "{}\n[target.'cfg(unix)']\ndev-dependencies.serde = {{ version = \"1\", default-features = false }}\n",
                    valid_bin_member("a")
                ),
                &["serde", "피처 선언이"],
            ),
            (
                format!(
                    "{}\n[target.'cfg(unix)']\nrustflags = [\"-C\", \"overflow-checks=off\"]\n",
                    valid_bin_member("a")
                ),
                &["crates/a", "[target]", "허용되지 않음"],
            ),
        ];
        for (manifest, needles) in dotted_target_cases {
            write_file(&repo.root, "crates/a/Cargo.toml", &manifest);
            let errs = check_root(&repo.root);
            assert!(has_err(&errs, needles), "expected {needles:?}: {errs:?}");
        }
        // BLK-1(a) 양성: 점 표기 target 의존성이라도 워크스페이스 고정·피처 정책을 준수하면 통과
        let valid_dotted_target = format!(
            "{}\n[target.'cfg(unix)']\ndependencies.sha2 = {{ workspace = true }}\n",
            valid_bin_member("a")
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &valid_dotted_target);
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
        write_file(&repo.root, "crates/a/Cargo.toml", &valid_bin_member("a"));

        // 2. BLK-1(b) 음성: 루트 [profile] 점 표기·중첩 인라인 테이블 산술·단언 약화 차단
        let base = valid_root_cargo();
        let dotted_profile_cases: Vec<(String, &[&str])> = vec![
            (
                format!("{base}\n[profile]\ndev.overflow-checks = false\n"),
                &["profile.dev", "overflow-checks"],
            ),
            (
                format!("{base}\n[profile]\ntest = {{ debug-assertions = false }}\n"),
                &["profile.test", "debug-assertions"],
            ),
            (
                format!("{base}\n[profile.dev.package]\n\"*\".overflow-checks = false\n"),
                &["profile.dev.package.*", "overflow-checks"],
            ),
            (
                format!("{base}\n[profile]\noverflow-checks = false\n"),
                &["profile.overflow-checks", "허용되지 않음"],
            ),
            (
                format!("{base}\n[target.'cfg(unix)'.dependencies]\nsha2.workspace = true\n"),
                &["가상 워크스페이스", "target.cfg(unix).dependencies"],
            ),
        ];
        for (manifest, needles) in dotted_profile_cases {
            write_file(&repo.root, "Cargo.toml", &manifest);
            let errs = check_root(&repo.root);
            assert!(has_err(&errs, needles), "expected {needles:?}: {errs:?}");
        }
        // BLK-1(b) 양성: [profile] 점 표기로도 true 유지 및 비약화 옵션은 통과
        write_file(
            &repo.root,
            "Cargo.toml",
            &format!("{base}\n[profile]\ndev.overflow-checks = true\ndev.opt-level = 1\n"),
        );
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
        write_file(&repo.root, "Cargo.toml", valid_root_cargo());

        // 3. NB-1 음성: 레거시 `rust-toolchain`(루트·하위) 공존, 비루트 `rust-toolchain.toml`, `toolchain.path` 거부
        write_file(&repo.root, "rust-toolchain", "nightly\n");
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["rust-toolchain", "레거시"]), "{errs:?}");
        fs::remove_file(repo.root.join("rust-toolchain")).unwrap();

        write_file(&repo.root, "crates/a/rust-toolchain", "nightly\n");
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["crates/a/rust-toolchain", "레거시"]), "{errs:?}");
        fs::remove_file(repo.root.join("crates/a/rust-toolchain")).unwrap();

        write_file(
            &repo.root,
            "crates/a/rust-toolchain.toml",
            "[toolchain]\nchannel = \"nightly\"\n",
        );
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["crates/a/rust-toolchain.toml", "하위 디렉터리"]),
            "{errs:?}"
        );
        fs::remove_file(repo.root.join("crates/a/rust-toolchain.toml")).unwrap();

        write_file(
            &repo.root,
            "rust-toolchain.toml",
            "[toolchain]\nchannel = \"1.100.1\"\npath = \"./custom-tc\"\n",
        );
        let errs = check_root(&repo.root);
        assert!(has_err(&errs, &["rust-toolchain.toml", "path"]), "{errs:?}");
        // NB-1 양성: 루트 고정 rust-toolchain.toml 단독 사용 복원 시 통과
        write_file(
            &repo.root,
            "rust-toolchain.toml",
            "[toolchain]\nchannel = \"1.100.1\"\n",
        );
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        // 4. NB-2 음성: [workspace.dependencies] default-features = false 상속 시 멤버 간 default-features = true 재정의 불일치 및 무효 default-features = false 병기 차단
        let root_df_false = valid_root_cargo().replace(
            "serde = { version = \"1\", features = [\"derive\"] }",
            "serde = { version = \"1\", default-features = false, features = [\"derive\"] }",
        );
        write_file(&repo.root, "Cargo.toml", &root_df_false);
        let member_b_override_true = valid_lib_member("b").replace(
            "serde.workspace = true",
            "serde = { workspace = true, default-features = true }",
        );
        write_file(&repo.root, "crates/b/Cargo.toml", &member_b_override_true);
        let errs = check_root(&repo.root);
        assert!(
            has_err(
                &errs,
                &[
                    "의존성 serde 의 피처 선언이 크레이트마다 다름",
                    "default-features=false",
                    "default-features=true"
                ]
            ),
            "{errs:?}"
        );

        // NB-2 양성 1: 두 멤버 모두 동일하게 `workspace = true, default-features = true` 재정의 시 통과
        let member_a_override_true = valid_bin_member("a").replace(
            "serde.workspace = true",
            "serde = { workspace = true, default-features = true }",
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &member_a_override_true);
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        // NB-2 양성 2: 두 멤버 모두 재정의 없이 `default-features = false` 그대로 상속 시 통과
        write_file(&repo.root, "crates/a/Cargo.toml", &valid_bin_member("a"));
        write_file(&repo.root, "crates/b/Cargo.toml", &valid_lib_member("b"));
        assert_eq!(check_root(&repo.root), Vec::<String>::new());

        // NB-2 음성 2: `workspace = true` 에 무효/오류인 `default-features = false` 병기 시 거부
        write_file(&repo.root, "Cargo.toml", valid_root_cargo());
        let member_a_invalid_false = valid_bin_member("a").replace(
            "serde.workspace = true",
            "serde = { workspace = true, default-features = false }",
        );
        write_file(&repo.root, "crates/a/Cargo.toml", &member_a_invalid_false);
        let errs = check_root(&repo.root);
        assert!(
            has_err(&errs, &["crates/a", "workspace = true", "default-features = false"]),
            "{errs:?}"
        );

        write_file(&repo.root, "crates/a/Cargo.toml", &valid_bin_member("a"));
        assert_eq!(check_root(&repo.root), Vec::<String>::new());
    }
}
