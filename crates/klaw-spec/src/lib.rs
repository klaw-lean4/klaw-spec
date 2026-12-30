pub mod api_worker;
pub mod ast;
pub mod bill_patch;
pub mod common;
pub mod sem_cache;
pub mod sentence_ir;
pub mod snapshot;
pub mod store_abi;
pub mod store_export;
pub mod v2;
pub mod verification;

pub use api_worker::InputPin;
pub use ast::{
    ArtCode, AstUnit, CalendarDate, CalendarDateError, DocRole, DocUid, ItemCode, Lifecycle,
    ParaNo, ScopeEnvelope, SubCode, UnitCoord, ValidWindow,
};
pub use bill_patch::{LegislativePatch, PartialAmendOp};
pub use common::{Conservation, ConservationError, StreamHeader};
pub use sem_cache::{
    MerkleManifestFooter, RulesSnapshot, SemArticleTuple, SemCacheContractRecord, SemManifestEntry,
    SemMetaHeader, ShardManifestEntry,
};
pub use sentence_ir::{ClauseParseResult, ClauseReading};
pub use snapshot::{CorpusKind, SnapshotManifest};
pub use store_abi::{SectionDigest, StoreManifestHeader};
pub use store_export::{
    ExportFileDigest, LeanArtInput, LeanEdgeInput, LeanExportManifest, LeanLawInput,
    ReportBundleManifest, StoreExportContractRecord, StoreReportMetrics, EMPTYABLE_EXPORT_FILES,
    EMPTY_FILE_SHA256,
};
pub use v2::{
    check_negative_case, evaluate_schema, parse_strict_json, schema_v2, validate_v2_record_str,
    validate_v2_semantic, validate_v2_stream_str, NegativeVectorCase, ReasonCode, V2Error,
    V2_MODULES,
};
pub use verification::{
    AmbiguityKind, CitationEdge, ConflictCertificate, DelegationEdge, DelegationTargetKind,
    FindingGrade, FindingRecord, NormRecord, RecordId,
};

/// Generates the frozen v1 JSON Schema for `T`.
///
/// `schemas/v1/*.schema.json` is a frozen Draft-07 contract
/// (`v1.0.0-rc.1`, see GOVERNANCE.md), so generation must explicitly use
/// Draft-07 settings. schemars 1.x defaults to JSON Schema 2020-12
/// (`$defs`, a different `$schema` URI), which would silently change the
/// contract dialect for every downstream validator (INV-01, INV-06).
/// All v1 schema generation — the checked-in files and any downstream
/// regeneration — goes through this function so the settings cannot drift.
pub fn v1_schema_settings() -> schemars::generate::SchemaSettings {
    schemars::generate::SchemaSettings::draft07()
}

pub fn schema_v1_for<T: schemars::JsonSchema>() -> schemars::Schema {
    v1_schema_settings()
        .into_generator()
        .into_root_schema_for::<T>()
}

/// Validates that an OpenAPI v1 YAML specification documents all required routes,
/// contains zero remaining `x-klaw-undocumented-legacy-routes` entries, has unique
/// `operationId`s, and resolves every local `#/components/...` `$ref`.
pub fn validate_openapi_contract_str(yaml: &str, required_paths: &[&str]) -> Result<usize, String> {
    use std::collections::BTreeSet;

    if !yaml.lines().any(|l| l.trim() == "openapi: 3.1.0") {
        return Err("missing `openapi: 3.1.0` header".into());
    }
    if yaml.contains("x-klaw-status: undocumented-legacy") {
        return Err("undocumented-legacy route entries remain in specification".into());
    }
    if !yaml
        .lines()
        .any(|l| l.trim() == "x-klaw-undocumented-legacy-routes: []")
    {
        return Err("expected `x-klaw-undocumented-legacy-routes: []`".into());
    }
    validate_openapi_yaml_syntax(yaml)?;

    let mut section = "";
    let mut comp_sub = "";
    let mut documented_paths = BTreeSet::new();
    let mut operation_ids = BTreeSet::new();
    let mut defined_params = BTreeSet::new();
    let mut defined_schemas = BTreeSet::new();
    let mut refs = Vec::new();

    for (idx, raw) in yaml.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw.len() - raw.trim_start_matches(' ').len();
        if indent == 0 {
            section = trimmed.trim_end_matches(':');
            comp_sub = "";
            continue;
        }
        if section == "paths" && indent == 2 && trimmed.starts_with('/') && trimmed.ends_with(':') {
            let p = trimmed.trim_end_matches(':');
            if !documented_paths.insert(p.to_string()) {
                return Err(format!("line {line_no}: duplicate path `{p}`"));
            }
        } else if section == "components" && indent == 2 && trimmed.ends_with(':') {
            comp_sub = trimmed.trim_end_matches(':');
        } else if section == "components" && indent == 4 && trimmed.ends_with(':') {
            let name = trimmed.trim_end_matches(':').to_string();
            match comp_sub {
                "parameters" => {
                    defined_params.insert(name);
                }
                "schemas" => {
                    defined_schemas.insert(name);
                }
                _ => {}
            }
        }

        if let Some(op) = trimmed.strip_prefix("operationId:") {
            let op_id = op.trim();
            if op_id.is_empty() {
                return Err(format!("line {line_no}: empty operationId"));
            }
            if !operation_ids.insert(op_id.to_string()) {
                return Err(format!("line {line_no}: duplicate operationId `{op_id}`"));
            }
        }
        if let Some(pos) = trimmed.find("$ref:") {
            let target = trimmed[pos + 5..]
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            refs.push((line_no, target.to_string()));
        }
    }

    for req in required_paths {
        if !documented_paths.contains(*req) {
            return Err(format!("missing required documented OpenAPI path `{req}`"));
        }
    }
    if operation_ids.len() < documented_paths.len() {
        return Err(format!(
            "documented paths ({}) exceed operationIds ({})",
            documented_paths.len(),
            operation_ids.len()
        ));
    }

    for (line_no, r) in refs {
        if let Some(param) = r.strip_prefix("#/components/parameters/") {
            if !defined_params.contains(param) {
                return Err(format!("line {line_no}: unresolved parameter $ref `{r}`"));
            }
        } else if let Some(schema) = r.strip_prefix("#/components/schemas/") {
            if !defined_schemas.contains(schema) {
                return Err(format!("line {line_no}: unresolved schema $ref `{r}`"));
            }
        } else {
            return Err(format!("line {line_no}: unsupported $ref `{r}`"));
        }
    }

    Ok(documented_paths.len())
}

fn yaml_leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|b| *b == b' ').count()
}

/// Skips a single-line quoted YAML scalar starting at `start`; returns the index just past
/// the closing quote, or `None` when the quote is not closed on this line.
fn yaml_skip_quoted(bytes: &[u8], start: usize) -> Option<usize> {
    let quote = bytes[start];
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if quote == b'"' && b == b'\\' {
            i += 2;
            continue;
        }
        if b == quote {
            if quote == b'\'' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                i += 2;
                continue;
            }
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

/// Validates one flow collection (`[...]` / `{...}`) beginning at byte 0 of `buf`.
/// Returns `Ok(Some(end))` with the index just past the matching close, `Ok(None)` when the
/// collection continues on the next line, or an error when an entry contains a second
/// unquoted `: ` (mapping value indicator inside a plain scalar).
fn yaml_parse_flow(buf: &str, line_no: usize) -> Result<Option<usize>, String> {
    let b = buf.as_bytes();
    let mut stack: Vec<(u8, bool)> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'"' || c == b'\'' {
            match yaml_skip_quoted(b, i) {
                Some(j) => {
                    i = j;
                    continue;
                }
                None => {
                    return Err(format!(
                        "line {line_no}: unterminated quoted scalar inside flow collection"
                    ));
                }
            }
        }
        if c == b'#' && (i == 0 || matches!(b[i - 1], b' ' | b'\t' | b'\n')) {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        match c {
            b'[' | b'{' => {
                stack.push((c, false));
                i += 1;
            }
            b']' | b'}' => {
                let Some((open, _)) = stack.pop() else {
                    return Err(format!("line {line_no}: unexpected `{}`", c as char));
                };
                if (open == b'[' && c != b']') || (open == b'{' && c != b'}') {
                    return Err(format!(
                        "line {line_no}: mismatched `{}` ... `{}`",
                        open as char, c as char
                    ));
                }
                i += 1;
                if stack.is_empty() {
                    return Ok(Some(i));
                }
            }
            b',' => {
                if let Some(top) = stack.last_mut() {
                    top.1 = false;
                }
                i += 1;
            }
            b':' => {
                let next = b.get(i + 1).copied();
                if next.is_none() || matches!(next, Some(b' ' | b'\t' | b',' | b']' | b'}')) {
                    if let Some(top) = stack.last_mut() {
                        if top.1 {
                            return Err(format!(
                                "line {line_no}: unquoted `: ` inside flow collection entry — quote the value"
                            ));
                        }
                        top.1 = true;
                    }
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    if stack.is_empty() {
        Ok(Some(b.len()))
    } else {
        Ok(None)
    }
}

fn yaml_strip_plain_comment(s: &str) -> &str {
    let b = s.as_bytes();
    for i in 1..b.len() {
        if b[i] == b'#' && (b[i - 1] == b' ' || b[i - 1] == b'\t') {
            return &s[..i];
        }
    }
    s
}

fn yaml_has_plain_colon_space(s: &str) -> bool {
    let b = s.as_bytes();
    (0..b.len().saturating_sub(1)).any(|i| b[i] == b':' && (b[i + 1] == b' ' || b[i + 1] == b'\t'))
}

/// Strips optional leading YAML node properties (`&anchor`, `!tag`, `!!tag`) separated by
/// horizontal whitespace so anchored/tagged scalars and collections dispatch to their actual kind.
fn yaml_strip_node_properties(mut s: &str) -> &str {
    loop {
        s = s.trim_start_matches([' ', '\t']);
        if s.starts_with('&') || s.starts_with('!') {
            let tok_len = s
                .bytes()
                .take_while(|b| !matches!(*b, b' ' | b'\t'))
                .count();
            let tok = &s[..tok_len];
            if tok == "&" || tok == "!" || tok == "!!" {
                return s;
            }
            let after = &s[tok_len..];
            if after.is_empty() {
                return "";
            }
            s = after;
        } else {
            return s;
        }
    }
}

/// Rejects unquoted `: ` (mapping value indicator) inside plain scalars of the OpenAPI YAML,
/// the error class that makes PyYAML raise `ScannerError: mapping values are not allowed here`
/// (e.g. `description: foo (bar: baz)`). Quoted scalars, block scalars (`>`/`|`), comments,
/// URLs (`http://...`), and flow collections (`{ type: string }`) are accepted.
///
/// This is a focused syntax guard for plain-scalar quoting, not a full YAML parser.
pub fn validate_openapi_yaml_syntax(yaml: &str) -> Result<(), String> {
    let mut block_parent: Option<usize> = None;
    let mut cont_indent: Option<usize> = None;
    let mut flow_buf: Option<(String, usize)> = None;

    for (idx, raw) in yaml.lines().enumerate() {
        let line_no = idx + 1;
        let raw = raw.trim_end_matches('\r');

        if let Some(parent) = block_parent {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if yaml_leading_spaces(raw) > parent {
                continue;
            }
            block_parent = None;
        }

        if let Some(cont) = cont_indent {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                if yaml_leading_spaces(raw) > cont {
                    let plain_cont = yaml_strip_plain_comment(trimmed);
                    if yaml_has_plain_colon_space(plain_cont)
                        || plain_cont.trim_end().ends_with(':')
                    {
                        return Err(format!(
                            "line {line_no}: unquoted `: ` inside a multi-line plain scalar — quote the value"
                        ));
                    }
                    continue;
                }
                cont_indent = None;
            }
        }

        if let Some((mut buf, start_line)) = flow_buf.take() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                flow_buf = Some((buf, start_line));
                continue;
            }
            buf.push('\n');
            buf.push_str(trimmed);
            match yaml_parse_flow(&buf, start_line)? {
                None => {
                    flow_buf = Some((buf, start_line));
                    continue;
                }
                Some(end) => {
                    let tail = buf[end..].trim();
                    if !tail.is_empty() && !tail.starts_with('#') {
                        return Err(format!(
                            "line {start_line}: trailing content after flow collection: `{tail}`"
                        ));
                    }
                    continue;
                }
            }
        }

        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = yaml_leading_spaces(raw);
        let mut rest = &raw[indent..];
        let mut col = indent;
        loop {
            if rest == "-" {
                rest = "";
                break;
            }
            if let Some(after) = rest.strip_prefix("- ") {
                let extra = yaml_leading_spaces(after);
                rest = &after[extra..];
                col += 2 + extra;
                continue;
            }
            break;
        }
        if rest.is_empty() || rest.starts_with('#') {
            continue;
        }

        // Locate the mapping key separator (`: ` or `:` at end of line) outside quotes.
        let bytes = rest.as_bytes();
        let mut sep: Option<usize> = None;
        let starts_as_value = bytes[0] == b'[' || bytes[0] == b'{';
        if starts_as_value {
            // sequence item holding a flow collection or scalar node
        } else if bytes[0] == b'"' || bytes[0] == b'\'' {
            let Some(j) = yaml_skip_quoted(bytes, 0) else {
                return Err(format!("line {line_no}: unterminated quoted scalar"));
            };
            let mut k = j;
            while k < bytes.len() && bytes[k] == b' ' {
                k += 1;
            }
            if k < bytes.len()
                && bytes[k] == b':'
                && (k + 1 == bytes.len() || bytes[k + 1] == b' ' || bytes[k + 1] == b'\t')
            {
                sep = Some(k);
            }
        } else {
            let mut depth = 0usize;
            let mut i = 0;
            while i < bytes.len() {
                let c = bytes[i];
                if depth > 0 && (c == b'"' || c == b'\'') {
                    match yaml_skip_quoted(bytes, i) {
                        Some(j) => {
                            i = j;
                            continue;
                        }
                        None => return Err(format!("line {line_no}: unterminated quoted scalar")),
                    }
                }
                match c {
                    b'[' | b'{' => depth += 1,
                    b']' | b'}' => depth = depth.saturating_sub(1),
                    b':' if depth == 0
                        && (i + 1 == bytes.len()
                            || bytes[i + 1] == b' '
                            || bytes[i + 1] == b'\t') =>
                    {
                        sep = Some(i);
                        break;
                    }
                    _ => {}
                }
                i += 1;
            }
        }

        let raw_node: &str = match sep {
            Some(k) => rest[k + 1..].trim_start_matches([' ', '\t']),
            None => rest,
        };
        let node = yaml_strip_node_properties(raw_node);
        if node.is_empty() || node.starts_with('#') {
            continue;
        }

        let nb = node.as_bytes();
        if nb[0] == b'>' || nb[0] == b'|' {
            let header = node[1..].split('#').next().unwrap_or("").trim();
            let chomp_count = header.bytes().filter(|b| matches!(b, b'+' | b'-')).count();
            let indent_count = header.bytes().filter(|b| matches!(b, b'1'..=b'9')).count();
            if chomp_count > 1 || indent_count > 1 || chomp_count + indent_count != header.len() {
                return Err(format!(
                    "line {line_no}: invalid block scalar header `{node}`"
                ));
            }
            block_parent = Some(if sep.is_some() { col } else { indent });
            continue;
        }
        if nb[0] == b'"' || nb[0] == b'\'' {
            let Some(j) = yaml_skip_quoted(nb, 0) else {
                return Err(format!("line {line_no}: unterminated quoted scalar"));
            };
            let tail = node[j..].trim();
            if !tail.is_empty() && !tail.starts_with('#') {
                return Err(format!(
                    "line {line_no}: trailing content after quoted scalar: `{tail}`"
                ));
            }
            continue;
        }
        if nb[0] == b'[' || nb[0] == b'{' {
            match yaml_parse_flow(node, line_no)? {
                None => {
                    flow_buf = Some((node.to_string(), line_no));
                    continue;
                }
                Some(end) => {
                    let tail = node[end..].trim();
                    if !tail.is_empty() && !tail.starts_with('#') {
                        return Err(format!(
                            "line {line_no}: trailing content after flow collection: `{tail}`"
                        ));
                    }
                    continue;
                }
            }
        }

        let plain = yaml_strip_plain_comment(node);
        if yaml_has_plain_colon_space(plain) {
            return Err(format!(
                "line {line_no}: unquoted `: ` inside a plain scalar — wrap the value in double quotes"
            ));
        }
        let plain_trimmed = plain.trim_end();
        if plain_trimmed.ends_with(':') {
            return Err(format!(
                "line {line_no}: plain scalar ends with `:` — wrap the value in double quotes"
            ));
        }
        if plain_trimmed == "-" || plain_trimmed.starts_with("- ") {
            return Err(format!(
                "line {line_no}: plain scalar starts with sequence indicator `- ` — wrap the value in double quotes"
            ));
        }
        cont_indent = Some(col);
    }

    if let Some((_, start_line)) = flow_buf {
        return Err(format!(
            "line {start_line}: unterminated flow collection at end of file"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    }

    #[test]
    fn schemas_v1_match_rust_types() {
        let schemas: Vec<(&str, serde_json::Value)> = vec![
            (
                "snapshot.schema.json",
                serde_json::to_value(schema_v1_for::<SnapshotManifest>()).unwrap(),
            ),
            (
                "ast.schema.json",
                serde_json::to_value(schema_v1_for::<AstUnit>()).unwrap(),
            ),
            (
                "bill_patch.schema.json",
                serde_json::to_value(schema_v1_for::<LegislativePatch>()).unwrap(),
            ),
            (
                "sentence_ir.schema.json",
                serde_json::to_value(schema_v1_for::<ClauseParseResult>()).unwrap(),
            ),
            (
                "verification.schema.json",
                serde_json::to_value(schema_v1_for::<FindingRecord>()).unwrap(),
            ),
            (
                "store_abi.schema.json",
                serde_json::to_value(schema_v1_for::<StoreManifestHeader>()).unwrap(),
            ),
            (
                "api_worker.schema.json",
                serde_json::to_value(schema_v1_for::<InputPin>()).unwrap(),
            ),
            (
                "store_export.schema.json",
                serde_json::to_value(schema_v1_for::<StoreExportContractRecord>()).unwrap(),
            ),
            (
                "sem_cache.schema.json",
                serde_json::to_value(schema_v1_for::<SemCacheContractRecord>()).unwrap(),
            ),
        ];

        let dir = repo_root().join("schemas").join("v1");
        let update = std::env::var("KLAW_UPDATE_SCHEMAS").is_ok();
        if update {
            std::fs::create_dir_all(&dir).unwrap();
        }

        for (name, generated) in schemas {
            let path = dir.join(name);
            let pretty = format!(
                "{}
",
                serde_json::to_string_pretty(&generated).unwrap()
            );
            if update {
                std::fs::write(&path, &pretty).unwrap();
            } else {
                let existing = std::fs::read_to_string(&path).unwrap_or_else(|e| {
                    panic!(
                        "missing schema {}: {e} (run with KLAW_UPDATE_SCHEMAS=1)",
                        path.display()
                    )
                });
                let existing_val: serde_json::Value =
                    serde_json::from_str(&existing).expect("valid json in schema file");
                assert_eq!(
                    existing_val,
                    generated,
                    "schema drift detected in {}",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn schema_v1_generation_stays_draft07_inv10() {
        // Positive: the frozen v1 dialect and definitions layout are kept,
        // and CalendarDate keeps its exact string contract.
        let ast = serde_json::to_value(schema_v1_for::<AstUnit>()).unwrap();
        assert_eq!(
            ast["$schema"],
            serde_json::json!("http://json-schema.org/draft-07/schema#")
        );
        assert_eq!(
            ast["definitions"]["CalendarDate"],
            serde_json::json!({
                "format": "date",
                "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}$",
                "type": "string"
            })
        );
        // Negative: no 2020-12 dialect markers may leak into v1 schemas,
        // and an out-of-range integer payload stays rejected by the Rust
        // type the schema describes (u8 maximum is a real bound, INV-10).
        assert!(ast.get("$defs").is_none(), "2020-12 $defs leaked: {ast}");
        // Tuple coordinates stay Draft-07 array-form items; prefixItems is
        // a 2020-12 keyword Draft-07 validators would silently ignore.
        let coord = &ast["definitions"]["UnitCoord"];
        assert!(
            coord["items"].is_array(),
            "UnitCoord items must be array-form: {coord}"
        );
        assert!(
            coord.get("prefixItems").is_none(),
            "prefixItems leaked: {coord}"
        );
        let hierarchy = &ast["definitions"]["ScopeEnvelope"]["properties"]["hierarchy_level"];
        assert_eq!(hierarchy["maximum"], serde_json::json!(255));
        let bad: Result<ScopeEnvelope, _> = serde_json::from_value(serde_json::json!({
            "lifecycle": "live",
            "doc_role": "primary_norm",
            "hierarchy_level": 256,
            "norm_semantic_enabled": true,
            "is_context_skeleton": false,
            "valid_window": { "from": "2026-01-01", "to": null }
        }));
        assert!(bad.is_err(), "hierarchy_level 256 must be rejected");
        let good: Result<ScopeEnvelope, _> = serde_json::from_value(serde_json::json!({
            "lifecycle": "live",
            "doc_role": "primary_norm",
            "hierarchy_level": 255,
            "norm_semantic_enabled": true,
            "is_context_skeleton": false,
            "valid_window": { "from": "2026-01-01", "to": null }
        }));
        assert!(
            good.is_ok(),
            "hierarchy_level 255 must be accepted: {good:?}"
        );
    }

    fn roundtrip_jsonl<T>(filename: &str)
    where
        T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let path = repo_root().join("vectors").join("v1").join(filename);
        let content = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing vector {}: {e}", path.display()));
        let mut lines = content.lines().filter(|l| !l.trim().is_empty());
        let header_line = lines
            .next()
            .expect("vector file must have a StreamHeader line");
        let header: StreamHeader =
            serde_json::from_str(header_line).expect("first line must be valid StreamHeader");
        let mut count = 0u64;
        for line in lines {
            let parsed: T = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("failed to parse {filename} row {count}: {e}"));
            let reencoded = serde_json::to_string(&parsed).unwrap();
            let reparsed: T = serde_json::from_str(&reencoded).unwrap();
            assert_eq!(
                parsed, reparsed,
                "round-trip mismatch in {filename} row {count}"
            );
            count += 1;
        }
        assert_eq!(
            count, header.expected_rows,
            "expected_rows mismatch in {filename}"
        );
    }

    fn discover_v1_vector_files(
        v1_dir: &std::path::Path,
    ) -> std::collections::BTreeMap<String, String> {
        let mut by_file = std::collections::BTreeMap::new();
        let mut by_schema = std::collections::BTreeMap::new();
        for entry in std::fs::read_dir(v1_dir).unwrap() {
            let entry = entry.unwrap();
            let ft = entry.file_type().unwrap();
            let filename = entry.file_name().into_string().unwrap();
            assert!(
                ft.is_file() && filename.ends_with(".jsonl"),
                "unexpected non-jsonl entry in {}: {filename}",
                v1_dir.display()
            );
            let content = std::fs::read_to_string(entry.path()).unwrap();
            let header_line = content
                .lines()
                .find(|l| !l.trim().is_empty())
                .expect("vector file must have a StreamHeader line");
            let header: StreamHeader =
                serde_json::from_str(header_line).expect("first line must be valid StreamHeader");
            assert!(
                header.expected_rows >= 1,
                "{filename} expected_rows must be >= 1 (INV-03)"
            );
            if let Some(prev) = by_schema.insert(header.schema_id.clone(), filename.clone()) {
                panic!(
                    "duplicate v1 vector schema_id {:?} across {prev} and {filename}",
                    header.schema_id
                );
            }
            by_file.insert(filename, header.schema_id);
        }
        assert!(!by_file.is_empty(), "empty v1 vector dir (INV-03)");
        by_file
    }

    #[test]
    fn vectors_v1_roundtrip() {
        let discovered = discover_v1_vector_files(&repo_root().join("vectors").join("v1"));
        for (filename, schema_id) in &discovered {
            match (filename.as_str(), schema_id.as_str()) {
                ("snapshot.jsonl", "klaw.spec.v1.snapshot") => {
                    roundtrip_jsonl::<SnapshotManifest>(filename);
                }
                ("ast.jsonl", "klaw.spec.v1.ast") => roundtrip_jsonl::<AstUnit>(filename),
                ("bill_patch.jsonl", "klaw.spec.v1.bill_patch") => {
                    roundtrip_jsonl::<LegislativePatch>(filename);
                }
                ("sentence_ir.jsonl", "klaw.spec.v1.sentence_ir") => {
                    roundtrip_jsonl::<ClauseParseResult>(filename);
                }
                ("verification.jsonl", "klaw.spec.v1.verification") => {
                    roundtrip_jsonl::<FindingRecord>(filename);
                }
                ("store_abi.jsonl", "klaw.spec.v1.store_abi") => {
                    roundtrip_jsonl::<StoreManifestHeader>(filename);
                }
                ("api_worker.jsonl", "klaw.spec.v1.api_worker") => {
                    roundtrip_jsonl::<InputPin>(filename);
                }
                ("sem_cache.jsonl", "klaw.spec.v1.sem_cache") => {
                    roundtrip_jsonl::<SemCacheContractRecord>(filename);
                }
                ("store_export.jsonl", "klaw.spec.v1.store_export") => {
                    roundtrip_jsonl::<StoreExportContractRecord>(filename);
                }
                (f, id) => panic!("unrouted v1 vector file {f} ({id})"),
            }
        }
        assert_eq!(discovered.len(), 9);
    }

    fn load_v1_vector_rows_at<T>(
        v1_dir: &std::path::Path,
        filename: &str,
        expected_schema_id: &str,
    ) -> Vec<T>
    where
        T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let path = v1_dir.join(filename);
        let content = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing vector {}: {e}", path.display()));
        let mut lines = content.lines().filter(|l| !l.trim().is_empty());
        let header_line = lines
            .next()
            .expect("vector file must have a StreamHeader line");
        let header: StreamHeader =
            serde_json::from_str(header_line).expect("first line must be valid StreamHeader");
        assert_eq!(
            header.schema_id, expected_schema_id,
            "unexpected schema_id in {filename}"
        );
        assert!(
            header.expected_rows >= 1,
            "{filename} expected_rows must be >= 1 (INV-03)"
        );
        let rows: Vec<T> = lines
            .enumerate()
            .map(|(idx, line)| {
                let parsed: T = serde_json::from_str(line)
                    .unwrap_or_else(|e| panic!("failed to parse {filename} row {idx}: {e}"));
                let reencoded = serde_json::to_string(&parsed).unwrap();
                let reparsed: T = serde_json::from_str(&reencoded).unwrap();
                assert_eq!(
                    parsed, reparsed,
                    "round-trip mismatch in {filename} row {idx}"
                );
                parsed
            })
            .collect();
        assert_eq!(
            rows.len() as u64,
            header.expected_rows,
            "expected_rows mismatch in {filename}"
        );
        rows
    }

    fn assert_roundtrips_but_fails_validate<T, E, F>(mutated: &T, check: F, case: &str)
    where
        T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
        E: std::fmt::Debug,
        F: FnOnce(&T) -> Result<(), E>,
    {
        let encoded = serde_json::to_string(mutated)
            .unwrap_or_else(|e| panic!("{case}: serialize failed: {e}"));
        let reparsed: T = serde_json::from_str(&encoded)
            .unwrap_or_else(|e| panic!("{case}: deserialize failed: {e}"));
        assert_eq!(
            &reparsed, mutated,
            "{case}: mutated row must still pass serde round-trip"
        );
        assert!(
            check(&reparsed).is_err(),
            "{case}: validate() must reject semantically invalid row: {reparsed:?}"
        );
    }

    fn validate_v1_vectors_dir(v1_dir: &std::path::Path) {
        let discovered = discover_v1_vector_files(v1_dir);
        let mut semantic_modules = std::collections::BTreeSet::new();
        for (filename, schema_id) in &discovered {
            match (filename.as_str(), schema_id.as_str()) {
                ("bill_patch.jsonl", "klaw.spec.v1.bill_patch") => {
                    let _ = load_v1_vector_rows_at::<LegislativePatch>(v1_dir, filename, schema_id);
                }
                ("sentence_ir.jsonl", "klaw.spec.v1.sentence_ir") => {
                    let _ =
                        load_v1_vector_rows_at::<ClauseParseResult>(v1_dir, filename, schema_id);
                }
                ("verification.jsonl", "klaw.spec.v1.verification") => {
                    let _ = load_v1_vector_rows_at::<FindingRecord>(v1_dir, filename, schema_id);
                }
                ("store_abi.jsonl", "klaw.spec.v1.store_abi") => {
                    let _ =
                        load_v1_vector_rows_at::<StoreManifestHeader>(v1_dir, filename, schema_id);
                }
                ("api_worker.jsonl", "klaw.spec.v1.api_worker") => {
                    let _ = load_v1_vector_rows_at::<InputPin>(v1_dir, filename, schema_id);
                }
                ("snapshot.jsonl", "klaw.spec.v1.snapshot")
                | ("ast.jsonl", "klaw.spec.v1.ast")
                | ("sem_cache.jsonl", "klaw.spec.v1.sem_cache")
                | ("store_export.jsonl", "klaw.spec.v1.store_export") => {
                    semantic_modules.insert(schema_id.clone());
                }
                (f, id) => panic!("unrouted v1 vector file {f} (schema_id={id})"),
            }
        }
        assert_eq!(discovered.len(), 9, "expected all 9 v1 vector files");
        assert_eq!(semantic_modules.len(), 4, "expected all 4 semantic modules");

        // 1. snapshot.jsonl: Conservation::validate() + file_count binding.
        let snapshots = load_v1_vector_rows_at::<SnapshotManifest>(
            v1_dir,
            "snapshot.jsonl",
            "klaw.spec.v1.snapshot",
        );
        for (idx, snap) in snapshots.iter().enumerate() {
            snap.conservation
                .validate()
                .unwrap_or_else(|e| panic!("snapshot.jsonl row {idx} failed validate(): {e}"));
            assert_eq!(
                snap.file_count, snap.conservation.input,
                "snapshot.jsonl row {idx} file_count != conservation.input"
            );
        }
        let mut snap_over = snapshots[0].clone();
        snap_over.conservation.ok += 1;
        assert_roundtrips_but_fails_validate(
            &snap_over,
            |r| r.conservation.validate(),
            "snapshot conservation sum > input",
        );
        let mut snap_under = snapshots[0].clone();
        snap_under.conservation.skipped = 0;
        assert_roundtrips_but_fails_validate(
            &snap_under,
            |r| r.conservation.validate(),
            "snapshot conservation sum < input",
        );

        // 2. ast.jsonl: ScopeEnvelope::validate().
        let ast_units = load_v1_vector_rows_at::<AstUnit>(v1_dir, "ast.jsonl", "klaw.spec.v1.ast");
        for (idx, unit) in ast_units.iter().enumerate() {
            unit.envelope
                .validate()
                .unwrap_or_else(|e| panic!("ast.jsonl row {idx} failed validate(): {e}"));
        }
        let mut ast_bad_level = ast_units[0].clone();
        ast_bad_level.envelope.hierarchy_level = 10;
        assert_roundtrips_but_fails_validate(
            &ast_bad_level,
            |r| r.envelope.validate(),
            "ast hierarchy_level > 9",
        );
        let mut ast_bad_window = ast_units[0].clone();
        ast_bad_window.envelope.valid_window.to = Some(CalendarDate::new(2025, 12, 31).unwrap());
        assert_roundtrips_but_fails_validate(
            &ast_bad_window,
            |r| r.envelope.validate(),
            "ast valid_window.to < valid_window.from",
        );

        // 3. sem_cache.jsonl: every row validates (including #32 item 3 legacy 6-tuple
        //    `ast_sig_legacy` and unsealed failure 8-tuple `ast_sig_fail`), and manifest
        //    rows recompute to the exact checked-in Merkle footers.
        let sem_records = load_v1_vector_rows_at::<SemCacheContractRecord>(
            v1_dir,
            "sem_cache.jsonl",
            "klaw.spec.v1.sem_cache",
        );
        let mut modern_meta: Option<SemMetaHeader> = None;
        let mut legacy_meta: Option<SemMetaHeader> = None;
        let mut fail_meta: Option<SemMetaHeader> = None;
        let mut sem_rows: Vec<SemManifestEntry> = Vec::new();
        let mut sem_footer: Option<MerkleManifestFooter> = None;
        let mut shard_rows: Vec<ShardManifestEntry> = Vec::new();
        let mut shard_footer: Option<MerkleManifestFooter> = None;
        let mut rules_snap: Option<RulesSnapshot> = None;

        for (idx, rec) in sem_records.iter().enumerate() {
            rec.validate()
                .unwrap_or_else(|e| panic!("sem_cache.jsonl row {idx} failed validate(): {e}"));
            match rec {
                SemCacheContractRecord::SemMeta { header } => match header.ast.as_str() {
                    "ast_sig_01" => modern_meta = Some(header.clone()),
                    "ast_sig_legacy" => legacy_meta = Some(header.clone()),
                    "ast_sig_fail" => fail_meta = Some(header.clone()),
                    other => panic!("unexpected sem_meta ast fixture in sem_cache.jsonl: {other}"),
                },
                SemCacheContractRecord::SemManifestRow { entry } => sem_rows.push(entry.clone()),
                SemCacheContractRecord::SemManifestFooter { footer } => {
                    sem_footer = Some(footer.clone());
                }
                SemCacheContractRecord::ShardManifestRow { entry } => {
                    shard_rows.push(entry.clone());
                }
                SemCacheContractRecord::ShardManifestFooter { footer } => {
                    shard_footer = Some(footer.clone());
                }
                SemCacheContractRecord::RulesSnapshot { snapshot } => {
                    rules_snap = Some(snapshot.clone());
                }
            }
        }

        let modern_meta = modern_meta.expect("sem_cache.jsonl must cover sealed 2-axis sem_meta");
        let legacy_meta =
            legacy_meta.expect("sem_cache.jsonl must cover legacy 6-tuple ast_sig_legacy");
        let fail_meta =
            fail_meta.expect("sem_cache.jsonl must cover unsealed fail 8-tuple ast_sig_fail");
        let sem_footer = sem_footer.expect("sem_cache.jsonl must cover sem_manifest_footer");
        let shard_footer = shard_footer.expect("sem_cache.jsonl must cover shard_manifest_footer");
        let rules_snap = rules_snap.expect("sem_cache.jsonl must cover rules_snapshot");

        assert!(
            legacy_meta
                .arts
                .iter()
                .all(|a| matches!(a, SemArticleTuple::LegacySix(..))),
            "ast_sig_legacy fixture must exercise LegacySix tuples"
        );
        assert!(
            fail_meta.arts.iter().all(|a| matches!(
                a,
                SemArticleTuple::TwoAxisEight(_, _, _, _, _, _, flags, seal)
                    if (*flags & sem_cache::ART_DEP_HAS_FAIL) != 0
                        && seal == sem_cache::ART_USED_RULES_UNSEALED
            )),
            "ast_sig_fail fixture must exercise unsealed failed/mixed TwoAxisEight tuples"
        );
        assert_eq!(
            sem_cache::compute_sem_merkle_footer(&sem_rows).unwrap(),
            sem_footer,
            "sem_manifest_footer must match recomputed Merkle root of sem_manifest_row entries"
        );
        assert_eq!(
            sem_cache::compute_shards_merkle_footer(&shard_rows).unwrap(),
            shard_footer,
            "shard_manifest_footer must match recomputed Merkle root of shard_manifest_row entries"
        );

        // Negative controls derived from golden sem_cache rows (INV-10).
        let mut bad_not_meta = modern_meta.clone();
        bad_not_meta.is_meta = false;
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::SemMeta {
                header: bad_not_meta,
            },
            SemCacheContractRecord::validate,
            "sem_meta _meta=false",
        );

        let mut bad_row_sum = modern_meta.clone();
        bad_row_sum.rows += 1;
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::SemMeta {
                header: bad_row_sum,
            },
            SemCacheContractRecord::validate,
            "sem_meta row conservation mismatch",
        );

        let mut bad_future_flag = modern_meta.clone();
        bad_future_flag.has_future = None;
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::SemMeta {
                header: bad_future_flag,
            },
            SemCacheContractRecord::validate,
            "sem_meta missing has_future when art has future=true",
        );

        let mut bad_axis = modern_meta.clone();
        bad_axis.rules_ver = Some("0000000000000000".into());
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::SemMeta { header: bad_axis },
            SemCacheContractRecord::validate,
            "sem_meta rules_ver mismatch two-axis version",
        );

        let mut bad_legacy_axes = legacy_meta.clone();
        bad_legacy_axes.code_ver = Some("0123456789abcdef".into());
        bad_legacy_axes.rules_ver = Some("fedcba9876543210".into());
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::SemMeta {
                header: bad_legacy_axes,
            },
            SemCacheContractRecord::validate,
            "ast_sig_legacy single-axis version carrying code_ver/rules_ver",
        );

        let mut bad_legacy_eight = legacy_meta.clone();
        bad_legacy_eight.arts = vec![SemArticleTuple::TwoAxisEight(
            0,
            1000,
            "csig_leg".into(),
            "ssig_leg".into(),
            false,
            2,
            sem_cache::ART_DEP_CLASS_A,
            sem_cache::ART_USED_RULES_NONE.into(),
        )];
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::SemMeta {
                header: bad_legacy_eight,
            },
            SemCacheContractRecord::validate,
            "ast_sig_legacy single-axis version carrying 8-tuple",
        );

        let mut bad_legacy_zero_rows = legacy_meta.clone();
        bad_legacy_zero_rows.rows = 0;
        bad_legacy_zero_rows.arts = vec![SemArticleTuple::LegacySix(
            0,
            1000,
            "csig_leg".into(),
            "ssig_leg".into(),
            false,
            0,
        )];
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::SemMeta {
                header: bad_legacy_zero_rows,
            },
            SemCacheContractRecord::validate,
            "ast_sig_legacy zero n_rows vacuous header",
        );

        let mut bad_fail_sealed = fail_meta.clone();
        if let SemArticleTuple::TwoAxisEight(_, _, _, _, _, _, _, seal) =
            &mut bad_fail_sealed.arts[1]
        {
            *seal = "sha256:0123456789abcdef".into();
        }
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::SemMeta {
                header: bad_fail_sealed,
            },
            SemCacheContractRecord::validate,
            "ast_sig_fail mixed-fail flags=3 forged sha256 seal",
        );

        let mut bad_fail_none = fail_meta.clone();
        if let SemArticleTuple::TwoAxisEight(_, _, _, _, _, _, _, seal) = &mut bad_fail_none.arts[0]
        {
            *seal = sem_cache::ART_USED_RULES_NONE.into();
        }
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::SemMeta {
                header: bad_fail_none,
            },
            SemCacheContractRecord::validate,
            "ast_sig_fail flags=2 forged none seal",
        );

        let mut bad_unsealed_class_a = fail_meta.clone();
        if let SemArticleTuple::TwoAxisEight(_, _, _, _, _, _, flags, _) =
            &mut bad_unsealed_class_a.arts[0]
        {
            *flags = sem_cache::ART_DEP_CLASS_A;
        }
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::SemMeta {
                header: bad_unsealed_class_a,
            },
            SemCacheContractRecord::validate,
            "ast_sig_fail unsealed token with Class-A flags=0",
        );

        let mut bad_fail_pos_order = fail_meta.clone();
        bad_fail_pos_order.arts.swap(0, 1);
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::SemMeta {
                header: bad_fail_pos_order,
            },
            SemCacheContractRecord::validate,
            "ast_sig_fail non-increasing article pos",
        );

        let mut bad_sem_row = sem_rows[0].clone();
        bad_sem_row.law_id = "../000001".into();
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::SemManifestRow { entry: bad_sem_row },
            SemCacheContractRecord::validate,
            "sem_manifest_row path-traversal law_id",
        );

        let mut bad_sem_footer = sem_footer.clone();
        bad_sem_footer.count = sem_footer.total_rows + 1;
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::SemManifestFooter {
                footer: bad_sem_footer,
            },
            SemCacheContractRecord::validate,
            "sem_manifest_footer count > total_rows",
        );

        let mut drifted_sem_row = sem_rows[0].clone();
        drifted_sem_row.byte_len += 1;
        assert_ne!(
            sem_cache::compute_sem_merkle_footer(&[drifted_sem_row]).unwrap(),
            sem_footer,
            "tampered sem_manifest_row must diverge from checked-in Merkle footer"
        );

        let mut bad_shard_row = shard_rows[0].clone();
        bad_shard_row.shard_file = "other-000.jsonl".into();
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::ShardManifestRow {
                entry: bad_shard_row,
            },
            SemCacheContractRecord::validate,
            "shard_manifest_row disallowed shard prefix",
        );

        let mut bad_shard_footer = shard_footer.clone();
        bad_shard_footer.total_bytes = 0;
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::ShardManifestFooter {
                footer: bad_shard_footer,
            },
            SemCacheContractRecord::validate,
            "shard_manifest_footer zero total_bytes",
        );

        let mut drifted_shard_row = shard_rows[0].clone();
        drifted_shard_row.rows += 1;
        assert_ne!(
            sem_cache::compute_shards_merkle_footer(&[drifted_shard_row]).unwrap(),
            shard_footer,
            "tampered shard_manifest_row must diverge from checked-in Merkle footer"
        );

        let mut bad_content_sha = rules_snap.clone();
        bad_content_sha.content_sha256 = "0".repeat(64);
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::RulesSnapshot {
                snapshot: bad_content_sha,
            },
            SemCacheContractRecord::validate,
            "rules_snapshot tampered content_sha256",
        );

        let mut bad_rules_ver_hash = rules_snap.clone();
        bad_rules_ver_hash.kb_json = Some("{\"rules\":[1]}".into());
        bad_rules_ver_hash.content_sha256 = bad_rules_ver_hash.computed_content_sha256();
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::RulesSnapshot {
                snapshot: bad_rules_ver_hash,
            },
            SemCacheContractRecord::validate,
            "rules_snapshot kb_json mismatch against 16-hex rules_ver",
        );

        let mut valid_legacy_rules = rules_snap.clone();
        valid_legacy_rules.rules_ver = "legacy-token".into();
        valid_legacy_rules.kb_json = Some("{\"rules\":1}".into());
        valid_legacy_rules.content_sha256 = valid_legacy_rules.computed_content_sha256();
        SemCacheContractRecord::RulesSnapshot {
            snapshot: valid_legacy_rules,
        }
        .validate()
        .expect("single-key legacy rules_snapshot must pass validate()");

        let mut bad_rules_dup_key = rules_snap;
        bad_rules_dup_key.rules_ver = "legacy-token".into();
        bad_rules_dup_key.kb_json = Some("{\"rules\":1,\"rules\":2}".into());
        bad_rules_dup_key.content_sha256 = bad_rules_dup_key.computed_content_sha256();
        assert_roundtrips_but_fails_validate(
            &SemCacheContractRecord::RulesSnapshot {
                snapshot: bad_rules_dup_key,
            },
            SemCacheContractRecord::validate,
            "rules_snapshot duplicate JSON object key",
        );

        // 4. store_export.jsonl: every record_kind validates and companion envelopes agree.
        let export_records = load_v1_vector_rows_at::<StoreExportContractRecord>(
            v1_dir,
            "store_export.jsonl",
            "klaw.spec.v1.store_export",
        );
        let mut metrics_row: Option<StoreReportMetrics> = None;
        let mut bundle_row: Option<ReportBundleManifest> = None;
        let mut lean_manifest_row: Option<LeanExportManifest> = None;
        let mut lean_law_row: Option<LeanLawInput> = None;
        let mut lean_edge_row: Option<LeanEdgeInput> = None;

        for (idx, rec) in export_records.iter().enumerate() {
            rec.validate()
                .unwrap_or_else(|e| panic!("store_export.jsonl row {idx} failed validate(): {e}"));
            match rec {
                StoreExportContractRecord::ReportMetrics { metrics } => {
                    metrics_row = Some(metrics.clone());
                }
                StoreExportContractRecord::ReportBundle { manifest } => {
                    bundle_row = Some(manifest.clone());
                }
                StoreExportContractRecord::LeanExport { manifest } => {
                    lean_manifest_row = Some(manifest.clone());
                }
                StoreExportContractRecord::LeanLaw { law } => lean_law_row = Some(law.clone()),
                StoreExportContractRecord::LeanEdge { edge } => lean_edge_row = Some(edge.clone()),
            }
        }

        let metrics_row = metrics_row.expect("store_export.jsonl must cover report_metrics");
        let bundle_row = bundle_row.expect("store_export.jsonl must cover report_bundle");
        let lean_manifest_row =
            lean_manifest_row.expect("store_export.jsonl must cover lean_export");
        let lean_law_row = lean_law_row.expect("store_export.jsonl must cover lean_law");
        let lean_edge_row = lean_edge_row.expect("store_export.jsonl must cover lean_edge");

        bundle_row
            .validate_against_metrics(&metrics_row)
            .expect("golden report_bundle and report_metrics envelopes must match");
        lean_manifest_row
            .validate_companion_counts(
                metrics_row.laws_count,
                metrics_row.arts_count,
                metrics_row.edges_count,
                metrics_row.norms_count,
                metrics_row.conflicts_count,
            )
            .expect("golden lean_export counts must match report_metrics");

        let mut bad_metrics = metrics_row.clone();
        bad_metrics.active_laws_count = bad_metrics.laws_count + 1;
        assert_roundtrips_but_fails_validate(
            &StoreExportContractRecord::ReportMetrics {
                metrics: bad_metrics,
            },
            StoreExportContractRecord::validate,
            "store_export active_laws_count > laws_count",
        );

        let mut bad_bundle = bundle_row.clone();
        bad_bundle.files.remove("report.md");
        assert_roundtrips_but_fails_validate(
            &StoreExportContractRecord::ReportBundle {
                manifest: bad_bundle,
            },
            StoreExportContractRecord::validate,
            "store_export report_bundle missing required file",
        );

        // Single-fault invalid bundle + valid envelope-matching metrics pins leading self.validate()? (S9).
        let mut bundle_single_defect = bundle_row.clone();
        bundle_single_defect.files.remove("report.md");
        let bundle_defect_err = bundle_single_defect
            .validate()
            .expect_err("single-fault report_bundle must fail standalone validate()");
        assert!(
            bundle_defect_err.contains("missing required report.md"),
            "unexpected single-fault report_bundle error: {bundle_defect_err}"
        );
        metrics_row
            .validate()
            .expect("metrics_row in S9 control must pass standalone validate()");
        assert_eq!(
            (
                bundle_single_defect.store_version,
                &bundle_single_defect.snap_date,
                &bundle_single_defect.source_manifest_sha256,
                &bundle_single_defect.ingest_fingerprint,
            ),
            (
                metrics_row.store_version,
                &metrics_row.snap_date,
                &metrics_row.source_manifest_sha256,
                &metrics_row.ingest_fingerprint,
            ),
            "S9 control must preserve envelope equality"
        );
        let s9_err = bundle_single_defect
            .validate_against_metrics(&metrics_row)
            .expect_err(
                "invalid report_bundle with matching envelope must fail validate_against_metrics",
            );
        assert_eq!(s9_err, bundle_defect_err);

        // Single-fault invalid metrics + valid envelope-matching bundle pins leading metrics.validate()? (S10).
        let mut metrics_single_defect = metrics_row.clone();
        metrics_single_defect.active_laws_count = metrics_single_defect.laws_count + 1;
        let metrics_defect_err = metrics_single_defect
            .validate()
            .expect_err("single-fault report_metrics must fail standalone validate()");
        assert!(
            metrics_defect_err.contains("active_laws_count exceeds laws_count"),
            "unexpected single-fault report_metrics error: {metrics_defect_err}"
        );
        bundle_row
            .validate()
            .expect("bundle_row in S10 control must pass standalone validate()");
        assert_eq!(
            (
                bundle_row.store_version,
                &bundle_row.snap_date,
                &bundle_row.source_manifest_sha256,
                &bundle_row.ingest_fingerprint,
            ),
            (
                metrics_single_defect.store_version,
                &metrics_single_defect.snap_date,
                &metrics_single_defect.source_manifest_sha256,
                &metrics_single_defect.ingest_fingerprint,
            ),
            "S10 control must preserve envelope equality"
        );
        let s10_err = bundle_row
            .validate_against_metrics(&metrics_single_defect)
            .expect_err(
                "invalid report_metrics with matching envelope must fail validate_against_metrics",
            );
        assert_eq!(s10_err, metrics_defect_err);

        // Positive & bidirectional single-fault envelope controls across all 4 fields of validate_against_metrics.
        let mut fp_bundle = bundle_row.clone();
        let mut fp_metrics = metrics_row.clone();
        fp_bundle.ingest_fingerprint = Some("d".repeat(64));
        fp_metrics.ingest_fingerprint = Some("d".repeat(64));
        fp_bundle
            .validate_against_metrics(&fp_metrics)
            .expect("matching Some(64-hex) ingest_fingerprint must pass validate_against_metrics");
        for (label, b_ver, m_ver, b_date, b_sha, b_fp, m_fp) in [
            ("ver_gt", 2, 1, "2026-12-18", "b", None, None),
            ("ver_lt", 1, 2, "2026-12-18", "b", None, None),
            ("date_gt", 1, 1, "2026-12-19", "b", None, None),
            ("date_lt", 1, 1, "2026-12-17", "b", None, None),
            ("sha_lt", 1, 1, "2026-12-18", "a", None, None),
            ("sha_gt", 1, 1, "2026-12-18", "c", None, None),
            ("fp_some_none", 1, 1, "2026-12-18", "b", Some("d"), None),
            ("fp_none_some", 1, 1, "2026-12-18", "b", None, Some("d")),
        ] {
            let mut b = bundle_row.clone();
            let mut m = metrics_row.clone();
            b.store_version = b_ver;
            m.store_version = m_ver;
            b.snap_date = b_date.into();
            b.source_manifest_sha256 = b_sha.repeat(64);
            b.ingest_fingerprint = b_fp.map(|c| c.repeat(64));
            m.ingest_fingerprint = m_fp.map(|c| c.repeat(64));
            b.validate()
                .unwrap_or_else(|e| panic!("{label} bundle must pass standalone validate(): {e}"));
            m.validate()
                .unwrap_or_else(|e| panic!("{label} metrics must pass standalone validate(): {e}"));
            let env_err = b
                .validate_against_metrics(&m)
                .expect_err("drifted envelope must fail validate_against_metrics");
            assert!(
                env_err
                    .contains("bundle manifest envelope must equal enclosed metrics.json envelope"),
                "{label}: unexpected envelope error: {env_err}"
            );
        }

        // Single-fault invalid lean_export manifest + matching recounted counts pins leading self.validate()? (S8).
        let mut bad_lean_manifest = lean_manifest_row.clone();
        bad_lean_manifest.inline_lean_conflicts_count = bad_lean_manifest.conflicts_count + 1;
        let lean_defect_err = bad_lean_manifest
            .validate()
            .expect_err("single-fault lean_export manifest must fail standalone validate()");
        assert!(
            lean_defect_err.contains("inline_lean_conflicts_count"),
            "unexpected single-fault lean_export error: {lean_defect_err}"
        );
        assert_eq!(
            (
                bad_lean_manifest.laws_count,
                bad_lean_manifest.arts_count,
                bad_lean_manifest.edges_count,
                bad_lean_manifest.norms_count,
                bad_lean_manifest.conflicts_count,
            ),
            (
                metrics_row.laws_count,
                metrics_row.arts_count,
                metrics_row.edges_count,
                metrics_row.norms_count,
                metrics_row.conflicts_count,
            ),
            "S8 control must preserve all 5 companion counts"
        );
        let s8_err = bad_lean_manifest
            .validate_companion_counts(
                metrics_row.laws_count,
                metrics_row.arts_count,
                metrics_row.edges_count,
                metrics_row.norms_count,
                metrics_row.conflicts_count,
            )
            .expect_err("invalid lean_export manifest with matching counts must fail validate_companion_counts");
        assert_eq!(s8_err, lean_defect_err);
        assert_roundtrips_but_fails_validate(
            &StoreExportContractRecord::LeanExport {
                manifest: bad_lean_manifest,
            },
            StoreExportContractRecord::validate,
            "store_export inline_lean_conflicts_count mismatch",
        );

        let base_counts = [
            metrics_row.laws_count,
            metrics_row.arts_count,
            metrics_row.edges_count,
            metrics_row.norms_count,
            metrics_row.conflicts_count,
        ];
        for axis in 0..5 {
            for delta in [-1i64, 1i64] {
                let mut c = base_counts;
                c[axis] = (c[axis] as i64 + delta) as u64;
                let count_err = lean_manifest_row
                    .validate_companion_counts(c[0], c[1], c[2], c[3], c[4])
                    .expect_err("mismatched companion count must be rejected");
                assert!(
                    count_err.contains("lean export counts must equal recounted companion records"),
                    "axis={axis} delta={delta}: unexpected companion count error: {count_err}"
                );
            }
        }

        let mut companion_law_2 = lean_law_row.clone();
        companion_law_2.law_id = lean_edge_row.dst_law.clone();
        companion_law_2.bare_id = "2".into();
        companion_law_2.mst = "2".into();
        companion_law_2.articles = vec![
            store_export::LeanArtInput {
                jo: 1,
                jo_br: 0,
                ord: 0,
            },
            store_export::LeanArtInput {
                jo: lean_edge_row.dst_art_jo,
                jo_br: 0,
                ord: 1,
            },
        ];
        lean_manifest_row
            .validate_companion_law_records(&[lean_law_row.clone(), companion_law_2.clone()])
            .expect("golden lean_export must accept matching 2-law / 3-article companion records");
        assert!(
            lean_manifest_row
                .validate_companion_law_records(std::slice::from_ref(&lean_law_row))
                .is_err(),
            "undercounted companion laws.jsonl slice must fail validate_companion_law_records"
        );
        let mut dup_id_law_2 = companion_law_2.clone();
        dup_id_law_2.law_id = lean_law_row.law_id.clone();
        assert!(
            lean_manifest_row
                .validate_companion_law_records(&[lean_law_row.clone(), dup_id_law_2])
                .is_err(),
            "duplicate law_id with matching laws_count/arts_count must be rejected"
        );
        let mut wrong_art_sum_law_2 = companion_law_2.clone();
        wrong_art_sum_law_2.articles.truncate(1);
        assert!(
            lean_manifest_row
                .validate_companion_law_records(&[lean_law_row.clone(), wrong_art_sum_law_2])
                .is_err(),
            "mismatched companion article sum must fail validate_companion_law_records"
        );
        let mut bad_inner_law_2 = companion_law_2;
        bad_inner_law_2.effective = "20260230".into();
        assert!(
            lean_manifest_row
                .validate_companion_law_records(&[lean_law_row.clone(), bad_inner_law_2])
                .is_err(),
            "invalid inner LeanLawInput must fail validate_companion_law_records"
        );

        let mut bad_law = lean_law_row;
        bad_law.effective = "20260230".into();
        assert_roundtrips_but_fails_validate(
            &StoreExportContractRecord::LeanLaw { law: bad_law },
            StoreExportContractRecord::validate,
            "store_export lean_law impossible calendar date",
        );

        let mut bad_edge = lean_edge_row.clone();
        bad_edge.dst_law = "bad/token".into();
        assert_roundtrips_but_fails_validate(
            &StoreExportContractRecord::LeanEdge { edge: bad_edge },
            StoreExportContractRecord::validate,
            "store_export internal lean_edge path-char dst_law",
        );

        let mut bad_ext_edge = lean_edge_row;
        bad_ext_edge.is_external = true;
        bad_ext_edge.dst_law = " untrimmed ".into();
        assert_roundtrips_but_fails_validate(
            &StoreExportContractRecord::LeanEdge { edge: bad_ext_edge },
            StoreExportContractRecord::validate,
            "store_export external lean_edge untrimmed sentinel",
        );
    }

    /// Enforces semantic `validate()` invariants across every discovered
    /// `vectors/v1/*.jsonl` file alongside single-fault negative controls that
    /// still pass serde round-trip (`klaw-spec#32` item 3, INV-02, INV-03,
    /// INV-04, INV-05, INV-10).
    #[test]
    fn vectors_v1_semantic_validate_inv10() {
        let v1_dir = repo_root().join("vectors").join("v1");
        validate_v1_vectors_dir(&v1_dir);

        let tmp_dir = std::env::temp_dir().join(format!(
            "klaw_spec_v1_discover_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        for entry in std::fs::read_dir(&v1_dir).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), tmp_dir.join(entry.file_name())).unwrap();
        }
        validate_v1_vectors_dir(&tmp_dir);

        let unwired = tmp_dir.join("zzz_unwired.jsonl");
        std::fs::write(
            &unwired,
            "{\"schema_id\": \"klaw.spec.v1.unwired\", \"producer\": \"klaw-spec-test\", \"expected_rows\": 1}\n{}\n",
        )
        .unwrap();
        assert!(
            std::panic::catch_unwind(|| validate_v1_vectors_dir(&tmp_dir)).is_err(),
            "unwired v1 vector file must fail auto-discovery"
        );
        std::fs::remove_file(&unwired).unwrap();

        let dup_schema = tmp_dir.join("zzz_dup_snapshot.jsonl");
        std::fs::copy(v1_dir.join("snapshot.jsonl"), &dup_schema).unwrap();
        assert!(
            std::panic::catch_unwind(|| validate_v1_vectors_dir(&tmp_dir)).is_err(),
            "duplicate-schema extra v1 vector file must fail auto-discovery"
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn deny_unknown_fields_enforced() {
        let bad =
            r#"{"spec_version":"1.0.0","toolchain_sha256":"a","payload_sha256":"b","extra":1}"#;
        assert!(serde_json::from_str::<InputPin>(bad).is_err());
    }

    fn schema_required_fields<'a>(yaml: &'a str, schema: &str) -> Option<Vec<&'a str>> {
        let header = format!("    {schema}:");
        let mut in_schema = false;
        for line in yaml.lines() {
            if line == header {
                in_schema = true;
                continue;
            }
            if !in_schema {
                continue;
            }
            if !line.is_empty() && !line.starts_with("      ") {
                return None;
            }
            if let Some(rest) = line.strip_prefix("      required:") {
                let inner = rest.trim().strip_prefix('[')?.strip_suffix(']')?;
                return Some(
                    inner
                        .split(',')
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .collect(),
                );
            }
        }
        None
    }

    /// `/v1/laws/{law_id}/graph` 스키마가 klaw-store `klaw-serve` 의 GraphLawNode/
    /// GraphLawEdge/LawGraphResponse 직렬화 필드와 1:1 인지 확인한다 (INV-01).
    fn law_graph_schema_matches_serve(yaml: &str) -> bool {
        schema_required_fields(yaml, "LawGraphNode")
            == Some(vec![
                "law_id",
                "name",
                "level",
                "kind",
                "relation",
                "defect_count",
                "grade_counts",
            ])
            && schema_required_fields(yaml, "LawGraphEdge")
                == Some(vec![
                    "from",
                    "to",
                    "relation",
                    "article_ref",
                    "has_defect",
                    "grade",
                    "summary",
                ])
            && schema_required_fields(yaml, "LawGraphResponse")
                == Some(vec![
                    "center",
                    "nodes",
                    "edges",
                    "total_neighbors",
                    "defective_neighbors",
                ])
    }

    fn worker_queue_schema_matches_serve(yaml: &str) -> bool {
        !yaml.contains("operationId: updatePipelineStatus")
            && !yaml.contains("operationId: updateMetricsSummary")
            && yaml.contains("$ref: \"#/components/schemas/WorkerJobResultResponse\"")
            && yaml.contains("$ref: \"#/components/schemas/ObservabilitySnapshot\"")
            && yaml.contains("gpu_name: { type: string }")
            && yaml.contains("gpu_backend: { type: string }")
            && yaml.contains("req_vram_mb: { type: integer }")
            && !yaml.contains("last_seen_secs:")
            && schema_required_fields(yaml, "ErrorResponse") == Some(vec!["error", "message"])
            && schema_required_fields(yaml, "SseMaxClientsErrorResponse")
                == Some(vec!["ok", "error", "max_clients"])
            && schema_required_fields(yaml, "ObservabilitySnapshot")
                == Some(vec![
                    "http", "sse", "workers", "plane2", "graph", "verify", "norms", "storage",
                ])
            && schema_required_fields(yaml, "MetricsSummaryResponse")
                == Some(vec![
                    "uptime_sec",
                    "requests_total",
                    "errors_total",
                    "cache_304_hits",
                    "etag_hit_rate_pct",
                    "endpoints",
                    "psql_pool",
                    "workers",
                    "observability",
                ])
            && schema_required_fields(yaml, "WorkerNode")
                == Some(vec![
                    "worker_id",
                    "worker",
                    "online",
                    "last_heartbeat_age_sec",
                    "cpu_pct",
                    "free_disk_gb",
                    "gpu",
                    "gpu_busy",
                    "vram_free_mb",
                    "active_leases",
                    "completed_jobs",
                    "failed_jobs",
                    "audit_pass_rate",
                    "last_seen",
                ])
            && schema_required_fields(yaml, "WorkersSnapshot")
                == Some(vec![
                    "nodes",
                    "jobs",
                    "jobs_total",
                    "audit_sample_bps",
                    "determinism_failures",
                    "min_idle_vram_mb",
                    "heartbeat_interval_sec",
                ])
            && schema_required_fields(yaml, "WorkerJob")
                == Some(vec![
                    "job_id",
                    "shard_id",
                    "batch_kind",
                    "req_gpu",
                    "req_vram_mb",
                    "state",
                    "attempts",
                    "updated_at",
                ])
            && schema_required_fields(yaml, "WorkerJobResultResponse") == Some(vec!["ok", "job"])
            && schema_required_fields(yaml, "ReviewRecord")
                == Some(vec![
                    "id",
                    "law_id",
                    "art",
                    "finding_id",
                    "verdict",
                    "status",
                    "note",
                    "reviewer",
                    "created_at",
                ])
            && schema_required_fields(yaml, "PipelineStatusResponse")
                == Some(vec!["plane1", "plane2", "gpu_engine"])
    }

    #[test]
    fn openapi_yaml_syntax_guard_rejects_unquoted_plain_colon() {
        // [INV-10] Positive/negative pairs for the plain-scalar YAML guard.
        assert!(validate_openapi_yaml_syntax("a: \"b: c\"\n").is_ok());
        assert!(validate_openapi_yaml_syntax("a: b: c\n").is_err());
        assert!(validate_openapi_yaml_syntax("a: 'b: c'\n").is_ok());
        assert!(validate_openapi_yaml_syntax("a: \"b \\\" c: d\"\n").is_ok());
        assert!(validate_openapi_yaml_syntax("a: >\n  b: c\n  d: e\n").is_ok());
        assert!(validate_openapi_yaml_syntax("a: b # comment: ok\n").is_ok());
        assert!(validate_openapi_yaml_syntax("a: { type: string }\n").is_ok());
        assert!(validate_openapi_yaml_syntax("a: { type: string: bad }\n").is_err());
        assert!(validate_openapi_yaml_syntax("a: [x: 1, y: 2]\n").is_ok());
        assert!(validate_openapi_yaml_syntax("a: http://example.invalid/x\n").is_ok());
        assert!(validate_openapi_yaml_syntax("items:\n  - name: x\n    in: query\n").is_ok());
        assert!(validate_openapi_yaml_syntax("description: foo\n  bar: baz\n").is_err());
        assert!(validate_openapi_yaml_syntax("a: [\n  x,\n  y\n]\n").is_ok());
        assert!(validate_openapi_yaml_syntax("a: foo:\n").is_err());
        assert!(validate_openapi_yaml_syntax("a: \"unterminated\n").is_err());
        assert!(validate_openapi_yaml_syntax("a: >\n  plain: ok\n").is_ok());
        assert!(
            validate_openapi_yaml_syntax("description: first\n  second # comment: ok\n").is_ok()
        );
        assert!(validate_openapi_yaml_syntax("a: { x: foo:, y: 1 }\n").is_err());
        assert!(validate_openapi_yaml_syntax("a: { type: string: }\n").is_err());
        assert!(validate_openapi_yaml_syntax("a: [foo:]\n").is_ok());
        // Sequence item block scalar must not swallow sibling mapping keys at `col`.
        assert!(validate_openapi_yaml_syntax(
            "items:\n  - description: >\n      block: ok\n    summary: \"quoted: ok\"\n"
        )
        .is_ok());
        assert!(validate_openapi_yaml_syntax(
            "items:\n  - description: >\n      block: ok\n    summary: bad: unquoted\n"
        )
        .is_err());
        // Anchors/tags, mid-plain apostrophes, multi-line flow comments, and invalid block headers.
        assert!(
            validate_openapi_yaml_syntax("a: &x { type: string }\nb: !!str \"c: d\"\n").is_ok()
        );
        assert!(
            validate_openapi_yaml_syntax("items:\n  - it's fine\n  - it's: bad: plain\n").is_err()
        );
        assert!(validate_openapi_yaml_syntax("items:\n  - it's fine\nit's: ok\n").is_ok());
        assert!(validate_openapi_yaml_syntax("a: [\n  x, # comment: ok\n  y\n]\n").is_ok());
        assert!(validate_openapi_yaml_syntax("a: >-2\n  ok\n").is_ok());
        assert!(validate_openapi_yaml_syntax("a: >-+-\n  bad\n").is_err());
    }

    #[test]
    fn openapi_v1_contract_is_complete_and_rejects_drift() {
        let openapi_path = repo_root().join("openapi").join("v1").join("openapi.yaml");
        let yaml = std::fs::read_to_string(&openapi_path)
            .unwrap_or_else(|e| panic!("missing {}: {e}", openapi_path.display()));
        let required = [
            "/v1/health",
            "/v1/openapi.yaml",
            "/v1/pipeline/status",
            "/v1/metrics/summary",
            "/v1/laws/{law_id}",
            "/v1/laws/{law_id}/articles",
            "/v1/laws/{law_id}/impact",
            "/v1/laws/{law_id}/shortest-path",
            "/v1/findings",
            "/v1/findings/{finding_id}",
            "/v1/cases",
            "/v1/cases/{law_id}",
            "/v1/workers",
            "/v1/workers/stream",
            "/v1/workers/heartbeat",
            "/v1/workers/config",
            "/v1/workers/jobs",
            "/v1/workers/jobs/claim",
            "/v1/workers/jobs/{job_id}",
            "/v1/workers/jobs/{job_id}/result",
            "/v1/workers/jobs/{job_id}/cancel",
            "/v1/workers/{worker_id}",
            "/v1/reviews",
            "/v1/search",
            "/v1/laws",
            "/v1/laws/{law_id}/graph",
            "/v1/laws/{law_id}/citations",
            "/v1/laws/{law_id}/delegations",
            "/v1/laws/{law_id}/norms",
            "/v1/laws/{law_id}/timeline",
            "/v1/findings/summary",
            "/v1/stats",
            "/v1/metrics",
            "/v1/version",
        ];
        let count = validate_openapi_contract_str(&yaml, &required)
            .expect("openapi/v1/openapi.yaml must pass contract validation");
        assert_eq!(count, 34);

        // [INV-10] Unquoted `: ` inside a plain scalar is invalid YAML (PyYAML ScannerError).
        let unquoted_sse = yaml.replace(
            "description: \"동시 SSE 연결 상한 초과 (`sse_max_clients_reached`, `Retry-After: 5`)\"",
            "description: 동시 SSE 연결 상한 초과 (`sse_max_clients_reached`, `Retry-After: 5`)",
        );
        assert_ne!(unquoted_sse, yaml);
        assert!(validate_openapi_contract_str(&unquoted_sse, &required).is_err());

        // Negative controls (INV-10): leftover undocumented route, missing worker job route, or broken $ref must fail.
        let with_undoc = yaml.replace(
            "x-klaw-undocumented-legacy-routes: []",
            "x-klaw-undocumented-legacy-routes:\n  - path: /v1/stats\n    x-klaw-status: undocumented-legacy",
        );
        assert!(validate_openapi_contract_str(&with_undoc, &required).is_err());

        let missing_job_route =
            yaml.replace("  /v1/workers/jobs/{job_id}:", "  /v1/workers/jobs_legacy:");
        assert!(validate_openapi_contract_str(&missing_job_route, &required).is_err());

        let broken_ref = yaml.replace(
            "#/components/schemas/StoreStats",
            "#/components/schemas/MissingType",
        );
        assert!(validate_openapi_contract_str(&broken_ref, &required).is_err());

        // [INV-01/INV-10] /v1/laws/{law_id}/graph 및 /v1/workers* 스키마는 실제 klaw-serve 응답 구조체와 1:1 이어야 한다.
        assert!(
            law_graph_schema_matches_serve(&yaml),
            "LawGraphResponse/LawGraphNode/LawGraphEdge must match klaw-serve serialization"
        );
        assert!(
            worker_queue_schema_matches_serve(&yaml),
            "WorkersSnapshot/WorkerJob/PipelineStatusResponse must match klaw-serve serialization"
        );
        let drifted_graph = yaml.replace(
            "required: [center, nodes, edges, total_neighbors, defective_neighbors]",
            "required: [center_law_id, nodes, edges]",
        );
        assert!(!law_graph_schema_matches_serve(&drifted_graph));
        let drifted_worker = yaml.replace(
            "required: [nodes, jobs, jobs_total, audit_sample_bps, determinism_failures, min_idle_vram_mb, heartbeat_interval_sec]",
            "required: [nodes, jobs]",
        );
        assert!(!worker_queue_schema_matches_serve(&drifted_worker));
        let phantom_post = format!("{yaml}\noperationId: updatePipelineStatus\n");
        assert!(!worker_queue_schema_matches_serve(&phantom_post));
        let leaked_skip = format!("{yaml}\nlast_seen_secs: {{ type: number }}\n");
        assert!(!worker_queue_schema_matches_serve(&leaked_skip));
        let missing_err_schema = yaml.replace("    ErrorResponse:", "    LegacyErrorResponse:");
        assert!(!worker_queue_schema_matches_serve(&missing_err_schema));
        assert!(validate_openapi_contract_str(&missing_err_schema, &required).is_err());
        let drifted_gpu_type = yaml.replace(
            "gpu_name: { type: string }",
            "gpu_name: { type: [string, \"null\"] }",
        );
        assert!(!worker_queue_schema_matches_serve(&drifted_gpu_type));
        let open_obs = yaml.replace(
            "$ref: \"#/components/schemas/ObservabilitySnapshot\"",
            "type: object",
        );
        assert!(!worker_queue_schema_matches_serve(&open_obs));
    }
}
