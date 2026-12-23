use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Article dependency bitflags in 8-tuple `sem/<law_id>.jsonl` `_meta.arts` (`klaw-verify#37`).
pub const ART_DEP_CLASS_A: u8 = 0;
pub const ART_DEP_FALLBACK_HIT: u8 = 1;
pub const ART_DEP_HAS_FAIL: u8 = 2;
pub const ART_DEP_KNOWN_MASK: u8 = ART_DEP_FALLBACK_HIT | ART_DEP_HAS_FAIL;

/// Canonical `art_used_rules_hash` seal tokens in 8-tuple `_meta.arts`.
pub const ART_USED_RULES_NONE: &str = "none";
pub const ART_USED_RULES_UNSEALED: &str = "unsealed";

/// Producer fallback rescue array fields emitted by `ksem-front` on rescued rows.
pub const PRODUCER_FALLBACK_FIELDS: &[&str] = &["norm", "kb_term"];
/// Auxiliary producer fallback markers also classified as fallback-dependent by `klaw-sem`.
/// Any truthy value (non-empty string other than `"false"`, `true`, non-zero number,
/// non-empty array/object) marks the article non-Class-A; producers must not emit
/// these on Class-A rows. Producers must not emit subnormal-underflow
/// numeric markers (e.g. `1e-999`, which parses to `0.0`): after parsing
/// they are indistinguishable from an absent marker.
pub const PRODUCER_FALLBACK_AUX_FIELDS: &[&str] = &["via_fallback", "kb_rule", "rescued"];
/// Domain separator for the `art_used_rules_hash` seal preimage. The preimage is this
/// header followed by sorted, de-duplicated `"<tag>:<label>\n"` lines where tag is
/// `norm`, `kb_term`, or `kb_rule`; the seal is `sha256:<first 16 hex of SHA-256>`.
pub const ART_USED_RULES_SEAL_DOMAIN: &str = "klaw-art-used-rules-v1\n";
/// Maximum accepted byte length of the first `_meta` line in `sem/<law_id>.jsonl`.
pub const MAX_META_FIRST_LINE_BYTES: u64 = 64 * 1024;
/// Wire schema version of `sem/_rules_snap_<rules_ver>.json`
/// (`{schema, rules_ver, content_sha256, norm_json, kb_json}`).
pub const RULES_SNAPSHOT_SCHEMA: u64 = 2;

/// Domain separators for `sem/_manifest.jsonl` and `shards/_manifest.jsonl` Merkle roots.
pub const SEM_MANIFEST_DOMAIN: &str = "klaw-sem-manifest-v1\n";
pub const SHARDS_MANIFEST_DOMAIN: &str = "klaw-shards-manifest-v1\n";

/// Allowed shard filename prefixes in `shards/_manifest.jsonl` (`klaw-store#18`, `INV-05`).
pub const ALLOWED_SHARD_PREFIXES: &[&str] = &["norm-", "qty-", "def-", "dl-"];

/// Per-article slice index entry in `sem/<law_id>.jsonl` `_meta.arts`.
/// Supports legacy 6-tuple `[pos, code, csig, ssig, future, n_rows]` (conservative fallback on
/// `rules_ver` change) and v1.x 8-tuple `[..., art_dep_flags, art_used_rules_hash]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SemArticleTuple {
    TwoAxisEight(u64, i64, String, String, bool, u64, u8, String),
    LegacySix(u64, i64, String, String, bool, u64),
}

impl JsonSchema for SemArticleTuple {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "SemArticleTuple".into()
    }

    fn schema_id() -> std::borrow::Cow<'static, str> {
        concat!(module_path!(), "::SemArticleTuple").into()
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        // Hand-maintained so the generated schema carries the validator's
        // bounds the generic tuple projection lacked (`#32`): `n_rows > 0`,
        // non-empty `csig`/`ssig`, `art_dep_flags` capped at 0..=3
        // (`ART_DEP_KNOWN_MASK`), the seal token pattern, and the flag/seal
        // pair contract (`none` exactly Class-A; a sealed hash exactly a
        // fallback hit without failed rows; `unsealed` exactly non-Class-A).
        // Non-Rust consumers validating only against the schema must not
        // accept a pair `validate()` rejects (INV-01, INV-10).
        let pair = |flags: u8, seal: serde_json::Value| -> serde_json::Value {
            serde_json::json!({
                "type": "array",
                "minItems": 8,
                "maxItems": 8,
                "items": [
                    {}, {}, {}, {}, {}, {},
                    { "const": flags, "type": "integer" },
                    seal
                ]
            })
        };
        let pair_branches = vec![
            pair(
                ART_DEP_CLASS_A,
                serde_json::json!({ "const": "none", "type": "string" }),
            ),
            pair(
                ART_DEP_FALLBACK_HIT,
                serde_json::json!({ "const": "unsealed", "type": "string" }),
            ),
            pair(
                ART_DEP_FALLBACK_HIT,
                serde_json::json!({
                    "pattern": "^sha256:[0-9a-f]{16}$",
                    "type": "string"
                }),
            ),
            pair(
                ART_DEP_HAS_FAIL,
                serde_json::json!({ "const": "unsealed", "type": "string" }),
            ),
            pair(
                ART_DEP_FALLBACK_HIT | ART_DEP_HAS_FAIL,
                serde_json::json!({ "const": "unsealed", "type": "string" }),
            ),
        ];
        schemars::json_schema!({
            "description": "Per-article slice index entry in `sem/<law_id>.jsonl` `_meta.arts`.\nSupports legacy 6-tuple `[pos, code, csig, ssig, future, n_rows]` (conservative fallback on\n`rules_ver` change) and v1.x 8-tuple `[..., art_dep_flags, art_used_rules_hash]`.",
            "anyOf": [
                {
                    "type": "array",
                    "minItems": 6,
                    "maxItems": 6,
                    "items": [
                        { "format": "uint64", "minimum": 0, "type": "integer" },
                        { "format": "int64", "type": "integer" },
                        { "minLength": 1, "type": "string" },
                        { "minLength": 1, "type": "string" },
                        { "type": "boolean" },
                        { "format": "uint64", "minimum": 1, "type": "integer" }
                    ]
                },
                {
                    "type": "array",
                    "minItems": 8,
                    "maxItems": 8,
                    "items": [
                        { "format": "uint64", "minimum": 0, "type": "integer" },
                        { "format": "int64", "type": "integer" },
                        { "minLength": 1, "type": "string" },
                        { "minLength": 1, "type": "string" },
                        { "type": "boolean" },
                        { "format": "uint64", "minimum": 1, "type": "integer" },
                        { "format": "uint8", "maximum": 3, "minimum": 0, "type": "integer" },
                        { "pattern": "^(none|unsealed|sha256:[0-9a-f]{16})$", "type": "string" }
                    ],
                    "oneOf": pair_branches
                }
            ]
        })
    }
}

impl SemArticleTuple {
    pub fn n_rows(&self) -> u64 {
        match self {
            Self::TwoAxisEight(_, _, _, _, _, n, _, _) | Self::LegacySix(_, _, _, _, _, n) => *n,
        }
    }

    /// Returns `true` iff this slice is proven invariant under fallback-rule (`rules_ver`) edits.
    pub fn is_reusable_on_rules_ver_change(&self) -> bool {
        match self {
            Self::TwoAxisEight(_, _, _, _, _, _, flags, seal) => {
                *flags == ART_DEP_CLASS_A && seal == ART_USED_RULES_NONE
            }
            Self::LegacySix(..) => false,
        }
    }
}

/// First-line `_meta: true` header record of `sem/<law_id>.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SemMetaHeader {
    #[serde(rename = "_meta")]
    #[schemars(extend("const" = true))]
    pub is_meta: bool,
    #[schemars(extend("pattern" = "^[0-9a-f]{64}$"))]
    pub sha256: String,
    #[schemars(extend("pattern" = "^[0-9a-f]{16}(::[0-9a-f]{16})?$"))]
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("pattern" = "^[0-9a-f]{16}$"))]
    pub code_ver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("pattern" = "^[0-9a-f]{16}$"))]
    pub rules_ver: Option<String>,
    #[schemars(extend("minLength" = 1))]
    pub ast: String,
    #[schemars(extend("minimum" = 1))]
    pub rows: u64,
    /// Present (and `true`) iff the law contains future-effective articles.
    /// The legacy spelling `volatile` is not part of the contract and is rejected
    /// by `deny_unknown_fields`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("enum" = [true, null]))]
    pub has_future: Option<bool>,
    #[schemars(extend("minItems" = 1))]
    pub arts: Vec<SemArticleTuple>,
}

/// Splits a single-axis (`"<code_ver>"`) or two-axis (`"<code_ver>::<rules_ver>"`) version tag.
/// Rejects empty strings, empty axes (`"::r1"`, `"c1::"`), or triple-axis tags (`"c1::r1::x"`).
pub fn split_two_axis_version(version: &str) -> Result<(&str, &str), String> {
    if version.is_empty() {
        return Err("sem _meta.version must not be empty".into());
    }
    match version.split_once("::") {
        Some((c, r)) => {
            if c.is_empty() || r.is_empty() || r.contains("::") {
                Err(format!("invalid two-axis sem _meta.version: {version:?}"))
            } else {
                Ok((c, r))
            }
        }
        None => Ok((version, "")),
    }
}

fn is_valid_seal_token(seal: &str) -> bool {
    if seal == ART_USED_RULES_NONE || seal == ART_USED_RULES_UNSEALED {
        return true;
    }
    if let Some(hex) = seal.strip_prefix("sha256:") {
        return hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    }
    false
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn has_forbidden_token_chars(s: &str) -> bool {
    s.is_empty() || s.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Maximum byte length of a safe file-name token. Path components are
/// capped at 255 bytes on the consumer filesystems; the longest derived
/// name is `sem/_rules_snap_<rules_ver>.json` (17 bytes of affixes), so a
/// 238-byte token keeps every derived name within the component limit.
pub const MAX_SAFE_FILE_NAME_TOKEN_BYTES: usize = 238;

/// Safe file-name token: usable verbatim as one path component on every
/// consumer platform. Rejects empty, `.`, any `..`, a leading or trailing
/// `.` (hidden-file / Windows trailing-dot stripping), whitespace/control,
/// the path/reserved characters `/ \ : * ? " < > |`, Windows reserved
/// device stems (`CON`/`PRN`/`AUX`/`NUL`/`COM1`-`COM9`/`LPT1`-`LPT9`/
/// `COM¹`-`COM³`/`LPT¹`-`LPT³`/`CONIN$`/`CONOUT$`, case-insensitive, with
/// or without an extension),
/// and tokens longer than `MAX_SAFE_FILE_NAME_TOKEN_BYTES`.
fn is_safe_file_name_token(s: &str) -> bool {
    if s.is_empty()
        || s.len() > MAX_SAFE_FILE_NAME_TOKEN_BYTES
        || s.starts_with('.')
        || s.ends_with('.')
        || s.contains("..")
        || s.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
    {
        return false;
    }
    // Windows reserves the stem (up to the first `.`) regardless of any
    // extension, so `CON` and `con.jsonl` are both device names there.
    let stem = s.split('.').next().unwrap_or(s);
    let upper = stem.to_ascii_uppercase();
    // Microsoft's reserved list also spells COM1-COM3 / LPT1-LPT3 with
    // superscript digits (`COM¹`-`COM³`, `LPT¹`-`LPT³`).
    let numbered_device = ["COM", "LPT"].iter().any(|prefix| {
        matches!(
            upper.strip_prefix(prefix),
            Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
        )
    });
    !matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) && !numbered_device
}

impl SemMetaHeader {
    pub fn validate(&self) -> Result<(), String> {
        if !self.is_meta {
            return Err("sem header `_meta` must be true".into());
        }
        if !is_lower_hex(&self.sha256, 64) {
            return Err("sem header `sha256` must be 64 lowercase hex".into());
        }
        if has_forbidden_token_chars(&self.ast) {
            return Err("sem header `ast` must be a non-empty token".into());
        }
        if self.has_future == Some(false) {
            return Err("sem header `has_future` must be true when present".into());
        }
        let (ver_code, ver_rules) = split_two_axis_version(&self.version)?;
        if !is_lower_hex(ver_code, 16) {
            return Err("sem header version code axis must be 16 lowercase hex".into());
        }
        let two_axis = self.version.contains("::");
        if two_axis && !is_lower_hex(ver_rules, 16) {
            return Err("sem header version rules axis must be 16 lowercase hex".into());
        }
        match (&self.code_ver, &self.rules_ver) {
            (None, None) => {}
            (Some(cv), Some(rv)) => {
                if !two_axis {
                    return Err("sem header code_ver/rules_ver require two-axis version".into());
                }
                if cv != ver_code || rv != ver_rules {
                    return Err("sem header code_ver/rules_ver mismatch version axes".into());
                }
            }
            _ => return Err("sem header code_ver and rules_ver must appear together".into()),
        }
        if self.rows > 0 && self.arts.is_empty() {
            return Err("sem header `arts` must not be empty when rows > 0 (INV-03)".into());
        }
        let mut sum_rows = 0u64;
        let mut prev_pos: Option<u64> = None;
        for entry in &self.arts {
            if entry.n_rows() == 0 {
                return Err("sem header `arts` n_rows must be > 0 (INV-03)".into());
            }
            sum_rows = sum_rows
                .checked_add(entry.n_rows())
                .ok_or_else(|| "sem header `arts` row sum overflow".to_string())?;
            let (pos, csig, ssig) = match entry {
                SemArticleTuple::TwoAxisEight(pos, _, c, s2, _, _, flags, seal) => {
                    if *flags > ART_DEP_KNOWN_MASK {
                        return Err(format!("unknown art_dep_flags bits: {flags}"));
                    }
                    if !is_valid_seal_token(seal) {
                        return Err(format!("invalid art_used_rules_hash seal token: {seal:?}"));
                    }
                    // Seal/flag consistency (pair contract): `none` is exactly
                    // Class-A, a sealed hash is exactly a fallback hit with no
                    // failed row (`flags == ART_DEP_FALLBACK_HIT`; a mixed
                    // `!ok` article, flags 3, must be `unsealed`), and
                    // `unsealed` implies non-Class-A.
                    let consistent = match seal.as_str() {
                        ART_USED_RULES_NONE => *flags == ART_DEP_CLASS_A,
                        ART_USED_RULES_UNSEALED => *flags != ART_DEP_CLASS_A,
                        _ => *flags == ART_DEP_FALLBACK_HIT,
                    };
                    if !consistent {
                        return Err(format!(
                            "art_dep_flags {flags} inconsistent with seal {seal:?}"
                        ));
                    }
                    (*pos, c, s2)
                }
                SemArticleTuple::LegacySix(pos, _, c, s2, _, _) => (*pos, c, s2),
            };
            if has_forbidden_token_chars(csig) || has_forbidden_token_chars(ssig) {
                return Err("sem header `arts` csig/ssig must be non-empty tokens".into());
            }
            if let Some(prev) = prev_pos {
                if pos <= prev {
                    return Err("sem header `arts` pos must be strictly increasing".into());
                }
            }
            prev_pos = Some(pos);
        }
        let any_future = self.arts.iter().any(|e| match e {
            SemArticleTuple::TwoAxisEight(_, _, _, _, f, _, _, _) => *f,
            SemArticleTuple::LegacySix(_, _, _, _, f, _) => *f,
        });
        if any_future != (self.has_future == Some(true)) {
            return Err(
                "sem header `has_future` must be present-true iff an art has future=true".into(),
            );
        }
        if self.rows == 0 {
            return Err("sem header rows must be > 0 (INV-03)".into());
        }
        if !two_axis
            && self
                .arts
                .iter()
                .any(|e| matches!(e, SemArticleTuple::TwoAxisEight(..)))
        {
            return Err("8-tuple arts require two-axis version".into());
        }
        if sum_rows != self.rows {
            return Err(format!(
                "sem header row conservation mismatch (INV-02): rows={} != sum(arts)={sum_rows}",
                self.rows
            ));
        }
        Ok(())
    }
}

fn aux_flag_on(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(s)) => !s.is_empty() && s != "false",
        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x != 0.0),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        Some(Value::Bool(true)) => true,
    }
}

/// Classifies an article's emitted `ksem-front` JSON rows into `ART_DEP_*` bitflags.
///
/// Duplicate-key obligation (INV-01/05): `rows` must come from a
/// duplicate-key-rejecting JSON parse (strict duplicate detection at every
/// object level). Plain `serde_json` parsing into `Value` is last-wins, so
/// `{"ok":false,"ok":true}` or `{"norm":["x"],"norm":[]}` would silently
/// classify Class-A and be sealed for stale reuse across a `rules_ver`
/// change. The same obligation covers the `_meta` header, manifest
/// rows/footers, and `RulesSnapshot` bodies (`norm_json`/`kb_json`) before
/// classification, sealing, or consumption; see `contracts/v1/sem_cache.md`.
pub fn classify_producer_rows_dep_flags(rows: &[Value]) -> u8 {
    if rows.is_empty() {
        return ART_DEP_HAS_FAIL;
    }
    let mut flags = ART_DEP_CLASS_A;
    for row in rows {
        if row.get("ok") != Some(&Value::Bool(true)) {
            flags |= ART_DEP_HAS_FAIL;
        }
        for field in PRODUCER_FALLBACK_FIELDS {
            match row.get(*field) {
                None | Some(Value::Null) => {}
                Some(Value::Array(arr)) if arr.is_empty() => {}
                Some(_) => flags |= ART_DEP_FALLBACK_HIT,
            }
        }
        for field in PRODUCER_FALLBACK_AUX_FIELDS {
            if aux_flag_on(row.get(*field)) {
                flags |= ART_DEP_FALLBACK_HIT;
            }
        }
    }
    flags
}

/// Computes the canonical `art_used_rules_hash` seal for an article's rows.
/// Mirrors the producer preimage (see `ART_USED_RULES_SEAL_DOMAIN`): sorted
/// de-duplicated `norm:`/`kb_term:` array labels plus `kb_rule:` label.
///
/// Pair contract: `dep_flags` must equal
/// `classify_producer_rows_dep_flags(rows)`. The flags are re-derived here and
/// any mismatch (including unknown bits) demotes to `unsealed`, so a caller
/// cannot obtain a seal/`none` token for an inconsistent `(rows, dep_flags)`
/// pair. Likewise any row without `ok: true` demotes to `unsealed`: a sealed
/// hash is exactly `ART_DEP_FALLBACK_HIT` with no failed row. Dependence the
/// label preimage cannot capture injectively (control-character or non-string
/// labels, non-array markers, truthy non-string `kb_rule`, or label-less
/// `via_fallback`/`rescued` markers) also demotes to `unsealed`, forcing a
/// conservative re-parse instead of sealing a possible collision.
pub fn compute_art_used_rules_hash(rows: &[Value], dep_flags: u8) -> String {
    if dep_flags != classify_producer_rows_dep_flags(rows) || dep_flags & ART_DEP_HAS_FAIL != 0 {
        return ART_USED_RULES_UNSEALED.into();
    }
    let mut used: Vec<String> = Vec::new();
    // Labels containing control characters (incl. newline) or non-string items
    // would make the newline-separated preimage non-injective; demote to
    // `unsealed` (conservative re-parse) instead of sealing a collision.
    let mut unsealable = false;
    for row in rows {
        for field in PRODUCER_FALLBACK_FIELDS {
            match row.get(*field) {
                None | Some(Value::Null) => {}
                Some(Value::Array(arr)) => {
                    for item in arr {
                        match item.as_str() {
                            Some(s) if !s.is_empty() && !s.chars().any(|c| c.is_control()) => {
                                used.push(format!("{field}:{s}"))
                            }
                            _ => unsealable = true,
                        }
                    }
                }
                // A non-array fallback marker is dependence the label preimage
                // cannot capture; sealing the remaining labels would collide
                // with rows lacking that dependence.
                Some(_) => unsealable = true,
            }
        }
        match row.get("kb_rule") {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) => {
                if !s.is_empty() && s != "false" {
                    if s.chars().any(|c| c.is_control()) {
                        unsealable = true;
                    } else {
                        used.push(format!("kb_rule:{s}"));
                    }
                }
            }
            // Truthy non-string `kb_rule` (e.g. a number) is uncaptured
            // dependence, same collision class as a non-array marker.
            Some(v) => {
                if aux_flag_on(Some(v)) {
                    unsealable = true;
                }
            }
        }
        // `via_fallback`/`rescued` mark fallback dependence without naming a
        // rule label, so no label preimage can capture them.
        for field in ["via_fallback", "rescued"] {
            if aux_flag_on(row.get(field)) {
                unsealable = true;
            }
        }
    }
    if unsealable
        || dep_flags & ART_DEP_HAS_FAIL != 0
        || rows.iter().any(|r| r.get("ok") != Some(&Value::Bool(true)))
    {
        return ART_USED_RULES_UNSEALED.into();
    }
    if used.is_empty() {
        return if dep_flags == ART_DEP_CLASS_A {
            ART_USED_RULES_NONE.into()
        } else {
            ART_USED_RULES_UNSEALED.into()
        };
    }
    used.sort();
    used.dedup();
    let mut h = Sha256::new();
    h.update(ART_USED_RULES_SEAL_DOMAIN.as_bytes());
    for u in &used {
        h.update(u.as_bytes());
        h.update(b"\n");
    }
    format!("sha256:{}", &hex_lower(&h.finalize())[..16])
}

/// Row entry in `sem/_manifest.jsonl` (`klaw-verify#35`, `klaw-store#18`, `klaw-lean4#1018`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SemManifestEntry {
    #[schemars(extend("minLength" = 1))]
    pub law_id: String,
    #[schemars(extend("pattern" = "^[0-9a-f]{64}$"))]
    pub sem_sha256: String,
    #[schemars(extend("minimum" = 1))]
    pub rows: u64,
    #[schemars(extend("minimum" = 1))]
    pub byte_len: u64,
}

/// Row entry in `shards/_manifest.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShardManifestEntry {
    #[schemars(extend("minLength" = 1))]
    pub shard_file: String,
    #[schemars(extend("pattern" = "^[0-9a-f]{64}$"))]
    pub sha256: String,
    #[schemars(extend("minimum" = 1))]
    pub rows: u64,
    #[schemars(extend("minimum" = 1))]
    pub byte_len: u64,
}

/// Final line footer of `sem/_manifest.jsonl` and `shards/_manifest.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MerkleManifestFooter {
    #[serde(rename = "_merkle_root")]
    #[schemars(extend("pattern" = "^[0-9a-f]{64}$"))]
    pub merkle_root: String,
    #[schemars(extend("minimum" = 1))]
    pub count: u64,
    #[schemars(extend("minimum" = 1))]
    pub total_rows: u64,
    #[schemars(extend("minimum" = 1))]
    pub total_bytes: u64,
}

/// Tagged envelope uniting all `sem_cache` v1.x records for JSON Schema & golden vector verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "record_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SemCacheContractRecord {
    SemMeta {
        header: SemMetaHeader,
    },
    SemManifestRow {
        entry: SemManifestEntry,
    },
    ShardManifestRow {
        entry: ShardManifestEntry,
    },
    /// Footer of `sem/_manifest.jsonl` (domain `SEM_MANIFEST_DOMAIN`).
    SemManifestFooter {
        footer: MerkleManifestFooter,
    },
    /// Footer of `shards/_manifest.jsonl` (domain `SHARDS_MANIFEST_DOMAIN`).
    ShardManifestFooter {
        footer: MerkleManifestFooter,
    },
    RulesSnapshot {
        snapshot: RulesSnapshot,
    },
}

/// Wire record of `sem/_rules_snap_<rules_ver>.json` (schema 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RulesSnapshot {
    #[schemars(extend("const" = 2))]
    pub schema: u64,
    #[schemars(extend("minLength" = 1))]
    pub rules_ver: String,
    #[schemars(extend("pattern" = "^[0-9a-f]{64}$"))]
    pub content_sha256: String,
    pub norm_json: Option<String>,
    pub kb_json: Option<String>,
}

/// Parses a rules-snapshot body rejecting duplicate JSON object keys at
/// every object level (INV-01/05). Plain `serde_json::from_str::<Value>`
/// is last-wins, so `{"k":1,"k":2}` would pass validation while consumers
/// with first-wins parsers derive different rules from the same snapshot;
/// the raw body string is available here, so `validate()` discharges the
/// duplicate-key obligation itself instead of delegating it.
fn parse_rules_body_strict(body: &str) -> Result<Value, String> {
    struct StrictValue(Value);

    impl<'de> serde::Deserialize<'de> for StrictValue {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = StrictValue;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("any JSON value without duplicate object keys")
                }

                fn visit_bool<E>(self, v: bool) -> Result<StrictValue, E> {
                    Ok(StrictValue(Value::Bool(v)))
                }
                fn visit_i64<E>(self, v: i64) -> Result<StrictValue, E> {
                    Ok(StrictValue(Value::Number(v.into())))
                }
                fn visit_u64<E>(self, v: u64) -> Result<StrictValue, E> {
                    Ok(StrictValue(Value::Number(v.into())))
                }
                fn visit_f64<E>(self, v: f64) -> Result<StrictValue, E>
                where
                    E: serde::de::Error,
                {
                    serde_json::Number::from_f64(v)
                        .map(|n| StrictValue(Value::Number(n)))
                        .ok_or_else(|| E::custom("non-finite JSON number"))
                }
                fn visit_str<E>(self, v: &str) -> Result<StrictValue, E> {
                    Ok(StrictValue(Value::String(v.to_owned())))
                }
                fn visit_string<E>(self, v: String) -> Result<StrictValue, E> {
                    Ok(StrictValue(Value::String(v)))
                }
                fn visit_none<E>(self) -> Result<StrictValue, E> {
                    Ok(StrictValue(Value::Null))
                }
                fn visit_unit<E>(self) -> Result<StrictValue, E> {
                    Ok(StrictValue(Value::Null))
                }
                fn visit_seq<A>(self, mut seq: A) -> Result<StrictValue, A::Error>
                where
                    A: serde::de::SeqAccess<'de>,
                {
                    let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                    while let Some(StrictValue(item)) = seq.next_element::<StrictValue>()? {
                        items.push(item);
                    }
                    Ok(StrictValue(Value::Array(items)))
                }
                fn visit_map<A>(self, mut map: A) -> Result<StrictValue, A::Error>
                where
                    A: serde::de::MapAccess<'de>,
                {
                    let mut object = serde_json::Map::new();
                    while let Some(key) = map.next_key::<String>()? {
                        if object.contains_key(&key) {
                            return Err(serde::de::Error::custom(format!(
                                "duplicate JSON object key: {key:?}"
                            )));
                        }
                        let StrictValue(value) = map.next_value::<StrictValue>()?;
                        object.insert(key, value);
                    }
                    Ok(StrictValue(Value::Object(object)))
                }
            }
            deserializer.deserialize_any(Visitor)
        }
    }

    let StrictValue(value) = serde_json::from_str::<StrictValue>(body).map_err(|e| {
        format!("rules snapshot body must be valid JSON without duplicate keys: {e}")
    })?;
    Ok(value)
}

impl RulesSnapshot {
    pub fn computed_content_sha256(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"klaw-rules-snap-v2\0");
        h.update((self.rules_ver.len() as u32).to_le_bytes());
        h.update(self.rules_ver.as_bytes());
        for part in [&self.norm_json, &self.kb_json] {
            match part {
                Some(v) => {
                    h.update([1u8]);
                    h.update((v.len() as u64).to_le_bytes());
                    h.update(v.as_bytes());
                }
                None => h.update([0u8]),
            }
        }
        hex_lower(&h.finalize())
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema != RULES_SNAPSHOT_SCHEMA {
            return Err(format!(
                "rules snapshot schema must be {RULES_SNAPSHOT_SCHEMA}"
            ));
        }
        if !is_safe_file_name_token(&self.rules_ver) {
            return Err("rules snapshot rules_ver must be a safe file-name token".into());
        }
        if self.norm_json.is_none() && self.kb_json.is_none() {
            return Err("rules snapshot must carry at least one rules body".into());
        }
        for body in [&self.norm_json, &self.kb_json].into_iter().flatten() {
            // Strict parse: duplicate keys at any object level are
            // rejected here, never collapsed last-wins (INV-01/05).
            let v = parse_rules_body_strict(body)?;
            if !matches!(&v, Value::Object(o) if !o.is_empty()) {
                return Err("rules snapshot body must be a non-empty JSON object".into());
            }
        }
        if self.rules_ver.len() == 16
            && self.rules_ver.bytes().all(|b| b.is_ascii_hexdigit())
            && !is_lower_hex(&self.rules_ver, 16)
        {
            return Err("rules snapshot rules_ver hex must be lowercase".into());
        }
        if self.content_sha256 != self.computed_content_sha256() {
            return Err("rules snapshot content_sha256 mismatch".into());
        }
        if is_lower_hex(&self.rules_ver, 16) {
            if self.norm_json.is_some() {
                return Err("16-hex rules_ver prohibits non-null norm_json".into());
            }
            let kb = self
                .kb_json
                .as_deref()
                .ok_or("16-hex rules_ver requires non-null kb_json")?;
            let mut h = Sha256::new();
            h.update(b":kb-term:");
            h.update(kb.as_bytes());
            if &hex_lower(&h.finalize())[..16] != self.rules_ver {
                return Err("rules snapshot kb_json hash mismatch rules_ver".into());
            }
        }
        Ok(())
    }
}

impl SemCacheContractRecord {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::SemMeta { header } => header.validate(),
            Self::SemManifestRow { entry } => {
                compute_sem_merkle_footer(std::slice::from_ref(entry)).map(|_| ())
            }
            Self::ShardManifestRow { entry } => {
                compute_shards_merkle_footer(std::slice::from_ref(entry)).map(|_| ())
            }
            Self::SemManifestFooter { footer } | Self::ShardManifestFooter { footer } => {
                footer.validate()
            }
            Self::RulesSnapshot { snapshot } => snapshot.validate(),
        }
    }
}

impl MerkleManifestFooter {
    pub fn validate(&self) -> Result<(), String> {
        if !is_lower_hex64(&self.merkle_root) {
            return Err("manifest footer `_merkle_root` must be 64 lowercase hex".into());
        }
        if self.count == 0 || self.total_bytes == 0 || self.total_rows == 0 {
            return Err("manifest footer count/total_bytes must be > 0 (INV-03)".into());
        }
        // Every manifest entry carries rows >= 1 and byte_len >= 1, so the
        // totals can never be smaller than the entry count (INV-02). The
        // recompute-from-rows obligation still binds the exact values.
        if self.count > self.total_rows || self.count > self.total_bytes {
            return Err("manifest footer count must not exceed total_rows/total_bytes".into());
        }
        Ok(())
    }
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Validates sorted `sem/_manifest.jsonl` entries and computes the canonical Merkle footer.
pub fn compute_sem_merkle_footer(
    entries: &[SemManifestEntry],
) -> Result<MerkleManifestFooter, String> {
    if entries.is_empty() {
        return Err("sem manifest entries must not be empty (INV-03)".into());
    }
    let mut h = Sha256::new();
    h.update(SEM_MANIFEST_DOMAIN.as_bytes());
    let mut total_rows = 0u64;
    let mut total_bytes = 0u64;
    let mut prev_id: Option<&str> = None;
    for e in entries {
        if e.law_id.starts_with('_')
            || !is_safe_file_name_token(&e.law_id)
            || e.byte_len == 0
            || e.rows == 0
        {
            return Err(format!("invalid sem manifest law_id: {:?}", e.law_id));
        }
        if let Some(p) = prev_id {
            if e.law_id.as_str() <= p {
                return Err(format!(
                    "sem manifest not strictly sorted: {} after {p}",
                    e.law_id
                ));
            }
        }
        prev_id = Some(&e.law_id);
        if !is_lower_hex64(&e.sem_sha256) {
            return Err(format!(
                "invalid sem_sha256 for {}: {:?}",
                e.law_id, e.sem_sha256
            ));
        }
        total_rows = total_rows
            .checked_add(e.rows)
            .ok_or("sem manifest total_rows overflow")?;
        total_bytes = total_bytes
            .checked_add(e.byte_len)
            .ok_or("sem manifest total_bytes overflow")?;
        h.update(
            format!(
                "{}\t{}\t{}\t{}\n",
                e.law_id, e.sem_sha256, e.rows, e.byte_len
            )
            .as_bytes(),
        );
    }
    Ok(MerkleManifestFooter {
        merkle_root: hex_lower(&h.finalize()),
        count: entries.len() as u64,
        total_rows,
        total_bytes,
    })
}

/// Validates sorted `shards/_manifest.jsonl` entries and computes the canonical Merkle footer.
pub fn compute_shards_merkle_footer(
    entries: &[ShardManifestEntry],
) -> Result<MerkleManifestFooter, String> {
    if entries.is_empty() {
        return Err("shards manifest entries must not be empty (INV-03)".into());
    }
    let mut h = Sha256::new();
    h.update(SHARDS_MANIFEST_DOMAIN.as_bytes());
    let mut total_rows = 0u64;
    let mut total_bytes = 0u64;
    let mut prev_name: Option<&str> = None;
    for e in entries {
        if !e.shard_file.ends_with(".jsonl")
            || e.shard_file.starts_with('_')
            || !is_safe_file_name_token(&e.shard_file)
            || e.byte_len == 0
            || e.rows == 0
            || !ALLOWED_SHARD_PREFIXES
                .iter()
                .any(|pfx| e.shard_file.starts_with(pfx))
        {
            return Err(format!(
                "invalid shard_file in manifest: {:?}",
                e.shard_file
            ));
        }
        if let Some(p) = prev_name {
            if e.shard_file.as_str() <= p {
                return Err(format!(
                    "shards manifest not strictly sorted: {} after {p}",
                    e.shard_file
                ));
            }
        }
        prev_name = Some(&e.shard_file);
        if !is_lower_hex64(&e.sha256) {
            return Err(format!(
                "invalid shard sha256 for {}: {:?}",
                e.shard_file, e.sha256
            ));
        }
        total_rows = total_rows
            .checked_add(e.rows)
            .ok_or("shards manifest total_rows overflow")?;
        total_bytes = total_bytes
            .checked_add(e.byte_len)
            .ok_or("shards manifest total_bytes overflow")?;
        h.update(
            format!(
                "{}\t{}\t{}\t{}\n",
                e.shard_file, e.sha256, e.rows, e.byte_len
            )
            .as_bytes(),
        );
    }
    Ok(MerkleManifestFooter {
        merkle_root: hex_lower(&h.finalize()),
        count: entries.len() as u64,
        total_rows,
        total_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn inv10_sem_meta_two_axis_and_legacy_six_tuple_controls() {
        let raw_v2 = json!({
            "_meta": true,
            "sha256": "1111111111111111111111111111111111111111111111111111111111111111",
            "version": "0123456789abcdef::fedcba9876543210",
            "code_ver": "0123456789abcdef",
            "rules_ver": "fedcba9876543210",
            "ast": "ast_sig_01",
            "rows": 4,
            "arts": [
                [0, 1000, "csig_a", "ssig_a", false, 2, 0, "none"],
                [1, 2000, "csig_c", "ssig_c", false, 1, 1, "sha256:0123456789abcdef"],
                [2, 3000, "csig_b", "ssig_b", false, 1, 2, "unsealed"]
            ]
        });
        let h_v2: SemMetaHeader = serde_json::from_value(raw_v2).expect("valid 8-tuple _meta");
        h_v2.validate().expect("v2 header must pass validation");
        assert!(h_v2.arts[0].is_reusable_on_rules_ver_change());
        assert!(!h_v2.arts[1].is_reusable_on_rules_ver_change());
        assert!(!h_v2.arts[2].is_reusable_on_rules_ver_change());

        let raw_v1 = json!({
            "_meta": true,
            "sha256": "2222222222222222222222222222222222222222222222222222222222222222",
            "version": "0123456789abcdef",
            "ast": "ast_sig_01",
            "rows": 2,
            "arts": [[0, 1000, "csig_leg", "ssig_leg", false, 2]]
        });
        let h_v1: SemMetaHeader =
            serde_json::from_value(raw_v1).expect("valid legacy 6-tuple _meta");
        h_v1.validate().expect("legacy header must pass validation");
        assert!(!h_v1.arts[0].is_reusable_on_rules_ver_change());

        let mut bad_axis = h_v2.clone();
        bad_axis.code_ver = Some("mismatch".into());
        assert!(bad_axis.validate().is_err());

        let mut bad_rows = h_v2.clone();
        bad_rows.rows = 99;
        assert!(bad_rows.validate().is_err());

        let mut bad_seal = h_v2.clone();
        bad_seal.arts[0] = SemArticleTuple::TwoAxisEight(
            0,
            1000,
            "csig_a".into(),
            "ssig_a".into(),
            false,
            2,
            ART_DEP_CLASS_A,
            String::new(),
        );
        assert!(bad_seal.validate().is_err());
        assert!(!bad_seal.arts[0].is_reusable_on_rules_ver_change());
    }

    #[test]
    fn inv10_producer_fallback_markers_and_merkle_manifests() {
        assert_eq!(
            classify_producer_rows_dep_flags(&[json!({"ok": true, "text": "primary"})]),
            ART_DEP_CLASS_A
        );
        assert_eq!(
            classify_producer_rows_dep_flags(&[json!({"ok": true, "norm": ["S:x->y"]})]),
            ART_DEP_FALLBACK_HIT
        );
        assert_eq!(
            classify_producer_rows_dep_flags(&[json!({"ok": true, "kb_term": ["N:a->b"]})]),
            ART_DEP_FALLBACK_HIT
        );
        assert_ne!(
            classify_producer_rows_dep_flags(&[json!({"text": "missing ok"})]),
            ART_DEP_CLASS_A
        );
        assert_ne!(classify_producer_rows_dep_flags(&[]), ART_DEP_CLASS_A);

        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let sem_entries = vec![
            SemManifestEntry {
                law_id: "001".into(),
                sem_sha256: sha_a.clone(),
                rows: 2,
                byte_len: 120,
            },
            SemManifestEntry {
                law_id: "002".into(),
                sem_sha256: sha_b.clone(),
                rows: 3,
                byte_len: 180,
            },
        ];
        let sem_footer = compute_sem_merkle_footer(&sem_entries).expect("valid sem manifest");
        assert_eq!(sem_footer.count, 2);
        assert_eq!(sem_footer.total_rows, 5);
        assert_eq!(sem_footer.total_bytes, 300);
        assert_eq!(sem_footer.merkle_root.len(), 64);

        let unsorted = vec![sem_entries[1].clone(), sem_entries[0].clone()];
        assert!(compute_sem_merkle_footer(&unsorted).is_err());
        assert!(compute_sem_merkle_footer(&[]).is_err());

        let ok_shards = vec![ShardManifestEntry {
            shard_file: "norm-000.jsonl".into(),
            sha256: sha_a.clone(),
            rows: 10,
            byte_len: 512,
        }];
        let shard_footer = compute_shards_merkle_footer(&ok_shards).expect("valid shard manifest");
        assert_ne!(
            sem_footer.merkle_root, shard_footer.merkle_root,
            "domain separation must prevent cross-manifest Merkle collisions"
        );

        let bad_prefix = vec![ShardManifestEntry {
            shard_file: "norms.jsonl".into(),
            sha256: sha_a,
            rows: 1,
            byte_len: 16,
        }];
        assert!(compute_shards_merkle_footer(&bad_prefix).is_err());
    }

    #[test]
    fn inv10_hardening_negative_controls() {
        // has_future producer spelling round-trips; legacy `volatile` is rejected.
        let raw = json!({"_meta":true,"sha256":"1".repeat(64),
            "version":"0123456789abcdef::fedcba9876543210",
            "code_ver":"0123456789abcdef","rules_ver":"fedcba9876543210",
            "ast":"a","rows":1,"has_future":true,
            "arts":[[0,1,"c","s",true,1,0,"none"]]});
        let h: SemMetaHeader = serde_json::from_value(raw.clone()).unwrap();
        h.validate().unwrap();
        let mut legacy = raw.clone();
        legacy
            .as_object_mut()
            .unwrap()
            .insert("volatile".into(), json!(true));
        assert!(serde_json::from_value::<SemMetaHeader>(legacy).is_err());

        let mut bad = h.clone();
        bad.rules_ver = Some(String::new());
        assert!(bad.validate().is_err());
        let mut bad = h.clone();
        bad.sha256 = "xyz".into();
        assert!(bad.validate().is_err());
        let mut bad = h.clone();
        bad.arts = vec![];
        assert!(bad.validate().is_err(), "arts empty with rows>0");
        let mut bad = h.clone();
        bad.arts = vec![
            SemArticleTuple::TwoAxisEight(0, 1, "c".into(), "s".into(), false, 0, 0, "none".into()),
            SemArticleTuple::TwoAxisEight(0, 2, "c".into(), "s".into(), false, 1, 0, "none".into()),
        ];
        assert!(bad.validate().is_err(), "duplicate pos");
        let mut bad = h.clone();
        bad.arts = vec![SemArticleTuple::TwoAxisEight(
            0,
            1,
            "c".into(),
            "s".into(),
            false,
            1,
            0,
            "unsealed".into(),
        )];
        assert!(bad.validate().is_err(), "flags=0 with unsealed");
        let mut bad = h.clone();
        bad.arts = vec![SemArticleTuple::LegacySix(
            0,
            1,
            "".into(),
            "s".into(),
            false,
            1,
        )];
        assert!(bad.validate().is_err(), "legacy empty csig");

        // Auxiliary fallback markers classify non-Class-A and seal canonically.
        for row in [
            json!({"ok":true,"via_fallback":true}),
            json!({"ok":true,"kb_rule":"R1"}),
            json!({"ok":true,"rescued":true}),
        ] {
            assert_eq!(
                classify_producer_rows_dep_flags(&[row]),
                ART_DEP_FALLBACK_HIT
            );
        }
        assert_eq!(
            classify_producer_rows_dep_flags(&[json!({"ok":true,"kb_rule":"false"})]),
            ART_DEP_CLASS_A
        );
        let seal = compute_art_used_rules_hash(
            &[json!({"ok":true,"kb_rule":"R1","norm":["N1"]})],
            ART_DEP_FALLBACK_HIT,
        );
        assert!(seal.starts_with("sha256:") && seal.len() == 23);
        assert_eq!(
            compute_art_used_rules_hash(&[json!({"ok":true})], 0),
            "none"
        );
        assert_eq!(
            compute_art_used_rules_hash(&[json!({"ok":false})], ART_DEP_HAS_FAIL),
            "unsealed"
        );

        // Merkle preimage injection via tab/newline/slash in ids is rejected.
        for id in ["a\tb", "a\nb", "a/b", "..", "a b"] {
            let e = vec![SemManifestEntry {
                law_id: id.into(),
                sem_sha256: "a".repeat(64),
                rows: 1,
                byte_len: 1,
            }];
            assert!(compute_sem_merkle_footer(&e).is_err(), "law_id {id:?}");
        }
        let e = vec![ShardManifestEntry {
            shard_file: "norm-../x.jsonl".into(),
            sha256: "a".repeat(64),
            rows: 1,
            byte_len: 1,
        }];
        assert!(compute_shards_merkle_footer(&e).is_err());
    }

    #[test]
    fn inv10_seal_pair_contract_and_failed_row_controls() {
        // Positive: consistent fallback-hit pair seals; Class-A pair is `none`.
        let labelled = [json!({"ok": true, "norm": ["a"]})];
        let seal = compute_art_used_rules_hash(&labelled, ART_DEP_FALLBACK_HIT);
        assert!(seal.starts_with("sha256:"));
        assert_eq!(
            compute_art_used_rules_hash(&[json!({"ok": true})], 0),
            "none"
        );
        // Negative: dep_flags is not ignored once labels exist; every
        // inconsistent pair demotes to `unsealed` instead of sealing.
        for flags in [
            ART_DEP_CLASS_A,
            ART_DEP_HAS_FAIL,
            ART_DEP_FALLBACK_HIT | ART_DEP_HAS_FAIL,
            4,
        ] {
            assert_eq!(
                compute_art_used_rules_hash(&labelled, flags),
                ART_USED_RULES_UNSEALED,
                "labelled rows with dep_flags={flags} must not seal"
            );
        }
        // Negative: a mixed article (failed row + labelled ok row, flags 3)
        // demotes to `unsealed`, never a seal.
        let mixed = [json!({"ok": false}), json!({"ok": true, "norm": ["N1"]})];
        assert_eq!(
            classify_producer_rows_dep_flags(&mixed),
            ART_DEP_FALLBACK_HIT | ART_DEP_HAS_FAIL
        );
        assert_eq!(
            compute_art_used_rules_hash(&mixed, ART_DEP_FALLBACK_HIT | ART_DEP_HAS_FAIL),
            ART_USED_RULES_UNSEALED
        );
        // Header pair contract: flags 3 with a seal is rejected, flags 3 with
        // `unsealed` and flags 1 with a seal pass.
        let header = |flags: u8, seal: &str| SemMetaHeader {
            is_meta: true,
            sha256: "1".repeat(64),
            version: "0123456789abcdef::fedcba9876543210".into(),
            code_ver: Some("0123456789abcdef".into()),
            rules_ver: Some("fedcba9876543210".into()),
            ast: "a".into(),
            rows: 1,
            has_future: None,
            arts: vec![SemArticleTuple::TwoAxisEight(
                0,
                1,
                "c".into(),
                "s".into(),
                false,
                1,
                flags,
                seal.into(),
            )],
        };
        header(ART_DEP_FALLBACK_HIT, "sha256:0123456789abcdef")
            .validate()
            .unwrap();
        header(
            ART_DEP_FALLBACK_HIT | ART_DEP_HAS_FAIL,
            ART_USED_RULES_UNSEALED,
        )
        .validate()
        .unwrap();
        assert!(
            header(
                ART_DEP_FALLBACK_HIT | ART_DEP_HAS_FAIL,
                "sha256:0123456789abcdef"
            )
            .validate()
            .is_err(),
            "seal with failed-row flag must be rejected"
        );
        // RulesSnapshot rules_ver "." alone is rejected like other path tokens.
        let mut snap = RulesSnapshot {
            schema: RULES_SNAPSHOT_SCHEMA,
            rules_ver: "legacy-token".into(),
            content_sha256: String::new(),
            norm_json: Some("{\"k\":1}".into()),
            kb_json: None,
        };
        snap.content_sha256 = snap.computed_content_sha256();
        snap.validate().unwrap();
        snap.rules_ver = ".".into();
        snap.content_sha256 = snap.computed_content_sha256();
        assert!(snap.validate().is_err(), "rules_ver '.' rejected");
        // Uppercase/mixed-case 16-hex rules_ver must not evade the binding.
        for ver in ["FE6ED648C598F094", "fe6ed648C598f094"] {
            snap.rules_ver = ver.into();
            snap.content_sha256 = snap.computed_content_sha256();
            assert!(snap.validate().is_err(), "rules_ver {ver} rejected");
        }
        // Vacuous bodies (null/scalar/empty object/array) are not rules bodies.
        snap.rules_ver = "legacy-token".into();
        for body in ["null", "123", "\"x\"", "true", "[]", "{}"] {
            snap.norm_json = Some(body.into());
            snap.content_sha256 = snap.computed_content_sha256();
            assert!(snap.validate().is_err(), "vacuous body {body} rejected");
        }
        snap.norm_json = Some("{\"k\":1}".into());
        snap.content_sha256 = snap.computed_content_sha256();
        snap.validate().unwrap();
    }

    #[test]
    fn inv10_final_review_controls() {
        // Footer totals: every entry has rows >= 1 and byte_len >= 1, so
        // count <= total_rows and count <= total_bytes by construction.
        let footer = |count, total_rows, total_bytes| MerkleManifestFooter {
            merkle_root: "a".repeat(64),
            count,
            total_rows,
            total_bytes,
        };
        footer(1, 1, 1).validate().unwrap();
        footer(2, 5, 300).validate().unwrap();
        assert!(footer(10, 1, 100).validate().is_err(), "count > total_rows");
        assert!(
            footer(10, 100, 1).validate().is_err(),
            "count > total_bytes"
        );

        // Safe file-name tokens reject platform-reserved characters, not
        // just whitespace/control/slash (positive controls: plain tokens).
        let mut snap = RulesSnapshot {
            schema: RULES_SNAPSHOT_SCHEMA,
            rules_ver: "legacy-token_1".into(),
            content_sha256: String::new(),
            norm_json: Some("{\"k\":1}".into()),
            kb_json: None,
        };
        snap.content_sha256 = snap.computed_content_sha256();
        snap.validate().unwrap();
        for ver in ["a:b*c?d|e", "a\"b", "a<b>c", "a:b"] {
            snap.rules_ver = ver.into();
            snap.content_sha256 = snap.computed_content_sha256();
            assert!(snap.validate().is_err(), "rules_ver {ver:?} rejected");
        }
        for id in ["a:b", "a*b", "a?b", "a|b", "a\"b", "a<b", "a>b"] {
            let e = vec![SemManifestEntry {
                law_id: id.into(),
                sem_sha256: "a".repeat(64),
                rows: 1,
                byte_len: 1,
            }];
            assert!(compute_sem_merkle_footer(&e).is_err(), "law_id {id:?}");
        }
        let e = vec![ShardManifestEntry {
            shard_file: "norm-a:b.jsonl".into(),
            sha256: "a".repeat(64),
            rows: 1,
            byte_len: 1,
        }];
        assert!(
            compute_shards_merkle_footer(&e).is_err(),
            "shard reserved char"
        );
        // Positive: ordinary shard file name still validates.
        let e = vec![ShardManifestEntry {
            shard_file: "norm-000.jsonl".into(),
            sha256: "a".repeat(64),
            rows: 1,
            byte_len: 1,
        }];
        compute_shards_merkle_footer(&e).unwrap();
    }

    #[test]
    fn inv10_postmerge_residual_controls() {
        // Duplicate keys in a snapshot body are rejected by validate()
        // itself (top level, nested, in arrays, and escape-aliased), even
        // with content_sha256 recomputed; the non-duplicate body passes.
        let mut snap = RulesSnapshot {
            schema: RULES_SNAPSHOT_SCHEMA,
            rules_ver: "legacy-token".into(),
            content_sha256: String::new(),
            norm_json: Some("{\"k\":1,\"a\":{\"x\":1,\"y\":2}}".into()),
            kb_json: None,
        };
        snap.content_sha256 = snap.computed_content_sha256();
        snap.validate().unwrap();
        for body in [
            "{\"k\":1,\"k\":2}",
            "{\"a\":{\"x\":1,\"x\":2}}",
            "{\"a\":[{\"x\":1,\"x\":2}]}",
            "{\"k\":1,\"\\u006b\":2}",
        ] {
            snap.norm_json = Some(body.into());
            snap.content_sha256 = snap.computed_content_sha256();
            assert!(
                snap.validate().is_err(),
                "duplicate-key body {body} rejected"
            );
        }
        // Deeply nested bodies error out, never stack-overflow.
        snap.norm_json = Some(format!(
            "{{\"a\":{}}}",
            "[".repeat(500) + &"]".repeat(500)
        ));
        snap.content_sha256 = snap.computed_content_sha256();
        assert!(snap.validate().is_err(), "deep nesting rejected");
        // kb_json is held to the same strict parse.
        snap.norm_json = None;
        snap.kb_json = Some("{\"k\":1,\"k\":2}".into());
        snap.content_sha256 = snap.computed_content_sha256();
        assert!(snap.validate().is_err(), "duplicate-key kb_json rejected");

        // Safe file-name tokens: Windows reserved stems (any case, with
        // extension), leading/trailing dots, and over-length tokens are
        // rejected; ordinary ids and the length boundary pass.
        let entry = |id: String| {
            vec![SemManifestEntry {
                law_id: id,
                sem_sha256: "a".repeat(64),
                rows: 1,
                byte_len: 1,
            }]
        };
        for id in [
            "CON",
            "con",
            "PRN",
            "AUX",
            "NUL",
            "COM1",
            "lpt9",
            "COM¹",
            "com²",
            "COM³",
            "LPT¹",
            "lpt²",
            "LPT³",
            "con.jsonl",
            "COM1.txt",
            "com².jsonl",
            "lpt¹.txt",
            "a.",
            ".hidden",
            ".a",
        ] {
            assert!(
                compute_sem_merkle_footer(&entry(id.into())).is_err(),
                "law_id {id:?} rejected"
            );
        }
        assert!(compute_sem_merkle_footer(&entry("a".repeat(300))).is_err());
        assert!(
            compute_sem_merkle_footer(&entry("a".repeat(MAX_SAFE_FILE_NAME_TOKEN_BYTES + 1)))
                .is_err()
        );
        compute_sem_merkle_footer(&entry("a".repeat(MAX_SAFE_FILE_NAME_TOKEN_BYTES))).unwrap();
        compute_sem_merkle_footer(&entry("console".into())).unwrap();
        compute_sem_merkle_footer(&entry("com10".into())).unwrap();
        // Superscript forms are reserved only for 1-3 as the whole stem:
        // a longer stem or superscript 4 is an ordinary token.
        compute_sem_merkle_footer(&entry("com¹0".into())).unwrap();
        compute_sem_merkle_footer(&entry("com⁴".into())).unwrap();
        // rules_ver and shard_file share the same token rule.
        snap.kb_json = None;
        snap.norm_json = Some("{\"k\":1}".into());
        snap.rules_ver = "CON".into();
        snap.content_sha256 = snap.computed_content_sha256();
        assert!(snap.validate().is_err(), "reserved rules_ver rejected");
        let shard = vec![ShardManifestEntry {
            shard_file: "norm-CON.jsonl".into(),
            sha256: "a".repeat(64),
            rows: 1,
            byte_len: 1,
        }];
        // Stem is `norm-CON`, not a reserved device name: still legal.
        compute_shards_merkle_footer(&shard).unwrap();
    }

    #[test]
    fn inv10_golden_vector_validates_and_merkle_roots_recompute() {
        let content = include_str!("../../../vectors/v1/sem_cache.jsonl");
        let mut sem_rows = Vec::new();
        let mut shard_rows = Vec::new();
        let mut sem_footer = None;
        let mut shard_footer = None;
        for line in content.lines().skip(1).filter(|l| !l.trim().is_empty()) {
            let rec: SemCacheContractRecord = serde_json::from_str(line).unwrap();
            rec.validate().unwrap();
            match rec {
                SemCacheContractRecord::SemManifestRow { entry } => sem_rows.push(entry),
                SemCacheContractRecord::ShardManifestRow { entry } => shard_rows.push(entry),
                SemCacheContractRecord::SemManifestFooter { footer } => sem_footer = Some(footer),
                SemCacheContractRecord::ShardManifestFooter { footer } => {
                    shard_footer = Some(footer)
                }
                SemCacheContractRecord::SemMeta { .. }
                | SemCacheContractRecord::RulesSnapshot { .. } => {}
            }
        }
        assert_eq!(
            compute_sem_merkle_footer(&sem_rows).unwrap(),
            sem_footer.unwrap()
        );
        assert_eq!(
            compute_shards_merkle_footer(&shard_rows).unwrap(),
            shard_footer.unwrap()
        );
    }

    #[test]
    fn inv10_round1_review_controls() {
        // has_future iff arts future, both directions.
        let base = json!({"_meta":true,"sha256":"1".repeat(64),
            "version":"0123456789abcdef::fedcba9876543210",
            "code_ver":"0123456789abcdef","rules_ver":"fedcba9876543210",
            "ast":"a","rows":1,"arts":[[0,1,"c","s",true,1,0,"none"]]});
        let h: SemMetaHeader = serde_json::from_value(base.clone()).unwrap();
        assert!(h.validate().is_err(), "future art without has_future");
        let mut ok = base.clone();
        ok.as_object_mut()
            .unwrap()
            .insert("has_future".into(), json!(true));
        serde_json::from_value::<SemMetaHeader>(ok.clone())
            .unwrap()
            .validate()
            .unwrap();
        // Reverse direction: has_future=true but no future art.
        let mut bad = ok.clone();
        bad["arts"] = json!([[0, 1, "c", "s", false, 1, 0, "none"]]);
        assert!(
            serde_json::from_value::<SemMetaHeader>(bad)
                .unwrap()
                .validate()
                .is_err(),
            "has_future without future art"
        );
        // Legacy 6-tuple future art is cross-checked the same way.
        let mut legacy = base.clone();
        legacy["version"] = json!("0123456789abcdef");
        legacy.as_object_mut().unwrap().remove("code_ver");
        legacy.as_object_mut().unwrap().remove("rules_ver");
        legacy["arts"] = json!([[0, 1, "c", "s", true, 1]]);
        assert!(
            serde_json::from_value::<SemMetaHeader>(legacy.clone())
                .unwrap()
                .validate()
                .is_err(),
            "legacy future art without has_future"
        );
        legacy
            .as_object_mut()
            .unwrap()
            .insert("has_future".into(), json!(true));
        serde_json::from_value::<SemMetaHeader>(legacy)
            .unwrap()
            .validate()
            .unwrap();
        // Shape: zero-row art, zero header rows, 8-tuple on single-axis version.
        let mut bad = ok.clone();
        bad["arts"] = json!([
            [0, 1, "c", "s", true, 0, 0, "none"],
            [1, 2, "c", "s", false, 1, 0, "none"]
        ]);
        assert!(
            serde_json::from_value::<SemMetaHeader>(bad)
                .unwrap()
                .validate()
                .is_err(),
            "zero-row art"
        );
        let mut bad = ok.clone();
        bad["rows"] = json!(0);
        bad["arts"] = json!([]);
        bad.as_object_mut().unwrap().remove("has_future");
        assert!(
            serde_json::from_value::<SemMetaHeader>(bad)
                .unwrap()
                .validate()
                .is_err(),
            "rows=0"
        );
        let mut bad = ok;
        bad["version"] = json!("0123456789abcdef");
        bad.as_object_mut().unwrap().remove("code_ver");
        bad.as_object_mut().unwrap().remove("rules_ver");
        assert!(
            serde_json::from_value::<SemMetaHeader>(bad)
                .unwrap()
                .validate()
                .is_err(),
            "8-tuple single-axis"
        );

        // Seal preimage injection demotes to unsealed, no collision.
        let a = compute_art_used_rules_hash(&[json!({"ok":true,"norm":["a\nnorm:b"]})], 1);
        let b = compute_art_used_rules_hash(&[json!({"ok":true,"norm":["a","b"]})], 1);
        assert_eq!(a, "unsealed");
        assert_ne!(a, b);
        assert_eq!(
            compute_art_used_rules_hash(&[json!({"ok":true,"norm":[1]})], 1),
            "unsealed"
        );
        // Uncaptured dependence alongside sealable labels must not seal:
        // each of these would otherwise collide with plain `norm:["a"]`.
        for row in [
            json!({"ok":true,"norm":["a"],"kb_rule":123}),
            json!({"ok":true,"norm":["a"],"via_fallback":true}),
            json!({"ok":true,"norm":["a"],"rescued":true}),
            json!({"ok":true,"kb_term":["a"],"norm":"x"}),
            json!({"ok":true,"norm":["a"],"kb_rule":"R\nnorm:x"}),
        ] {
            assert_eq!(compute_art_used_rules_hash(&[row], 1), "unsealed");
        }
        assert_ne!(
            compute_art_used_rules_hash(&[json!({"ok":true,"norm":["a"]})], 1),
            "unsealed",
            "positive control: plain label still seals"
        );
        // Manifest ids: `.` and backslash are rejected like `/` and `..`.
        for id in [".", "a\\b"] {
            let e = vec![SemManifestEntry {
                law_id: id.into(),
                sem_sha256: "a".repeat(64),
                rows: 1,
                byte_len: 1,
            }];
            assert!(compute_sem_merkle_footer(&e).is_err(), "law_id {id:?}");
        }
        let e = vec![ShardManifestEntry {
            shard_file: "norm-\\evil.jsonl".into(),
            sha256: "a".repeat(64),
            rows: 1,
            byte_len: 1,
        }];
        assert!(compute_shards_merkle_footer(&e).is_err(), "shard backslash");
        // Footer with zero total_rows is a vacuous pass (INV-03).
        let footer = MerkleManifestFooter {
            merkle_root: "a".repeat(64),
            count: 1,
            total_rows: 0,
            total_bytes: 1,
        };
        assert!(footer.validate().is_err(), "footer total_rows=0");

        // Rules snapshot canonical type validates content binding.
        let kb = "{\"rules\":[]}";
        let mut h = Sha256::new();
        h.update(b":kb-term:");
        h.update(kb.as_bytes());
        let rv = hex_lower(&h.finalize())[..16].to_string();
        let mut snap = RulesSnapshot {
            schema: RULES_SNAPSHOT_SCHEMA,
            rules_ver: rv,
            content_sha256: String::new(),
            norm_json: None,
            kb_json: Some(kb.into()),
        };
        snap.content_sha256 = snap.computed_content_sha256();
        snap.validate().unwrap();
        let mut bad = snap.clone();
        bad.kb_json = Some("{}".into());
        assert!(bad.validate().is_err());
        // Isolate the kb-hash binding: recompute content hash after tampering.
        bad.content_sha256 = bad.computed_content_sha256();
        assert!(
            bad.validate().is_err(),
            "kb_json must hash back to rules_ver"
        );
        let mut bad = snap.clone();
        bad.schema = 1;
        assert!(bad.validate().is_err(), "schema must be 2");
        let mut bad = snap.clone();
        bad.norm_json = Some("{}".into());
        bad.content_sha256 = bad.computed_content_sha256();
        assert!(
            bad.validate().is_err(),
            "16-hex rules_ver prohibits norm_json"
        );
        let mut bad = snap.clone();
        bad.kb_json = None;
        bad.content_sha256 = bad.computed_content_sha256();
        assert!(bad.validate().is_err(), "empty snapshot rejected");
        let mut bad = snap;
        bad.rules_ver = "../x".into();
        bad.content_sha256 = bad.computed_content_sha256();
        assert!(bad.validate().is_err(), "rules_ver filename token");
    }

    #[test]
    fn inv10_sem_cache_schema_strength_controls() {
        let schema =
            serde_json::to_value(crate::schema_v1_for::<SemCacheContractRecord>()).unwrap();
        assert_eq!(
            schema["$schema"],
            json!("http://json-schema.org/draft-07/schema#")
        );
        assert!(schema.get("$defs").is_none(), "2020-12 $defs leaked");
        let defs = &schema["definitions"];

        // `_meta` is pinned to const true, hashes/versions carry patterns,
        // and row bounds carry the validator's minimum of 1 (#32).
        let meta = &defs["SemMetaHeader"]["properties"];
        assert_eq!(meta["_meta"], json!({"const": true, "type": "boolean"}));
        assert_eq!(meta["sha256"]["pattern"], json!("^[0-9a-f]{64}$"));
        assert_eq!(
            meta["version"]["pattern"],
            json!("^[0-9a-f]{16}(::[0-9a-f]{16})?$")
        );
        assert_eq!(meta["code_ver"]["pattern"], json!("^[0-9a-f]{16}$"));
        assert_eq!(meta["rules_ver"]["pattern"], json!("^[0-9a-f]{16}$"));
        assert_eq!(meta["rows"]["minimum"], json!(1));
        assert_eq!(meta["has_future"]["enum"], json!([true, null]));
        assert_eq!(meta["arts"]["minItems"], json!(1));
        let meta_req: Vec<&str> = defs["SemMetaHeader"]["required"]
            .as_array()
            .expect("SemMetaHeader.required array")
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for req_field in ["_meta", "sha256", "version", "ast", "rows", "arts"] {
            assert!(
                meta_req.contains(&req_field),
                "SemMetaHeader.required must include {req_field:?}, got {meta_req:?}"
            );
        }
        for opt_field in ["code_ver", "rules_ver", "has_future"] {
            assert!(
                !meta_req.contains(&opt_field),
                "SemMetaHeader.required must not include optional {opt_field:?}"
            );
        }

        // Tuple shapes: legacy 6-tuple and 8-tuple with flag cap, seal
        // pattern, and the five valid flag/seal pairs.
        let tuple = &defs["SemArticleTuple"];
        let any_of = tuple["anyOf"].as_array().unwrap();
        assert_eq!(any_of.len(), 2);
        let legacy = any_of
            .iter()
            .find(|b| b["maxItems"] == json!(6))
            .expect("legacy 6-tuple branch missing");
        let eight = any_of
            .iter()
            .find(|b| b["maxItems"] == json!(8))
            .expect("8-tuple branch missing");
        let legacy_items = legacy["items"].as_array().unwrap();
        assert_eq!(legacy["minItems"], json!(6));
        assert_eq!(legacy_items.len(), 6);
        assert_eq!(legacy_items[5]["minimum"], json!(1));
        let eight_items = eight["items"].as_array().unwrap();
        assert_eq!(eight["minItems"], json!(8));
        assert_eq!(eight_items.len(), 8);
        assert_eq!(eight_items[5]["minimum"], json!(1));
        assert_eq!(eight_items[6]["minimum"], json!(0));
        assert_eq!(eight_items[6]["maximum"], json!(3));
        assert_eq!(
            eight_items[7]["pattern"],
            json!("^(none|unsealed|sha256:[0-9a-f]{16})$")
        );
        let pairs = eight["oneOf"].as_array().unwrap();
        assert_eq!(pairs.len(), 5);
        let keys: Vec<(u8, Option<String>, Option<String>)> = pairs
            .iter()
            .map(|branch| {
                let items = branch["items"].as_array().unwrap();
                assert_eq!(items.len(), 8);
                (
                    items[6]["const"].as_u64().unwrap() as u8,
                    items[7]["const"].as_str().map(String::from),
                    items[7]["pattern"].as_str().map(String::from),
                )
            })
            .collect();
        assert_eq!(
            keys,
            vec![
                (0, Some("none".into()), None),
                (1, Some("unsealed".into()), None),
                (1, None, Some("^sha256:[0-9a-f]{16}$".into())),
                (2, Some("unsealed".into()), None),
                (3, Some("unsealed".into()), None),
            ]
        );

        let footer = &defs["MerkleManifestFooter"]["properties"];
        assert_eq!(footer["_merkle_root"]["pattern"], json!("^[0-9a-f]{64}$"));
        assert_eq!(footer["count"]["minimum"], json!(1));
        assert_eq!(footer["total_rows"]["minimum"], json!(1));
        assert_eq!(footer["total_bytes"]["minimum"], json!(1));
        let sem_row = &defs["SemManifestEntry"]["properties"];
        assert_eq!(sem_row["sem_sha256"]["pattern"], json!("^[0-9a-f]{64}$"));
        assert_eq!(sem_row["rows"]["minimum"], json!(1));
        assert_eq!(sem_row["byte_len"]["minimum"], json!(1));
        let shard_row = &defs["ShardManifestEntry"]["properties"];
        assert_eq!(shard_row["sha256"]["pattern"], json!("^[0-9a-f]{64}$"));
        assert_eq!(shard_row["rows"]["minimum"], json!(1));
        assert_eq!(shard_row["byte_len"]["minimum"], json!(1));
        let snapshot = &defs["RulesSnapshot"]["properties"];
        assert_eq!(snapshot["schema"]["const"], json!(RULES_SNAPSHOT_SCHEMA));
        assert_eq!(
            snapshot["content_sha256"]["pattern"],
            json!("^[0-9a-f]{64}$")
        );
        assert_eq!(snapshot["rules_ver"]["minLength"], json!(1));

        // Positive/negative semantic contrast: the strengthened schema
        // bounds mirror what validate() enforces per record.
        let raw = json!({
            "_meta": true,
            "sha256": "1".repeat(64),
            "version": "0123456789abcdef::fedcba9876543210",
            "code_ver": "0123456789abcdef",
            "rules_ver": "fedcba9876543210",
            "ast": "a",
            "rows": 1,
            "arts": [[0, 1, "c", "s", false, 1, 0, "none"]]
        });
        serde_json::from_value::<SemMetaHeader>(raw.clone())
            .unwrap()
            .validate()
            .unwrap();
        for (field, bad_value) in [
            ("_meta", json!(false)),
            ("has_future", json!(false)),
            ("rows", json!(0)),
        ] {
            let mut bad = raw.clone();
            bad[field] = bad_value;
            assert!(
                serde_json::from_value::<SemMetaHeader>(bad)
                    .unwrap()
                    .validate()
                    .is_err(),
                "{field} negative control must be rejected"
            );
        }
        for bad_art in [
            json!([[0, 1, "c", "s", false, 1, 4, "unsealed"]]),
            json!([[0, 1, "c", "s", false, 1, 3, "sha256:0123456789abcdef"]]),
            json!([[0, 1, "c", "s", false, 1, 0, "deadbeef"]]),
            json!([[0, 1, "c", "s", false, 0, 0, "none"]]),
        ] {
            let mut bad = raw.clone();
            bad["arts"] = bad_art.clone();
            assert!(
                serde_json::from_value::<SemMetaHeader>(bad)
                    .unwrap()
                    .validate()
                    .is_err(),
                "art negative control {bad_art} must be rejected"
            );
        }
        let mut missing_arts = raw.clone();
        missing_arts.as_object_mut().unwrap().remove("arts");
        assert!(
            serde_json::from_value::<SemMetaHeader>(missing_arts).is_err(),
            "omitted `arts` key must be rejected instead of defaulting to empty Vec"
        );
        let mut empty_arts_struct: SemMetaHeader = serde_json::from_value(raw).unwrap();
        empty_arts_struct.arts.clear();
        let serialized_empty = serde_json::to_value(&empty_arts_struct).unwrap();
        assert_eq!(
            serialized_empty.get("arts"),
            Some(&json!([])),
            "empty `arts` must serialize as `[]` so schema `minItems: 1` is never bypassed"
        );
        assert!(empty_arts_struct.validate().is_err());
    }

    #[test]
    fn inv10_golden_vector_legacy_and_failed_unsealed_controls() {
        let content = include_str!("../../../vectors/v1/sem_cache.jsonl");
        let headers: Vec<SemMetaHeader> = content
            .lines()
            .skip(1)
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| serde_json::from_str::<SemCacheContractRecord>(l).ok())
            .filter_map(|rec| match rec {
                SemCacheContractRecord::SemMeta { header } => Some(header),
                _ => None,
            })
            .collect();
        assert_eq!(headers.len(), 3, "expected 3 sem_meta golden vectors");

        // Legacy 6-tuple header (single-axis version) never qualifies as
        // Class-A reusable across a rules_ver change.
        let legacy = headers
            .iter()
            .find(|h| {
                h.arts
                    .iter()
                    .all(|a| matches!(a, SemArticleTuple::LegacySix(..)))
            })
            .expect("legacy 6-tuple sem_meta golden vector missing");
        legacy.validate().unwrap();
        assert!(!legacy.version.contains("::"));
        assert!(legacy
            .arts
            .iter()
            .all(|a| !a.is_reusable_on_rules_ver_change()));

        // Failed / unsealed 8-tuple header: `art_dep_flags` 2 (failed row)
        // and 3 (fallback hit + failed row) both paired with `unsealed`.
        let failed_unsealed = headers
            .iter()
            .find(|h| {
                h.arts.iter().any(|a| {
                    matches!(
                        a,
                        SemArticleTuple::TwoAxisEight(_, _, _, _, _, _, flags, seal)
                            if *flags & ART_DEP_HAS_FAIL != 0 && seal == ART_USED_RULES_UNSEALED
                    )
                })
            })
            .expect("failed/unsealed sem_meta golden vector missing");
        failed_unsealed.validate().unwrap();
        assert!(failed_unsealed
            .arts
            .iter()
            .all(|a| !a.is_reusable_on_rules_ver_change()));
        assert!(failed_unsealed.arts.iter().any(|a| matches!(
            a,
            SemArticleTuple::TwoAxisEight(_, _, _, _, _, _, flags, _)
                if *flags == ART_DEP_HAS_FAIL
        )));
        assert!(failed_unsealed.arts.iter().any(|a| matches!(
            a,
            SemArticleTuple::TwoAxisEight(_, _, _, _, _, _, flags, _)
                if *flags == (ART_DEP_FALLBACK_HIT | ART_DEP_HAS_FAIL)
        )));

        // Negative controls: the legacy shape only validates on a single-axis
        // version, a failed slice may not carry a sealed hash, and legacy
        // tokens still require non-empty csig/ssig.
        let mut legacy_8_on_single_axis = legacy.clone();
        legacy_8_on_single_axis.arts = vec![SemArticleTuple::TwoAxisEight(
            0,
            1000,
            "csig_leg".into(),
            "ssig_leg".into(),
            false,
            2,
            0,
            "none".into(),
        )];
        assert!(legacy_8_on_single_axis.validate().is_err());

        let mut sealed_failed = failed_unsealed.clone();
        sealed_failed.arts = vec![SemArticleTuple::TwoAxisEight(
            0,
            1000,
            "csig_fail".into(),
            "ssig_fail".into(),
            false,
            3,
            3,
            "sha256:0123456789abcdef".into(),
        )];
        assert!(sealed_failed.validate().is_err());

        let mut legacy_empty_sig = legacy.clone();
        legacy_empty_sig.arts = vec![SemArticleTuple::LegacySix(
            0,
            1000,
            "".into(),
            "ssig_leg".into(),
            false,
            2,
        )];
        assert!(legacy_empty_sig.validate().is_err());
    }
}
