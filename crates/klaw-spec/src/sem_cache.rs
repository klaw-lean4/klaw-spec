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

/// Producer fallback rescue fields emitted by `ksem-front` on rescued rows.
pub const PRODUCER_FALLBACK_FIELDS: &[&str] = &["norm", "kb_term"];

/// Domain separators for `sem/_manifest.jsonl` and `shards/_manifest.jsonl` Merkle roots.
pub const SEM_MANIFEST_DOMAIN: &str = "klaw-sem-manifest-v1\n";
pub const SHARDS_MANIFEST_DOMAIN: &str = "klaw-shards-manifest-v1\n";

/// Allowed shard filename prefixes in `shards/_manifest.jsonl` (`klaw-store#18`, `INV-05`).
pub const ALLOWED_SHARD_PREFIXES: &[&str] = &["norm-", "qty-", "def-", "dl-"];

/// Per-article slice index entry in `sem/<law_id>.jsonl` `_meta.arts`.
/// Supports legacy 6-tuple `[pos, code, csig, ssig, future, n_rows]` (conservative fallback on
/// `rules_ver` change) and v1.x 8-tuple `[..., art_dep_flags, art_used_rules_hash]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum SemArticleTuple {
    TwoAxisEight(u64, i64, String, String, bool, u64, u8, String),
    LegacySix(u64, i64, String, String, bool, u64),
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
    pub is_meta: bool,
    pub sha256: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_ver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_ver: Option<String>,
    pub ast: String,
    pub rows: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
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

impl SemMetaHeader {
    pub fn validate(&self) -> Result<(), String> {
        if !self.is_meta {
            return Err("sem header `_meta` must be true".into());
        }
        if self.sha256.trim().is_empty() {
            return Err("sem header `sha256` must not be empty".into());
        }
        if self.ast.trim().is_empty() {
            return Err("sem header `ast` must not be empty".into());
        }
        let (ver_code, ver_rules) = split_two_axis_version(&self.version)?;
        if let Some(cv) = &self.code_ver {
            if cv != ver_code {
                return Err(format!(
                    "sem header `code_ver` ({cv:?}) mismatches `version` axis ({ver_code:?})"
                ));
            }
        }
        if let Some(rv) = &self.rules_ver {
            if rv != ver_rules {
                return Err(format!(
                    "sem header `rules_ver` ({rv:?}) mismatches `version` axis ({ver_rules:?})"
                ));
            }
        }
        if !self.arts.is_empty() {
            let mut sum_rows = 0u64;
            for entry in &self.arts {
                sum_rows = sum_rows
                    .checked_add(entry.n_rows())
                    .ok_or_else(|| "sem header `arts` row sum overflow".to_string())?;
                if let SemArticleTuple::TwoAxisEight(_, _, csig, ssig, _, _, flags, seal) = entry {
                    if csig.is_empty() || ssig.is_empty() {
                        return Err("sem header `arts` csig/ssig must not be empty".into());
                    }
                    if *flags > ART_DEP_KNOWN_MASK {
                        return Err(format!("unknown art_dep_flags bits: {flags}"));
                    }
                    if !is_valid_seal_token(seal) {
                        return Err(format!("invalid art_used_rules_hash seal token: {seal:?}"));
                    }
                }
            }
            if sum_rows != self.rows {
                return Err(format!(
                    "sem header row conservation mismatch (INV-02): rows={} != sum(arts)={sum_rows}",
                    self.rows
                ));
            }
        }
        Ok(())
    }
}

/// Classifies an article's emitted `ksem-front` JSON rows into `ART_DEP_*` bitflags.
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
    }
    flags
}

/// Row entry in `sem/_manifest.jsonl` (`klaw-verify#35`, `klaw-store#18`, `klaw-lean4#1018`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SemManifestEntry {
    pub law_id: String,
    pub sem_sha256: String,
    pub rows: u64,
    pub byte_len: u64,
}

/// Row entry in `shards/_manifest.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShardManifestEntry {
    pub shard_file: String,
    pub sha256: String,
    pub rows: u64,
    pub byte_len: u64,
}

/// Final line footer of `sem/_manifest.jsonl` and `shards/_manifest.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MerkleManifestFooter {
    #[serde(rename = "_merkle_root")]
    pub merkle_root: String,
    pub count: u64,
    pub total_rows: u64,
    pub total_bytes: u64,
}

/// Tagged envelope uniting all `sem_cache` v1.x records for JSON Schema & golden vector verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "record_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SemCacheContractRecord {
    SemMeta { header: SemMetaHeader },
    SemManifestRow { entry: SemManifestEntry },
    ShardManifestRow { entry: ShardManifestEntry },
    ManifestFooter { footer: MerkleManifestFooter },
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Validates sorted `sem/_manifest.jsonl` entries and computes the canonical Merkle footer.
pub fn compute_sem_merkle_footer(entries: &[SemManifestEntry]) -> Result<MerkleManifestFooter, String> {
    if entries.is_empty() {
        return Err("sem manifest entries must not be empty (INV-03)".into());
    }
    let mut h = Sha256::new();
    h.update(SEM_MANIFEST_DOMAIN.as_bytes());
    let mut total_rows = 0u64;
    let mut total_bytes = 0u64;
    let mut prev_id: Option<&str> = None;
    for e in entries {
        if e.law_id.is_empty() || e.law_id.starts_with('_') {
            return Err(format!("invalid sem manifest law_id: {:?}", e.law_id));
        }
        if let Some(p) = prev_id {
            if e.law_id.as_str() <= p {
                return Err(format!("sem manifest not strictly sorted: {} after {p}", e.law_id));
            }
        }
        prev_id = Some(&e.law_id);
        if !is_lower_hex64(&e.sem_sha256) {
            return Err(format!("invalid sem_sha256 for {}: {:?}", e.law_id, e.sem_sha256));
        }
        total_rows = total_rows.checked_add(e.rows).ok_or("sem manifest total_rows overflow")?;
        total_bytes = total_bytes
            .checked_add(e.byte_len)
            .ok_or("sem manifest total_bytes overflow")?;
        h.update(format!("{}\t{}\t{}\t{}\n", e.law_id, e.sem_sha256, e.rows, e.byte_len).as_bytes());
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
            || !ALLOWED_SHARD_PREFIXES
                .iter()
                .any(|pfx| e.shard_file.starts_with(pfx))
        {
            return Err(format!("invalid shard_file in manifest: {:?}", e.shard_file));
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
            return Err(format!("invalid shard sha256 for {}: {:?}", e.shard_file, e.sha256));
        }
        total_rows = total_rows.checked_add(e.rows).ok_or("shards manifest total_rows overflow")?;
        total_bytes = total_bytes
            .checked_add(e.byte_len)
            .ok_or("shards manifest total_bytes overflow")?;
        h.update(
            format!("{}\t{}\t{}\t{}\n", e.shard_file, e.sha256, e.rows, e.byte_len).as_bytes(),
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
        let h_v1: SemMetaHeader = serde_json::from_value(raw_v1).expect("valid legacy 6-tuple _meta");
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
            SemManifestEntry { law_id: "001".into(), sem_sha256: sha_a.clone(), rows: 2, byte_len: 120 },
            SemManifestEntry { law_id: "002".into(), sem_sha256: sha_b.clone(), rows: 3, byte_len: 180 },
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
}
