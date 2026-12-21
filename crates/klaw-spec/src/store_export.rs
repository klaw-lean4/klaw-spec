use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Canonical `schema_id` constants for `klaw-store` export artifacts (RFC-0003).
/// The existing `klaw.store.v1.*` identifiers are adopted as-is; unregistered or
/// older identifiers must be rejected with an explicit version error, never
/// silently misread.
pub const REPORT_METRICS_SCHEMA_ID: &str = "klaw.store.v1.report_metrics";
pub const REPORT_BUNDLE_SCHEMA_ID: &str = "klaw.store.v1.report_bundle";
pub const LEAN_EXPORT_SCHEMA_ID: &str = "klaw.store.v1.lean_export";

/// Maximum conflicts inlined into the Lean export module.
pub const MAX_INLINE_LEAN_CONFLICTS: u64 = 512;

/// SHA-256 of a zero-byte file. A legitimately empty variable JSONL companion
/// (`findings`/`edges`/`norms`/`conflicts`) is recorded as `bytes == 0` with
/// exactly this digest; the equivalence is bidirectional.
pub const EMPTY_FILE_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Companion files that may legitimately be zero bytes (empty slice). Every
/// other required companion (`metrics.json`, `report.md`, `laws.jsonl`,
/// `KLawStoreExport.lean`) is always non-empty.
pub const EMPTYABLE_EXPORT_FILES: &[&str] = &[
    "findings.jsonl",
    "edges.jsonl",
    "norms.jsonl",
    "conflicts.jsonl",
];

/// Required companion files of a report bundle (besides `bundle_manifest.json`).
pub const REPORT_BUNDLE_FILES: &[&str] = &["metrics.json", "findings.jsonl", "report.md"];
/// Required companion files of a Lean export (besides `lean_export_manifest.json`).
pub const LEAN_EXPORT_FILES: &[&str] = &[
    "laws.jsonl",
    "edges.jsonl",
    "norms.jsonl",
    "conflicts.jsonl",
    "KLawStoreExport.lean",
];

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// True for all 170 Unicode `Cf` (`General_Category=Format`) code points
/// (soft hyphen `U+00AD`, Arabic/Syriac/Kaithi/Egyptian/Shorthand/Musical
/// format controls, Mongolian vowel separator `U+180E`, zero-width/bidi marks
/// `U+200B..=U+200F`, `U+202A..=U+202E`, `U+2060..=U+2064`, `U+2066..=U+206F`,
/// BOM `U+FEFF`, interlinear annotations `U+FFF9..=U+FFFB`, and plane-14 tag
/// characters `U+E0001`, `U+E0020..=U+E007F`) plus Unicode `Zl`/`Zp`
/// line/paragraph separators (`U+2028..=U+2029`, which `trim()` only strips at
/// string boundaries while `char::is_control` [`Cc` only] misses internally).
///
/// A sentinel display name must be free of them: invisible format characters
/// and embedded line/paragraph separators let `"X\u{200B}"` or `"X\u{00AD}"`
/// beside `"X"` double-count one unresolved target in `ext_sentinels_count`
/// and fail to join, just like untrimmed forms rejected by the trim-stable
/// rule. `char::is_control` covers `Cc` only, so this gate is additive and
/// fail-closed (INV-02/10).
fn has_format_char(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            '\u{00AD}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061C}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0001}'
                | '\u{E0020}'..='\u{E007F}'
        )
    })
}

fn validate_snap_date(s: &str) -> Result<(), String> {
    let bad = || format!("invalid snap_date (want YYYY-MM-DD): {s:?}");
    let (y, rest) = s.split_once('-').ok_or_else(bad)?;
    let (m, d) = rest.split_once('-').ok_or_else(bad)?;
    if y.len() != 4 || m.len() != 2 || d.len() != 2 {
        return Err(bad());
    }
    // Canonical digits only: `u32::from_str` would otherwise accept a leading
    // `+` (e.g. `2026-+1-01`), which is not the wire format (INV-06).
    if ![y, m, d].iter().all(|p| p.bytes().all(|b| b.is_ascii_digit())) {
        return Err(bad());
    }
    let (y, m, d): (u32, u32, u32) = (
        y.parse().map_err(|_| bad())?,
        m.parse().map_err(|_| bad())?,
        d.parse().map_err(|_| bad())?,
    );
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(bad()),
    };
    if y == 0 || d == 0 || d > dim {
        return Err(bad());
    }
    Ok(())
}

fn validate_envelope(
    schema_id: &str,
    want: &str,
    store_version: u64,
    snap_date: &str,
    source_manifest_sha256: &str,
    ingest_fingerprint: &Option<String>,
) -> Result<(), String> {
    if let Some(fp) = ingest_fingerprint {
        if !is_lower_hex64(fp) {
            return Err("ingest_fingerprint must be 64 lowercase hex".into());
        }
    }
    if schema_id != want {
        return Err(format!(
            "unregistered or stale schema_id {schema_id:?} (want {want:?})"
        ));
    }
    if store_version == 0 {
        return Err("store_version must be > 0".into());
    }
    validate_snap_date(snap_date)?;
    if !is_lower_hex64(source_manifest_sha256) {
        return Err(
            "source_manifest_sha256 must be 64 lowercase hex (source store binding)".into(),
        );
    }
    Ok(())
}

/// Validates the exact companion set. `emptyable_counts` binds each
/// emptyable JSONL file to its record count when the manifest carries one
/// (`(bytes == 0) == (count == 0)`); `findings.jsonl` has no count field, so
/// only the `bytes == 0` <=> empty-digest equivalence applies there.
fn validate_files(
    files: &BTreeMap<String, ExportFileDigest>,
    required: &[&str],
    emptyable_counts: &[(&str, u64)],
) -> Result<(), String> {
    if files.is_empty() {
        return Err("export files must not be empty (INV-03)".into());
    }
    for name in required {
        let digest = files
            .get(*name)
            .ok_or_else(|| format!("export files missing required {name}"))?;
        if !is_lower_hex64(&digest.sha256) {
            return Err(format!(
                "export file {name} sha256 must be 64 lowercase hex"
            ));
        }
    }
    if files.len() != required.len() {
        return Err("export files must be exactly the required companion set".into());
    }
    for (name, digest) in files {
        if !required.contains(&name.as_str())
            || name.contains('/')
            || name.contains('\\')
            || name.contains("..")
            || name == "."
            || name == "bundle_manifest.json"
            || name == "lean_export_manifest.json"
            || name.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(format!("invalid export file name: {name:?}"));
        }
        if !is_lower_hex64(&digest.sha256) {
            return Err(format!(
                "export file {name} sha256 must be 64 lowercase hex"
            ));
        }
        // Zero-byte equivalence (INV-02/03): an empty file must carry the
        // empty digest and vice versa, and only emptyable JSONL companions
        // may be empty at all.
        if (digest.bytes == 0) != (digest.sha256 == EMPTY_FILE_SHA256) {
            return Err(format!(
                "export file {name} bytes/sha256 empty-file mismatch"
            ));
        }
        if digest.bytes == 0 && !EMPTYABLE_EXPORT_FILES.contains(&name.as_str()) {
            return Err(format!("export file {name} bytes must be > 0"));
        }
        if let Some((_, count)) = emptyable_counts.iter().find(|(n, _)| n == name) {
            if (digest.bytes == 0) != (*count == 0) {
                return Err(format!(
                    "export file {name} emptiness must match its count {count}"
                ));
            }
        }
    }
    Ok(())
}

fn map_sum(map: &BTreeMap<String, u64>) -> Result<u64, String> {
    map.values()
        .try_fold(0u64, |acc, v| acc.checked_add(*v))
        .ok_or_else(|| "count map sum overflow".to_string())
}

/// Per-file digest recorded in export bundle manifests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportFileDigest {
    pub bytes: u64,
    pub sha256: String,
}

/// `metrics.json` (`klaw.store.v1.report_metrics`). All counts are `u64`
/// (never platform-dependent `usize`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StoreReportMetrics {
    pub schema_id: String,
    pub store_version: u64,
    pub snap_date: String,
    /// SHA-256 of the source store generation manifest (`manifest.v{N}.json`).
    /// Binds the bundle to one store instance; `(store_version, snap_date)`
    /// alone does not distinguish re-ingested generations.
    pub source_manifest_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest_fingerprint: Option<String>,
    pub laws_count: u64,
    pub active_laws_count: u64,
    pub superseded_laws_count: u64,
    pub arts_count: u64,
    pub edges_count: u64,
    /// Distinct unresolved external citation targets (display names) in the
    /// store graph. Not bounded by `edges_count`: a sentinel is recorded
    /// when an external reference is seen, and it can remain in the graph
    /// even if the only edge naming it is later dropped or de-duplicated,
    /// so `ext_sentinels_count > edges_count` is a legal shape.
    pub ext_sentinels_count: u64,
    /// Sentence-IR text units submitted to the store's de-duplicating unit
    /// pack, counted with duplicates (`total_units_submitted` in the
    /// producer). Zero is a legal shape even with positive laws/arts: a
    /// generation built without a unit pack submits no units, recorded as
    /// `total_units_count == unique_units_count == 0`.
    pub total_units_count: u64,
    /// Distinct units actually stored after de-duplication. Bounded by
    /// `total_units_count`, and zero exactly when `total_units_count` is
    /// zero: any submitted unit stores at least one distinct unit.
    pub unique_units_count: u64,
    pub norms_count: u64,
    pub conflicts_count: u64,
    pub cases_count: u64,
    pub laws_by_kind: BTreeMap<String, u64>,
    pub edges_by_kind: BTreeMap<String, u64>,
    pub norms_by_modality: BTreeMap<String, u64>,
    pub conflicts_by_grade: BTreeMap<String, u64>,
    pub conflicts_by_kind: BTreeMap<String, u64>,
    pub cases_by_court: BTreeMap<String, u64>,
}

impl StoreReportMetrics {
    pub fn validate(&self) -> Result<(), String> {
        validate_envelope(
            &self.schema_id,
            REPORT_METRICS_SCHEMA_ID,
            self.store_version,
            &self.snap_date,
            &self.source_manifest_sha256,
            &self.ingest_fingerprint,
        )?;
        if self.laws_count == 0 || self.active_laws_count == 0 {
            return Err("metrics laws_count/active_laws_count must be > 0 (INV-03)".into());
        }
        // `laws_count` is the graph law count; manifest active+superseded is a
        // separate axis and need not equal it.
        if self.active_laws_count > self.laws_count {
            return Err("active_laws_count exceeds laws_count".into());
        }
        // superseded is a manifest axis independent of graph laws_count;
        // only overflow safety is enforced here (see RFC-0003).
        // Units axis (see field docs): unique <= total, and the zero
        // shape is all-or-nothing — no pack means both counts are 0,
        // while any submitted unit stores >= 1 distinct unit (INV-02/03).
        if self.unique_units_count > self.total_units_count
            || (self.total_units_count == 0) != (self.unique_units_count == 0)
            || self.arts_count == 0
            || self
                .active_laws_count
                .checked_add(self.superseded_laws_count)
                .is_none()
        {
            return Err("metrics count relations impossible".into());
        }
        // Every law in this contract carries at least one article
        // (`LeanLawInput.articles` is non-empty), so arts >= laws holds by
        // construction in both the metrics and the Lean manifest (INV-02).
        if self.arts_count < self.laws_count {
            return Err("metrics arts_count must be >= laws_count".into());
        }
        // Count-map keys are labels, not free text: empty/whitespace/control
        // keys and grades outside A|B|C|M|Abstained are silent mislabels.
        // `cases_by_court` is the exception: court names are display text
        // with legitimate internal spaces, so only leading/trailing
        // whitespace, emptiness, and control characters are rejected there.
        // Zero-valued entries are mislabels too: the producer only inserts
        // a key when incrementing it, so a recorded 0 never occurs.
        for map in [
            &self.laws_by_kind,
            &self.edges_by_kind,
            &self.norms_by_modality,
            &self.conflicts_by_grade,
            &self.conflicts_by_kind,
        ] {
            if map.keys().any(|k| {
                k.trim().is_empty() || k.chars().any(|c| c.is_control() || c.is_whitespace())
            }) {
                return Err("metrics count map keys must be non-empty labels".into());
            }
        }
        if self
            .cases_by_court
            .keys()
            .any(|k| k.is_empty() || k != k.trim() || k.chars().any(char::is_control))
        {
            return Err("cases_by_court keys must be trimmed non-empty court names".into());
        }
        for map in [
            &self.laws_by_kind,
            &self.edges_by_kind,
            &self.norms_by_modality,
            &self.conflicts_by_grade,
            &self.conflicts_by_kind,
            &self.cases_by_court,
        ] {
            if map.values().any(|v| *v == 0) {
                return Err("metrics count map values must be > 0".into());
            }
        }
        if self
            .conflicts_by_grade
            .keys()
            .any(|g| !matches!(g.as_str(), "A" | "B" | "C" | "M" | "Abstained"))
        {
            return Err("conflicts_by_grade keys must be A|B|C|M|Abstained".into());
        }
        if map_sum(&self.laws_by_kind)? != self.active_laws_count {
            return Err("laws_by_kind sum must equal active_laws_count".into());
        }
        if map_sum(&self.edges_by_kind)? != self.edges_count {
            return Err("edges_by_kind sum must equal edges_count".into());
        }
        if map_sum(&self.norms_by_modality)? != self.norms_count {
            return Err("norms_by_modality sum must equal norms_count".into());
        }
        if map_sum(&self.conflicts_by_grade)? != self.conflicts_count
            || map_sum(&self.conflicts_by_kind)? != self.conflicts_count
        {
            return Err("conflicts_by_grade/kind sums must equal conflicts_count".into());
        }
        if map_sum(&self.cases_by_court)? != self.cases_count {
            return Err("cases_by_court sum must equal cases_count".into());
        }
        Ok(())
    }
}

/// `bundle_manifest.json` (`klaw.store.v1.report_bundle`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportBundleManifest {
    pub schema_id: String,
    pub store_version: u64,
    pub snap_date: String,
    pub source_manifest_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest_fingerprint: Option<String>,
    pub files: BTreeMap<String, ExportFileDigest>,
}

impl ReportBundleManifest {
    /// Binds the bundle envelope to the enclosed `metrics.json` envelope.
    /// Digests alone do not: a generation-A `metrics.json` listed with its
    /// correct digest inside a generation-B bundle passes digest checks, so
    /// consumers must require envelope equality (store_version, snap_date,
    /// source_manifest_sha256, ingest_fingerprint) before trusting the
    /// bundle as one store generation (INV-04).
    pub fn validate_against_metrics(&self, metrics: &StoreReportMetrics) -> Result<(), String> {
        self.validate()?;
        metrics.validate()?;
        if self.store_version != metrics.store_version
            || self.snap_date != metrics.snap_date
            || self.source_manifest_sha256 != metrics.source_manifest_sha256
            || self.ingest_fingerprint != metrics.ingest_fingerprint
        {
            return Err(
                "bundle manifest envelope must equal enclosed metrics.json envelope".into(),
            );
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_envelope(
            &self.schema_id,
            REPORT_BUNDLE_SCHEMA_ID,
            self.store_version,
            &self.snap_date,
            &self.source_manifest_sha256,
            &self.ingest_fingerprint,
        )?;
        validate_files(&self.files, REPORT_BUNDLE_FILES, &[])
    }
}

/// One `laws.jsonl` record of a Lean export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LeanArtInput {
    pub jo: u32,
    pub jo_br: u16,
    pub ord: u16,
}

/// One `laws.jsonl` record of a Lean export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LeanLawInput {
    pub law_id: String,
    pub bare_id: String,
    pub kind: String,
    pub name: String,
    pub mst: String,
    pub effective: String,
    pub promulgated: String,
    pub sha256: String,
    pub articles: Vec<LeanArtInput>,
}

/// Identifier-token shape shared by law and edge endpoints: non-empty, no
/// `/`, `\`, whitespace, control characters, `.` alone, or `..` anywhere.
fn is_identifier_token(v: &str) -> bool {
    !v.trim().is_empty()
        && v != "."
        && !v.contains("..")
        && !v.contains('/')
        && !v.contains('\\')
        && !v.chars().any(|c| c.is_control() || c.is_whitespace())
}

impl LeanLawInput {
    pub fn validate(&self) -> Result<(), String> {
        // Identifier fields are path/preimage tokens. `mst` is one too: it
        // is a serial-based identifier (`{db_kind}:{serial}[_{sfx}]`), never
        // display text. Only `name` is display text, since law names may
        // legitimately contain `/` or spaces.
        for (field, value) in [
            ("law_id", &self.law_id),
            ("bare_id", &self.bare_id),
            ("kind", &self.kind),
            ("mst", &self.mst),
        ] {
            if !is_identifier_token(value) {
                return Err(format!("lean law {field} must be a non-empty token"));
            }
        }
        if self.name.trim().is_empty() || self.name.chars().any(|c| c.is_control()) {
            return Err("lean law name must be non-empty".into());
        }
        for (field, value) in [
            ("effective", &self.effective),
            ("promulgated", &self.promulgated),
        ] {
            // YYYYMMDD calendar date, or empty only for promulgated.
            if value.is_empty() && field == "promulgated" {
                continue;
            }
            // Digit check before slicing: an 8-byte non-ASCII value would
            // otherwise panic on a non-char-boundary slice.
            let dashed = if value.len() == 8 && value.bytes().all(|b| b.is_ascii_digit()) {
                format!("{}-{}-{}", &value[..4], &value[4..6], &value[6..8])
            } else {
                return Err(format!("lean law {field} must be YYYYMMDD"));
            };
            validate_snap_date(&dashed)
                .map_err(|_| format!("lean law {field} must be a calendar YYYYMMDD"))?;
        }
        if self.articles.is_empty() || self.articles.iter().any(|a| a.jo == 0) {
            return Err("lean law articles must be non-empty with jo > 0 (INV-03)".into());
        }
        // Duplicate (jo, jo_br, ord) entries double-count one article; the
        // producer graph de-duplicates on exactly this triple (INV-02).
        let mut seen = std::collections::BTreeSet::new();
        if self
            .articles
            .iter()
            .any(|a| !seen.insert((a.jo, a.jo_br, a.ord)))
        {
            return Err("lean law articles must not contain duplicates".into());
        }
        if !is_lower_hex64(&self.sha256) {
            return Err("lean law sha256 must be 64 lowercase hex".into());
        }
        Ok(())
    }
}

/// One `edges.jsonl` record of a Lean export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LeanEdgeInput {
    pub src_law: String,
    pub src_art_jo: u32,
    pub dst_law: String,
    pub dst_art_jo: u32,
    pub kind: String,
    pub is_external: bool,
}

impl LeanEdgeInput {
    pub fn validate(&self) -> Result<(), String> {
        if !is_identifier_token(&self.src_law) || !is_identifier_token(&self.kind) {
            return Err("lean edge src_law/kind must be non-empty tokens".into());
        }
        // Internal edges name the target law by identifier token. External
        // edges (`is_external`) name an unresolved cited law by its display
        // name (the producer's external sentinel), which legitimately
        // contains spaces and `/`; it follows the `LeanLawInput.name`
        // display rule instead.
        if self.is_external {
            // Trim-stable like `cases_by_court` keys: the display name is
            // a sentinel identity (`ext_sentinels_count` counts distinct
            // names), so `" X "` beside `"X"` would double-count one
            // unresolved target and fail to join (INV-02).
            if self.dst_law.is_empty()
                || self.dst_law != self.dst_law.trim()
                || self.dst_law.chars().any(|c| c.is_control())
                || has_format_char(&self.dst_law)
            {
                return Err(
                    "lean edge external dst_law must be a trimmed non-empty display name free of format (Cf) and line/paragraph separator (Zl/Zp) characters".into(),
                );
            }
        } else if !is_identifier_token(&self.dst_law) {
            return Err("lean edge dst_law must be a non-empty token".into());
        }
        // `src_art_jo`/`dst_art_jo` are article numbers, or 0 for a
        // non-article endpoint: a whole-law citation (no target article) or
        // a citation sourced from supplementary provisions/annexes/preamble.
        // 0 is a legitimate producer value, not an error (INV-02).
        Ok(())
    }
}

/// `lean_export_manifest.json` (`klaw.store.v1.lean_export`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LeanExportManifest {
    pub schema_id: String,
    pub store_version: u64,
    pub snap_date: String,
    pub source_manifest_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest_fingerprint: Option<String>,
    pub laws_count: u64,
    pub arts_count: u64,
    pub edges_count: u64,
    pub norms_count: u64,
    pub conflicts_count: u64,
    pub inline_lean_conflicts_count: u64,
    pub files: BTreeMap<String, ExportFileDigest>,
}

impl LeanExportManifest {
    /// Binds manifest counts to recounted companion contents. Digests bind
    /// file bytes to the manifest, but nothing in `validate()` binds the
    /// counts to the records inside those files, so consumers must recount
    /// (`laws.jsonl` records, the sum of their `articles`, and the
    /// `edges`/`norms`/`conflicts` JSONL records) and require equality
    /// before trusting counts for reuse or inline decisions (INV-02/04).
    /// Counts alone do not bind identity: `law_id` uniqueness across
    /// `laws.jsonl` records is a separate obligation discharged by
    /// `validate_companion_law_records`.
    pub fn validate_companion_counts(
        &self,
        laws: u64,
        arts: u64,
        edges: u64,
        norms: u64,
        conflicts: u64,
    ) -> Result<(), String> {
        self.validate()?;
        if laws != self.laws_count
            || arts != self.arts_count
            || edges != self.edges_count
            || norms != self.norms_count
            || conflicts != self.conflicts_count
        {
            return Err("lean export counts must equal recounted companion records".into());
        }
        Ok(())
    }

    /// Binds the manifest to the actual `laws.jsonl` records: every record
    /// validates, `law_id` is unique across the collection, the record
    /// count equals `laws_count`, and the article sum equals `arts_count`.
    /// Recount equality alone (`validate_companion_counts`) cannot see a
    /// duplicated `law_id` record standing in for a missing law, so
    /// consumers must discharge this uniqueness obligation (or an
    /// equivalent collection check) before trusting the counts (INV-02).
    pub fn validate_companion_law_records(&self, laws: &[LeanLawInput]) -> Result<(), String> {
        self.validate()?;
        let mut seen = std::collections::BTreeSet::new();
        let mut arts = 0u64;
        for law in laws {
            law.validate()?;
            if !seen.insert(law.law_id.as_str()) {
                return Err(format!(
                    "laws.jsonl law_id must be unique across records: {:?}",
                    law.law_id
                ));
            }
            arts = arts
                .checked_add(law.articles.len() as u64)
                .ok_or("laws.jsonl article sum overflow")?;
        }
        if laws.len() as u64 != self.laws_count || arts != self.arts_count {
            return Err(
                "lean export laws_count/arts_count must equal laws.jsonl records/article sum"
                    .into(),
            );
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_envelope(
            &self.schema_id,
            LEAN_EXPORT_SCHEMA_ID,
            self.store_version,
            &self.snap_date,
            &self.source_manifest_sha256,
            &self.ingest_fingerprint,
        )?;
        if self.laws_count == 0 || self.arts_count == 0 {
            return Err("lean export laws_count/arts_count must be > 0 (INV-03)".into());
        }
        // Every `laws.jsonl` record carries non-empty `articles`, so
        // arts >= laws holds by construction (INV-02).
        if self.arts_count < self.laws_count {
            return Err("lean export arts_count must be >= laws_count".into());
        }
        if self.inline_lean_conflicts_count != self.conflicts_count.min(MAX_INLINE_LEAN_CONFLICTS) {
            return Err("inline_lean_conflicts_count must equal min(conflicts_count, 512)".into());
        }
        validate_files(
            &self.files,
            LEAN_EXPORT_FILES,
            &[
                ("edges.jsonl", self.edges_count),
                ("norms.jsonl", self.norms_count),
                ("conflicts.jsonl", self.conflicts_count),
            ],
        )
    }
}

/// Tagged envelope uniting all `store_export` v1.x records for JSON Schema &
/// golden vector verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "record_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StoreExportContractRecord {
    ReportMetrics { metrics: StoreReportMetrics },
    ReportBundle { manifest: ReportBundleManifest },
    LeanExport { manifest: LeanExportManifest },
    LeanLaw { law: LeanLawInput },
    LeanEdge { edge: LeanEdgeInput },
}

impl StoreExportContractRecord {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::ReportMetrics { metrics } => metrics.validate(),
            Self::ReportBundle { manifest } => manifest.validate(),
            Self::LeanExport { manifest } => manifest.validate(),
            Self::LeanLaw { law } => law.validate(),
            Self::LeanEdge { edge } => edge.validate(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn files(names: &[&str]) -> BTreeMap<String, ExportFileDigest> {
        names
            .iter()
            .map(|n| {
                (
                    n.to_string(),
                    ExportFileDigest { bytes: 10, sha256: "a".repeat(64) },
                )
            })
            .collect()
    }

    #[test]
    fn inv10_store_export_controls() {
        let bundle = ReportBundleManifest {
            schema_id: REPORT_BUNDLE_SCHEMA_ID.into(),
            store_version: 1,
            snap_date: "2026-12-18".into(),
            source_manifest_sha256: "b".repeat(64),
            ingest_fingerprint: None,
            files: files(REPORT_BUNDLE_FILES),
        };
        bundle.validate().unwrap();

        let mut bad = bundle.clone();
        bad.schema_id = "klaw.store.v0.report_bundle".into();
        assert!(bad.validate().is_err(), "stale schema_id rejected");
        let mut bad = bundle.clone();
        bad.source_manifest_sha256 = String::new();
        assert!(bad.validate().is_err(), "missing source binding rejected");
        let mut bad = bundle.clone();
        bad.snap_date = "2026-02-30".into();
        assert!(bad.validate().is_err(), "invalid calendar date rejected");
        let mut bad = bundle.clone();
        bad.files.remove("findings.jsonl");
        assert!(bad.validate().is_err(), "missing companion file rejected");

        let lean = LeanExportManifest {
            schema_id: LEAN_EXPORT_SCHEMA_ID.into(),
            store_version: 1,
            snap_date: "2026-12-18".into(),
            source_manifest_sha256: "b".repeat(64),
            ingest_fingerprint: None,
            laws_count: 2,
            arts_count: 3,
            edges_count: 1,
            norms_count: 1,
            conflicts_count: 600,
            inline_lean_conflicts_count: 512,
            files: files(LEAN_EXPORT_FILES),
        };
        lean.validate().unwrap();
        let mut bad = lean.clone();
        bad.inline_lean_conflicts_count = 600;
        assert!(bad.validate().is_err());

        // Unknown fields are rejected, never silently misread.
        let raw = json!({"schema_id": REPORT_BUNDLE_SCHEMA_ID, "store_version": 1,
            "snap_date": "2026-12-18", "source_manifest_sha256": "b".repeat(64),
            "files": {}, "extra": 1});
        assert!(serde_json::from_value::<ReportBundleManifest>(raw).is_err());
    }

    #[test]
    fn inv10_golden_vector_validates() {
        let content = include_str!("../../../vectors/v1/store_export.jsonl");
        let mut count = 0;
        for line in content.lines().skip(1).filter(|l| !l.trim().is_empty()) {
            let rec: StoreExportContractRecord = serde_json::from_str(line).unwrap();
            rec.validate().unwrap();
            count += 1;
        }
        assert_eq!(count, 5);
    }

    #[test]
    fn inv10_round1_review_controls() {
        let mut bundle = ReportBundleManifest {
            schema_id: REPORT_BUNDLE_SCHEMA_ID.into(),
            store_version: 1,
            snap_date: "0000-02-29".into(),
            source_manifest_sha256: "b".repeat(64),
            ingest_fingerprint: Some("xyz".into()),
            files: files(REPORT_BUNDLE_FILES),
        };
        assert!(bundle.validate().is_err(), "fingerprint/date rejected");
        bundle.snap_date = "2026-12-18".into();
        bundle.ingest_fingerprint = None;
        bundle.files.insert(
            "bundle_manifest.json".into(),
            ExportFileDigest { bytes: 1, sha256: "a".repeat(64) },
        );
        assert!(bundle.validate().is_err(), "marker self-reference rejected");
        bundle.files.remove("bundle_manifest.json");
        bundle.files.get_mut("metrics.json").unwrap().bytes = 0;
        assert!(
            bundle.validate().is_err(),
            "zero-byte required file rejected"
        );

        // Positive control, then each uniform-envelope rejection in isolation.
        bundle.files.get_mut("metrics.json").unwrap().bytes = 10;
        bundle.validate().unwrap();
        let mut bad = bundle.clone();
        bad.ingest_fingerprint = Some("xyz".into());
        assert!(
            bad.validate().is_err(),
            "bundle fingerprint 64-hex enforced"
        );
        let mut bad = bundle.clone();
        bad.snap_date = "2026-+1-01".into();
        assert!(bad.validate().is_err(), "non-canonical snap_date rejected");
        let mut bad = bundle.clone();
        bad.files.insert(
            "evil.sh".into(),
            ExportFileDigest { bytes: 1, sha256: "a".repeat(64) },
        );
        assert!(bad.validate().is_err(), "extra companion file rejected");

        // Lean manifest fingerprint is enforced uniformly (blocking item).
        let mut lean = LeanExportManifest {
            schema_id: LEAN_EXPORT_SCHEMA_ID.into(),
            store_version: 1,
            snap_date: "2026-12-18".into(),
            source_manifest_sha256: "b".repeat(64),
            ingest_fingerprint: Some("x".into()),
            laws_count: 2,
            arts_count: 3,
            edges_count: 1,
            norms_count: 1,
            conflicts_count: 1,
            inline_lean_conflicts_count: 1,
            files: files(LEAN_EXPORT_FILES),
        };
        assert!(lean.validate().is_err(), "lean fingerprint 64-hex enforced");
        lean.ingest_fingerprint = Some("c".repeat(64));
        lean.validate().unwrap();
        lean.arts_count = 0;
        assert!(lean.validate().is_err(), "lean arts_count=0 rejected");

        // Metrics count relations: unique <= total, arts > 0.
        let metrics: StoreReportMetrics = serde_json::from_value(json!({
            "schema_id": REPORT_METRICS_SCHEMA_ID, "store_version": 1,
            "snap_date": "2026-12-18", "source_manifest_sha256": "b".repeat(64),
            "laws_count": 2, "active_laws_count": 2, "superseded_laws_count": 999,
            "arts_count": 3, "edges_count": 1, "ext_sentinels_count": 0,
            "total_units_count": 5, "unique_units_count": 5, "norms_count": 1,
            "conflicts_count": 1, "cases_count": 1,
            "laws_by_kind": {"law": 2}, "edges_by_kind": {"cite": 1},
            "norms_by_modality": {"obligation": 1},
            "conflicts_by_grade": {"A": 1}, "conflicts_by_kind": {"dangling": 1},
            "cases_by_court": {"court": 1}}))
        .unwrap();
        // superseded is a separate manifest axis: 999 > laws_count is legal.
        metrics.validate().unwrap();
        let mut bad = metrics.clone();
        bad.unique_units_count = 999;
        assert!(bad.validate().is_err(), "unique > total rejected");
        let mut bad = metrics;
        bad.ingest_fingerprint = Some("not-hex".into());
        assert!(
            bad.validate().is_err(),
            "metrics fingerprint 64-hex enforced"
        );

        // LeanLawInput envelope tightening (INV-03/06).
        let law = LeanLawInput {
            law_id: "000001".into(),
            bare_id: "1".into(),
            kind: "law".into(),
            name: "sample / law".into(),
            mst: "1".into(),
            effective: "20260101".into(),
            promulgated: String::new(),
            sha256: "c".repeat(64),
            articles: vec![LeanArtInput {
                jo: 1,
                jo_br: 0,
                ord: 0,
            }],
        };
        law.validate().unwrap();
        for mutate in [
            |l: &mut LeanLawInput| l.law_id = "../x\n".into(),
            |l: &mut LeanLawInput| l.name = String::new(),
            |l: &mut LeanLawInput| l.mst = " ".into(),
            |l: &mut LeanLawInput| l.effective = "99999999".into(),
            |l: &mut LeanLawInput| l.effective = "abc\u{e9}def".into(),
            |l: &mut LeanLawInput| l.promulgated = "20251301".into(),
            |l: &mut LeanLawInput| l.articles = vec![],
            |l: &mut LeanLawInput| l.law_id = "..".into(),
            |l: &mut LeanLawInput| l.bare_id = " 1 ".into(),
            |l: &mut LeanLawInput| l.articles[0].jo = 0,
            |l: &mut LeanLawInput| l.effective = "202\u{e9}123".into(),
        ] {
            let mut bad = law.clone();
            mutate(&mut bad);
            assert!(bad.validate().is_err(), "lean law negative control");
        }
    }

    #[test]
    fn inv10_empty_jsonl_and_edge_shape_controls() {
        let empty = || ExportFileDigest {
            bytes: 0,
            sha256: EMPTY_FILE_SHA256.into(),
        };
        // Positive: zero edges/norms/conflicts with 0-byte JSONL companions.
        let mut lean_files = files(LEAN_EXPORT_FILES);
        for n in ["edges.jsonl", "norms.jsonl", "conflicts.jsonl"] {
            lean_files.insert(n.into(), empty());
        }
        let lean = LeanExportManifest {
            schema_id: LEAN_EXPORT_SCHEMA_ID.into(),
            store_version: 1,
            snap_date: "2026-12-18".into(),
            source_manifest_sha256: "b".repeat(64),
            ingest_fingerprint: None,
            laws_count: 2,
            arts_count: 3,
            edges_count: 0,
            norms_count: 0,
            conflicts_count: 0,
            inline_lean_conflicts_count: 0,
            files: lean_files,
        };
        lean.validate().unwrap();
        // Negative: count/emptiness disagreement in both directions.
        let mut bad = lean.clone();
        bad.edges_count = 1;
        assert!(
            bad.validate().is_err(),
            "count>0 with 0-byte edges rejected"
        );
        let mut bad = lean.clone();
        bad.files.insert(
            "edges.jsonl".into(),
            ExportFileDigest {
                bytes: 10,
                sha256: "a".repeat(64),
            },
        );
        assert!(
            bad.validate().is_err(),
            "count=0 with non-empty edges rejected"
        );
        // Negative: bytes/digest empty equivalence broken either way, and
        // always-nonempty companions may not be 0 bytes.
        let mut bad = lean.clone();
        bad.files.insert(
            "edges.jsonl".into(),
            ExportFileDigest {
                bytes: 0,
                sha256: "a".repeat(64),
            },
        );
        assert!(
            bad.validate().is_err(),
            "0 bytes with non-empty digest rejected"
        );
        let mut bad = lean.clone();
        bad.files.insert(
            "laws.jsonl".into(),
            ExportFileDigest {
                bytes: 10,
                sha256: EMPTY_FILE_SHA256.into(),
            },
        );
        assert!(
            bad.validate().is_err(),
            "non-zero bytes with empty digest rejected"
        );
        let mut bad = lean.clone();
        bad.files.insert("laws.jsonl".into(), empty());
        assert!(bad.validate().is_err(), "0-byte laws.jsonl rejected");
        let mut bad = lean;
        bad.files.insert("KLawStoreExport.lean".into(), empty());
        assert!(bad.validate().is_err(), "0-byte Lean module rejected");

        // Report bundle: 0-byte findings is legal, 0-byte metrics/report not.
        let mut bundle_files = files(REPORT_BUNDLE_FILES);
        bundle_files.insert("findings.jsonl".into(), empty());
        let bundle = ReportBundleManifest {
            schema_id: REPORT_BUNDLE_SCHEMA_ID.into(),
            store_version: 1,
            snap_date: "2026-12-18".into(),
            source_manifest_sha256: "b".repeat(64),
            ingest_fingerprint: None,
            files: bundle_files,
        };
        bundle.validate().unwrap();
        for n in ["metrics.json", "report.md"] {
            let mut bad = bundle.clone();
            bad.files.insert(n.into(), empty());
            assert!(bad.validate().is_err(), "0-byte {n} rejected");
        }

        // Count-map key shape (INV-01/02): positive metrics, then mislabels.
        let metrics: StoreReportMetrics = serde_json::from_value(json!({
            "schema_id": REPORT_METRICS_SCHEMA_ID, "store_version": 1,
            "snap_date": "2026-12-18", "source_manifest_sha256": "b".repeat(64),
            "laws_count": 2, "active_laws_count": 2, "superseded_laws_count": 0,
            "arts_count": 3, "edges_count": 0, "ext_sentinels_count": 0,
            "total_units_count": 5, "unique_units_count": 5, "norms_count": 0,
            "conflicts_count": 1, "cases_count": 0,
            "laws_by_kind": {"law": 2}, "edges_by_kind": {},
            "norms_by_modality": {}, "conflicts_by_grade": {"A": 1},
            "conflicts_by_kind": {"dangling": 1}, "cases_by_court": {}}))
        .unwrap();
        metrics.validate().unwrap();
        let mut bad = metrics.clone();
        bad.laws_by_kind = [("".to_string(), 2)].into_iter().collect();
        assert!(bad.validate().is_err(), "empty count-map key rejected");
        let mut bad = metrics;
        bad.conflicts_by_grade = [("X".to_string(), 1)].into_iter().collect();
        assert!(bad.validate().is_err(), "grade outside domain rejected");

        // Edge shape: positive control, then dot-token negatives.
        // jo=0 is a legitimate non-article endpoint, not a negative.
        let edge = LeanEdgeInput {
            src_law: "000001".into(),
            src_art_jo: 1,
            dst_law: "000002".into(),
            dst_art_jo: 2,
            kind: "cite".into(),
            is_external: false,
        };
        edge.validate().unwrap();
        StoreExportContractRecord::LeanEdge { edge: edge.clone() }
            .validate()
            .unwrap();
        for mutate in [
            |e: &mut LeanEdgeInput| e.src_law = "..".into(),
            |e: &mut LeanEdgeInput| e.dst_law = ".".into(),
            |e: &mut LeanEdgeInput| e.kind = "a/b".into(),
        ] {
            let mut bad = edge.clone();
            mutate(&mut bad);
            assert!(bad.validate().is_err(), "lean edge negative control");
        }
    }
    #[test]
    fn inv10_final_review_controls() {
        // External edges: dst_law is a display name (spaces, `/` legal);
        // internal edges keep the identifier-token rule.
        let ext = LeanEdgeInput {
            src_law: "000001".into(),
            src_art_jo: 0,
            dst_law: "sample / law name".into(),
            dst_art_jo: 0,
            kind: "cite".into(),
            is_external: true,
        };
        ext.validate().unwrap();
        let mut bad = ext.clone();
        bad.is_external = false;
        assert!(bad.validate().is_err(), "internal dst_law display name rejected");
        for name in ["", " ", "a\u{1}b"] {
            let mut bad = ext.clone();
            bad.dst_law = name.into();
            assert!(bad.validate().is_err(), "external dst_law {name:?} rejected");
        }
        // jo=0 endpoints (whole-law citation, annex source) are legal.
        let mut whole = ext.clone();
        whole.is_external = false;
        whole.dst_law = "000002".into();
        whole.validate().unwrap();

        // Metrics: arts >= laws, zero map values, court-name keys.
        let metrics: StoreReportMetrics = serde_json::from_value(json!({
            "schema_id": REPORT_METRICS_SCHEMA_ID, "store_version": 1,
            "snap_date": "2026-12-18", "source_manifest_sha256": "b".repeat(64),
            "laws_count": 2, "active_laws_count": 2, "superseded_laws_count": 0,
            "arts_count": 3, "edges_count": 0, "ext_sentinels_count": 999,
            "total_units_count": 5, "unique_units_count": 5, "norms_count": 0,
            "conflicts_count": 0, "cases_count": 1,
            "laws_by_kind": {"law": 2}, "edges_by_kind": {},
            "norms_by_modality": {}, "conflicts_by_grade": {},
            "conflicts_by_kind": {}, "cases_by_court": {"court branch": 1}}))
        .unwrap();
        // ext_sentinels_count is not bounded by edges_count; court names
        // may contain internal spaces.
        metrics.validate().unwrap();
        let mut bad = metrics.clone();
        bad.arts_count = 1;
        assert!(bad.validate().is_err(), "metrics arts < laws rejected");
        let mut bad = metrics.clone();
        bad.laws_by_kind.insert("ghost".into(), 0);
        assert!(bad.validate().is_err(), "zero count-map value rejected");
        let mut bad = metrics.clone();
        bad.conflicts_by_grade.insert("A".into(), 0);
        assert!(bad.validate().is_err(), "zero grade entry rejected");
        for court in [" court", "court ", "", "a\u{1}b"] {
            let mut bad = metrics.clone();
            bad.cases_by_court = [(court.to_string(), 1)].into_iter().collect();
            assert!(bad.validate().is_err(), "court key {court:?} rejected");
        }
        let mut bad = metrics.clone();
        bad.laws_by_kind = [("a b".to_string(), 2)].into_iter().collect();
        assert!(bad.validate().is_err(), "label map internal space rejected");

        // Lean manifest: arts >= laws and recount binding.
        let lean = LeanExportManifest {
            schema_id: LEAN_EXPORT_SCHEMA_ID.into(),
            store_version: 1,
            snap_date: "2026-12-18".into(),
            source_manifest_sha256: "b".repeat(64),
            ingest_fingerprint: None,
            laws_count: 2,
            arts_count: 3,
            edges_count: 1,
            norms_count: 1,
            conflicts_count: 1,
            inline_lean_conflicts_count: 1,
            files: files(LEAN_EXPORT_FILES),
        };
        lean.validate().unwrap();
        lean.validate_companion_counts(2, 3, 1, 1, 1).unwrap();
        assert!(
            lean.validate_companion_counts(2, 3, 0, 1, 1).is_err(),
            "recount mismatch rejected"
        );
        let mut bad = lean.clone();
        bad.laws_count = 5;
        bad.arts_count = 1;
        assert!(bad.validate().is_err(), "lean arts < laws rejected");

        // Bundle envelope must equal enclosed metrics envelope.
        let bundle = ReportBundleManifest {
            schema_id: REPORT_BUNDLE_SCHEMA_ID.into(),
            store_version: 1,
            snap_date: "2026-12-18".into(),
            source_manifest_sha256: "b".repeat(64),
            ingest_fingerprint: None,
            files: files(REPORT_BUNDLE_FILES),
        };
        bundle.validate_against_metrics(&metrics).unwrap();
        let mut other_gen = metrics.clone();
        other_gen.source_manifest_sha256 = "c".repeat(64);
        assert!(
            bundle.validate_against_metrics(&other_gen).is_err(),
            "cross-generation metrics rejected"
        );
        let mut other_gen = metrics;
        other_gen.store_version = 2;
        assert!(bundle.validate_against_metrics(&other_gen).is_err());

        // LeanLaw: mst is an identifier token; duplicate articles rejected.
        let law = LeanLawInput {
            law_id: "000001".into(),
            bare_id: "1".into(),
            kind: "law".into(),
            name: "sample / law".into(),
            mst: "law:1001".into(),
            effective: "20260101".into(),
            promulgated: String::new(),
            sha256: "c".repeat(64),
            articles: vec![
                LeanArtInput { jo: 1, jo_br: 0, ord: 0 },
                LeanArtInput { jo: 1, jo_br: 0, ord: 1 },
            ],
        };
        law.validate().unwrap();
        for mst in [" 1001 ", "10 01", "..", "a/b"] {
            let mut bad = law.clone();
            bad.mst = mst.into();
            assert!(bad.validate().is_err(), "mst {mst:?} rejected");
        }
        let mut bad = law;
        bad.articles.push(LeanArtInput {
            jo: 1,
            jo_br: 0,
            ord: 0,
        });
        assert!(bad.validate().is_err(), "duplicate article rejected");
    }

    #[test]
    fn inv10_postmerge_residual_controls() {
        // Units axis: total/unique zero shape is legal (no unit pack),
        // but all-or-nothing; submitted units store >= 1 distinct unit.
        let metrics: StoreReportMetrics = serde_json::from_value(json!({
            "schema_id": REPORT_METRICS_SCHEMA_ID, "store_version": 1,
            "snap_date": "2026-12-18", "source_manifest_sha256": "b".repeat(64),
            "laws_count": 2, "active_laws_count": 2, "superseded_laws_count": 0,
            "arts_count": 3, "edges_count": 0, "ext_sentinels_count": 0,
            "total_units_count": 0, "unique_units_count": 0, "norms_count": 0,
            "conflicts_count": 0, "cases_count": 0,
            "laws_by_kind": {"law": 2}, "edges_by_kind": {},
            "norms_by_modality": {}, "conflicts_by_grade": {},
            "conflicts_by_kind": {}, "cases_by_court": {}}))
        .unwrap();
        metrics.validate().unwrap();
        let mut bad = metrics.clone();
        bad.total_units_count = 5;
        assert!(bad.validate().is_err(), "total>0 with unique=0 rejected");
        let mut ok = metrics;
        ok.total_units_count = 5;
        ok.unique_units_count = 3;
        ok.validate().unwrap();

        // External dst_law must be trim-stable (sentinel identity).
        let ext = LeanEdgeInput {
            src_law: "000001".into(),
            src_art_jo: 0,
            dst_law: "sample law".into(),
            dst_art_jo: 0,
            kind: "cite".into(),
            is_external: true,
        };
        ext.validate().unwrap();
        for name in [" sample law", "sample law ", " sample law "] {
            let mut bad = ext.clone();
            bad.dst_law = name.into();
            assert!(
                bad.validate().is_err(),
                "untrimmed dst_law {name:?} rejected"
            );
        }

        // Zero-width/format-character bypass (INV-10): Cf (Format) and
        // internal Zl/Zp (U+2028/U+2029) code points are not caught by
        // `is_control` (Cc only), so a format-tainted display name would
        // silently double-count one sentinel.
        // POS: standalone ZWSP plus every Cf and Zl/Zp range at front/middle/back is rejected.
        for name in [
            "\u{200B}",             // standalone ZWSP (#20 minimal repro 3)
            "\u{200B}sample law",   // ZWSP prefix
            "sample\u{200B}law",    // ZWSP inside
            "sample law\u{200B}",   // ZWSP suffix
            "\u{200C}sample law",   // ZWNJ prefix
            "sample\u{200D}law",    // ZWJ inside
            "sample law\u{200D}",   // ZWJ suffix
            "\u{2060}sample law",   // word joiner prefix
            "sample law\u{2060}",   // word joiner suffix
            "\u{FEFF}sample law",   // BOM prefix
            "sample law\u{FEFF}",   // BOM suffix
            "sample\u{202E}law",    // RTL override inside
            "sample\u{2066}law",    // LRI inside
            "sample\u{2028}law",    // Zl LINE SEPARATOR inside
            "sample\u{2029}law",    // Zp PARAGRAPH SEPARATOR inside
            "sample\u{00AD}law",    // SOFT HYPHEN (Cf)
            "\u{0600}sample law",   // ARABIC NUMBER SIGN (U+0600..=U+0605)
            "sample\u{061C}law",    // ARABIC LETTER MARK
            "sample\u{06DD}law",    // ARABIC END OF AYAH
            "sample\u{070F}law",    // SYRIAC ABBREVIATION MARK
            "sample\u{0890}law",    // ARABIC POUND MARK ABOVE (U+0890..=U+0891)
            "sample\u{08E2}law",    // ARABIC DISPUTED END OF AYAH
            "sample\u{180E}law",    // MONGOLIAN VOWEL SEPARATOR
            "sample\u{FFF9}law",    // INTERLINEAR ANNOTATION ANCHOR (U+FFF9..=U+FFFB)
            "sample\u{110BD}law",   // KAITHI NUMBER SIGN
            "sample\u{110CD}law",   // KAITHI NUMBER SIGN ABOVE
            "sample\u{13430}law",   // EGYPTIAN HIEROGLYPH VERTICAL JOINER (U+13430..=U+1343F)
            "sample\u{1BCA0}law",   // SHORTHAND FORMAT LETTER OVERLAP (U+1BCA0..=U+1BCA3)
            "sample\u{1D173}law",   // MUSICAL SYMBOL BEGIN BEAM (U+1D173..=U+1D17A)
            "sample\u{E0001}law",   // LANGUAGE TAG
            "sample\u{E007F}law",   // CANCEL TAG (U+E0020..=U+E007F)
        ] {
            let mut bad = ext.clone();
            bad.dst_law = name.into();
            assert!(
                bad.validate().is_err(),
                "zero-width/format dst_law {name:?} rejected"
            );
        }
        // NEG: ordinary display names with spaces, `/`, ASCII hyphens, middle
        // dots, corner brackets, CJK, and Hangul stay accepted (no regression
        // on the sentinel rule).
        for name in [
            "sample law",
            "sample / law name",
            "서울특별시 조례",
            "대한민국 형법",
            "court branch 2",
            "한-미 자유무역협정",
            "119구조·구급에 관한 법률",
            "「건축법」 시행령",
            "道路交通法",
        ] {
            let mut ok = ext.clone();
            ok.dst_law = name.into();
            ok.validate()
                .unwrap_or_else(|e| panic!("normal dst_law {name:?} accepted: {e}"));
        }

        // law_id uniqueness across laws.jsonl records: a duplicated
        // record standing in for a missing law passes recount equality
        // but must fail the collection check.
        let law = |id: &str, arts: u16| LeanLawInput {
            law_id: id.into(),
            bare_id: id.into(),
            kind: "law".into(),
            name: "sample law".into(),
            mst: "law:1001".into(),
            effective: "20260101".into(),
            promulgated: String::new(),
            sha256: "c".repeat(64),
            articles: (0..arts)
                .map(|ord| LeanArtInput {
                    jo: 1,
                    jo_br: 0,
                    ord,
                })
                .collect(),
        };
        let lean = LeanExportManifest {
            schema_id: LEAN_EXPORT_SCHEMA_ID.into(),
            store_version: 1,
            snap_date: "2026-12-18".into(),
            source_manifest_sha256: "b".repeat(64),
            ingest_fingerprint: None,
            laws_count: 2,
            arts_count: 3,
            edges_count: 1,
            norms_count: 1,
            conflicts_count: 1,
            inline_lean_conflicts_count: 1,
            files: files(LEAN_EXPORT_FILES),
        };
        let laws = vec![law("000001", 2), law("000002", 1)];
        lean.validate_companion_law_records(&laws).unwrap();
        let dup = vec![law("000001", 2), law("000001", 1)];
        lean.validate_companion_counts(2, 3, 1, 1, 1).unwrap();
        assert!(
            lean.validate_companion_law_records(&dup).is_err(),
            "duplicate law_id rejected despite recount equality"
        );
        assert!(
            lean.validate_companion_law_records(&laws[..1]).is_err(),
            "missing law record rejected"
        );
    }
}
