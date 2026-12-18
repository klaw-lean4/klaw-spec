use crate::common::Conservation;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Canonical corpus categories tracked by snapshot manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CorpusKind {
    Law,
    AdminRule,
    LocalOrdinance,
    Precedent,
    ConstitutionalDecision,
    Interpretation,
    Bill,
    Treaty,
}

/// Snapshot manifest describing an immutable corpus capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SnapshotManifest {
    pub snapshot_id: String,
    pub corpus: CorpusKind,
    pub captured_at: String,
    pub source_revision: String,
    pub file_count: u64,
    pub payload_sha256: String,
    pub conservation: Conservation,
}
