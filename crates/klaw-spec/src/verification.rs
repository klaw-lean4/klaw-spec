use crate::ast::UnitCoord;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Content-addressed SHA-256 record identifier (64 lowercase hex chars).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct RecordId(pub String);

impl RecordId {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Self(hex)
    }

    pub fn from_canonical_json<T: Serialize>(value: &T) -> Result<Self, serde_json::Error> {
        let bytes = serde_json::to_vec(value)?;
        Ok(Self::from_bytes(&bytes))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AmbiguityKind {
    Unambiguous,
    MultipleTargets,
    UnresolvedExternal,
    RelativeContext,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CitationEdge {
    pub id: RecordId,
    pub from: UnitCoord,
    pub to: Option<UnitCoord>,
    pub raw_ref: String,
    pub ambiguity: AmbiguityKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DelegationTargetKind {
    PresidentialDecree,
    PrimeMinisterialOrdinance,
    MinisterialOrdinance,
    LocalOrdinance,
    AdminRule,
    Unspecified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DelegationEdge {
    pub id: RecordId,
    pub from: UnitCoord,
    pub to: Option<UnitCoord>,
    pub to_kind: DelegationTargetKind,
    pub raw_phrase: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NormRecord {
    pub id: RecordId,
    pub coord: UnitCoord,
    pub modality: String,
    pub summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum FindingGrade {
    A,
    B,
    C,
    M,
    Abstained,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FindingRecord {
    pub id: RecordId,
    pub rule_id: String,
    pub grade: FindingGrade,
    pub primary_coord: UnitCoord,
    pub related_coords: Vec<UnitCoord>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConflictCertificate {
    pub id: RecordId,
    pub finding_id: RecordId,
    pub norm_ids: Vec<RecordId>,
    pub witness_kind: String,
    pub witness_digest: String,
}
