use crate::ast::UnitCoord;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Single candidate semantic reading of a statutory clause.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClauseReading {
    pub reading_id: String,
    pub modality: String,
    pub subject: Option<String>,
    pub condition: Option<String>,
    pub consequence: String,
}

/// Result of parsing a statutory clause into Sentence IR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClauseParseResult {
    ParsedReadings {
        coord: UnitCoord,
        clause_index: u32,
        readings: Vec<ClauseReading>,
    },
    FormalizationFailed {
        coord: UnitCoord,
        clause_index: u32,
        reason_code: String,
        diagnostic: String,
    },
    SkippedByEnvelope {
        coord: UnitCoord,
        clause_index: u32,
        envelope_reason: String,
    },
}
