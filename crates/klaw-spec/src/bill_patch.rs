use crate::ast::{CalendarDate, DocUid, UnitCoord};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Granular partial-amendment operations on statutory units.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PartialAmendOp {
    InsertUnit {
        target: UnitCoord,
        text: String,
    },
    DeleteUnit {
        target: UnitCoord,
    },
    ReplaceSpan {
        target: UnitCoord,
        old_span: String,
        new_span: String,
    },
    RenumberUnit {
        from: UnitCoord,
        to: UnitCoord,
    },
    CrossLawAddendumPatch {
        target_doc: DocUid,
        ops: Vec<PartialAmendOp>,
    },
    TransitionalCondition {
        target: UnitCoord,
        condition_text: String,
        effective_from: Option<CalendarDate>,
    },
}

/// Top-level legislative patch represented by a bill or promulgated amendment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LegislativePatch {
    EnactLaw {
        doc: DocUid,
        title: String,
        effective_date: CalendarDate,
    },
    FullAmendLaw {
        doc: DocUid,
        title: String,
        effective_date: CalendarDate,
    },
    PartialAmendOp {
        doc: DocUid,
        effective_date: CalendarDate,
        operations: Vec<PartialAmendOp>,
    },
}
