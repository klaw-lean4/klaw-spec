use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fmt;

/// First-line header record for JSONL stream contracts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StreamHeader {
    pub schema_id: String,
    pub producer: String,
    pub expected_rows: u64,
}

/// Accounting invariant for pipeline stages: `input == ok + failed + skipped`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Conservation {
    pub input: u64,
    pub ok: u64,
    pub failed: u64,
    pub skipped: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConservationError {
    pub input: u64,
    pub accounted: u128,
}

impl fmt::Display for ConservationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "conservation mismatch: input={} != ok+failed+skipped={}",
            self.input, self.accounted
        )
    }
}

impl std::error::Error for ConservationError {}

impl Conservation {
    pub fn validate(&self) -> Result<(), ConservationError> {
        let accounted = u128::from(self.ok) + u128::from(self.failed) + u128::from(self.skipped);
        if accounted == u128::from(self.input) {
            Ok(())
        } else {
            Err(ConservationError {
                input: self.input,
                accounted,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conservation_validates_sum() {
        let ok = Conservation {
            input: 10,
            ok: 6,
            failed: 2,
            skipped: 2,
        };
        assert!(ok.validate().is_ok());

        let bad = Conservation {
            input: 10,
            ok: 6,
            failed: 2,
            skipped: 1,
        };
        assert!(bad.validate().is_err());
    }
}
