use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Immutable input pin passed between API and verification/build workers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InputPin {
    pub spec_version: String,
    pub toolchain_sha256: String,
    pub payload_sha256: String,
}
