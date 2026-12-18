use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SectionDigest {
    pub name: String,
    pub offset_bytes: u64,
    pub length_bytes: u64,
    pub sha256: String,
}

/// Binary store manifest header for ABI compatibility verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StoreManifestHeader {
    pub schema_major: u32,
    pub sections: Vec<SectionDigest>,
}
