pub mod api_worker;
pub mod ast;
pub mod bill_patch;
pub mod common;
pub mod sentence_ir;
pub mod snapshot;
pub mod store_abi;
pub mod verification;

pub use api_worker::InputPin;
pub use ast::{
    ArtCode, AstUnit, CalendarDate, CalendarDateError, DocRole, DocUid, ItemCode, Lifecycle,
    ParaNo, ScopeEnvelope, SubCode, UnitCoord, ValidWindow,
};
pub use bill_patch::{LegislativePatch, PartialAmendOp};
pub use common::{Conservation, ConservationError, StreamHeader};
pub use sentence_ir::{ClauseParseResult, ClauseReading};
pub use snapshot::{CorpusKind, SnapshotManifest};
pub use store_abi::{SectionDigest, StoreManifestHeader};
pub use verification::{
    AmbiguityKind, CitationEdge, ConflictCertificate, DelegationEdge, DelegationTargetKind,
    FindingGrade, FindingRecord, NormRecord, RecordId,
};

#[cfg(test)]
mod tests {
    use super::*;
    use schemars::schema_for;
    use std::path::PathBuf;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    }

    #[test]
    fn schemas_v1_match_rust_types() {
        let schemas: Vec<(&str, serde_json::Value)> = vec![
            (
                "snapshot.schema.json",
                serde_json::to_value(schema_for!(SnapshotManifest)).unwrap(),
            ),
            (
                "ast.schema.json",
                serde_json::to_value(schema_for!(AstUnit)).unwrap(),
            ),
            (
                "bill_patch.schema.json",
                serde_json::to_value(schema_for!(LegislativePatch)).unwrap(),
            ),
            (
                "sentence_ir.schema.json",
                serde_json::to_value(schema_for!(ClauseParseResult)).unwrap(),
            ),
            (
                "verification.schema.json",
                serde_json::to_value(schema_for!(FindingRecord)).unwrap(),
            ),
            (
                "store_abi.schema.json",
                serde_json::to_value(schema_for!(StoreManifestHeader)).unwrap(),
            ),
            (
                "api_worker.schema.json",
                serde_json::to_value(schema_for!(InputPin)).unwrap(),
            ),
        ];

        let dir = repo_root().join("schemas").join("v1");
        let update = std::env::var("KLAW_UPDATE_SCHEMAS").is_ok();
        if update {
            std::fs::create_dir_all(&dir).unwrap();
        }

        for (name, generated) in schemas {
            let path = dir.join(name);
            let pretty = format!("{}
", serde_json::to_string_pretty(&generated).unwrap());
            if update {
                std::fs::write(&path, &pretty).unwrap();
            } else {
                let existing = std::fs::read_to_string(&path).unwrap_or_else(|e| {
                    panic!(
                        "missing schema {}: {e} (run with KLAW_UPDATE_SCHEMAS=1)",
                        path.display()
                    )
                });
                let existing_val: serde_json::Value =
                    serde_json::from_str(&existing).expect("valid json in schema file");
                assert_eq!(
                    existing_val, generated,
                    "schema drift detected in {}",
                    path.display()
                );
            }
        }
    }

    fn roundtrip_jsonl<T>(filename: &str)
    where
        T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let path = repo_root().join("vectors").join("v1").join(filename);
        let content = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing vector {}: {e}", path.display()));
        let mut lines = content.lines().filter(|l| !l.trim().is_empty());
        let header_line = lines.next().expect("vector file must have a StreamHeader line");
        let header: StreamHeader =
            serde_json::from_str(header_line).expect("first line must be valid StreamHeader");
        let mut count = 0u64;
        for line in lines {
            let parsed: T = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("failed to parse {filename} row {count}: {e}"));
            let reencoded = serde_json::to_string(&parsed).unwrap();
            let reparsed: T = serde_json::from_str(&reencoded).unwrap();
            assert_eq!(parsed, reparsed, "round-trip mismatch in {filename} row {count}");
            count += 1;
        }
        assert_eq!(
            count, header.expected_rows,
            "expected_rows mismatch in {filename}"
        );
    }

    #[test]
    fn vectors_v1_roundtrip() {
        roundtrip_jsonl::<SnapshotManifest>("snapshot.jsonl");
        roundtrip_jsonl::<AstUnit>("ast.jsonl");
        roundtrip_jsonl::<LegislativePatch>("bill_patch.jsonl");
        roundtrip_jsonl::<ClauseParseResult>("sentence_ir.jsonl");
        roundtrip_jsonl::<FindingRecord>("verification.jsonl");
        roundtrip_jsonl::<StoreManifestHeader>("store_abi.jsonl");
        roundtrip_jsonl::<InputPin>("api_worker.jsonl");
    }

    #[test]
    fn deny_unknown_fields_enforced() {
        let bad = r#"{"spec_version":"1.0.0","toolchain_sha256":"a","payload_sha256":"b","extra":1}"#;
        assert!(serde_json::from_str::<InputPin>(bad).is_err());
    }
}
