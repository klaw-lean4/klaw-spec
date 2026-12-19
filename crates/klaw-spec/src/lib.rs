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

/// Validates that an OpenAPI v1 YAML specification documents all required routes,
/// contains zero remaining `x-klaw-undocumented-legacy-routes` entries, has unique
/// `operationId`s, and resolves every local `#/components/...` `$ref`.
pub fn validate_openapi_contract_str(
    yaml: &str,
    required_paths: &[&str],
) -> Result<usize, String> {
    use std::collections::BTreeSet;

    if !yaml.lines().any(|l| l.trim() == "openapi: 3.1.0") {
        return Err("missing `openapi: 3.1.0` header".into());
    }
    if yaml.contains("x-klaw-status: undocumented-legacy") {
        return Err("undocumented-legacy route entries remain in specification".into());
    }
    if !yaml
        .lines()
        .any(|l| l.trim() == "x-klaw-undocumented-legacy-routes: []")
    {
        return Err("expected `x-klaw-undocumented-legacy-routes: []`".into());
    }

    let mut section = "";
    let mut comp_sub = "";
    let mut documented_paths = BTreeSet::new();
    let mut operation_ids = BTreeSet::new();
    let mut defined_params = BTreeSet::new();
    let mut defined_schemas = BTreeSet::new();
    let mut refs = Vec::new();

    for (idx, raw) in yaml.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw.len() - raw.trim_start_matches(' ').len();
        if indent == 0 {
            section = trimmed.trim_end_matches(':');
            comp_sub = "";
            continue;
        }
        if section == "paths" && indent == 2 && trimmed.starts_with('/') && trimmed.ends_with(':') {
            let p = trimmed.trim_end_matches(':');
            if !documented_paths.insert(p.to_string()) {
                return Err(format!("line {line_no}: duplicate path `{p}`"));
            }
        } else if section == "components" && indent == 2 && trimmed.ends_with(':') {
            comp_sub = trimmed.trim_end_matches(':');
        } else if section == "components" && indent == 4 && trimmed.ends_with(':') {
            let name = trimmed.trim_end_matches(':').to_string();
            match comp_sub {
                "parameters" => {
                    defined_params.insert(name);
                }
                "schemas" => {
                    defined_schemas.insert(name);
                }
                _ => {}
            }
        }

        if let Some(op) = trimmed.strip_prefix("operationId:") {
            let op_id = op.trim();
            if op_id.is_empty() {
                return Err(format!("line {line_no}: empty operationId"));
            }
            if !operation_ids.insert(op_id.to_string()) {
                return Err(format!("line {line_no}: duplicate operationId `{op_id}`"));
            }
        }
        if let Some(pos) = trimmed.find("$ref:") {
            let target = trimmed[pos + 5..].trim().trim_matches('"').trim_matches('\'');
            refs.push((line_no, target.to_string()));
        }
    }

    for req in required_paths {
        if !documented_paths.contains(*req) {
            return Err(format!("missing required documented OpenAPI path `{req}`"));
        }
    }
    if operation_ids.len() < documented_paths.len() {
        return Err(format!(
            "documented paths ({}) exceed operationIds ({})",
            documented_paths.len(),
            operation_ids.len()
        ));
    }

    for (line_no, r) in refs {
        if let Some(param) = r.strip_prefix("#/components/parameters/") {
            if !defined_params.contains(param) {
                return Err(format!(
                    "line {line_no}: unresolved parameter $ref `{r}`"
                ));
            }
        } else if let Some(schema) = r.strip_prefix("#/components/schemas/") {
            if !defined_schemas.contains(schema) {
                return Err(format!("line {line_no}: unresolved schema $ref `{r}`"));
            }
        } else {
            return Err(format!("line {line_no}: unsupported $ref `{r}`"));
        }
    }

    Ok(documented_paths.len())
}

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

    fn schema_required_fields<'a>(yaml: &'a str, schema: &str) -> Option<Vec<&'a str>> {
        let header = format!("    {schema}:");
        let mut in_schema = false;
        for line in yaml.lines() {
            if line == header {
                in_schema = true;
                continue;
            }
            if !in_schema {
                continue;
            }
            if !line.is_empty() && !line.starts_with("      ") {
                return None;
            }
            if let Some(rest) = line.strip_prefix("      required:") {
                let inner = rest.trim().strip_prefix('[')?.strip_suffix(']')?;
                return Some(
                    inner
                        .split(',')
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .collect(),
                );
            }
        }
        None
    }

    /// `/v1/laws/{law_id}/graph` 스키마가 klaw-store `klaw-serve` 의 GraphLawNode/
    /// GraphLawEdge/LawGraphResponse 직렬화 필드와 1:1 인지 확인한다 (INV-01).
    fn law_graph_schema_matches_serve(yaml: &str) -> bool {
        schema_required_fields(yaml, "LawGraphNode")
            == Some(vec![
                "law_id",
                "name",
                "level",
                "kind",
                "relation",
                "defect_count",
                "grade_counts",
            ])
            && schema_required_fields(yaml, "LawGraphEdge")
                == Some(vec![
                    "from",
                    "to",
                    "relation",
                    "article_ref",
                    "has_defect",
                    "grade",
                    "summary",
                ])
            && schema_required_fields(yaml, "LawGraphResponse")
                == Some(vec![
                    "center",
                    "nodes",
                    "edges",
                    "total_neighbors",
                    "defective_neighbors",
                ])
    }

    fn worker_queue_schema_matches_serve(yaml: &str) -> bool {
        !yaml.contains("operationId: updatePipelineStatus")
            && !yaml.contains("operationId: updateMetricsSummary")
            && yaml.contains("$ref: \"#/components/schemas/WorkerJobResultResponse\"")
            && yaml.contains("$ref: \"#/components/schemas/ObservabilitySnapshot\"")
            && yaml.contains("gpu_name: { type: string }")
            && yaml.contains("gpu_backend: { type: string }")
            && yaml.contains("req_vram_mb: { type: integer }")
            && !yaml.contains("last_seen_secs:")
            && schema_required_fields(yaml, "ErrorResponse")
                == Some(vec!["error", "message"])
            && schema_required_fields(yaml, "SseMaxClientsErrorResponse")
                == Some(vec!["ok", "error", "max_clients"])
            && schema_required_fields(yaml, "ObservabilitySnapshot")
                == Some(vec![
                    "http",
                    "sse",
                    "workers",
                    "plane2",
                    "graph",
                    "verify",
                    "norms",
                    "storage",
                ])
            && schema_required_fields(yaml, "MetricsSummaryResponse")
                == Some(vec![
                    "uptime_sec",
                    "requests_total",
                    "errors_total",
                    "cache_304_hits",
                    "etag_hit_rate_pct",
                    "endpoints",
                    "psql_pool",
                    "workers",
                    "observability",
                ])
            && schema_required_fields(yaml, "WorkerNode")
                == Some(vec![
                    "worker_id",
                    "worker",
                    "online",
                    "last_heartbeat_age_sec",
                    "cpu_pct",
                    "free_disk_gb",
                    "gpu",
                    "gpu_busy",
                    "vram_free_mb",
                    "active_leases",
                    "completed_jobs",
                    "failed_jobs",
                    "audit_pass_rate",
                    "last_seen",
                ])
            && schema_required_fields(yaml, "WorkersSnapshot")
                == Some(vec![
                    "nodes",
                    "jobs",
                    "jobs_total",
                    "audit_sample_bps",
                    "determinism_failures",
                    "min_idle_vram_mb",
                    "heartbeat_interval_sec",
                ])
            && schema_required_fields(yaml, "WorkerJob")
                == Some(vec![
                    "job_id",
                    "shard_id",
                    "batch_kind",
                    "req_gpu",
                    "req_vram_mb",
                    "state",
                    "attempts",
                    "updated_at",
                ])
            && schema_required_fields(yaml, "WorkerJobResultResponse")
                == Some(vec!["ok", "job"])
            && schema_required_fields(yaml, "ReviewRecord")
                == Some(vec![
                    "id",
                    "law_id",
                    "art",
                    "finding_id",
                    "verdict",
                    "status",
                    "note",
                    "reviewer",
                    "created_at",
                ])
            && schema_required_fields(yaml, "PipelineStatusResponse")
                == Some(vec!["plane1", "plane2", "gpu_engine"])
    }

    #[test]
    fn openapi_v1_contract_is_complete_and_rejects_drift() {
        let openapi_path = repo_root().join("openapi").join("v1").join("openapi.yaml");
        let yaml = std::fs::read_to_string(&openapi_path)
            .unwrap_or_else(|e| panic!("missing {}: {e}", openapi_path.display()));
        let required = [
            "/v1/health",
            "/v1/openapi.yaml",
            "/v1/pipeline/status",
            "/v1/metrics/summary",
            "/v1/laws/{law_id}",
            "/v1/laws/{law_id}/articles",
            "/v1/laws/{law_id}/impact",
            "/v1/laws/{law_id}/shortest-path",
            "/v1/findings",
            "/v1/findings/{finding_id}",
            "/v1/cases",
            "/v1/cases/{law_id}",
            "/v1/workers",
            "/v1/workers/stream",
            "/v1/workers/heartbeat",
            "/v1/workers/config",
            "/v1/workers/jobs",
            "/v1/workers/jobs/claim",
            "/v1/workers/jobs/{job_id}",
            "/v1/workers/jobs/{job_id}/result",
            "/v1/workers/jobs/{job_id}/cancel",
            "/v1/workers/{worker_id}",
            "/v1/reviews",
            "/v1/search",
            "/v1/laws",
            "/v1/laws/{law_id}/graph",
            "/v1/laws/{law_id}/citations",
            "/v1/laws/{law_id}/delegations",
            "/v1/laws/{law_id}/norms",
            "/v1/laws/{law_id}/timeline",
            "/v1/findings/summary",
            "/v1/stats",
            "/v1/metrics",
            "/v1/version",
        ];
        let count = validate_openapi_contract_str(&yaml, &required)
            .expect("openapi/v1/openapi.yaml must pass contract validation");
        assert_eq!(count, 34);

        // Negative controls (INV-10): leftover undocumented route, missing worker job route, or broken $ref must fail.
        let with_undoc = yaml.replace(
            "x-klaw-undocumented-legacy-routes: []",
            "x-klaw-undocumented-legacy-routes:\n  - path: /v1/stats\n    x-klaw-status: undocumented-legacy",
        );
        assert!(validate_openapi_contract_str(&with_undoc, &required).is_err());

        let missing_job_route = yaml.replace("  /v1/workers/jobs/{job_id}:", "  /v1/workers/jobs_legacy:");
        assert!(validate_openapi_contract_str(&missing_job_route, &required).is_err());

        let broken_ref = yaml.replace("#/components/schemas/StoreStats", "#/components/schemas/MissingType");
        assert!(validate_openapi_contract_str(&broken_ref, &required).is_err());

        // [INV-01/INV-10] /v1/laws/{law_id}/graph 및 /v1/workers* 스키마는 실제 klaw-serve 응답 구조체와 1:1 이어야 한다.
        assert!(
            law_graph_schema_matches_serve(&yaml),
            "LawGraphResponse/LawGraphNode/LawGraphEdge must match klaw-serve serialization"
        );
        assert!(
            worker_queue_schema_matches_serve(&yaml),
            "WorkersSnapshot/WorkerJob/PipelineStatusResponse must match klaw-serve serialization"
        );
        let drifted_graph = yaml.replace(
            "required: [center, nodes, edges, total_neighbors, defective_neighbors]",
            "required: [center_law_id, nodes, edges]",
        );
        assert!(!law_graph_schema_matches_serve(&drifted_graph));
        let drifted_worker = yaml.replace(
            "required: [nodes, jobs, jobs_total, audit_sample_bps, determinism_failures, min_idle_vram_mb, heartbeat_interval_sec]",
            "required: [nodes, jobs]",
        );
        assert!(!worker_queue_schema_matches_serve(&drifted_worker));
        let phantom_post = format!("{yaml}\noperationId: updatePipelineStatus\n");
        assert!(!worker_queue_schema_matches_serve(&phantom_post));
        let leaked_skip = format!("{yaml}\nlast_seen_secs: {{ type: number }}\n");
        assert!(!worker_queue_schema_matches_serve(&leaked_skip));
        let missing_err_schema = yaml.replace("    ErrorResponse:", "    LegacyErrorResponse:");
        assert!(!worker_queue_schema_matches_serve(&missing_err_schema));
        assert!(validate_openapi_contract_str(&missing_err_schema, &required).is_err());
        let drifted_gpu_type = yaml.replace("gpu_name: { type: string }", "gpu_name: { type: [string, \"null\"] }");
        assert!(!worker_queue_schema_matches_serve(&drifted_gpu_type));
        let open_obs = yaml.replace(
            "$ref: \"#/components/schemas/ObservabilitySnapshot\"",
            "type: object",
        );
        assert!(!worker_queue_schema_matches_serve(&open_obs));
    }
}
