// =============================================================================
// Transport-neutral NEXUS workflow-v1 contract validation.
// This module validates the shared job envelope; it does not dispatch work.
// Policy, leases and worker authorization remain separate runtime authorities.
// Security references: NIST SP 800-53 SI-10, OWASP ASVS V5, CWE-20.
// =============================================================================

use nexus_store::{
    workflow::{NewWorkflowRun, NewWorkflowTask},
    NexusStore,
};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

pub const MAX_TASKS: usize = 1024;
pub const MAX_ARTIFACTS: usize = 256;
pub const MAX_CAPABILITIES: usize = 64;
pub const MAX_METADATA: usize = 64;
pub const MAX_WALL_TIME_MS: u64 = 86_400_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceBudget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_wall_time_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cpu_millis: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_vram_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_network_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_artifact_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cost_microunits: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    pub artifact_id: String,
    pub digest: String,
    pub media_type: String,
    pub size_bytes: u64,
    pub classification: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowTask {
    pub task_id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub input_artifacts: Vec<ArtifactRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_artifacts: Option<Vec<ArtifactRef>>,
    pub required_capabilities: Vec<String>,
    pub depends_on: Vec<String>,
    pub budget: ResourceBudget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub side_effect_class: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowJob {
    pub schema_version: String,
    pub job_id: String,
    pub tenant_id: String,
    pub owner_id: String,
    pub project_id: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    pub policy_snapshot_id: String,
    pub requested_egress: String,
    pub budget: ResourceBudget,
    pub tasks: Vec<WorkflowTask>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_artifacts: Option<Vec<ArtifactRef>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, serde_json::Value>>,
}

fn invalid(message: impl Into<String>) -> String {
    message.into()
}

fn reject_contract_nulls(value: &serde_json::Value, path: &str) -> Result<(), String> {
    match value {
        serde_json::Value::Null => Err(invalid(format!("null is not allowed at {path}"))),
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                if key == "metadata" {
                    let metadata = child
                        .as_object()
                        .ok_or_else(|| invalid("metadata must be an object"))?;
                    for (meta_key, meta_value) in metadata {
                        if !(meta_value.is_null()
                            || meta_value.is_string()
                            || meta_value.is_boolean()
                            || meta_value.is_number())
                        {
                            return Err(invalid(format!(
                                "metadata value must be scalar: {meta_key}"
                            )));
                        }
                    }
                } else {
                    reject_contract_nulls(child, &child_path)?;
                }
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                reject_contract_nulls(child, &format!("{path}[{index}]"))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

const MAX_JSON_DEPTH: usize = 64;

struct ContractValueSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for ContractValueSeed {
    type Value = serde_json::Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > MAX_JSON_DEPTH {
            return Err(de::Error::custom(
                "workflow JSON nesting exceeds contract limit",
            ));
        }
        deserializer.deserialize_any(ContractValueVisitor { depth: self.depth })
    }
}

struct ContractValueVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for ContractValueVisitor {
    type Value = serde_json::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value with unique object keys")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        serde_json::Number::from_f64(value)
            .map(serde_json::Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(ContractValueSeed {
            depth: self.depth + 1,
        })? {
            values.push(value);
        }
        Ok(serde_json::Value::Array(values))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut values = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(de::Error::custom(format!(
                    "duplicate JSON object key {key:?}"
                )));
            }
            let value = map.next_value_seed(ContractValueSeed {
                depth: self.depth + 1,
            })?;
            values.insert(key, value);
        }
        Ok(serde_json::Value::Object(values))
    }
}

/// Parses a workflow job while rejecting duplicate keys, excessive nesting and JSON nulls outside scalar metadata.
pub fn parse_job_strict(raw: &str) -> Result<WorkflowJob, String> {
    if raw.len() > 16 * 1024 * 1024 {
        return Err(invalid("workflow contract exceeds byte limit"));
    }
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    let value = ContractValueSeed { depth: 0 }
        .deserialize(&mut deserializer)
        .map_err(|_| invalid("invalid workflow JSON"))?;
    deserializer
        .end()
        .map_err(|_| invalid("workflow JSON has trailing data"))?;
    if !value.is_object() {
        return Err(invalid("workflow contract must be an object"));
    }
    reject_contract_nulls(&value, "")?;
    serde_json::from_value(value).map_err(|_| invalid("workflow contract shape is invalid"))
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_timestamp(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() < 20
        || b.len() > 35
        || b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || b.get(10) != Some(&b'T')
        || b.get(13) != Some(&b':')
        || b.get(16) != Some(&b':')
    {
        return false;
    }
    let digits = |range: std::ops::Range<usize>| {
        range
            .into_iter()
            .all(|i| b.get(i).is_some_and(u8::is_ascii_digit))
    };
    if !digits(0..4)
        || !digits(5..7)
        || !digits(8..10)
        || !digits(11..13)
        || !digits(14..16)
        || !digits(17..19)
    {
        return false;
    }
    let number =
        |range: std::ops::Range<usize>| -> u32 { value[range].parse::<u32>().unwrap_or(u32::MAX) };
    let month = number(5..7);
    let day = number(8..10);
    let hour = number(11..13);
    let minute = number(14..16);
    let second = number(17..19);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return false;
    }
    let mut pos = 19;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let start_fraction = pos;
        while b.get(pos).is_some_and(u8::is_ascii_digit) {
            pos += 1;
        }
        if pos == start_fraction || pos - start_fraction > 9 {
            return false;
        }
    }
    match b.get(pos) {
        Some(b'Z') => pos + 1 == b.len(),
        Some(b'+') | Some(b'-') => {
            pos + 6 == b.len()
                && b.get(pos + 3) == Some(&b':')
                && digits(pos + 1..pos + 3)
                && digits(pos + 4..pos + 6)
                && number(pos + 1..pos + 3) <= 23
                && number(pos + 4..pos + 6) <= 59
        }
        _ => false,
    }
}

fn validate_budget(b: &ResourceBudget) -> Result<(), String> {
    if !b.deadline_at.as_deref().is_none_or(valid_timestamp) {
        return Err(invalid("invalid budget deadline_at"));
    }
    if b.deadline_at.is_none() && b.max_wall_time_ms.is_none() {
        return Err(invalid("budget requires deadline_at or max_wall_time_ms"));
    }
    if b.max_wall_time_ms
        .is_some_and(|v| v == 0 || v > MAX_WALL_TIME_MS)
        || b.max_cpu_millis == Some(0)
        || b.max_memory_bytes == Some(0)
    {
        return Err(invalid("resource budget value outside contract bounds"));
    }
    Ok(())
}

fn validate_artifact(a: &ArtifactRef) -> Result<(), String> {
    if !valid_id(&a.artifact_id) || !valid_digest(&a.digest) {
        return Err(invalid("invalid artifact identity or digest"));
    }
    if a.media_type.is_empty() || a.media_type.len() > 128 {
        return Err(invalid("invalid artifact media_type"));
    }
    if !matches!(
        a.classification.as_str(),
        "public" | "internal" | "confidential" | "restricted"
    ) {
        return Err(invalid("invalid artifact classification"));
    }
    if a.filename.as_ref().is_some_and(|v| v.len() > 255) {
        return Err(invalid("artifact filename too long"));
    }
    if a.created_at.as_deref().is_some_and(|v| !valid_timestamp(v)) {
        return Err(invalid("invalid artifact created_at"));
    }
    if a.provenance_id.as_deref().is_some_and(|v| !valid_id(v)) {
        return Err(invalid("invalid artifact provenance_id"));
    }
    Ok(())
}

/// Validates schema-level invariants and the task dependency DAG before persistence.
/// Does not authorize a job, choose workers, or execute any task.
pub fn validate_job(job: &WorkflowJob) -> Result<(), String> {
    if job.schema_version != "1.0" {
        return Err(invalid("unsupported workflow schema_version"));
    }
    for (field, value) in [
        ("job_id", job.job_id.as_str()),
        ("tenant_id", job.tenant_id.as_str()),
        ("owner_id", job.owner_id.as_str()),
        ("project_id", job.project_id.as_str()),
        ("policy_snapshot_id", job.policy_snapshot_id.as_str()),
    ] {
        if !valid_id(value) {
            return Err(invalid(format!("invalid {field}")));
        }
    }
    if job.correlation_id.as_deref().is_some_and(|v| !valid_id(v)) {
        return Err(invalid("invalid correlation_id"));
    }
    if !valid_timestamp(&job.created_at) {
        return Err(invalid("invalid created_at"));
    }
    if !matches!(
        job.requested_egress.as_str(),
        "none" | "local_network" | "approved_hosts" | "internet"
    ) {
        return Err(invalid("invalid requested_egress"));
    }
    validate_budget(&job.budget)?;
    if job.tasks.is_empty() || job.tasks.len() > MAX_TASKS {
        return Err(invalid("task count outside contract bounds"));
    }
    if let Some(metadata) = &job.metadata {
        if metadata.len() > MAX_METADATA {
            return Err(invalid("too many metadata properties"));
        }
        for (key, value) in metadata {
            if key.is_empty()
                || key.len() > 64
                || !key.as_bytes()[0].is_ascii_lowercase()
                || !key.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
                })
                || !(value.is_null()
                    || value.is_string()
                    || value.is_boolean()
                    || value.is_number())
            {
                return Err(invalid(
                    "metadata keys and values must be bounded scalar values",
                ));
            }
        }
    }
    if let Some(artifacts) = &job.input_artifacts {
        if artifacts.len() > MAX_ARTIFACTS {
            return Err(invalid("too many job input artifacts"));
        }
        for artifact in artifacts {
            validate_artifact(artifact)?;
        }
    }

    let mut by_id = BTreeMap::new();
    for (index, task) in job.tasks.iter().enumerate() {
        if !valid_id(&task.task_id) || task.kind.is_empty() || task.kind.len() > 128 {
            return Err(invalid("invalid task identity or kind"));
        }
        if by_id.insert(task.task_id.as_str(), index).is_some() {
            return Err(invalid("duplicate task_id"));
        }
        if task.description.as_ref().is_some_and(|v| v.len() > 8000) {
            return Err(invalid("task description too long"));
        }
        if task.input_artifacts.len() > MAX_ARTIFACTS
            || task
                .output_artifacts
                .as_ref()
                .is_some_and(|v| v.len() > MAX_ARTIFACTS)
            || task.required_capabilities.len() > MAX_CAPABILITIES
        {
            return Err(invalid("task collection exceeds contract bounds"));
        }
        if task.required_capabilities.iter().any(|v| {
            v.is_empty()
                || v.len() > 64
                || !v.as_bytes()[0].is_ascii_lowercase()
                || !v.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
                })
        }) {
            return Err(invalid("invalid required capability"));
        }
        let caps: BTreeSet<_> = task.required_capabilities.iter().collect();
        if caps.len() != task.required_capabilities.len() {
            return Err(invalid("duplicate required capability"));
        }
        let deps: BTreeSet<_> = task.depends_on.iter().collect();
        if deps.len() != task.depends_on.len() || task.depends_on.iter().any(|d| d == &task.task_id)
        {
            return Err(invalid("duplicate or self task dependency"));
        }
        if task
            .timeout_ms
            .is_some_and(|v| v == 0 || v > MAX_WALL_TIME_MS)
        {
            return Err(invalid("task timeout outside contract bounds"));
        }
        if task
            .retry_policy
            .as_deref()
            .is_some_and(|v| !matches!(v, "never" | "idempotent_only" | "explicit_retry"))
        {
            return Err(invalid("invalid task retry_policy"));
        }
        if task.side_effect_class.as_deref().is_some_and(|v| {
            !matches!(v, "read_only" | "write" | "destructive" | "external_action")
        }) {
            return Err(invalid("invalid task side_effect_class"));
        }
        validate_budget(&task.budget)?;
        for artifact in task
            .input_artifacts
            .iter()
            .chain(task.output_artifacts.iter().flatten())
        {
            validate_artifact(artifact)?;
        }
    }

    // Kahn's algorithm: O(V + E), bounded by MAX_TASKS and the schema's edge cap.
    let mut indegree = vec![0usize; job.tasks.len()];
    let mut dependents = vec![Vec::<usize>::new(); job.tasks.len()];
    for (index, task) in job.tasks.iter().enumerate() {
        if task.depends_on.len() > 256 {
            return Err(invalid("too many task dependencies"));
        }
        for dep in &task.depends_on {
            let Some(&parent) = by_id.get(dep.as_str()) else {
                return Err(invalid(format!("missing task dependency: {dep}")));
            };
            indegree[index] += 1;
            dependents[parent].push(index);
        }
    }
    let mut ready: VecDeque<usize> = indegree
        .iter()
        .enumerate()
        .filter_map(|(i, d)| (*d == 0).then_some(i))
        .collect();
    let mut visited = 0usize;
    while let Some(node) = ready.pop_front() {
        visited += 1;
        for child in &dependents[node] {
            indegree[*child] -= 1;
            if indegree[*child] == 0 {
                ready.push_back(*child);
            }
        }
    }
    if visited != job.tasks.len() {
        return Err(invalid("task dependency graph contains a cycle"));
    }
    Ok(())
}

/// Validates a workflow-v1 job and atomically persists its immutable contract and task DAG.
/// The function does not authorize, lease, dispatch, or execute tasks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkflowPersistError {
    Validation(String),
    Conflict,
    Storage,
}

pub fn persist_validated_job(
    job: &WorkflowJob,
    store: &NexusStore,
    now_ms: i64,
) -> Result<(), WorkflowPersistError> {
    validate_job(job).map_err(WorkflowPersistError::Validation)?;
    let contract_json = serde_json::to_string(job)
        .map_err(|_| WorkflowPersistError::Validation("workflow serialization failed".into()))?;
    let tasks = job
        .tasks
        .iter()
        .map(|task| {
            Ok(NewWorkflowTask {
                task_id: task.task_id.clone(),
                kind: task.kind.clone(),
                initial_status: if task.depends_on.is_empty() {
                    "ready"
                } else {
                    "blocked"
                }
                .to_string(),
                depends_on_json: serde_json::to_string(&task.depends_on).map_err(|_| {
                    WorkflowPersistError::Validation("dependency serialization failed".into())
                })?,
                task_json: serde_json::to_string(task).map_err(|_| {
                    WorkflowPersistError::Validation("task serialization failed".into())
                })?,
            })
        })
        .collect::<Result<Vec<_>, WorkflowPersistError>>()?;
    store
        .create_workflow_run(&NewWorkflowRun {
            job_id: job.job_id.clone(),
            tenant_id: job.tenant_id.clone(),
            owner_id: job.owner_id.clone(),
            project_id: job.project_id.clone(),
            policy_snapshot_id: job.policy_snapshot_id.clone(),
            contract_json,
            created_at_ms: now_ms,
            tasks,
        })
        .map_err(|error| match error {
            nexus_store::StoreError::Sqlite(rusqlite::Error::SqliteFailure(code, _))
                if code.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                WorkflowPersistError::Conflict
            }
            _ => WorkflowPersistError::Storage,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget() -> ResourceBudget {
        ResourceBudget {
            deadline_at: None,
            max_wall_time_ms: Some(60_000),
            max_cpu_millis: None,
            max_memory_bytes: None,
            max_vram_bytes: None,
            max_network_bytes: None,
            max_artifact_bytes: None,
            max_input_tokens: None,
            max_output_tokens: None,
            max_cost_microunits: None,
        }
    }

    fn task(id: &str, deps: Vec<&str>) -> WorkflowTask {
        WorkflowTask {
            task_id: id.into(),
            kind: "read_only".into(),
            description: None,
            input_artifacts: vec![],
            output_artifacts: None,
            required_capabilities: vec![],
            depends_on: deps.into_iter().map(str::to_string).collect(),
            budget: budget(),
            timeout_ms: None,
            retry_policy: Some("never".into()),
            side_effect_class: Some("read_only".into()),
        }
    }

    fn job(tasks: Vec<WorkflowTask>) -> WorkflowJob {
        WorkflowJob {
            schema_version: "1.0".into(),
            job_id: "job-1".into(),
            tenant_id: "tenant-1".into(),
            owner_id: "owner-1".into(),
            project_id: "project-1".into(),
            created_at: "2026-12-23T00:00:00Z".into(),
            correlation_id: None,
            policy_snapshot_id: "policy-1".into(),
            requested_egress: "none".into(),
            budget: budget(),
            tasks,
            input_artifacts: None,
            metadata: None,
        }
    }

    #[test]
    fn accepts_shared_read_only_workflow_fixture() {
        let raw = include_str!("../../../registry/examples/workflow-v1/job.read-only.example.json");
        let parsed = parse_job_strict(raw).unwrap();
        assert!(validate_job(&parsed).is_ok());
    }

    #[test]
    fn rejects_shared_invalid_workflow_fixtures() {
        let fixtures = [
            include_str!("../../../registry/examples/workflow-v1/invalid/job.duplicate-key.json"),
            include_str!("../../../registry/examples/workflow-v1/invalid/job.unknown-field.json"),
            include_str!("../../../registry/examples/workflow-v1/invalid/job.null-task-array.json"),
            include_str!(
                "../../../registry/examples/workflow-v1/invalid/job.invalid-timestamp.json"
            ),
            include_str!("../../../registry/examples/workflow-v1/invalid/job.invalid-digest.json"),
            include_str!("../../../registry/examples/workflow-v1/invalid/job.cyclic-dag.json"),
        ];
        for raw in fixtures {
            if let Ok(parsed) = parse_job_strict(raw) {
                assert!(validate_job(&parsed).is_err(), "invalid fixture accepted");
            }
        }
    }

    #[test]
    fn accepts_valid_dag() {
        assert!(validate_job(&job(vec![
            task("a", vec![]),
            task("b", vec!["a"]),
            task("c", vec!["a"])
        ]))
        .is_ok());
    }

    #[test]
    fn persists_only_validated_jobs_and_initial_readiness() {
        let store = NexusStore::open_in_memory().unwrap();
        let value = job(vec![task("a", vec![]), task("b", vec!["a"])]);
        persist_validated_job(&value, &store, 100).unwrap();
        assert_eq!(
            store
                .get_workflow_run_version("tenant-1", "job-1")
                .unwrap()
                .unwrap()
                .status,
            "queued"
        );
        let events = store
            .list_workflow_events("tenant-1", "job-1", 0, 10)
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "job.queued");
        assert_eq!(events[0].sequence, 1);
        assert_eq!(
            persist_validated_job(&value, &store, 101),
            Err(WorkflowPersistError::Conflict)
        );
        // The primary key is globally unique, so a duplicate cannot be inserted under another tenant either.
        let mut cross_tenant = value.clone();
        cross_tenant.tenant_id = "tenant-2".into();
        assert_eq!(
            persist_validated_job(&cross_tenant, &store, 102),
            Err(WorkflowPersistError::Conflict)
        );
    }

    #[test]
    fn rejects_duplicate_task_ids() {
        assert!(
            validate_job(&job(vec![task("a", vec![]), task("a", vec![])]))
                .unwrap_err()
                .contains("duplicate task_id")
        );
    }

    #[test]
    fn rejects_missing_dependencies() {
        assert!(validate_job(&job(vec![task("a", vec!["missing"])]))
            .unwrap_err()
            .contains("missing task dependency"));
    }

    #[test]
    fn rejects_cycles() {
        assert!(
            validate_job(&job(vec![task("a", vec!["b"]), task("b", vec!["a"])]))
                .unwrap_err()
                .contains("cycle")
        );
    }

    #[test]
    fn rejects_duplicate_json_struct_fields() {
        let raw = r#"{"max_wall_time_ms":10,"max_wall_time_ms":20}"#;
        assert!(serde_json::from_str::<ResourceBudget>(raw).is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let raw = r#"{"max_wall_time_ms":10,"surprise":true}"#;
        assert!(serde_json::from_str::<ResourceBudget>(raw).is_err());
    }

    #[test]
    fn rejects_invalid_metadata_and_unbounded_values() {
        let mut value = job(vec![task("a", vec![])]);
        value.metadata = Some(BTreeMap::from([(
            "bad key".to_string(),
            serde_json::json!({"nested":true}),
        )]));
        assert!(validate_job(&value).unwrap_err().contains("metadata"));
    }

    #[test]
    fn rejects_invalid_deadline() {
        let mut value = job(vec![task("a", vec![])]);
        value.budget.deadline_at = Some("tomorrow".into());
        assert!(validate_job(&value).unwrap_err().contains("deadline"));
    }

    #[test]
    fn validates_rfc3339_timestamp_offsets_and_fraction() {
        assert!(valid_timestamp("2026-12-23T12:34:56Z"));
        assert!(valid_timestamp("2026-12-23T12:34:56.123456789+05:30"));
        assert!(!valid_timestamp("2026-13-23T12:34:56Z"));
        assert!(!valid_timestamp("2026-12-23T12:34:56+99:99"));
    }

    #[test]
    fn strict_parser_rejects_duplicate_keys_at_every_depth() {
        let duplicate_top = r#"{"schema_version":"1.0","schema_version":"1.0"}"#;
        let duplicate_nested = r#"{"metadata":{"source":"safe","source":"hostile"}}"#;
        assert!(parse_job_strict(duplicate_top).is_err());
        assert!(parse_job_strict(duplicate_nested).is_err());
    }

    #[test]
    fn strict_parser_rejects_excessive_nesting() {
        let nested = format!(
            "{}null{}",
            r#"{"x":"#.repeat(MAX_JSON_DEPTH + 1),
            "}".repeat(MAX_JSON_DEPTH + 1)
        );
        assert!(parse_job_strict(&nested).is_err());
    }

    #[test]
    fn strict_parser_rejects_null_outside_metadata() {
        let mut value = serde_json::to_value(job(vec![task("a", vec![])])).unwrap();
        value["budget"]["max_wall_time_ms"] = serde_json::Value::Null;
        assert!(parse_job_strict(&value.to_string())
            .unwrap_err()
            .contains("null"));
    }

    #[test]
    fn strict_parser_allows_scalar_metadata_null() {
        let mut value = serde_json::to_value(job(vec![task("a", vec![])])).unwrap();
        value["metadata"] = serde_json::json!({"optional":null});
        assert!(parse_job_strict(&value.to_string()).is_ok());
    }
}
