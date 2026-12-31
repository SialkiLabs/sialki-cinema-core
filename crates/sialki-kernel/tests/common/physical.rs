#![allow(dead_code)]
use crate::common::IndexedFixture;
use serde_json::Value;
use sialki_kernel::canonical::{sha256_bytes as hash_bytes, sha256_canonical};
use sialki_kernel::gates::report as reports;
use sialki_kernel::gates::{
    closure::check_closure,
    context::{load_decision_context, DecisionContext},
    production_plan::check_production_plan,
    report::{Finding, Status},
};
#[path = "scenario.rs"]
mod scenario;
pub use scenario::template;

pub fn load(data: Value) -> (DecisionContext, Value) {
    let f = IndexedFixture::new();
    let pins = scenario::write(
        f.root.root_path(),
        &f.installation
            .root_path()
            .join(".cinema-council/trusted-evidence.json"),
        "PRJ-TEST",
        "ART-SCRIPT",
        data,
    );
    let context = load_decision_context(&f.root, &f.installation, None)
        .unwrap()
        .unwrap();
    (context, pins)
}
pub fn plan(data: Value) -> Vec<Finding> {
    let (c, pins) = load(data);
    check_production_plan(&pins["script"], &c)
}
pub fn timing(data: Value) -> Vec<Finding> {
    let (c, pins) = load(data);
    check_closure(&pins["script"], &c)
}
pub fn assert_plan(data: Value, bad: Option<(&str, Status)>) {
    let findings = plan(data);
    assert_eq!(findings.len(), 5, "{findings:?}");
    for (row, rule) in findings
        .iter()
        .zip(["PROD-01", "PROD-02", "PROD-03", "PROD-04", "COST-01"])
    {
        assert_eq!(row.rule, rule);
        assert_eq!(
            row.status,
            bad.filter(|(id, _)| *id == rule)
                .map_or(Status::Pass, |(_, status)| status),
            "{findings:?}"
        );
    }
}
pub fn single_rule(rows: &[Finding], rule: &str, status: Status, message: &str) {
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].rule, rule);
    assert_eq!(rows[0].status, status, "{rows:?}");
    assert!(rows[0].message.contains(message), "{rows:?}");
}

pub fn suspension(id: &str, future: bool) -> Value {
    use serde_json::json;
    let mut d = template();
    let at = if future {
        "2026-11-22T00:00:01Z"
    } else {
        "2026-11-22T00:00:00Z"
    };
    d["records"]["journal"] = json!({
        "schema_version":"1.1.0","project_id":"PRJ-TEST","journal_id":"JRN-01",
        "sequence":1,"previous_event_sha256":null,"event_sha256":"a".repeat(64),
        "workflow_state":"INTAKE","workflow_transitions":[],"work_items":[],"transitions":[],
        "invalidation_reports":[{
            "impact_id":"IMP-01","changed_revision":"$other","successor_revision":null,
            "cause":"APPROVAL_EXPIRY","at":at,"stale_revisions":[],
            "suspended_approval_ids":[id],"blocked_work_item_ids":[],"blocked_export_ids":[],
            "rights_tombstone_id":null,"revalidation_required":true
        }]
    });
    d
}
