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
pub fn single(rows: Vec<Finding>, status: Status, message: &str) {
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].status, status, "{rows:?}");
    assert!(rows[0].message.contains(message), "{rows:?}");
}
