mod common;
#[path = "common/physical.rs"]
mod physical;
use physical::*;
use serde_json::json;
use sialki_kernel::gates::report::Status;

#[test]
fn fixed_cap_precedes_invalid_plan_and_card_schema() {
    for key in ["plan", "card"] {
        let mut d = template();
        d[key]["requirements"] = json!(vec![serde_json::Value::Null; 50_001]);
        single(plan(d), Status::Blocked, "budget");
    }
}
#[test]
fn fixed_cap_precedes_invalid_bible_schema() {
    let mut d = template();
    d["bible"]["storyboards"] = json!(vec![serde_json::Value::Null; 50_001]);
    single(timing(d), Status::Blocked, "budget");
}
