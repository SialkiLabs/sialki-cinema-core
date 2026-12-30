mod common;
#[path = "common/physical.rs"]
mod physical;
use physical::*;
use serde_json::json;
use sialki_kernel::gates::report::Status;

#[test]
fn locked_storyboard_and_exact_profile_pass() {
    single(timing(template()), Status::Pass, "verified");
}
#[test]
fn sequence_and_delivery_rate_fail_separately() {
    let mut d = template();
    d["bible"]["storyboards"][0]["sequence_index"] = json!(1);
    single(timing(d), Status::Fail, "contiguous");
    let mut d = template();
    d["records"]["profile"]["details"]["frame_rate"]["numerator"] = json!(25);
    single(timing(d), Status::Fail, "rate");
}
#[test]
fn standalone_requires_unique_lock_register_and_profile() {
    let mut d = template();
    d["duplicate"] = json!("bible");
    single(timing(d), Status::Blocked, "Ambiguous");
    let mut d = template();
    d["bible"]["status"] = json!("DEVELOPMENT");
    single(timing(d), Status::Blocked, "locked");
    let mut d = template();
    d["bible"]["storyboards"] = json!([]);
    single(timing(d), Status::Blocked, "register");
    let mut d = template();
    d["untrusted"] = json!("profile");
    single(timing(d), Status::Blocked, "profile");
    let mut d = template();
    d["overrides"]["script"]["lifecycle_state"] = json!("DRAFT");
    single(timing(d), Status::Blocked, "script lock");
}
