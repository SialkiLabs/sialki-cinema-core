//! Clean room I-04 human approvals, I-05 rights clearance and I-06 revocation.

mod common;

use common::{governance_fixture, pointer, envelope, approval_record, right_record, auth_evidence, IndexedFixture};
use serde_json::json;
use sialki_kernel::gates::approvals::{check_authenticated_human, check_human_approval};
use sialki_kernel::gates::report::{Finding, Status};
use sialki_kernel::gates::revocation::{check_revision_revocation, check_tombstone_compliance};
use sialki_kernel::gates::rights::{check_rights_clearance, RightsRequest};

fn verdict(findings: &[Finding]) -> &'static str {
    if findings.iter().any(|f| f.status == Status::Fail) {
        "FAIL"
    } else if findings.iter().any(|f| f.status == Status::Blocked) {
        "BLOCKED"
    } else {
        "PASS"
    }
}

fn local_request() -> RightsRequest {
    let mut request = RightsRequest::new("PRJ-TEST");
    request.requested_purpose = "local_authoring".to_string();
    request.requested_medium = "text".to_string();
    request.requested_provider = "local_only".to_string();
    request
}

#[test]
fn i04_missing_approval_blocks() {
    let findings = check_human_approval(None, None, None, None, None);
    assert_eq!(verdict(&findings), "BLOCKED");
    assert_eq!(findings[0].message, "Approval record is missing");
}

#[test]
fn i04_valid_script_lock_passes_with_admitted_human() {
    let (fixture, _script, lock, _right) = governance_fixture();
    let context = fixture.load(true);
    let findings = check_human_approval(Some(&lock), None, None, context.as_ref(), None);
    assert_eq!(verdict(&findings), "PASS", "{findings:?}");
}

#[test]
fn i04_suspended_approval_fails() {
    let (fixture, _script, mut lock, _right) = governance_fixture();
    lock["status"] = json!("SUSPENDED");
    let context = fixture.load(true);
    let findings = check_human_approval(Some(&lock), None, None, context.as_ref(), None);
    assert_eq!(verdict(&findings), "FAIL");
    assert_eq!(findings[0].message, "Approval is not active or is revoked");
}

#[test]
fn i04_ungranted_operation_fails() {
    let (fixture, _script, lock, _right) = governance_fixture();
    let context = fixture.load(true);
    let findings = check_human_approval(Some(&lock), None, None, context.as_ref(), Some("export"));
    assert_eq!(verdict(&findings), "FAIL");
    assert_eq!(
        findings[0].message,
        "Requested operation is not explicitly granted by this lock"
    );
}

#[test]
fn i04_different_revision_candidate_fails() {
    let (fixture, script, lock, _right) = governance_fixture();
    let context = fixture.load(true);
    let mut other = pointer(&script);
    other["revision_id"] = json!("REV-OTHER");
    let findings = check_human_approval(Some(&lock), Some(&other), None, context.as_ref(), None);
    assert_eq!(verdict(&findings), "FAIL");
    assert_eq!(
        findings[0].message,
        "Approval is suspended for a different exact revision, including its dependency digest"
    );
}

#[test]
fn i04_incomplete_context_blocks() {
    let (fixture, _script, lock, _right) = governance_fixture();
    let context = fixture.load(false);
    let findings = check_human_approval(Some(&lock), None, None, context.as_ref(), None);
    assert_eq!(verdict(&findings), "BLOCKED");
}

#[test]
fn i04_authenticated_human_requires_recognized_authority() {
    let (fixture, script, _lock, _right) = governance_fixture();
    let context = fixture.load(true);
    let subject = pointer(&script);
    let mut human = common::human();
    human["authority"] = json!("intruder");
    let findings = check_authenticated_human(
        Some(&human),
        &["EVD-AUTH".to_string()],
        &subject,
        context.as_ref(),
        "I-04",
        None,
    );
    assert_eq!(verdict(&findings), "FAIL");
    assert_eq!(findings[0].message, "A HUM human with recognized authority is required");
}

#[test]
fn i05_valid_rights_clearance_passes() {
    let (fixture, _script, _lock, right) = governance_fixture();
    let context = fixture.load(true);
    let findings = check_rights_clearance(Some(&right), &local_request(), context.as_ref());
    assert_eq!(verdict(&findings), "PASS", "{findings:?}");
}

#[test]
fn i05_missing_rights_blocks() {
    let findings = check_rights_clearance(None, &local_request(), None);
    assert_eq!(verdict(&findings), "BLOCKED");
    assert_eq!(findings[0].message, "Rights record is missing");
}

#[test]
fn i05_cross_tenant_fails_even_privileged() {
    let (fixture, _script, _lock, right) = governance_fixture();
    let context = fixture.load(true);
    let mut request = local_request();
    request.requester_project_id = "PRJ-OTHER".to_string();
    request.privileged_caller = true;
    let findings = check_rights_clearance(Some(&right), &request, context.as_ref());
    assert_eq!(verdict(&findings), "FAIL");
    assert_eq!(
        findings[0].message,
        "Cross-tenant rights use denied, including privileged service paths"
    );
}

#[test]
fn i05_out_of_scope_purpose_fails() {
    let (fixture, _script, _lock, right) = governance_fixture();
    let context = fixture.load(true);
    let request = RightsRequest::new("PRJ-TEST");
    let findings = check_rights_clearance(Some(&right), &request, context.as_ref());
    assert_eq!(verdict(&findings), "FAIL");
    assert_eq!(
        findings[0].message,
        "Purpose, medium, territory or provider lies outside explicit rights scope"
    );
}

#[test]
fn i05_incomplete_context_blocks() {
    let (fixture, _script, _lock, right) = governance_fixture();
    let context = fixture.load(false);
    let findings = check_rights_clearance(Some(&right), &local_request(), context.as_ref());
    assert_eq!(verdict(&findings), "BLOCKED");
}

#[test]
fn i06_clean_subject_passes() {
    let (fixture, script, _lock, _right) = governance_fixture();
    let context = fixture.load(true);
    let subject = pointer(&script);
    let findings = check_revision_revocation(&subject, context.as_ref(), "I-06");
    assert_eq!(verdict(&findings), "PASS");
}

#[test]
fn i06_incomplete_context_blocks() {
    let (fixture, script, _lock, _right) = governance_fixture();
    let context = fixture.load(false);
    let subject = pointer(&script);
    let findings = check_revision_revocation(&subject, context.as_ref(), "I-06");
    assert_eq!(verdict(&findings), "BLOCKED");
}

#[test]
fn i06_revoked_subject_fails() {
    let mut fixture = IndexedFixture::new();
    let raw = b"INT ROOM\nA enters\nA leaves\nEnd\n";
    fixture.content("script.txt", raw);
    let mut script = envelope("ART-SCRIPT", "script.txt", raw, "script");
    script["media_type"] = json!("text/plain");
    script["lifecycle_state"] = json!("REVOKED");
    fixture.add("script-envelope.json", script.clone(), false);
    let subject = pointer(&script);
    let context = fixture.load(true);
    let findings = check_revision_revocation(&subject, context.as_ref(), "I-06");
    assert_eq!(verdict(&findings), "FAIL");
    assert_eq!(
        findings[0].message,
        "Use is denied by revocation, tombstone or staleness in its reverse closure"
    );
}

#[test]
fn i06_missing_tombstone_blocks() {
    let findings = check_tombstone_compliance(None, "read_for_use", None);
    assert_eq!(verdict(&findings), "BLOCKED");
    assert_eq!(findings[0].message, "Tombstone is missing");
}

#[test]
fn i06_unclosed_tombstone_fails() {
    let findings = check_tombstone_compliance(Some(&json!({})), "audit", None);
    assert_eq!(verdict(&findings), "FAIL");
    assert_eq!(findings[0].message, "Tombstone violates the closed kernel contract");
}

#[test]
fn i05_cultural_training_rag_blocks_on_runtime_policy_proof() {
    let mut fixture = IndexedFixture::new();
    let raw = b"INT ROOM\nA enters\nA leaves\nEnd\n";
    fixture.content("script.txt", raw);
    let mut script = envelope("ART-SCRIPT", "script.txt", raw, "script");
    script["media_type"] = json!("text/plain");
    script["approval_refs"] = json!(["APR-CLEAR"]);
    script["rights_refs"] = json!(["RGT-CULT"]);
    fixture.add("script-envelope.json", script.clone(), false);
    let subject = pointer(&script);
    let mut right = right_record("RGT-CULT", "cultural_training_rag", &subject);
    right["consent_status"] = json!("VERIFIED_ACTIVE");
    right["cultural_gate"] = json!({
        "approving_body_id": "HUM-BODY", "signoff_approval_id": "APR-SIGN",
        "rls_policy_id": "POL-RLS", "service_policy_id": "POL-SVC",
    });
    fixture.add("RGT-CULT.json", right.clone(), false);
    let clear = approval_record("APR-CLEAR", "rights_consent_clearance", &subject, &["rights_use"]);
    fixture.add("APR-CLEAR.json", clear, false);
    fixture.add("EVD-AUTH.json", auth_evidence("EVD-AUTH", &subject), true);
    let context = fixture.load(true);
    let findings = check_rights_clearance(Some(&right), &local_request(), context.as_ref());
    assert!(findings.iter().any(|f| f.status == Status::Blocked
        && f.message.starts_with("Cultural use needs independently admitted approving-body")));
}