mod common;
#[path = "common/physical.rs"]
mod physical;
use physical::*;
use serde_json::json;
use sialki_kernel::gates::report::Status;

#[test]
fn locked_storyboard_and_exact_profile_pass() {
    single_rule(&timing(template()), "I-16", Status::Pass, "verified");
}
#[test]
fn sequence_and_delivery_rate_fail_separately() {
    let mut d = template();
    d["bible"]["storyboards"][0]["sequence_index"] = json!(1);
    single_rule(&timing(d), "I-16", Status::Fail, "contiguous");
    let mut d = template();
    d["records"]["profile"]["details"]["frame_rate"]["numerator"] = json!(25);
    single_rule(&timing(d), "I-16", Status::Fail, "rate");
}
#[test]
fn standalone_requires_unique_lock_register_and_profile() {
    let mut d = template();
    d["duplicate"] = json!("bible");
    single_rule(&timing(d), "I-16", Status::Blocked, "Ambiguous");
    let mut d = template();
    d["bible"]["status"] = json!("DEVELOPMENT");
    single_rule(&timing(d), "I-16", Status::Blocked, "locked");
    let mut d = template();
    d["bible"]["storyboards"] = json!([]);
    single_rule(&timing(d), "I-16", Status::Blocked, "register");
    let mut d = template();
    d["untrusted"] = json!("profile");
    single_rule(&timing(d), "I-16", Status::Blocked, "profile");
    let mut d = template();
    d["overrides"]["script"]["lifecycle_state"] = json!("DRAFT");
    single_rule(&timing(d), "I-16", Status::Blocked, "script lock");
}

#[test]
fn effective_script_suspension_blocks_both_standalone_gates() {
    let d = suspension("APR-LOCK", false);
    single_rule(&plan(d.clone()), "PROD-01", Status::Blocked, "script lock");
    single_rule(&timing(d), "I-16", Status::Blocked, "script lock");
}

#[test]
fn future_suspension_and_unrelated_staleness_leave_authority_intact() {
    for d in [suspension("APR-LOCK", true), suspension("APR-OTHER", false)] {
        assert_plan(d.clone(), None);
        single_rule(&timing(d), "I-16", Status::Pass, "verified");
    }
}

#[test]
fn revalidation_is_scoped_to_the_pinned_bible_and_plan() {
    for pin in ["$bible", "$plan"] {
        let mut d = suspension("APR-OTHER", false);
        d["records"]["journal"]["invalidation_reports"][0]["stale_revisions"] = json!([pin]);
        single_rule(&plan(d.clone()), "PROD-01", Status::Blocked, "current");
        if pin == "$bible" {
            single_rule(&timing(d), "I-16", Status::Blocked, "current");
        } else {
            single_rule(&timing(d), "I-16", Status::Pass, "verified");
        }
    }
}

#[test]
fn integral_timing_is_identical_in_body_and_index() {
    for path in [
        "/bible/storyboards/0/duration/frames",
        "/bible/storyboards/0/duration/frame_rate/numerator",
        "/records/profile/details/frame_rate/numerator",
    ] {
        let mut d = template();
        *d.pointer_mut(path).unwrap() = json!(24.0);
        single_rule(&timing(d), "I-16", Status::Pass, "verified");
    }
    let mut d = template();
    d["bible"]["storyboards"][0]["duration"]["frames"] = json!(24.5);
    single_rule(&timing(d), "I-16", Status::Fail, "schema");
}

#[test]
fn tombstones_apply_only_at_the_snapshot_and_to_their_authority() {
    for (pin, issued, blocked) in [
        ("$script", "2026-11-22T00:00:00Z", true),
        ("$script", "2026-11-22T00:00:01Z", false),
        ("$plan", "2026-11-22T00:00:00Z", false),
    ] {
        let mut d = template();
        d["records"]["tombstone"] = json!({
            "record_type":"tombstone","schema_version":"1.1.0","project_id":"PRJ-TEST",
            "tombstone_id":"TMB-01","subject":pin,"revoked_record_ids":["RGT-01"],"issued_at":issued,
            "issued_by":{"approver_type":"human","human_id":"HUM-01","authority":"rights_authority"},
            "reason":"Test rights revocation","deny_operations":["read_for_use","generate","export","publish","train","rag"],
            "replica_ids":["RPL-01"],"acknowledged_replica_ids":[],"deletion_state":"DENY_ACTIVE_PURGE_PENDING","purge_evidence_refs":[]
        });
        if blocked {
            single_rule(&timing(d.clone()), "I-16", Status::Blocked, "script lock");
            single_rule(&plan(d), "PROD-01", Status::Blocked, "script lock");
        } else {
            single_rule(&timing(d.clone()), "I-16", Status::Pass, "verified");
            if pin == "$plan" {
                single_rule(&plan(d), "PROD-01", Status::Blocked, "current");
            } else {
                assert_plan(d, None);
            }
        }
    }
}
