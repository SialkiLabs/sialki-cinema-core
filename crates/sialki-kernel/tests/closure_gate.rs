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

fn nested_rights(voice: bool, future: bool) -> serde_json::Value {
    let (key, approval, kind, subject) = if voice {
        ("build", "APR-VOICE", "voice",json!("$build"))
    } else {
        ("anchor", "APR-CLEAR", "original_authorship",json!("$anchor"))
    };
    let mut d = suspension(approval, future);
    d[key] = json!({});
    d["overrides"][key]["rights_refs"] = json!(["RGT-01"]);
    let mut gate = common::approval_record(approval, "rights_consent_clearance", &subject, &["rights_use"]);
    gate["scope"]["artifact_ids"] = json!([format!("ART-{}", key.to_uppercase())]);
    d["records"]["clear"] = gate;
    let mut auth = d["records"]["auth"].clone();
    auth["subject"] = subject.clone();
    auth["evidence_id"] = json!("EVD-AUTH");
    d["records"]["proof"] = auth;
    let mut right = common::right_record("RGT-01", kind, &subject);
    if voice {
        d["context"]["requested_medium"] = json!("audio");
        right["consent_status"] = json!("VERIFIED_ACTIVE");
        right["scope"]["media"] = json!(["audio"]);
        d["consent"] = right.clone();
        let mut profile = d["records"]["profile"].clone();
        profile["subject"] = subject;
        profile["evidence_id"] = json!("EVD-MEDIA");
        d["records"]["media"] = profile;
        d["bible"]["audio_certifications"] = json!([{
            "record_type":"audio_certification","schema_version":"1.1.0","project_id":"PRJ-TEST",
            "certification_id":"CRT-01","media_revision":"$build","stem_layout":"STEREO_2_0",
            "integrated_lufs":-14,"true_peak_dbtp":-1,"voice_build_id":"ART-BUILD",
            "voice_rights_ref":{"rights_record_id":"RGT-01","right_kind":"voice","record_revision":"$consent"},
            "delivery_profile_evidence_id":"EVD-MEDIA","status":"PASSED","certified_at":common::WHEN,"certified_by":common::human()
        }]);
    } else {
        d["bible"]["animatic_keyframes"] = json!([{
            "panel_id":"PNL-01","timecode":{"start_frame":0,"duration":d["bible"]["storyboards"][0]["duration"],"drop_frame":false},
            "function_tag":"establish","beat":"Entry","framing_lens":"Wide",
            "subject_anchor":{"anchor_id":"ANC-01","role":"keyframe","revision":"$anchor","rights_record_id":"RGT-01"},
            "secondary_subject_anchors":[],"depth_layers":{"foreground":"Door","midground":"Sam","background":"Room"},
            "implied_camera":"Static","light_palette":"Day","emotion_via_object":"Door","motion_as_still":"Step",
            "caption_label":"Entry","sound":"Steps","production_note":"Test"
        }]);
    }
    d["records"]["right"] = right;
    d
}

#[test]
fn suspended_anchor_clearance_blocks_standalone_closure() {
    single_rule(&timing(nested_rights(false,false)), "I-16", Status::Blocked, "suspended");
}

#[test]
fn suspended_voice_clearance_blocks_standalone_closure() {
    single_rule(&timing(nested_rights(true,false)), "I-16", Status::Blocked, "suspended");
}

#[test]
fn future_nested_suspensions_preserve_closure() {
    for voice in [false,true] {
        single_rule(&timing(nested_rights(voice,true)), "I-16", Status::Pass, "verified");
    }
}
