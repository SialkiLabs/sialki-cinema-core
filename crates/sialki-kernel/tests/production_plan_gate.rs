mod common;
#[path = "common/physical.rs"]
mod physical;
use physical::*;
use serde_json::json;
use sialki_kernel::gates::report::Status;

#[test]
fn fountain_and_all_plan_carriers_pass() {
    for kind in ["breakdown", "schedule", "budget"] {
        let mut d = template();
        d["overrides"]["plan"]["kind"] = json!(kind);
        assert_plan(d, None);
    }
}
#[test]
fn validated_plan_and_card_have_local_identifiers() {
    let (c, pins) = load(template());
    let env = c.record_ref("ART-SCRIPT").unwrap();
    assert_eq!(env["artifact_id"], pins["script"]["artifact_id"]);
    let rows = sialki_kernel::gates::identity::check_identity(env, Some(&c));
    assert!(rows.iter().all(|r| r.status == Status::Pass), "{rows:?}");
}
#[test]
fn fdx_spans_resolve_on_the_exact_revision() {
    let mut d = template();
    let raw = r#"<FinalDraft Type="Screenplay" Version="1"><Content><Paragraph Type="Scene Heading"><Text>INT. ROOM - DAY</Text></Paragraph></Content></FinalDraft>"#;
    let parsed = sialki_kernel::gates::fdx::ingest_fdx(raw.as_bytes()).unwrap();
    let id = parsed.elements[0].span_id();
    d["source"] = json!(raw);
    d["envelope"]["content_path"] = json!("script.fdx");
    d["bible"]["scenes"][0]["script_span"]["path"] = json!("script.fdx");
    for key in ["card", "plan"] {
        d[key]["requirements"][0]["span"]["element_id"] = json!(id);
    }
    d["plan"]["shots"][0]["span"]["element_id"] = json!(id);
    assert_plan(d.clone(), None);
}
#[test]
fn each_production_failure_is_isolated() {
    for (path, value, rule) in [
        (
            "/plan/requirements/0/span/element_id",
            json!("L1-L1@0:99"),
            "PROD-01",
        ),
        (
            "/plan/shots/0/span/element_id",
            json!("L1-L1@0:99"),
            "PROD-02",
        ),
        ("/plan/slots/0/move_min", json!(11), "PROD-03"),
        ("/plan/slots/0/day_id", json!("BAD-01"), "PROD-03"),
        ("/plan/availability/0/end_min", json!(49), "PROD-04"),
    ] {
        let mut d = template();
        *d.pointer_mut(path).unwrap() = value;
        d["card"]["requirements"] = d["plan"]["requirements"].clone();
        assert_plan(d, Some((rule, Status::Fail)));
    }
}
#[test]
fn empty_and_ambiguous_plans_block() {
    let mut d = template();
    d["duplicate"] = json!("plan");
    single(plan(d), Status::Blocked, "unique");
    let mut d = template();
    for key in ["requirements", "shots", "slots", "costs", "availability"] {
        d["plan"][key] = json!([]);
    }
    single(plan(d), Status::Blocked, "empty");
}

#[test]
fn graph_distinguishes_card_and_plan_certification() {
    use sialki_kernel::gates::graph::check_graph_dependencies;
    for (certify, full, omit, passes) in [
        (false, false, false, true),
        (false, false, true, false),
        (true, false, false, false),
        (true, true, false, true),
    ] {
        let mut d = template();
        d["omit_cost"] = json!(omit);
        if certify {
            d["report_plan"] = json!(true);
            d["full_plan"] = json!(full);
            d["overrides"]["plan"] =
                json!({"kind":"budget","lifecycle_state":"APPROVED","approval_refs":["APR-PLAN"]});
            let mut approval = d["records"]["cost"].clone();
            approval["approval_id"] = json!("APR-PLAN");
            approval["scope"]["artifact_ids"] = json!(["ART-PLAN"]);
            approval["subject"] = json!("$plan");
            approval["evidence_refs"] = json!(["EVD-PLAN"]);
            let mut proof = d["records"]["cash"].clone();
            proof["evidence_id"] = json!("EVD-PLAN");
            proof["subject"] = json!("$plan");
            d["records"]["plan_approval"] = approval;
            d["records"]["plan_auth"] = proof;
        }
        let (c, pins) = load(d);
        let checks = check_graph_dependencies(&pins["script"], &[], Some(&c));
        assert_eq!(checks.len(), 1, "{checks:?}");
        assert_eq!(
            checks[0].status,
            if passes { Status::Pass } else { Status::Fail },
            "{checks:?}"
        );
        if !passes {
            assert!(
                checks[0].message.contains("applicable coverage"),
                "{checks:?}"
            );
        }
    }
}

#[test]
fn duplicate_shot_fails_allocation_and_repeated_resource_pricing() {
    let mut d = template();
    let mut second = d["plan"]["slots"][0].clone();
    second["id"] = json!("slot.2");
    second["start_min"] = json!(50);
    second["end_min"] = json!(110);
    d["plan"]["slots"].as_array_mut().unwrap().push(second);
    d["plan"]["availability"][0]["end_min"] = json!(110);
    d["card"]["rates"][0]["unit_minutes"] = json!(60);
    let rows = plan(d);
    assert_eq!(rows[2].status, Status::Fail, "{rows:?}");
    assert_eq!(rows[4].status, Status::Blocked, "{rows:?}");
}

#[test]
fn days_group_without_lexicographic_order_or_slot_overlap() {
    let mut d = template();
    d["plan"]["slots"][0]["day_id"] = json!("DAY-10");
    assert_plan(d.clone(), None);

    let mut d = template();
    d["plan"]["slots"][0]["start_min"] = json!(-10);
    d["plan"]["slots"][0]["end_min"] = json!(50);
    d["plan"]["availability"][0]["start_min"] = json!(-10);
    let mut second = d["plan"]["slots"][0].clone();
    second["id"] = json!("slot.2");
    second["day_id"] = json!("DAY-2");
    second["resource_ids"] = json!(["local.3"]);
    second["start_min"] = json!(50);
    second["end_min"] = json!(110);
    d["plan"]["slots"].as_array_mut().unwrap().push(second);
    d["plan"]["availability"][0]["end_min"] = json!(110);
    d["plan"]["costs"][0]["slot_ids"] = json!(["slot.1"]);
    d["plan"]["cap_minor"] = json!(30000);
    d["card"]["cap_minor"] = json!(30000);
    d["records"]["cost"]["cost_terms"]["maximum_paid_amount"] = json!("300.00");
    d["records"]["coverage"]["details"]["remaining_amount"] = json!("300.00");
    d["records"]["coverage"]["details"]["maximum_exposure"] = json!("300.00");
    let mut third = d["plan"]["shots"][0].clone();
    third["id"] = json!("SHT-02");
    d["plan"]["shots"].as_array_mut().unwrap().push(third);
    d["plan"]["slots"][1]["shot_ids"] = json!(["SHT-02"]);
    d["plan"]["shots"][1]["requirement_ids"] = json!(["REQ-02"]);
    let mut requirement = d["plan"]["requirements"][0].clone();
    requirement["id"] = json!("REQ-02");
    requirement["element_id"] = json!("local.3");
    d["plan"]["requirements"]
        .as_array_mut()
        .unwrap()
        .push(requirement.clone());
    d["card"]["requirements"]
        .as_array_mut()
        .unwrap()
        .push(requirement);
    let mut rate = d["card"]["rates"][0].clone();
    rate["rate_id"] = json!("rate.2");
    rate["resource_id"] = json!("local.3");
    d["card"]["rates"].as_array_mut().unwrap().push(rate);
    let mut cost = d["plan"]["costs"][0].clone();
    cost["id"] = json!("cost.2");
    cost["rate_id"] = json!("rate.2");
    cost["requirement_ids"] = json!(["REQ-02"]);
    cost["slot_ids"] = json!(["slot.2"]);
    d["plan"]["costs"].as_array_mut().unwrap().push(cost);
    d["plan"]["availability"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "resource_id": "local.3", "start_min": 50, "end_min": 110
        }));
    d["bible"]["scenes"][0]["shot_ids"] = json!(["SHT-01", "SHT-02"]);
    let mut board = d["bible"]["storyboards"][0].clone();
    board["shot_id"] = json!("SHT-02");
    board["sequence_index"] = json!(1);
    d["bible"]["storyboards"]
        .as_array_mut()
        .unwrap()
        .push(board);
    assert_plan(d.clone(), None);

    d["plan"]["slots"][1]["start_min"] = json!(49);
    let rows = plan(d.clone());
    assert_eq!(rows[2].status, Status::Fail, "{rows:?}");
    d["plan"]["slots"][1]["day_id"] = json!("DAY-10");
    let rows = plan(d);
    assert_eq!(rows[2].status, Status::Fail, "{rows:?}");
}

#[test]
fn availability_gap_fails_only_resource_coverage() {
    let mut d = template();
    d["plan"]["availability"][0]["end_min"] = json!(25);
    d["plan"]["availability"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "resource_id": "local.2", "start_min": 26, "end_min": 60
        }));
    assert_plan(d, Some(("PROD-04", Status::Fail)));
}

#[test]
fn malformed_plan_does_not_relax_pointer_validation() {
    let mut d = template();
    d["plan"]["validation_report_ref"] = json!(5);
    let (c, _) = load(d);
    let rows = sialki_kernel::gates::identity::check_identity(
        c.record_ref("ART-SCRIPT").unwrap(),
        Some(&c),
    );
    assert!(
        rows.iter().any(|r| r.status == Status::Fail
            && r.message.contains("revision pointer")
            && r.evidence.iter().any(|e| e == "/validation_report_ref")),
        "{rows:?}"
    );
}
