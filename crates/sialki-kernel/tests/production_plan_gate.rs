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
    single_rule(&plan(d), "PROD-01", Status::Blocked, "unique");
    let mut d = template();
    for key in ["requirements", "shots", "slots", "costs", "availability"] {
        d["plan"][key] = json!([]);
    }
    single_rule(&plan(d), "PROD-01", Status::Blocked, "empty");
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
        assert_eq!(checks[0].rule, "I-03");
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
    assert_eq!(
        rows.iter()
            .map(|r| (r.rule.as_str(), r.status))
            .collect::<Vec<_>>(),
        [
            ("PROD-01", Status::Pass),
            ("PROD-02", Status::Pass),
            ("PROD-03", Status::Fail),
            ("PROD-04", Status::Pass),
            ("COST-01", Status::Blocked)
        ]
    );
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
    d["plan"]["slots"][1]["end_min"] = json!(109);
    d["plan"]["availability"][1]["start_min"] = json!(49);
    assert_plan(d.clone(), Some(("PROD-03", Status::Fail)));
    d["plan"]["slots"][1]["day_id"] = json!("DAY-10");
    assert_plan(d, Some(("PROD-03", Status::Fail)));
}

#[test]
fn availability_gap_fails_only_resource_coverage() {
    let mut d = template();
    d["plan"]["availability"][0]["end_min"] = json!(25);
    d["plan"]["availability"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "resource_id": "LOC-01", "start_min": 26, "end_min": 60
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
        rows.iter()
            .all(|r| r.rule == "I-01" && r.status == Status::Fail),
        "{rows:?}"
    );
    assert!(
        rows.iter().any(|r| r.status == Status::Fail
            && r.message.contains("revision pointer")
            && r.evidence.iter().any(|e| e == "/validation_report_ref")),
        "{rows:?}"
    );
}

#[test]
fn duplicate_shot_with_both_bookings_priced_fails_only_allocation() {
    let mut d = template();
    let mut second = d["plan"]["slots"][0].clone();
    second["id"] = json!("slot.2");
    second["start_min"] = json!(50);
    second["end_min"] = json!(110);
    d["plan"]["slots"].as_array_mut().unwrap().push(second);
    d["plan"]["availability"][0]["end_min"] = json!(110);
    d["plan"]["costs"][0]["slot_ids"] = json!(["slot.1", "slot.2"]);
    d["plan"]["costs"][0]["quantity"] = json!(2);
    d["card"]["rates"][0]["price_minor"] = json!(5000);
    d["plan"]["costs"][0]["unit_price_minor"] = json!(5000);
    d["plan"]["costs"][0]["total_minor"] = json!(10000);
    assert_plan(d, Some(("PROD-03", Status::Fail)));
}

#[test]
fn day_ids_require_the_full_kernel_grammar() {
    for day in ["DAY-", "DAY- 1", "DAY-bad!", "SCN-01", "DAY-.", "DAY-a.b"] {
        let mut d = template();
        d["plan"]["slots"][0]["day_id"] = json!(day);
        if matches!(day, "DAY- 1" | "DAY-bad!") {
            single_rule(&plan(d), "PROD-01", Status::Blocked, "unique valid");
        } else {
            assert_plan(d, Some(("PROD-03", Status::Fail)));
        }
    }
}

#[test]
fn integral_capacity_cannot_disappear() {
    for movement in [json!(11), json!(11.0)] {
        let mut d = template();
        d["plan"]["slots"][0]["move_min"] = movement;
        assert_plan(d, Some(("PROD-03", Status::Fail)));
    }
    for movement in [json!(10.5), json!("10"), json!(null)] {
        let mut d = template();
        d["plan"]["slots"][0]["move_min"] = movement;
        let rows = plan(d);
        single_rule(&rows, "PROD-01", Status::Blocked, "unique valid");
    }
}

#[test]
fn malformed_carrier_does_not_compete_with_a_valid_plan() {
    let mut d = template();
    d["extra"] = d["plan"].clone();
    d["extra"]["slots"][0]["move_min"] = json!(10.5);
    assert_plan(d, None);
}

#[test]
fn malformed_carrier_alone_blocks_for_missing_plan() {
    let mut d = template();
    d["plan"]["slots"][0]["move_min"] = json!(10.5);
    single_rule(&plan(d), "PROD-01", Status::Blocked, "unique valid");
}
