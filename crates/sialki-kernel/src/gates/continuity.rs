//! I-13 object local beat/custody chains and nonlaunderable canon ranges.

use super::evaluation::Evaluation;
use crate::canonical::sha256_canonical;
use crate::gates::context::{decision_time, DecisionContext};
use crate::gates::identity::revision_pointer;
use crate::gates::ranges::{
    as_rule, closed_bible, ev, finding, finish, resolve_bible_bounded, scene_positions,
};
use crate::gates::report::{Finding, Status};
use crate::gates::rights::{check_rights_clearance_in_graph, RightsRequest};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn str_of(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

use super::context::exact_i64;

fn request_from(bible: &Value, context: &DecisionContext) -> RightsRequest {
    let data = context.data_ref();
    let mut request = RightsRequest::new(str_of(&bible["project_id"]));
    request.requested_purpose = str_of(&data["requested_purpose"]).to_string();
    request.requested_medium = str_of(&data["requested_medium"]).to_string();
    request.requested_provider = str_of(&data["requested_provider"]).to_string();
    request
}

pub fn check_anchor(
    anchor: &Value,
    bible: &Value,
    context: Option<&DecisionContext>,
    rule: &str,
) -> Vec<Finding> {
    check_anchor_bounded(anchor, bible, context, rule, &mut Evaluation::new())
}

pub(super) fn check_anchor_bounded(
    anchor: &Value,
    bible: &Value,
    context: Option<&DecisionContext>,
    rule: &str,
    state: &mut Evaluation,
) -> Vec<Finding> {
    if state.charge().is_err() {
        return state.limit(rule);
    }
    let anchor_id = str_of(&anchor["anchor_id"]);
    let Some(context) = context.filter(|c| c.graph_complete()) else {
        return vec![finding(
            rule,
            Status::Blocked,
            "Canon anchor requires independent exact revision and rights",
            ev(&[anchor_id]),
        )];
    };
    let revision = &anchor["revision"];
    let actual = context.revision(revision);
    let has_bytes = context.content_bytes(revision).is_some();
    let Some(actual) = actual.filter(|_| has_bytes) else {
        return vec![finding(
            rule,
            Status::Blocked,
            "Actual anchor bytes and exact revision are unresolved",
            ev(&[anchor_id]),
        )];
    };
    if actual["project_id"] != bible["project_id"]
        || actual["format"] != bible["format"]
        || !matches!(
            str_of(&actual["kind"]),
            "canon_asset" | "storyboard" | "animatic"
        )
    {
        return vec![finding(
            rule,
            Status::Fail,
            "Anchor crosses canon kind, format or project",
            ev(&[anchor_id]),
        )];
    }
    let right = context.record_ref(str_of(&anchor["rights_record_id"]));
    if let Some(right) = &right {
        if right.get("record_type").and_then(Value::as_str) != Some("right")
            || right.get("subject") != Some(revision)
        {
            return vec![finding(
                rule,
                Status::Fail,
                "Anchor right is not bound to its exact revision",
                ev(&[anchor_id]),
            )];
        }
    }
    let request = request_from(bible, context);
    let Some(right) = right else {
        return vec![finding(
            rule,
            Status::Blocked,
            "Missing anchor right",
            vec![],
        )];
    };
    as_rule(
        rule,
        state
            .with_revocation_closure(context, |closure, charge| {
                check_rights_clearance_in_graph(right, &request, context, closure, charge)
            })
            .unwrap_or_else(|limit| vec![limit]),
    )
}

pub fn check_continuity(bible: Option<&Value>, context: Option<&DecisionContext>) -> Vec<Finding> {
    let mut work = Evaluation::new();
    let rows = continuity_bounded(bible, context, &mut work);
    if work.budget_exceeded {
        work.limit("I-13")
    } else {
        rows
    }
}

pub(super) fn continuity_bounded(
    bible: Option<&Value>,
    context: Option<&DecisionContext>,
    work: &mut Evaluation,
) -> Vec<Finding> {
    if bible.is_some_and(|value| !work.meter(value)) {
        return work.limit("I-13");
    }

    let rule = "I-13";
    let errors = closed_bible(bible, rule);
    if !errors.is_empty() {
        return errors;
    }
    let bible = bible.unwrap();
    let empty = Vec::new();
    let (positions, position_findings) = scene_positions(bible);
    let mut findings = as_rule(rule, position_findings);
    let scenes_arr = bible["scenes"].as_array().unwrap_or(&empty);
    let scenes: BTreeMap<&str, &Value> = scenes_arr
        .iter()
        .map(|row| (str_of(&row["scene_id"]), row))
        .collect();
    let characters: BTreeSet<&str> = bible["characters"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .map(|row| str_of(&row["character_id"]))
        .collect();
    let locations: BTreeSet<&str> = bible["locations"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .map(|row| str_of(&row["location_id"]))
        .collect();
    let mut declarations: BTreeSet<&str> = BTreeSet::new();
    for (ledger, id_key) in [
        ("characters", "character_id"),
        ("wardrobe", "wardrobe_id"),
        ("props", "prop_id"),
        ("locations", "location_id"),
    ] {
        for row in bible[ledger].as_array().unwrap_or(&empty) {
            let identity = str_of(&row[id_key]);
            if !declarations.insert(identity) {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Duplicate stable canon declaration",
                    ev(&[identity]),
                ));
            }
        }
    }
    for scene in scenes_arr {
        let scene_characters: BTreeSet<&str> = work.strings(&scene["character_ids"]).collect();
        if !locations.contains(str_of(&scene["location_id"]))
            || !scene_characters.is_subset(&characters)
        {
            findings.push(finding(
                rule,
                Status::Fail,
                "Scene location or character is undeclared",
                ev(&[str_of(&scene["scene_id"])]),
            ));
        }
    }
    let mut events: BTreeMap<String, (String, Value)> = BTreeMap::new();
    for timeline in bible["timelines"].as_array().unwrap_or(&empty) {
        for event in timeline["events"].as_array().unwrap_or(&empty) {
            events.insert(
                str_of(&event["event_id"]).to_string(),
                (str_of(&timeline["timeline_id"]).to_string(), event.clone()),
            );
        }
    }
    let mut all_beats: BTreeSet<String> = BTreeSet::new();
    let mut all_custody: BTreeSet<String> = BTreeSet::new();
    let mut duplicates: BTreeSet<String> = BTreeSet::new();
    let mut custody_proofs: BTreeSet<(String, String)> = BTreeSet::new();
    let props = bible["props"].as_array().unwrap_or(&empty);
    let has_duplicate_ids = props.iter().any(|prop| {
        prop["custody"]
            .as_array()
            .unwrap_or(&empty)
            .iter()
            .any(|row| {
                row["duplicate_ids"]
                    .as_array()
                    .is_some_and(|d| !d.is_empty())
            })
    });
    if let Some(context) = context.filter(|c| c.graph_complete()) {
        if has_duplicate_ids {
            if let Some(subject) = resolve_bible_bounded(bible, Some(context), work) {
                if let Some(reference) = revision_pointer(&subject) {
                    if let Ok(at) = decision_time(str_of(&context.data_ref()["decision_at"])) {
                        for (_, proof) in context.trusted_evidence_slice() {
                            if work.charge().is_err() {
                                return work.limit(rule);
                            }
                            let proof = proof.record_ref();
                            let checked = decision_time(str_of(&proof["checked_at"]));
                            let expires = proof["expires_at"].as_str().map(decision_time);
                            let window = match checked {
                                Ok(checked) if checked <= at => match expires {
                                    None => true,
                                    Some(Ok(expiry)) => at < expiry,
                                    _ => false,
                                },
                                _ => false,
                            };
                            if str_of(&proof["kind"]) == "prop_duplicate_custody"
                                && proof["subject"] == reference
                                && window
                            {
                                let details = &proof["details"];
                                custody_proofs.insert((
                                    str_of(&details["prop_id"]).to_string(),
                                    str_of(&details["custody_sha256"]).to_string(),
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    for prop in props {
        let identity = str_of(&prop["prop_id"]);
        let mut beats: BTreeMap<String, Value> = BTreeMap::new();
        let mut ordered: Vec<(String, i64, Value)> = Vec::new();
        for beat in prop["beats"].as_array().unwrap_or(&empty) {
            let beat_id = str_of(&beat["beat_id"]).to_string();
            if !all_beats.insert(beat_id.clone()) {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Duplicate prop beat declaration",
                    ev(&[identity, &beat_id]),
                ));
            }
            beats.insert(beat_id.clone(), beat.clone());
            let scene = scenes.get(str_of(&beat["scene_id"])).copied();
            let event = events.get(str_of(&beat["event_id"]));
            let pairing_ok = scene.is_some()
                && event.is_some_and(|(_, event)| {
                    str_of(&event["scene_id"]) == str_of(&beat["scene_id"])
                });
            let Some(scene) = scene.filter(|_| pairing_ok) else {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Prop beat scene/event pairing is unresolved",
                    ev(&[identity, &beat_id]),
                ));
                continue;
            };
            let event = event.unwrap();
            if let Some(shot_id) = beat["shot_id"].as_str() {
                let scene_shots: BTreeSet<&str> = work.strings(&scene["shot_ids"]).collect();
                if !scene_shots.contains(shot_id) {
                    findings.push(finding(
                        rule,
                        Status::Fail,
                        "Prop shot crosses its scene",
                        ev(&[identity, &beat_id]),
                    ));
                }
            }
            let Some(order) = exact_i64(&event.1["chronological_order"]) else {
                return vec![finding(rule, Status::Fail, "Invalid chronology", vec![])];
            };
            ordered.push((event.0.clone(), order, beat.clone()));
        }
        let unique_positions: BTreeSet<(String, i64)> =
            ordered.iter().map(|(t, o, _)| (t.clone(), *o)).collect();
        if unique_positions.len() != ordered.len() {
            findings.push(finding(
                rule,
                Status::Fail,
                "Prop beats cannot have unordered simultaneous transitions",
                ev(&[identity]),
            ));
        }
        let timelines: BTreeSet<&str> = ordered.iter().map(|(t, _, _)| t.as_str()).collect();
        if timelines.len() > 1 {
            findings.push(finding(
                rule,
                Status::Blocked,
                "Prop continuity across timelines needs explicit synchronization",
                ev(&[identity]),
            ));
        }
        let mut custody: BTreeMap<String, Value> = BTreeMap::new();
        for row in prop["custody"].as_array().unwrap_or(&empty) {
            let record_id = str_of(&row["record_id"]).to_string();
            let scene_id = str_of(&row["scene_id"]).to_string();
            if all_custody.contains(&record_id) || custody.contains_key(&scene_id) {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Duplicate custody record or simultaneous scene custody",
                    ev(&[identity, &record_id]),
                ));
            }
            all_custody.insert(record_id.clone());
            custody.insert(scene_id.clone(), row.clone());
            let owner = row["owner_character_id"].as_str();
            let scene = scenes.get(scene_id.as_str()).copied();
            let owner_ok = match owner {
                None => true,
                Some(owner) => {
                    characters.contains(owner)
                        && scene.is_some_and(|scene| {
                            scene["character_ids"]
                                .as_array()
                                .unwrap_or(&empty)
                                .iter()
                                .any(|c| c.as_str() == Some(owner))
                        })
                }
            };
            if scene.is_none() || !owner_ok {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Custody owner must resolve within its actual scene",
                    ev(&[identity, &record_id]),
                ));
            }
            for duplicate in row["duplicate_ids"].as_array().unwrap_or(&empty) {
                let duplicate = str_of(duplicate);
                if duplicate == identity || duplicates.contains(duplicate) {
                    findings.push(finding(
                        rule,
                        Status::Fail,
                        "Duplicate serial cannot be the same prop or reused across custody owners",
                        ev(&[identity, duplicate]),
                    ));
                }
                duplicates.insert(duplicate.to_string());
            }
            let has_dups = row["duplicate_ids"]
                .as_array()
                .is_some_and(|d| !d.is_empty());
            let row_hash = sha256_canonical(row).unwrap_or_default();
            if has_dups && !custody_proofs.contains(&(identity.to_string(), row_hash)) {
                findings.push(finding(
                    rule,
                    Status::Blocked,
                    "Duplicate serial/reset provenance is not represented by the custody ID list",
                    ev(&[identity]),
                ));
            }
        }
        let mut prior: Option<Value> = None;
        let mut prior_custody: Option<Value> = None;
        ordered.sort_by_key(|a| (a.0.clone(), a.1));
        for (_, _, beat) in &ordered {
            let beat_id = str_of(&beat["beat_id"]);
            let row = custody.get(str_of(&beat["scene_id"])).cloned();
            match &row {
                None => findings.push(finding(
                    rule,
                    Status::Blocked,
                    "Prop beat needs actual same-scene custody",
                    ev(&[identity, beat_id]),
                )),
                Some(row) => {
                    if str_of(&row["reset_state"]) != str_of(&beat["state_before"]) {
                        findings.push(finding(
                            rule,
                            Status::Fail,
                            "Custody reset state disagrees with beat state-before",
                            ev(&[identity, beat_id]),
                        ));
                    }
                }
            }
            let function = str_of(&beat["function"]);
            if function == "SETUP" {
                if prior.is_some() {
                    findings.push(finding(
                        rule,
                        Status::Fail,
                        "Second setup cannot erase an existing prop chain",
                        ev(&[identity, beat_id]),
                    ));
                }
            } else if function == "RELOAD" || function == "PAYOFF" {
                let linked = beats.get(str_of(&beat["reloads_beat_id"])).cloned();
                let linked_ok = linked.is_some()
                    && prior.is_some()
                    && linked == prior
                    && linked
                        .as_ref()
                        .is_some_and(|l| matches!(str_of(&l["function"]), "SETUP" | "RELOAD"));
                if !linked_ok {
                    findings.push(finding(rule, Status::Fail, "Reload/payoff must link the prior unconsumed setup/reload of this same prop", ev(&[identity, beat_id])));
                }
            } else if function == "DELIBERATE_NONPAYOFF" {
                findings.push(finding(rule, Status::Blocked, "Deliberate nonpayoff needs a revisioned purpose/source register; action text alone is not evidence", ev(&[identity, beat_id])));
            }
            if let Some(prior) = &prior {
                if str_of(&beat["state_before"]) != str_of(&prior["state_after"]) {
                    findings.push(finding(rule, Status::Fail, "Prop state transition breaks chronological continuity; reset text cannot launder it", ev(&[identity, beat_id])));
                }
            }
            if let (Some(prior_custody), Some(row)) = (&prior_custody, &row) {
                if prior_custody["consumed"].as_bool() == Some(true) {
                    findings.push(finding(
                        rule,
                        Status::Fail,
                        "A consumed physical prop cannot be reused through a reset label",
                        ev(&[identity, beat_id]),
                    ));
                }
                if prior_custody["owner_character_id"] != row["owner_character_id"]
                    || prior_custody["custodian_id"] != row["custodian_id"]
                {
                    findings.push(finding(
                        rule,
                        Status::Blocked,
                        "Custody transfer needs actual owner/custodian handoff evidence",
                        ev(&[identity, beat_id]),
                    ));
                }
            }
            prior = Some(beat.clone());
            prior_custody = row;
        }
        if let Some(prior) = &prior {
            if !matches!(
                str_of(&prior["function"]),
                "PAYOFF" | "DELIBERATE_NONPAYOFF"
            ) {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Prop chain has no payoff or evidenced deliberate closure",
                    ev(&[identity]),
                ));
            }
        }
        for anchor in prop["anchors"].as_array().unwrap_or(&empty) {
            if str_of(&anchor["role"]) != "prop" {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Prop has a non-prop anchor role",
                    ev(&[str_of(&anchor["anchor_id"])]),
                ));
            }
            findings.extend(check_anchor_bounded(anchor, bible, context, rule, work));
        }
    }
    let mut worn: BTreeSet<(String, String, String)> = BTreeSet::new();
    for garment in bible["wardrobe"].as_array().unwrap_or(&empty) {
        let identity = str_of(&garment["wardrobe_id"]);
        let character = str_of(&garment["character_id"]);
        if !characters.contains(character) {
            findings.push(finding(
                rule,
                Status::Fail,
                "Wardrobe owner is undeclared",
                ev(&[identity]),
            ));
        }
        let mut covered: BTreeSet<String> = BTreeSet::new();
        let mut phase_ids: BTreeSet<String> = BTreeSet::new();
        let mut ordered_phases: Vec<((String, i64), Value)> = Vec::new();
        for phase in garment["phases"].as_array().unwrap_or(&empty) {
            let phase_id = str_of(&phase["phase_id"]).to_string();
            if !phase_ids.insert(phase_id.clone()) {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Duplicate wardrobe phase",
                    ev(&[identity, &phase_id]),
                ));
            }
            let range = &phase["range"];
            let rows: Vec<Option<&Value>> = range["scene_ids"]
                .as_array()
                .unwrap_or(&empty)
                .iter()
                .map(|sid| scenes.get(str_of(sid)).copied())
                .collect();
            if rows.iter().any(|row| row.is_none()) {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Wardrobe phase references undeclared scene",
                    ev(&[identity]),
                ));
                continue;
            }
            let actual: Vec<&Value> = rows.into_iter().flatten().collect();
            let actual_days: BTreeSet<&str> = actual
                .iter()
                .map(|row| str_of(&row["story_day_id"]))
                .collect();
            let range_days: BTreeSet<&str> = work.strings(&range["story_day_ids"]).collect();
            if range_days != actual_days {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Wardrobe phase script days cross its actual scenes",
                    ev(&[identity]),
                ));
            }
            let actual_shots: BTreeSet<&str> = actual
                .iter()
                .flat_map(|row| work.strings(&row["shot_ids"]))
                .collect();
            let range_shots: BTreeSet<&str> = work.strings(&range["shot_ids"]).collect();
            if !range_shots.is_subset(&actual_shots) {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Wardrobe phase shots cross its actual scenes",
                    ev(&[identity]),
                ));
            }
            let start = exact_i64(&range["start_page"]);
            let end = exact_i64(&range["end_page"]);
            if start.is_some() != end.is_some() || start.zip(end).is_some_and(|(s, e)| s > e) {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    "Wardrobe page bounds are unmatched or reversed",
                    ev(&[identity]),
                ));
            }
            for row in &actual {
                let sid = str_of(&row["scene_id"]).to_string();
                if !covered.insert(sid.clone()) {
                    findings.push(finding(
                        rule,
                        Status::Fail,
                        "Wardrobe phases overlap; reset instructions cannot erase coverage",
                        ev(&[identity, &sid]),
                    ));
                }
                let scene_characters: BTreeSet<&str> =
                    work.strings(&row["character_ids"]).collect();
                if !scene_characters.contains(character) {
                    findings.push(finding(
                        rule,
                        Status::Fail,
                        "Wardrobe wearer is absent from its scoped scene",
                        ev(&[identity, &sid]),
                    ));
                }
                for piece in work.strings(&garment["garment_pieces"]) {
                    let key = (character.to_string(), sid.clone(), piece.to_string());
                    if !worn.insert(key) {
                        findings.push(finding(
                            rule,
                            Status::Fail,
                            "Same garment piece assigned twice to the same wearer/scene",
                            ev(&[identity, &sid]),
                        ));
                    }
                }
            }
            if !actual.is_empty()
                && actual
                    .iter()
                    .all(|row| positions.contains_key(str_of(&row["scene_id"])))
            {
                let min_pos = actual
                    .iter()
                    .map(|row| positions[str_of(&row["scene_id"])].clone())
                    .min()
                    .unwrap();
                ordered_phases.push((min_pos, phase.clone()));
            }
            for anchor in phase["anchors"].as_array().unwrap_or(&empty) {
                if str_of(&anchor["role"]) != "wardrobe" {
                    findings.push(finding(
                        rule,
                        Status::Fail,
                        "Wardrobe has wrong anchor role",
                        ev(&[str_of(&anchor["anchor_id"])]),
                    ));
                }
                findings.extend(check_anchor_bounded(anchor, bible, context, rule, work));
            }
        }
        let mut previous: Option<Value> = None;
        ordered_phases.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, phase) in &ordered_phases {
            if let Some(previous) = &previous {
                if ["wetness", "damage", "distressing", "multiples"]
                    .iter()
                    .any(|field| phase[*field] != previous[*field])
                {
                    findings.push(finding(rule, Status::Blocked, "Changed wardrobe physical state needs actual reset/damage/multiples evidence, not a prompt", ev(&[identity, str_of(&phase["phase_id"])])));
                }
            }
            previous = Some(phase.clone());
        }
    }
    for character in bible["characters"].as_array().unwrap_or(&empty) {
        for anchor in character["ai_turnaround_anchors"]
            .as_array()
            .unwrap_or(&empty)
        {
            findings.extend(check_anchor_bounded(anchor, bible, context, rule, work));
        }
    }
    for location in bible["locations"].as_array().unwrap_or(&empty) {
        let mut assigned: BTreeSet<String> = BTreeSet::new();
        for light in location["ai"]["lighting_states"]
            .as_array()
            .unwrap_or(&empty)
        {
            for sid in light["scene_ids"].as_array().unwrap_or(&empty) {
                let sid = str_of(sid);
                let crosses = assigned.contains(sid)
                    || !scenes.contains_key(sid)
                    || scenes.get(sid).is_some_and(|scene| {
                        str_of(&scene["location_id"]) != str_of(&location["location_id"])
                    });
                if crosses {
                    findings.push(finding(
                        rule,
                        Status::Fail,
                        "Lighting state overlaps or crosses location/scene scope",
                        ev(&[str_of(&light["state_id"]), sid]),
                    ));
                }
                assigned.insert(sid.to_string());
            }
        }
        let environment = location["ai"]["environment_anchors"]
            .as_array()
            .unwrap_or(&empty);
        let lighting = location["ai"]["lighting_anchors"]
            .as_array()
            .unwrap_or(&empty);
        for anchor in environment.iter().chain(lighting.iter()) {
            findings.extend(check_anchor_bounded(anchor, bible, context, rule, work));
        }
    }
    finish(
        rule,
        findings,
        "Closed canon ranges and object-local chronological continuity verified",
    )
}
