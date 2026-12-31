//! Deterministic checks for the closed v1 narrative ledger.
//!
//! Clean room port of the frozen oracle narrative gate. Branch order, finding
//! wording, statuses and the graph/state/beat decision logic mirror the oracle;
//! the implementation is original idiomatic Rust.
//!
//! VOICE-01 uses a private CPython compatible MT19937 replay, masked review
//! packets, independently authenticated custody and exactly one eligible reader.

use super::context::exact_i64;
use super::evaluation::Evaluation;
use super::voice_rng::VoiceRandom;
use crate::canonical::{parse_ijson, sha256_canonical};
use crate::gates::context::DecisionContext;
use crate::gates::identity::revision_pointer;
use crate::gates::report::Status as GateStatus;
use crate::gates::schemas::KernelSchemas;
use crate::gates::sidecar::{
    finding, locked_bible_bounded, ordered, revision_bounded, span_key, EvidenceError, Finding,
    ScriptSpans, Status,
};
use icu_casemap::CaseMapper;
use icu_normalizer::properties::CanonicalCombiningClassMap;
use icu_normalizer::ComposingNormalizer;
use serde_json::{json, Map, Value};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const SCHEMA: &str = "narrative-ledger";
pub const REACHABILITY_CAP: i64 = 2_000_000;
const MAX_VOICE_ALIASES: usize = 500;
const MAX_VOICE_ALIAS_CHARS: usize = 50_000;
const MAX_VOICE_MASK_STEPS: usize = 250_000;
const VOICE_PLACEHOLDER: &str = "[…]";
const SPAN_FIELDS: [&str; 5] = ["scenes", "events", "states", "beats", "lines"];
const CAPS: [(&str, usize); 3] = [("scenes", 2_000), ("events", 40_000), ("edges", 160_000)];
const GOAL_OPS: [&str; 3] = ["want", "change_goal", "act_on_goal"];
const PRE_ACTION: [&str; 2] = ["use", "act_on_goal"];

fn str_of(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

fn rows_of<'a>(data: &'a Value, field: &str) -> &'a [Value] {
    data[field].as_array().map(|a| a.as_slice()).unwrap_or(&[])
}

fn fact_update(op: &str) -> bool {
    matches!(op, "learn" | "believe")
}

fn validate(record: &Value, definition: Option<&str>) -> Vec<String> {
    KernelSchemas::shared().validate(record, SCHEMA, definition)
}

/// Input size caps evaluated before any evidence is admitted.
pub fn input_caps(data: &Value) -> Vec<Finding> {
    for (field, limit) in CAPS {
        if let Some(rows) = data[field].as_array() {
            if rows.len() > limit {
                return vec![finding(
                    "NAR-01",
                    Status::Fail,
                    &[],
                    &[],
                    json!({ field: limit }),
                    json!({ field: rows.len() }),
                )];
            }
        }
    }
    let spans: usize = SPAN_FIELDS
        .iter()
        .filter_map(|field| data[*field].as_array().map(|a| a.len()))
        .sum();
    if spans > 100_000 {
        return vec![finding(
            "NAR-01",
            Status::Fail,
            &[],
            &[],
            json!({ "spans": 100_000 }),
            json!({ "spans": spans }),
        )];
    }
    Vec::new()
}

fn tick(event: &Value) -> (Option<i64>, Option<i64>) {
    (
        exact_i64(&event["story_tick"]),
        exact_i64(&event["within_tick"]),
    )
}

/// The aggregate graph edge visit budget was exhausted.
#[derive(Debug, Clone, Copy)]
pub struct WorkLimit;

#[derive(Debug)]
pub struct EdgeBudget {
    remaining: i64,
}

impl Default for EdgeBudget {
    fn default() -> Self {
        EdgeBudget {
            remaining: REACHABILITY_CAP,
        }
    }
}

impl EdgeBudget {
    pub fn new() -> Self {
        Self::default()
    }

    fn visit(&mut self, count: usize) -> Result<(), WorkLimit> {
        self.remaining -= count as i64;
        if self.remaining < 0 {
            Err(WorkLimit)
        } else {
            Ok(())
        }
    }
}

type StateKey = (String, String, String);
type SameSlot = BTreeMap<(StateKey, String, (Option<i64>, Option<i64>)), Vec<(Outcome, Value)>>;
type EvaluatedPair = (BTreeMap<Outcome, Option<Value>>, Option<Value>);

/// A state history outcome value: a goal id, a known/unknown fact, or the
/// unestablished root.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Outcome {
    None,
    Fact(bool),
    Goal(String),
}

impl Outcome {
    fn label(&self) -> String {
        match self {
            Outcome::None => "unestablished".to_string(),
            Outcome::Fact(true) => "True".to_string(),
            Outcome::Fact(false) => "False".to_string(),
            Outcome::Goal(goal) => goal.clone(),
        }
    }
}

/// Story dependency graph with barrier nodes for concurrent tied groups.
pub struct StoryGraph {
    pub events: BTreeMap<String, Value>,
    pub previous: BTreeMap<String, BTreeSet<String>>,
    pub following: BTreeMap<String, BTreeSet<String>>,
    rank: BTreeMap<String, usize>,
    cover: BTreeMap<String, Vec<String>>,
}

impl StoryGraph {
    pub fn new(events: Vec<(String, Value)>) -> StoryGraph {
        let mut graph = StoryGraph {
            events: BTreeMap::new(),
            previous: BTreeMap::new(),
            following: BTreeMap::new(),
            rank: BTreeMap::new(),
            cover: BTreeMap::new(),
        };
        let mut order: Vec<(String, String)> = Vec::new();
        let mut timelines: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
        for (identity, event) in events {
            graph.previous.insert(identity.clone(), BTreeSet::new());
            graph.following.insert(identity.clone(), BTreeSet::new());
            let key = (
                str_of(&event["world"]).to_string(),
                str_of(&event["timeline"]).to_string(),
            );
            if !timelines.contains_key(&key) {
                order.push(key.clone());
            }
            timelines.entry(key).or_default().push(identity.clone());
            graph.events.insert(identity, event);
        }
        let mut count = 0usize;
        for key in order {
            let mut identities = timelines[&key].clone();
            identities.sort_by(|a, b| {
                tick(&graph.events[a])
                    .cmp(&tick(&graph.events[b]))
                    .then_with(|| a.cmp(b))
            });
            let mut prior: Vec<String> = Vec::new();
            let mut index = 0usize;
            while index < identities.len() {
                let current_tick = tick(&graph.events[&identities[index]]);
                let mut current: Vec<String> = Vec::new();
                while index < identities.len()
                    && tick(&graph.events[&identities[index]]) == current_tick
                {
                    current.push(identities[index].clone());
                    index += 1;
                }
                if prior.len() == 1 {
                    for target in &current {
                        graph.add(&prior[0], target);
                    }
                } else if current.len() == 1 {
                    for source in &prior {
                        graph.add(source, &current[0]);
                    }
                } else if !prior.is_empty() {
                    let barrier = format!(":{count}");
                    count += 1;
                    graph.previous.insert(barrier.clone(), BTreeSet::new());
                    graph.following.insert(barrier.clone(), BTreeSet::new());
                    for source in &prior {
                        graph.add(source, &barrier);
                    }
                    for target in &current {
                        graph.add(&barrier, target);
                    }
                }
                prior = current;
            }
        }
        graph
    }

    pub fn add(&mut self, source: &str, target: &str) {
        self.following
            .entry(source.to_string())
            .or_default()
            .insert(target.to_string());
        self.previous
            .entry(target.to_string())
            .or_default()
            .insert(source.to_string());
    }

    pub fn reaches(
        &self,
        source: &str,
        target: &str,
        budget: &mut EdgeBudget,
    ) -> Result<bool, WorkLimit> {
        let mut used: BTreeSet<String> = BTreeSet::from([source.to_string()]);
        let mut todo: Vec<String> = vec![source.to_string()];
        while let Some(current) = todo.pop() {
            let neighbors = &self.following[&current];
            budget.visit(neighbors.len())?;
            if neighbors.contains(target) {
                return Ok(true);
            }
            let pending: Vec<String> = neighbors.difference(&used).cloned().collect();
            used.extend(pending.iter().cloned());
            let mut sorted = pending;
            sorted.sort();
            sorted.reverse();
            todo.extend(sorted);
        }
        Ok(false)
    }

    pub fn cycle(&mut self) -> Vec<String> {
        let mut incoming: BTreeMap<String, usize> = self
            .previous
            .iter()
            .map(|(key, previous)| (key.clone(), previous.len()))
            .collect();
        let mut todo: VecDeque<String> = incoming
            .iter()
            .filter(|(_, count)| **count == 0)
            .map(|(key, _)| key.clone())
            .collect();
        todo.make_contiguous().sort();
        while let Some(current) = todo.pop_front() {
            self.rank.insert(current.clone(), self.rank.len());
            let targets: Vec<String> = self.following[&current].iter().cloned().collect();
            for target in targets {
                let entry = incoming.get_mut(&target).unwrap();
                *entry -= 1;
                if *entry == 0 {
                    todo.push_back(target);
                }
            }
        }
        let residual: BTreeSet<String> = incoming
            .iter()
            .filter(|(_, count)| **count > 0)
            .map(|(key, _)| key.clone())
            .collect();
        if residual.is_empty() {
            return Vec::new();
        }
        let mut positions: BTreeMap<String, usize> = BTreeMap::new();
        let mut path: Vec<String> = Vec::new();
        let mut current = residual.iter().next().unwrap().clone();
        while !positions.contains_key(&current) {
            positions.insert(current.clone(), path.len());
            path.push(current.clone());
            current = self.previous[&current]
                .intersection(&residual)
                .next()
                .unwrap()
                .clone();
        }
        let start = positions[&current];
        path[start..]
            .iter()
            .filter(|key| self.events.contains_key(*key))
            .cloned()
            .collect()
    }

    /// Drop transitive edges that would let a history skip a mandatory event.
    pub fn immediate_previous(
        &mut self,
        event: &str,
        budget: &mut EdgeBudget,
    ) -> Result<Vec<String>, WorkLimit> {
        if let Some(cached) = self.cover.get(event) {
            budget.visit(cached.len())?;
            return Ok(cached.clone());
        }
        let parents = self.previous[event].clone();
        budget.visit(parents.len())?;
        let mut immediate = parents.clone();
        if parents.len() > 1 {
            let earliest = parents.iter().map(|p| self.rank[p]).min().unwrap();
            let mut todo: Vec<String> = parents.iter().cloned().collect();
            todo.sort();
            todo.reverse();
            let mut seen: BTreeSet<String> = BTreeSet::new();
            while !todo.is_empty() && immediate.len() > 1 {
                let node = todo.pop().unwrap();
                if self.rank[&node] <= earliest {
                    continue;
                }
                let neighbors = self.previous[&node].clone();
                budget.visit(neighbors.len())?;
                for neighbor in &neighbors {
                    immediate.remove(neighbor);
                }
                let pending: Vec<String> = neighbors
                    .difference(&seen)
                    .filter(|key| self.rank[*key] > earliest)
                    .cloned()
                    .collect();
                seen.extend(pending.iter().cloned());
                let mut sorted = pending;
                sorted.sort();
                sorted.reverse();
                todo.extend(sorted);
            }
        }
        let result: Vec<String> = immediate.into_iter().collect();
        self.cover.insert(event.to_string(), result.clone());
        Ok(result)
    }
}

fn edge_checks(
    data: &Value,
    graph: &mut StoryGraph,
    scenes: &BTreeMap<String, Value>,
    budget: &mut EdgeBudget,
) -> (Vec<Finding>, bool) {
    let mut findings: Vec<Finding> = Vec::new();
    let mut cross: Vec<(String, String, String, Vec<Value>)> = Vec::new();
    let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut edges: Vec<&Value> = rows_of(data, "edges").iter().collect();
    edges.sort_by(|a, b| {
        str_of(&a["from_event"])
            .cmp(str_of(&b["from_event"]))
            .then_with(|| str_of(&a["to_event"]).cmp(str_of(&b["to_event"])))
            .then_with(|| str_of(&a["kind"]).cmp(str_of(&b["kind"])))
    });
    for edge in edges {
        let source = str_of(&edge["from_event"]).to_string();
        let target = str_of(&edge["to_event"]).to_string();
        let kind = str_of(&edge["kind"]).to_string();
        let ids = vec![source.clone(), target.clone()];
        let spans: Vec<Value> = ids
            .iter()
            .filter_map(|key| graph.events.get(key).map(|e| e["span"].clone()))
            .collect();
        let identity = (source.clone(), target.clone(), kind.clone());
        if seen.contains(&identity) || spans.len() != 2 {
            findings.push(finding(
                "NAR-02",
                Status::Fail,
                &ids,
                &spans,
                json!("Unique edge with two known ends"),
                json!(kind),
            ));
            continue;
        }
        seen.insert(identity);
        let left = &graph.events[&source];
        let right = &graph.events[&target];
        if kind == "reveals_to_audience" {
            findings.push(finding(
                "NAR-02",
                Status::Pass,
                &ids,
                &spans,
                json!("Audience presentation rank"),
                json!({
                    "reveal_event": target,
                    "rank": scenes[str_of(&right["scene_id"])]["presentation"],
                }),
            ));
            continue;
        }
        if left["world"] != right["world"] {
            findings.push(finding(
                "NAR-02",
                Status::Fail,
                &ids,
                &spans,
                json!("Hard edge within one world"),
                json!("Cross-world factual dependency"),
            ));
            continue;
        }
        let same_timeline = left["timeline"] == right["timeline"];
        if same_timeline && tick(left) > tick(right) {
            findings.push(finding(
                "NAR-02",
                Status::Fail,
                &ids,
                &spans,
                json!("Compatible story chronology"),
                json!(kind),
            ));
            continue;
        }
        if same_timeline && tick(left) < tick(right) {
            continue;
        }
        if same_timeline || kind == "sync_before" {
            graph.add(&source, &target);
        } else {
            cross.push((source, target, kind, spans));
        }
    }

    let cycle = graph.cycle();
    if !cycle.is_empty() {
        let witnesses: Vec<String> = cycle.iter().take(2).cloned().collect();
        let spans: Vec<Value> = witnesses
            .iter()
            .map(|key| graph.events[key]["span"].clone())
            .collect();
        findings.push(finding(
            "NAR-02",
            Status::Fail,
            &witnesses,
            &spans,
            json!("Acyclic hard dependencies"),
            json!("Directed dependency cycle"),
        ));
        return (findings, false);
    }

    let mut ordering_complete = !findings.iter().any(|item| item.status == Status::Fail);
    for (source, target, kind, spans) in cross {
        let synchronized = graph.reaches(&source, &target, budget);
        let reversed_order = match synchronized {
            Ok(true) => Ok(false),
            Ok(false) => graph.reaches(&target, &source, budget).map(|r| !r),
            Err(limit) => Err(limit),
        };
        let (synchronized, reversed_order) = match (synchronized, reversed_order) {
            (Ok(sync), Ok(reversed)) => (sync, reversed),
            _ => {
                findings.push(finding(
                    "NAR-02",
                    Status::Blocked,
                    &[source, target],
                    &spans,
                    json!(REACHABILITY_CAP),
                    json!("Graph edge visit budget exhausted"),
                ));
                return (findings, false);
            }
        };
        if !synchronized {
            ordering_complete = false;
            findings.push(finding(
                "NAR-02",
                if reversed_order {
                    Status::Fail
                } else {
                    Status::Blocked
                },
                &[source, target],
                &spans,
                json!("Explicit compatible cross-timeline synchronization"),
                json!(kind),
            ));
        }
    }
    (findings, ordering_complete)
}

fn indexed(
    rows: &[Value],
    rule: &str,
    findings: &mut Vec<Finding>,
    unique_spans: bool,
) -> Vec<(String, Value)> {
    let mut by_id: BTreeMap<String, Value> = BTreeMap::new();
    let mut spans: BTreeMap<String, Value> = BTreeMap::new();
    let mut ordered_rows: Vec<(String, Value)> = Vec::new();
    for row in rows {
        let identity = str_of(&row["id"]).to_string();
        let key = span_key(&row["span"]);
        if let Some(other) = by_id.get(&identity) {
            findings.push(finding(
                rule,
                Status::Fail,
                std::slice::from_ref(&identity),
                &[row["span"].clone(), other["span"].clone()],
                json!("Unique ID"),
                json!("Duplicate ID"),
            ));
        } else if unique_spans {
            if let Some(other) = spans.get(&key) {
                findings.push(finding(
                    rule,
                    Status::Fail,
                    &[identity.clone(), str_of(&other["id"]).to_string()],
                    &[row["span"].clone()],
                    json!("Unique source span"),
                    json!("Duplicate source span"),
                ));
            } else {
                by_id.insert(identity.clone(), row.clone());
                spans.insert(key, row.clone());
                ordered_rows.push((identity, row.clone()));
            }
        } else {
            by_id.insert(identity.clone(), row.clone());
            spans.insert(key, row.clone());
            ordered_rows.push((identity, row.clone()));
        }
    }
    ordered_rows
}

fn source_checks(
    data: &Value,
    source: &ScriptSpans,
    scenes: &BTreeMap<String, Value>,
    events: &BTreeMap<String, Value>,
    cast_names: &BTreeMap<String, String>,
) -> (Vec<Finding>, BTreeMap<String, String>) {
    let mut findings: Vec<Finding> = Vec::new();
    let mut dialogue: BTreeMap<String, String> = BTreeMap::new();
    for field in SPAN_FIELDS {
        for row in rows_of(data, field) {
            let identity = if row.get("id").is_some() {
                str_of(&row["id"]).to_string()
            } else {
                str_of(&row["event_id"]).to_string()
            };
            let span = &row["span"];
            let result = (|| -> Result<(), EvidenceError> {
                let (element, heading, cue) = source.resolve(span)?;
                if field == "scenes" {
                    if element.kind != crate::gates::fountain::Kind::SceneHeading {
                        return Err(EvidenceError::fail(
                            "Scene must address a parsed scene heading",
                        ));
                    }
                    return Ok(());
                }
                let mut scene_id = row.get("scene_id").map(|v| str_of(v).to_string());
                if field == "states" {
                    scene_id = events
                        .get(str_of(&row["event_id"]))
                        .map(|event| str_of(&event["scene_id"]).to_string());
                }
                let scene = scene_id.as_deref().and_then(|id| scenes.get(id));
                let Some(scene) = scene else {
                    return Err(EvidenceError::fail(
                        "Source element does not belong to the declared scene",
                    ));
                };
                if heading.as_deref() != Some(str_of(&scene["span"]["element_id"])) {
                    return Err(EvidenceError::fail(
                        "Source element does not belong to the declared scene",
                    ));
                }
                if field == "events" && row["timeline"] != scene["timeline"] {
                    return Err(EvidenceError::fail("Event and scene timelines must match"));
                }
                if field == "lines" {
                    let speaker = str_of(&row["speaker"]);
                    let mapped = cast_names
                        .get(speaker)
                        .cloned()
                        .unwrap_or_else(|| speaker.to_string());
                    let names: BTreeSet<String> =
                        [name(speaker), name(&mapped)].into_iter().collect();
                    let cue_head = cue
                        .as_deref()
                        .map(|text| name(text.split('(').next().unwrap_or("")));
                    if element.kind != crate::gates::fountain::Kind::Dialogue
                        || cue_head.is_none()
                        || !names.contains(&cue_head.unwrap())
                    {
                        return Err(EvidenceError::fail(
                            "Line does not bind dialogue of its claimed speaker",
                        ));
                    }
                    let line = |key: &str| {
                        exact_i64(&span[key])
                            .and_then(|n| usize::try_from(n).ok())
                            .ok_or_else(|| EvidenceError::fail("Invalid line number"))
                    };
                    let first = line("first_line")?;
                    let offset = first - element.line_start;
                    let count = line("last_line")? - first + 1;
                    let lines: Vec<&str> = element.text.split('\n').collect();
                    let end = (offset + count).min(lines.len());
                    let start = offset.min(end);
                    dialogue.insert(identity.clone(), lines[start..end].join("\n"));
                }
                Ok(())
            })();
            if let Err(exc) = result {
                let rule = match field {
                    "beats" => "BEAT-01",
                    "states" => "NAR-03",
                    "lines" => "VOICE-01",
                    _ => "NAR-01",
                };
                findings.push(finding(
                    rule,
                    exc.status(),
                    std::slice::from_ref(&identity),
                    std::slice::from_ref(span),
                    json!("Pinned source element in its scene"),
                    json!(exc.message()),
                ));
            }
        }
    }
    let mut ranks: Vec<i64> = scenes
        .values()
        .filter_map(|scene| exact_i64(&scene["presentation"]))
        .collect();
    ranks.sort();
    let expected: Vec<i64> = (1..=scenes.len() as i64).collect();
    if ranks != expected {
        findings.push(finding(
            "NAR-01",
            Status::Fail,
            &[],
            &[],
            json!("Contiguous unique presentation ranks"),
            json!("Invalid scene presentation ranks"),
        ));
    }
    (findings, dialogue)
}

fn state_key(row: &Value, event: &Value) -> StateKey {
    let op = str_of(&row["op"]);
    let item = if GOAL_OPS.contains(&op) {
        "goal".to_string()
    } else {
        format!("fact:{}", str_of(&row["fact"]))
    };
    (
        str_of(&event["world"]).to_string(),
        str_of(&row["actor"]).to_string(),
        item,
    )
}

fn signature(state: &Value) -> String {
    format!(
        "{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}",
        str_of(&state["event_id"]),
        str_of(&state["actor"]),
        str_of(&state["fact"]),
        str_of(&state["op"]),
        state["goal_id"].as_str().unwrap_or(""),
    )
}

fn history(
    graph: &mut StoryGraph,
    event: &str,
    updates: &BTreeMap<String, (Outcome, Value)>,
    budget: &mut EdgeBudget,
) -> Result<BTreeMap<Outcome, Option<Value>>, WorkLimit> {
    let mut outcomes: BTreeMap<Outcome, Option<Value>> = BTreeMap::new();
    let previous = graph.immediate_previous(event, budget)?;
    let mut todo: Vec<String> = previous.iter().rev().cloned().collect();
    let mut seen: BTreeSet<String> = todo.iter().cloned().collect();
    if todo.is_empty() {
        outcomes.insert(Outcome::None, None);
    }
    while let Some(current) = todo.pop() {
        if let Some((value, witness)) = updates.get(&current) {
            outcomes
                .entry(value.clone())
                .or_insert(Some(witness.clone()));
            continue;
        }
        let previous = graph.immediate_previous(&current, budget)?;
        if previous.is_empty() {
            outcomes.insert(Outcome::None, None);
        }
        let unseen: Vec<String> = previous
            .iter()
            .filter(|key| !seen.contains(*key))
            .cloned()
            .collect();
        seen.extend(unseen.iter().cloned());
        let mut sorted = unseen;
        sorted.sort();
        sorted.reverse();
        todo.extend(sorted);
    }
    Ok(outcomes)
}

fn incomparable_update(
    graph: &StoryGraph,
    event: &Value,
    candidates: Vec<Value>,
    budget: &mut EdgeBudget,
) -> Result<Option<Value>, WorkLimit> {
    for item in candidates {
        let other = &graph.events[str_of(&item["event_id"])];
        if other["id"] == event["id"]
            || (other["timeline"] == event["timeline"] && tick(other) != tick(event))
        {
            continue;
        }
        let forward = graph.reaches(str_of(&other["id"]), str_of(&event["id"]), budget)?;
        let backward = graph.reaches(str_of(&event["id"]), str_of(&other["id"]), budget)?;
        if !forward && !backward {
            return Ok(Some(item));
        }
    }
    Ok(None)
}

fn states(
    data: &Value,
    locked: &Value,
    graph: &mut StoryGraph,
    budget: &mut EdgeBudget,
    ordering_complete: bool,
) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    let mut updates: BTreeMap<StateKey, BTreeMap<String, (Outcome, Value)>> = BTreeMap::new();
    let mut rows: Vec<&Value> = rows_of(data, "states").iter().collect();
    rows.sort_by(|a, b| {
        let key = |row: &Value| {
            (
                str_of(&row["event_id"]).to_string(),
                str_of(&row["actor"]).to_string(),
                str_of(&row["fact"]).to_string(),
                str_of(&row["op"]).to_string(),
                row["goal_id"].as_str().unwrap_or("").to_string(),
                span_key(&row["span"]),
            )
        };
        key(a).cmp(&key(b))
    });
    let mut signatures: BTreeSet<String> = BTreeSet::new();
    for row in &rows {
        let identity = str_of(&row["event_id"]).to_string();
        let op = str_of(&row["op"]).to_string();
        let event = &graph.events[&identity];
        let sig = signature(row);
        if signatures.contains(&sig) {
            findings.push(finding(
                "NAR-03",
                Status::Fail,
                std::slice::from_ref(&identity),
                &[row["span"].clone()],
                json!("Unique state transition"),
                json!(op),
            ));
            continue;
        }
        signatures.insert(sig);
        if matches!(op.as_str(), "believe" | "retract") && event["world"] == json!("objective") {
            findings.push(finding(
                "NAR-03",
                Status::Fail,
                std::slice::from_ref(&identity),
                &[row["span"].clone()],
                json!("Belief state in a separate world"),
                json!(op),
            ));
            continue;
        }
        if PRE_ACTION.contains(&op.as_str()) {
            continue;
        }
        let key = state_key(row, event);
        let group = updates.entry(key).or_default();
        if let Some(current) = group.get(&identity) {
            findings.push(finding(
                "NAR-03",
                Status::Fail,
                std::slice::from_ref(&identity),
                &[current.1["span"].clone(), row["span"].clone()],
                json!("One ordered transition per event and state key"),
                json!("Concurrent conflicting transitions"),
            ));
            continue;
        }
        let value = if GOAL_OPS.contains(&op.as_str()) {
            Outcome::Goal(str_of(&row["goal_id"]).to_string())
        } else {
            Outcome::Fact(fact_update(&op))
        };
        group.insert(identity, (value, (*row).clone()));
    }
    let initial_rows = rows_of(locked, "initial_states");
    let initial_signatures: Vec<String> = initial_rows.iter().map(signature).collect();
    let unique: BTreeSet<&String> = initial_signatures.iter().collect();
    if unique.len() != initial_signatures.len() {
        findings.push(finding(
            "NAR-03",
            Status::Fail,
            &[],
            &[],
            json!("Unique locked initial state"),
            json!("Duplicate locked initial state"),
        ));
    }
    for initial in initial_rows {
        let identity = str_of(&initial["event_id"]).to_string();
        let event = graph.events.get(&identity);
        let displaced = event
            .map(|_| !graph.previous[&identity].is_empty())
            .unwrap_or(true);
        if !signatures.contains(&signature(initial)) || event.is_none() || displaced {
            let spans: Vec<Value> = event.map(|e| vec![e["span"].clone()]).unwrap_or_default();
            findings.push(finding(
                "NAR-03",
                Status::Fail,
                std::slice::from_ref(&identity),
                &spans,
                json!("Locked initial state at a story-start event"),
                json!("Initial state missing or displaced"),
            ));
        }
    }
    if !ordering_complete || !findings.is_empty() {
        return findings;
    }

    let mut partitions: BTreeMap<StateKey, BTreeMap<String, Vec<(Outcome, Value)>>> =
        BTreeMap::new();
    let mut same_slot: SameSlot = BTreeMap::new();
    for (key, group) in &updates {
        let mut by_timeline: BTreeMap<String, Vec<(Outcome, Value)>> = BTreeMap::new();
        for (identity, entry) in group {
            let event = &graph.events[identity];
            let timeline = str_of(&event["timeline"]).to_string();
            by_timeline
                .entry(timeline.clone())
                .or_default()
                .push(entry.clone());
            same_slot
                .entry((key.clone(), timeline, tick(event)))
                .or_default()
                .push(entry.clone());
        }
        partitions.insert(key.clone(), by_timeline);
    }

    for row in &rows {
        let identity = str_of(&row["event_id"]).to_string();
        let op = str_of(&row["op"]);
        if !PRE_ACTION.contains(&op) {
            continue;
        }
        let event = graph.events[&identity].clone();
        let key = state_key(row, &event);
        let empty = BTreeMap::new();
        let group = updates.get(&key).unwrap_or(&empty);
        let expected = if op == "act_on_goal" {
            Outcome::Goal(str_of(&row["goal_id"]).to_string())
        } else {
            Outcome::Fact(true)
        };
        let timeline = str_of(&event["timeline"]).to_string();
        let evaluated = (|| -> Result<EvaluatedPair, WorkLimit> {
            let outcomes = history(graph, &identity, group, budget)?;
            let wanted = !(outcomes.len() == 1 && outcomes.contains_key(&expected));
            let mut peers: Vec<Value> = same_slot
                .get(&(key.clone(), timeline.clone(), tick(&event)))
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(|(_, item)| item)
                .collect();
            if let Some(by_timeline) = partitions.get(&key) {
                for (other, entries) in by_timeline {
                    if other != &timeline {
                        peers.extend(entries.iter().map(|(_, item)| item.clone()));
                    }
                }
            }
            let candidates: Vec<Value> = peers
                .into_iter()
                .filter(|item| {
                    let value = outcome_of(item, group);
                    (value == expected) == wanted
                })
                .collect();
            let uncertain = incomparable_update(graph, &event, candidates, budget)?;
            Ok((outcomes, uncertain))
        })();
        let (outcomes, uncertain) = match evaluated {
            Ok(pair) => pair,
            Err(_) => {
                findings.push(finding(
                    "NAR-03",
                    Status::Blocked,
                    std::slice::from_ref(&identity),
                    &[row["span"].clone()],
                    json!(REACHABILITY_CAP),
                    json!("Graph edge visit budget exhausted"),
                ));
                break;
            }
        };
        if outcomes.len() == 1 && outcomes.contains_key(&expected) && uncertain.is_none() {
            continue;
        }
        let mut observed: Vec<String> = outcomes.keys().map(Outcome::label).collect();
        let mut witnesses: Vec<Value> = outcomes
            .iter()
            .filter(|(value, witness)| **value != expected && witness.is_some())
            .map(|(_, witness)| witness.clone().unwrap())
            .collect();
        if let Some(uncertain) = &uncertain {
            witnesses.push(uncertain.clone());
            observed.push("incomparable transition".to_string());
        }
        if outcomes.contains_key(&Outcome::None) && witnesses.is_empty() {
            let mut candidates: Vec<Value> = group
                .values()
                .filter(|(value, _)| *value == expected)
                .map(|(_, item)| item.clone())
                .collect();
            candidates.sort_by(|a, b| str_of(&a["event_id"]).cmp(str_of(&b["event_id"])));
            if let Some(first) = candidates.first() {
                witnesses.push(first.clone());
            }
        }
        let status = if uncertain.is_some() || outcomes.len() > 1 {
            Status::Blocked
        } else {
            Status::Fail
        };
        let mut subjects = vec![identity.clone()];
        subjects.extend(witnesses.iter().map(|w| str_of(&w["event_id"]).to_string()));
        let mut spans = vec![row["span"].clone()];
        spans.extend(witnesses.iter().map(|w| w["span"].clone()));
        let label = if op == "act_on_goal" {
            "current_goal"
        } else {
            "known_fact"
        };
        let value = row["goal_id"]
            .as_str()
            .map(|s| s.to_string())
            .unwrap_or_else(|| str_of(&row["fact"]).to_string());
        observed.sort();
        findings.push(finding(
            "NAR-03",
            status,
            &subjects,
            &spans,
            json!({ label: value, "paths": "all" }),
            json!(observed),
        ));
    }
    findings
}

/// Recover the outcome value carried by a peer witness row within its group.
fn outcome_of(item: &Value, group: &BTreeMap<String, (Outcome, Value)>) -> Outcome {
    group
        .get(str_of(&item["event_id"]))
        .map(|(value, _)| value.clone())
        .unwrap_or(Outcome::None)
}

fn authenticated(
    work: &mut Evaluation,
    record: &Value,
    who: &str,
    subject: &Value,
    context: &DecisionContext,
) -> bool {
    let evidence_ids = vec![str_of(&record["authentication_evidence_id"]).to_string()];
    let checks = work.authenticate(&record[who], &evidence_ids, subject, context, "BEAT-01");
    !checks.is_empty() && checks.iter().all(|c| c.status == GateStatus::Pass)
}

fn evaluate_exception(
    work: &mut Evaluation,
    entry: &Value,
    data: &Value,
    expected: &BTreeMap<String, Value>,
    treated: &BTreeSet<String>,
    context: &DecisionContext,
) -> Result<Value, EvidenceError> {
    let identity = str_of(&entry["subject_id"]);
    if treated.contains(identity)
        || !expected.contains_key(identity)
        || entry["scope_ref"] != data["contract"]
    {
        return Err(EvidenceError::fail(
            "Exception does not uniquely target a locked beat in this contract",
        ));
    }
    let (_, raw) = revision_bounded(
        work,
        Some(context),
        str_of(&data["project_id"]),
        &entry["disposition_ref"],
        "change_request",
        None,
    )?;
    let text = std::str::from_utf8(raw)
        .map_err(|_| EvidenceError::InvalidValue("Disposition bytes are not UTF-8".to_string()))?;
    let record = parse_ijson(text).map_err(EvidenceError::InvalidValue)?;
    if !work.meter(&record) {
        return Err(EvidenceError::blocked("Disposition work budget exceeded"));
    }
    let mismatch = ["rule", "scope_ref", "subject_id", "reason"]
        .iter()
        .any(|key| record[*key] != entry[*key]);
    let authority = str_of(&record["issuer"]["authority"]);
    if !record.is_object()
        || !KernelSchemas::shared().is_valid(&record, SCHEMA, Some("BeatDisposition"))
        || mismatch
        || record["script"] != data["script"]
        || !authenticated(work, &record, "issuer", &entry["disposition_ref"], context)
        || !matches!(authority, "founder" | "approving_body_delegate")
    {
        return Err(EvidenceError::fail(
            "Disposition is not authenticated for the exact beat, script and reason",
        ));
    }
    let replacements = rows_of(&record, "replacements");
    let action = str_of(&record["action"]);
    if (action == "intentional_ambiguity" && !replacements.is_empty())
        || (action == "split" && replacements.len() < 2)
        || (action == "merge" && replacements.len() != 1)
    {
        return Err(EvidenceError::fail(
            "Disposition replacement count contradicts its action",
        ));
    }
    Ok(record)
}

fn beats(
    work: &mut Evaluation,
    data: &Value,
    locked: &Value,
    context: &DecisionContext,
    graph: &mut StoryGraph,
    ordering_complete: bool,
    budget: &mut EdgeBudget,
) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    let required_rows = rows_of(locked, "required_beats");
    let optional_rows = rows_of(locked, "optional_beats");
    let mut expected: BTreeMap<String, Value> = required_rows
        .iter()
        .map(|beat| (str_of(&beat["id"]).to_string(), beat.clone()))
        .collect();
    let optional: BTreeMap<String, Value> = optional_rows
        .iter()
        .map(|beat| (str_of(&beat["id"]).to_string(), beat.clone()))
        .collect();
    if expected.len() != required_rows.len()
        || optional.len() != optional_rows.len()
        || expected.keys().any(|key| optional.contains_key(key))
    {
        return vec![finding(
            "BEAT-01",
            Status::Fail,
            &[],
            &[],
            json!("Unique locked beat IDs"),
            json!("Duplicate locked beat"),
        )];
    }
    let indexed_rows = indexed(rows_of(data, "beats"), "BEAT-01", &mut findings, false);
    let rows: BTreeMap<String, Value> = indexed_rows.into_iter().collect();
    let mut dispositions: Vec<Value> = Vec::new();
    let mut treated: BTreeSet<String> = BTreeSet::new();
    let mut exceptions: Vec<&Value> = rows_of(data, "exceptions").iter().collect();
    exceptions.sort_by(|a, b| str_of(&a["subject_id"]).cmp(str_of(&b["subject_id"])));
    for entry in exceptions {
        let identity = str_of(&entry["subject_id"]).to_string();
        let spans: Vec<Value> = rows
            .get(&identity)
            .map(|row| vec![row["span"].clone()])
            .unwrap_or_default();
        match evaluate_exception(work, entry, data, &expected, &treated, context) {
            Ok(record) => {
                treated.insert(identity);
                dispositions.push(record);
            }
            Err(_) => findings.push(finding(
                "BEAT-01",
                Status::Fail,
                &[identity],
                &spans,
                json!("Authenticated scoped human disposition"),
                json!("Exception lacks valid independent authorization"),
            )),
        }
    }

    let mut replacements_by_id: BTreeMap<String, (Value, String)> = BTreeMap::new();
    let mut merge_counts: BTreeMap<String, usize> = BTreeMap::new();
    for record in &dispositions {
        let action = str_of(&record["action"]).to_string();
        for replacement in rows_of(record, "replacements") {
            let identity = str_of(&replacement["id"]).to_string();
            let current = (replacement.clone(), action.clone());
            let prior = replacements_by_id.get(&identity);
            let collides = expected.contains_key(&identity)
                || optional.contains_key(&identity)
                || prior.is_some_and(|prior| prior != &current || action != "merge");
            if collides {
                findings.push(finding(
                    "BEAT-01",
                    Status::Fail,
                    &[str_of(&record["subject_id"]).to_string(), identity.clone()],
                    &[],
                    json!("Unique replacement or agreed merge target"),
                    json!("Replacement collides with another beat"),
                ));
            }
            replacements_by_id.insert(identity.clone(), current);
            if action == "merge" {
                *merge_counts.entry(identity).or_default() += 1;
            }
        }
    }
    for (identity, count) in &merge_counts {
        if *count < 2 {
            findings.push(finding(
                "BEAT-01",
                Status::Fail,
                std::slice::from_ref(identity),
                &[],
                json!("Merge of at least two locked beats"),
                json!("One authorized source beat"),
            ));
        }
    }
    let ambiguity: BTreeSet<String> = dispositions
        .iter()
        .filter(|record| str_of(&record["action"]) == "intentional_ambiguity")
        .map(|record| str_of(&record["subject_id"]).to_string())
        .collect();
    let mut redirects: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for record in &dispositions {
        if str_of(&record["action"]) != "intentional_ambiguity" {
            redirects.insert(
                str_of(&record["subject_id"]).to_string(),
                rows_of(record, "replacements")
                    .iter()
                    .map(|item| str_of(&item["id"]).to_string())
                    .collect(),
            );
        }
    }
    for record in &dispositions {
        if str_of(&record["action"]) != "intentional_ambiguity" {
            expected.remove(str_of(&record["subject_id"]));
        }
    }
    for (identity, (replacement, _)) in &replacements_by_id {
        expected.insert(identity.clone(), replacement.clone());
    }

    let mut missing: Vec<String> = expected
        .keys()
        .filter(|key| !rows.contains_key(*key))
        .cloned()
        .collect();
    missing.sort();
    for identity in missing {
        findings.push(finding(
            "BEAT-01",
            Status::Fail,
            &[identity],
            &[],
            json!("Exactly one locked beat coverage"),
            json!("Missing beat"),
        ));
    }
    for (identity, row) in &rows {
        let span = &row["span"];
        let event = graph.events.get(str_of(&row["outcome_event"]));
        let required = expected.contains_key(identity);
        let locked_row = expected.get(identity).or_else(|| optional.get(identity));
        if row["contract_ref"] != data["contract"]
            || row["required"] != json!(required)
            || locked_row.is_none()
        {
            findings.push(finding(
                "BEAT-01",
                Status::Fail,
                std::slice::from_ref(identity),
                std::slice::from_ref(span),
                json!("Declared beat of the exact locked contract"),
                json!("Orphan beat or required flag mismatch"),
            ));
        }
        let Some(event) = event.filter(|e| e["scene_id"] == row["scene_id"]) else {
            findings.push(finding(
                "BEAT-01",
                Status::Fail,
                &[identity.clone(), str_of(&row["outcome_event"]).to_string()],
                std::slice::from_ref(span),
                json!("An outcome event from the declared scene"),
                json!("Missing or misplaced outcome"),
            ));
            continue;
        };
        if let Some(locked_row) = locked_row {
            let mut prerequisites: BTreeSet<String> = BTreeSet::new();
            for parent in rows_of(locked_row, "prerequisites") {
                let parent = str_of(parent).to_string();
                match redirects.get(&parent) {
                    Some(targets) => prerequisites.extend(targets.iter().cloned()),
                    None => {
                        prerequisites.insert(parent);
                    }
                }
            }
            let row_prerequisites: BTreeSet<String> = rows_of(row, "prerequisites")
                .iter()
                .map(|p| str_of(p).to_string())
                .collect();
            if row["scene_id"] != locked_row["scene_id"]
                || row_prerequisites != prerequisites
                || (!ambiguity.contains(identity)
                    && row["outcome_event"] != locked_row["outcome_event"])
            {
                findings.push(finding(
                    "BEAT-01",
                    Status::Fail,
                    std::slice::from_ref(identity),
                    &[span.clone(), event["span"].clone()],
                    json!("Locked beat scene, prerequisites and outcome"),
                    json!("Contradicts locked beat"),
                ));
            }
        }
        let mut row_prereqs: Vec<String> = rows_of(row, "prerequisites")
            .iter()
            .map(|p| str_of(p).to_string())
            .collect();
        row_prereqs.sort();
        for prerequisite in row_prereqs {
            let Some(earlier) = rows.get(&prerequisite) else {
                findings.push(finding(
                    "BEAT-01",
                    Status::Fail,
                    &[identity.clone(), prerequisite.clone()],
                    std::slice::from_ref(span),
                    json!("Prerequisite beat in the ledger"),
                    json!("Missing prerequisite beat"),
                ));
                continue;
            };
            let other = str_of(&earlier["outcome_event"]).to_string();
            if !ordering_complete || !graph.events.contains_key(&other) {
                findings.push(finding(
                    "BEAT-01",
                    Status::Blocked,
                    &[identity.clone(), prerequisite.clone()],
                    &[span.clone(), earlier["span"].clone()],
                    json!("Evaluable prerequisite order"),
                    json!("Story graph order is incomplete"),
                ));
                continue;
            }
            let precedes = graph.reaches(&other, str_of(&event["id"]), budget);
            let reversed = match precedes {
                Ok(true) => Ok(false),
                Ok(false) => graph
                    .reaches(str_of(&event["id"]), &other, budget)
                    .map(|r| !r),
                Err(limit) => Err(limit),
            };
            let (precedes, reversed) = match (precedes, reversed) {
                (Ok(p), Ok(r)) => (p, r),
                _ => {
                    findings.push(finding(
                        "BEAT-01",
                        Status::Blocked,
                        &[identity.clone(), prerequisite.clone()],
                        &[span.clone(), earlier["span"].clone()],
                        json!(REACHABILITY_CAP),
                        json!("Graph edge visit budget exhausted"),
                    ));
                    return findings;
                }
            };
            if !precedes {
                findings.push(finding(
                    "BEAT-01",
                    if reversed || other == str_of(&event["id"]) {
                        Status::Fail
                    } else {
                        Status::Blocked
                    },
                    &[identity.clone(), prerequisite.clone()],
                    &[span.clone(), earlier["span"].clone()],
                    json!("Prerequisite outcome precedes beat"),
                    json!("Ordering is absent or reversed"),
                ));
            }
        }
        if ordering_complete && ambiguity.contains(identity) {
            findings.push(finding(
                "BEAT-01",
                Status::Pass,
                std::slice::from_ref(identity),
                std::slice::from_ref(span),
                json!("Human disposition of ambiguous payoff"),
                json!("Intentional ambiguity admitted"),
            ));
        }
    }
    findings
}

/// Apply idempotent NFKC, full Unicode casefold, then NFKC so combining marks
/// settle into canonical order on the first pass.
fn nfkc_casefold(value: &str) -> String {
    let normalizer = ComposingNormalizer::new_nfkc();
    let mapper = CaseMapper::new();
    let first = normalizer.normalize(value);
    let folded = mapper.fold_string(&first);
    normalizer.normalize(&folded).into_owned()
}

/// Canonical NFKC casefold for identifiers and aliases, underscore to space, trim.
fn name(value: &str) -> String {
    nfkc_casefold(value).replace('_', " ").trim().to_string()
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CanonicalAlias(String);

impl CanonicalAlias {
    fn new(raw: &str) -> Self {
        Self(name(raw))
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

/// A masked reader packet and its local scoring key. Callers must never export
/// the key or substitute it for the masked packet in a report.
#[derive(Clone)]
pub struct VoiceSample {
    pub packet: Value,
    key: Vec<(String, String, Value)>,
}

impl VoiceSample {
    /// Local blind scoring key. Callers must never expose this in packets or diagnostics.
    pub fn scoring_key(&self) -> &[(String, String, Value)] {
        &self.key
    }
}

impl std::fmt::Debug for VoiceSample {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VoiceSample")
            .field("packet", &self.packet)
            .field("key", &"[redacted]")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VoiceMaskError {
    AliasBudgetExceeded,
    PatternCompileFailed,
    MatchBudgetExceeded,
    ConfidentialityUnproven,
}

struct FoldedText {
    text: String,
    /// Origin NFKC byte span `(start, end)` for every byte of `text`.
    origins: Vec<(usize, usize)>,
}

/// Fold text by Unicode starter cluster through the shared NFKC casefold
/// pipeline with an exact byte span map back to the source so combining mark
/// reordering and length changing folds such as sharp s and dotted I align.
fn fold_with_spans(source: &str) -> FoldedText {
    let ccc_map = CanonicalCombiningClassMap::new();
    let mut text = String::with_capacity(source.len());
    let mut origins = Vec::with_capacity(source.len());
    let mut iter = source.char_indices();
    if let Some((mut cluster_start, _)) = iter.next() {
        for (byte_index, ch) in iter {
            if ccc_map.get_u8(ch) == 0 {
                let folded = nfkc_casefold(&source[cluster_start..byte_index]);
                text.push_str(&folded);
                origins.resize(text.len(), (cluster_start, byte_index));
                cluster_start = byte_index;
            }
        }
        let folded = nfkc_casefold(&source[cluster_start..]);
        text.push_str(&folded);
        origins.resize(text.len(), (cluster_start, source.len()));
    }
    debug_assert_eq!(text.len(), origins.len());
    FoldedText { text, origins }
}

fn is_word_char(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

fn next_char_boundary(text: &str, byte_index: usize) -> usize {
    if byte_index >= text.len() {
        return text.len();
    }
    match text[byte_index..].chars().next() {
        Some(ch) => byte_index + ch.len_utf8(),
        None => text.len(),
    }
}

type MaskCandidate = (usize, Reverse<usize>, usize, usize);
type LoadedNarrative<'a> = (
    ScriptSpans,
    &'a Value,
    Value,
    BTreeMap<String, String>,
    &'a DecisionContext,
);

struct VoiceMask {
    patterns: Vec<regex::Regex>,
}

impl VoiceMask {
    #[cfg(test)]
    fn new(aliases: &[String]) -> Result<Self, VoiceMaskError> {
        if aliases.len() > MAX_VOICE_ALIASES {
            return Err(VoiceMaskError::AliasBudgetExceeded);
        }
        let canonical: Vec<CanonicalAlias> = aliases
            .iter()
            .map(|alias| CanonicalAlias::new(alias))
            .filter(|normalized| !normalized.as_str().is_empty())
            .collect();
        Self::from_canonical(&canonical)
    }

    fn from_canonical(aliases: &[CanonicalAlias]) -> Result<Self, VoiceMaskError> {
        if aliases.len() > MAX_VOICE_ALIASES {
            return Err(VoiceMaskError::AliasBudgetExceeded);
        }
        let mut total_chars = 0usize;
        let mut patterns = Vec::with_capacity(aliases.len());
        for alias in aliases {
            let normalized = alias.as_str();
            if normalized.is_empty() {
                continue;
            }
            total_chars = total_chars
                .checked_add(normalized.chars().count())
                .ok_or(VoiceMaskError::AliasBudgetExceeded)?;
            if total_chars > MAX_VOICE_ALIAS_CHARS {
                return Err(VoiceMaskError::AliasBudgetExceeded);
            }
            let escaped = normalized
                .split_whitespace()
                .map(regex::escape)
                .collect::<Vec<_>>()
                .join(r"[\s_-]+");
            if escaped.is_empty() {
                continue;
            }
            let pattern = regex::RegexBuilder::new(&escaped)
                .build()
                .map_err(|_| VoiceMaskError::PatternCompileFailed)?;
            patterns.push(pattern);
        }
        Ok(VoiceMask { patterns })
    }

    fn is_valid_boundary(folded: &FoldedText, start: usize, end: usize) -> bool {
        if start >= end || end > folded.text.len() {
            return false;
        }
        // Reject matches that start or end inside a single expanded NFKC char.
        if start > 0 && folded.origins[start - 1] == folded.origins[start] {
            return false;
        }
        if end < folded.text.len() && folded.origins[end - 1] == folded.origins[end] {
            return false;
        }
        let before = folded.text[..start].chars().next_back();
        let after = folded.text[end..].chars().next();
        !(before.is_some_and(is_word_char) || after.is_some_and(is_word_char))
    }

    fn collect_candidates(
        &self,
        folded: &FoldedText,
        steps: &mut usize,
    ) -> Result<Vec<MaskCandidate>, VoiceMaskError> {
        let mut candidates = Vec::new();
        for (rank, pattern) in self.patterns.iter().enumerate() {
            let mut cursor = 0usize;
            while cursor <= folded.text.len() {
                *steps = steps
                    .checked_add(1)
                    .ok_or(VoiceMaskError::MatchBudgetExceeded)?;
                if *steps > MAX_VOICE_MASK_STEPS {
                    return Err(VoiceMaskError::MatchBudgetExceeded);
                }
                let Some(found) = pattern.find_at(&folded.text, cursor) else {
                    break;
                };
                let start = found.start();
                let end = found.end();
                if Self::is_valid_boundary(folded, start, end) {
                    let norm_start = folded.origins[start].0;
                    let norm_end = folded.origins[end - 1].1;
                    candidates.push((norm_start, Reverse(norm_end - norm_start), rank, norm_end));
                }
                // Advance past start, never end, so overlapping matches remain visible.
                let next = next_char_boundary(&folded.text, start);
                if next <= cursor {
                    break;
                }
                cursor = next;
            }
        }
        Ok(candidates)
    }

    fn has_boundary_match(
        &self,
        folded: &FoldedText,
        steps: &mut usize,
    ) -> Result<bool, VoiceMaskError> {
        for pattern in &self.patterns {
            let mut cursor = 0usize;
            while cursor <= folded.text.len() {
                *steps = steps
                    .checked_add(1)
                    .ok_or(VoiceMaskError::MatchBudgetExceeded)?;
                if *steps > MAX_VOICE_MASK_STEPS {
                    return Err(VoiceMaskError::MatchBudgetExceeded);
                }
                let Some(found) = pattern.find_at(&folded.text, cursor) else {
                    break;
                };
                if Self::is_valid_boundary(folded, found.start(), found.end()) {
                    return Ok(true);
                }
                let next = next_char_boundary(&folded.text, found.start());
                if next <= cursor {
                    break;
                }
                cursor = next;
            }
        }
        Ok(false)
    }

    fn verify_masked(&self, masked: &str, used_steps: &mut usize) -> Result<(), VoiceMaskError> {
        let masked_normalized = ComposingNormalizer::new_nfkc()
            .normalize(masked)
            .into_owned();
        let masked_folded = fold_with_spans(&masked_normalized);
        if self.has_boundary_match(&masked_folded, used_steps)? {
            return Err(VoiceMaskError::ConfidentialityUnproven);
        }
        Ok(())
    }

    fn mask_with_budget(
        &self,
        text: &str,
        used_steps: &mut usize,
    ) -> Result<String, VoiceMaskError> {
        let normalized = ComposingNormalizer::new_nfkc().normalize(text).into_owned();
        let folded = fold_with_spans(&normalized);
        let mut candidates = self.collect_candidates(&folded, used_steps)?;
        let masked = if candidates.is_empty() {
            normalized
        } else {
            candidates.sort_unstable();
            let mut output = String::with_capacity(normalized.len());
            let mut prior = 0usize;
            for (start, _, _, end) in candidates {
                if start < prior {
                    continue;
                }
                output.push_str(&normalized[prior..start]);
                output.push_str(VOICE_PLACEHOLDER);
                prior = end;
            }
            output.push_str(&normalized[prior..]);
            output
        };
        // Independent post mask check on the emitted output after fresh normalization.
        self.verify_masked(&masked, used_steps)?;
        Ok(masked)
    }

    #[cfg(test)]
    fn mask(&self, text: &str) -> Result<String, VoiceMaskError> {
        let mut used_steps = 0usize;
        self.mask_with_budget(text, &mut used_steps)
    }
}

fn usable_dialogue(text: &str) -> bool {
    !text
        .trim_matches(|character| matches!(character, ' ' | '[' | ']' | '…' | '\n'))
        .is_empty()
}

fn usable_profile(text: &str) -> bool {
    !text
        .trim_matches(|character| matches!(character, ' ' | '[' | ']' | '…'))
        .is_empty()
}

/// Replay the locked blind sample with deterministic candidate ordering.
pub fn sample_voice(
    lines: &[Value],
    dialogue: &BTreeMap<String, String>,
    spec: &Value,
    script_names: &BTreeSet<String>,
) -> Option<VoiceSample> {
    let mut principals = spec["principals"].as_array()?.clone();
    principals.sort_by(|left, right| str_of(&left["speaker"]).cmp(str_of(&right["speaker"])));
    if principals.len() != 2
        || principals
            .iter()
            .map(|principal| name(str_of(&principal["speaker"])))
            .collect::<BTreeSet<_>>()
            .len()
            != 2
    {
        return None;
    }
    let identities = lines
        .iter()
        .flat_map(|line| [str_of(&line["speaker"]), str_of(&line["recipient"])])
        .chain(script_names.iter().map(String::as_str));
    let mut aliases: Vec<CanonicalAlias> = identities
        .map(CanonicalAlias::new)
        .filter(|identity| !identity.as_str().is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    aliases.sort_by(|left, right| {
        right
            .as_str()
            .chars()
            .count()
            .cmp(&left.as_str().chars().count())
            .then_with(|| left.as_str().cmp(right.as_str()))
    });
    let mask = VoiceMask::from_canonical(&aliases).ok()?;
    let mut rng = VoiceRandom::new(spec["seed"].as_u64()?);
    rng.shuffle(&mut principals);
    let mut profiles = Map::new();
    let mut chosen = Vec::new();
    let mut used_steps = 0usize;
    for (alias, principal) in ["A", "B"].into_iter().zip(principals) {
        let profile = mask
            .mask_with_budget(str_of(&principal["profile"]), &mut used_steps)
            .ok()?;
        let mut candidates: Vec<(Value, String)> = Vec::new();
        for line in lines
            .iter()
            .filter(|line| line["speaker"] == principal["speaker"])
        {
            let identity = str_of(&line["id"]);
            let Some(source) = dialogue.get(identity).filter(|source| !source.is_empty()) else {
                continue;
            };
            let masked = mask.mask_with_budget(source, &mut used_steps).ok()?;
            if usable_dialogue(&masked) {
                candidates.push((line.clone(), masked));
            }
        }
        candidates.sort_by(|(left, _), (right, _)| {
            str_of(&left["id"])
                .cmp(str_of(&right["id"]))
                .then_with(|| span_key(&left["span"]).cmp(&span_key(&right["span"])))
        });
        if candidates.len() < 10 || !usable_profile(&profile) {
            return None;
        }
        profiles.insert(alias.to_string(), json!(profile));
        chosen.extend(
            rng.sample(&candidates, 10)?
                .into_iter()
                .map(|(line, masked)| (alias.to_string(), line, masked)),
        );
    }
    rng.shuffle(&mut chosen);
    let key: Vec<(String, String, Value)> = chosen
        .iter()
        .map(|(alias, line, _)| {
            (
                alias.clone(),
                str_of(&line["id"]).to_string(),
                line["span"].clone(),
            )
        })
        .collect();
    let selection_sha256 = sha256_canonical(&json!(key)).ok()?;
    let packet = json!({
        "profiles": Value::Object(profiles),
        "selection_sha256": selection_sha256,
        "lines": chosen.iter().enumerate().map(|(index, (_, _, dialogue))| json!({
            "sample_id": format!("V{:02}", index + 1), "dialogue": dialogue,
        })).collect::<Vec<_>>(),
    });
    Some(VoiceSample { packet, key })
}

fn voice_lock_signers(
    work: &mut Evaluation,
    envelope: &Value,
    reference: &Value,
    context: &DecisionContext,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut signers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for identity in envelope["approval_refs"].as_array().into_iter().flatten() {
        if work.charge().is_err() {
            return BTreeMap::new();
        }
        let Some(identity) = identity.as_str() else {
            continue;
        };
        let approval = context
            .record_ref(identity)
            .filter(|approval| approval["approval_type"] == json!("story_contract_lock"));
        let Some(approval) = approval else {
            continue;
        };
        let checks = work.approval_checks(context, approval, Some(reference));
        if checks.is_empty() || checks.iter().any(|check| check.status != GateStatus::Pass) {
            continue;
        }
        let human = &approval["approver"];
        let keys = signers
            .entry(str_of(&human["human_id"]).to_string())
            .or_default();
        for evidence_id in approval["evidence_refs"].as_array().into_iter().flatten() {
            if work.charge().is_err() {
                return BTreeMap::new();
            }
            let Some(evidence_id) = evidence_id.as_str() else {
                continue;
            };
            let checks = work.authenticate(
                human,
                &[evidence_id.to_string()],
                reference,
                context,
                "I-04",
            );
            let proof = context.evidence(evidence_id);
            if !checks.is_empty()
                && checks.iter().all(|check| check.status == GateStatus::Pass)
                && proof.is_some()
            {
                if let Some(key) = proof
                    .and_then(|proof| {
                        proof.record_ref()["details"]["signer_key_id"]
                            .as_str()
                            .map(str::to_string)
                    })
                    .filter(|key| !key.is_empty())
                {
                    keys.insert(key);
                }
            }
        }
    }
    signers
}

fn voice_custody_proven(
    work: &mut Evaluation,
    spec: &Value,
    contract: &Value,
    context: &DecisionContext,
) -> bool {
    let custodian = &spec["answer_key_custodian"];
    if custodian.is_null() {
        return false;
    }
    for (identity, proof) in context.trusted_evidence_slice() {
        if work.charge().is_err() {
            return false;
        }
        let proof = proof.record_ref();
        if proof["kind"] != json!("human_authentication") || proof["subject"] != *contract {
            continue;
        }
        let details = &proof["details"];
        if details["human_id"] != custodian["human_id"]
            || details["signer_key_id"] != custodian["signer_key_id"]
        {
            continue;
        }
        let human = json!({
            "approver_type": "human", "human_id": details["human_id"],
            "authority": details["authority"],
        });
        let checks = work.authenticate(
            &human,
            std::slice::from_ref(identity),
            contract,
            context,
            "I-04",
        );
        if !checks.is_empty() && checks.iter().all(|check| check.status == GateStatus::Pass) {
            return true;
        }
    }
    false
}

fn voice(
    work: &mut Evaluation,
    data: &Value,
    locked: &Value,
    contract_envelope: &Value,
    dialogue: &BTreeMap<String, String>,
    script_names: &BTreeSet<String>,
    context: &DecisionContext,
) -> Finding {
    let target = json!({"overall": 16, "per_principal": 6, "sample_size": 20});
    let spec = &locked["voice"];
    let sample = if spec.is_null()
        || !work.reserve(
            rows_of(data, "lines")
                .len()
                .saturating_mul(2)
                .saturating_add(script_names.len()),
        ) {
        None
    } else {
        sample_voice(rows_of(data, "lines"), dialogue, spec, script_names)
    };
    let Some(sample) = sample else {
        return finding(
            "VOICE-01",
            Status::Untested,
            &[],
            &[],
            target,
            json!("Fewer than ten usable lines or no locked profiles"),
        );
    };
    let digest = match sha256_canonical(&sample.packet) {
        Ok(digest) => digest,
        Err(_) => {
            return finding(
                "VOICE-01",
                Status::Untested,
                &[],
                &[],
                target,
                json!("Masked sample cannot be canonically committed"),
            )
        }
    };
    let signers = voice_lock_signers(work, contract_envelope, &data["contract"], context);
    let custody = voice_custody_proven(work, spec, &data["contract"], context);
    if !custody || signers.is_empty() || signers.values().any(BTreeSet::is_empty) {
        return finding(
            "VOICE-01",
            Status::Untested,
            &[],
            &[],
            target,
            json!("Lock signer or custodian of the answer key is unproven"),
        );
    }
    let custodian = &spec["answer_key_custodian"];
    let mut excluded_people: BTreeSet<String> = signers.keys().cloned().collect();
    excluded_people.insert(str_of(&custodian["human_id"]).to_string());
    let mut excluded_keys: BTreeSet<String> = signers.values().flatten().cloned().collect();
    excluded_keys.insert(str_of(&custodian["signer_key_id"]).to_string());

    let mut reviews = Vec::new();
    for (_, envelope) in context.indexed_records_slice() {
        if work.charge().is_err() {
            break;
        }
        if envelope["kind"] != json!("review")
            || envelope["media_type"] != json!("application/json")
        {
            continue;
        }
        let Some(reference) = revision_pointer(envelope) else {
            continue;
        };
        let Some(record) = context.content_record_shared(&reference) else {
            continue;
        };
        if !work.meter(&record) {
            break;
        }
        if record["sample_sha256"] != json!(digest)
            || !KernelSchemas::shared().is_valid(&record, SCHEMA, Some("VoiceReview"))
            || record["script"] != data["script"]
            || record["contract"] != data["contract"]
            || revision_bounded(
                work,
                Some(context),
                str_of(&data["project_id"]),
                &reference,
                "review",
                None,
            )
            .is_err()
        {
            continue;
        }
        let evidence_id = str_of(&record["authentication_evidence_id"]);
        let proof = context.evidence(evidence_id);
        let authenticated = work.authenticate(
            &record["reader"],
            &[evidence_id.to_string()],
            &reference,
            context,
            "I-04",
        );
        if proof.is_some_and(|proof| {
            proof.record_ref()["details"]["signer_key_id"] == record["reader_key_id"]
        }) && !authenticated.is_empty()
            && authenticated
                .iter()
                .all(|check| check.status == GateStatus::Pass)
            && !excluded_people.contains(str_of(&record["reader"]["human_id"]))
            && !excluded_keys.contains(str_of(&record["reader_key_id"]))
        {
            reviews.push(record);
        }
    }
    if reviews.len() != 1 {
        return finding(
            "VOICE-01",
            Status::Untested,
            &[],
            &[],
            target,
            json!({"reason": "Unique independent reader evidence unavailable",
                   "sample_sha256": digest, "packet": sample.packet}),
        );
    }
    let mut scores = BTreeMap::from([("A", 0usize), ("B", 0usize)]);
    let mut examples = Vec::new();
    for (index, ((actual, _, _), guess)) in sample
        .scoring_key()
        .iter()
        .zip(reviews[0]["guesses"].as_array().into_iter().flatten())
        .enumerate()
    {
        if guess.as_str() == Some(actual.as_str()) {
            *scores.entry(actual.as_str()).or_insert(0) += 1;
        } else {
            examples.push(format!("V{:02}", index + 1));
        }
    }
    let overall = scores.values().sum::<usize>();
    let status = if overall >= 16 && scores.values().min().is_some_and(|score| *score >= 6) {
        Status::Pass
    } else {
        Status::Fail
    };
    finding(
        "VOICE-01",
        status,
        &[],
        &[],
        target,
        json!({"overall": overall, "per_principal": scores,
               "sample_sha256": digest, "examples": examples}),
    )
}

/// Evaluate the closed v1 narrative ledger against admitted offline evidence.
pub fn check_narrative(data: &Value, context: Option<&DecisionContext>) -> Vec<Finding> {
    narrative_bounded(data, context, &mut Evaluation::new())
}

pub(crate) fn narrative_bounded(
    data: &Value,
    context: Option<&DecisionContext>,
    work: &mut Evaluation,
) -> Vec<Finding> {
    let rows = narrative_inner(data, context, work);
    if work.budget_exceeded {
        return vec![finding(
            "NAR-01",
            Status::Blocked,
            &[],
            &[],
            json!("Bounded evaluation"),
            json!("Work budget exceeded"),
        )];
    }
    rows
}
fn narrative_inner(
    data: &Value,
    context: Option<&DecisionContext>,
    work: &mut Evaluation,
) -> Vec<Finding> {
    let mut findings = input_caps(data);
    if !findings.is_empty() {
        return findings;
    }

    if !work.meter(data) {
        return vec![];
    }
    let errors = validate(data, None);
    if !errors.is_empty() {
        return vec![finding(
            "NAR-01",
            Status::Fail,
            &[],
            &[],
            json!("Closed narrative ledger v1"),
            json!({ "invalid_fields": errors.len() }),
        )];
    }

    let loaded = (|| -> Result<LoadedNarrative<'_>, EvidenceError> {
        let project = str_of(&data["project_id"]);
        let source = ScriptSpans::read_bounded(work, context, project, &data["script"])?;
        let (contract_envelope, raw) = revision_bounded(
            work,
            context,
            project,
            &data["contract"],
            "story_contract",
            Some("story_contract_lock"),
        )?;
        let context = context.ok_or_else(|| {
            EvidenceError::blocked("Complete authenticated project evidence is unavailable")
        })?;
        let bible = locked_bible_bounded(work, context, project, &data["bible"], &data["script"])?;
        let cast_names: BTreeMap<String, String> = rows_of(&bible, "characters")
            .iter()
            .map(|row| {
                (
                    str_of(&row["character_id"]).to_string(),
                    str_of(&row["canonical_name"]).to_string(),
                )
            })
            .collect();
        let text = std::str::from_utf8(raw)
            .map_err(|_| EvidenceError::InvalidValue("Contract bytes are not UTF-8".to_string()))?;
        let contract = parse_ijson(text).map_err(EvidenceError::InvalidValue)?;
        if !work.meter(&contract) {
            return Err(EvidenceError::blocked("Contract work budget exceeded"));
        }
        let locked = contract.get("narrative").cloned();
        let locked = match locked {
            Some(locked)
                if KernelSchemas::shared().is_valid(&locked, SCHEMA, Some("LockedNarrative")) =>
            {
                locked
            }
            _ => {
                return Err(EvidenceError::blocked(
                    "Locked contract has no evaluable v1 narrative projection",
                ))
            }
        };
        Ok((source, contract_envelope, locked, cast_names, context))
    })();
    let (source, contract_envelope, locked, cast_names, context) = match loaded {
        Ok(tuple) => tuple,
        Err(EvidenceError::InvalidValue(_)) => {
            return vec![finding(
                "NAR-01",
                Status::Blocked,
                &[],
                &[],
                json!("Strict locked narrative evidence"),
                json!("Invalid contract bytes"),
            )]
        }
        Err(exc) => {
            return vec![finding(
                "NAR-01",
                exc.status(),
                &[],
                &[],
                json!("Exact script, story lock and Bible evidence"),
                json!(exc.message()),
            )]
        }
    };

    let scenes_rows = indexed(rows_of(data, "scenes"), "NAR-01", &mut findings, true);
    let events_rows = indexed(rows_of(data, "events"), "NAR-01", &mut findings, true);
    indexed(rows_of(data, "lines"), "VOICE-01", &mut findings, true);
    let scenes: BTreeMap<String, Value> = scenes_rows.into_iter().collect();
    let events: BTreeMap<String, Value> = events_rows.clone().into_iter().collect();
    let (source_findings, dialogue) = source_checks(data, &source, &scenes, &events, &cast_names);
    findings.extend(source_findings);
    if findings
        .iter()
        .any(|item| matches!(item.status, Status::Fail | Status::Blocked))
    {
        return ordered(findings);
    }

    let mut graph = StoryGraph::new(events_rows);
    let mut budget = EdgeBudget::new();
    let (edges, ordering_complete) = edge_checks(data, &mut graph, &scenes, &mut budget);
    findings.extend(edges);
    findings.extend(states(
        data,
        &locked,
        &mut graph,
        &mut budget,
        ordering_complete,
    ));
    findings.extend(beats(
        work,
        data,
        &locked,
        context,
        &mut graph,
        ordering_complete,
        &mut budget,
    ));

    let locked_events: BTreeSet<String> = rows_of(&locked, "required_beats")
        .iter()
        .chain(rows_of(&locked, "optional_beats").iter())
        .map(|beat| str_of(&beat["outcome_event"]).to_string())
        .collect();
    let mut motivations: BTreeMap<(String, String, String, String), BTreeSet<String>> =
        BTreeMap::new();
    for change in rows_of(&locked, "motivated_goal_changes") {
        let key = (
            str_of(&change["event_id"]).to_string(),
            str_of(&change["actor"]).to_string(),
            str_of(&change["fact"]).to_string(),
            str_of(&change["goal_id"]).to_string(),
        );
        motivations
            .entry(key)
            .or_default()
            .insert(str_of(&change["motivating_event_id"]).to_string());
    }
    for row in rows_of(data, "states") {
        if str_of(&row["op"]) != "change_goal" {
            continue;
        }
        let event = str_of(&row["event_id"]).to_string();
        let key = (
            event.clone(),
            str_of(&row["actor"]).to_string(),
            str_of(&row["fact"]).to_string(),
            str_of(&row["goal_id"]).to_string(),
        );
        let candidates: BTreeSet<String> = motivations
            .get(&key)
            .map(|set| {
                set.iter()
                    .filter(|cause| {
                        locked_events.contains(*cause) && graph.events.contains_key(*cause)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let mut motivated = candidates.contains(&event);
        if !motivated && ordering_complete {
            let mut sorted: Vec<String> = candidates.iter().cloned().collect();
            sorted.sort();
            for cause in sorted {
                if graph.events[&cause]["world"] == graph.events[&event]["world"] {
                    match graph.reaches(&cause, &event, &mut budget) {
                        Ok(true) => {
                            motivated = true;
                            break;
                        }
                        Ok(false) => {}
                        Err(_) => {
                            motivated = false;
                            break;
                        }
                    }
                }
            }
        }
        if !motivated {
            findings.push(finding(
                "NAR-03",
                Status::Untested,
                &[event],
                &[row["span"].clone()],
                json!("Locked motivating event for goal transition"),
                json!("UNEXPLAINED_GOAL_CHANGE"),
            ));
        }
    }
    for line in rows_of(data, "lines") {
        if line["stated_goal"].is_null() && line["hidden_goal"].is_null() {
            findings.push(finding(
                "NAR-03",
                Status::Untested,
                &[str_of(&line["id"]).to_string()],
                &[line["span"].clone()],
                json!("Writer-sourced motivation"),
                json!("Both goal annotations are unknown"),
            ));
        }
    }
    let mut script_names: BTreeSet<String> = cast_names.values().cloned().collect();
    for (element, _, _) in source.elements.values() {
        if work.charge().is_err() {
            return vec![];
        }
        if element.kind == crate::gates::fountain::Kind::Character {
            script_names.insert(element.text.split('(').next().unwrap_or("").to_string());
        }
    }
    findings.push(voice(
        work,
        data,
        &locked,
        contract_envelope,
        &dialogue,
        &script_names,
        context,
    ));
    if !ordering_complete && !findings.iter().any(|item| item.rule == "BEAT-01") {
        findings.push(finding(
            "BEAT-01",
            Status::Blocked,
            &[],
            &[],
            json!("Evaluable story graph"),
            json!("Story graph order is incomplete"),
        ));
    }
    for rule in ["NAR-01", "NAR-02", "NAR-03", "BEAT-01"] {
        let has_failure = findings
            .iter()
            .any(|item| item.rule == rule && matches!(item.status, Status::Fail | Status::Blocked));
        if (ordering_complete || rule == "NAR-01") && !has_failure {
            findings.push(finding(
                rule,
                Status::Pass,
                &[],
                &[],
                json!("Deterministic rule requirements"),
                json!("Satisfied"),
            ));
        }
    }
    ordered(findings)
}

#[cfg(test)]
mod voice_mask_tests {
    use super::*;

    fn mask_with(aliases: &[&str], text: &str) -> Result<String, VoiceMaskError> {
        let normalized: Vec<String> = aliases.iter().map(|s| (*s).to_string()).collect();
        VoiceMask::new(&normalized)?.mask(text)
    }

    #[test]
    fn match_step_budget_fails_closed() {
        let aliases: Vec<String> = (0..500).map(|index| format!("n{index:03}")).collect();
        let mask = VoiceMask::new(&aliases).expect("budget allows 500 aliases");
        // Each alias matches 501 times at valid word boundaries -> 250_500 steps > 250_000.
        let mut text = String::new();
        for index in 0..500 {
            let token = format!("n{index:03} ");
            for _ in 0..501 {
                text.push_str(&token);
            }
        }
        assert_eq!(mask.mask(&text), Err(VoiceMaskError::MatchBudgetExceeded));
    }

    #[test]
    fn alias_containing_placeholder_ellipsis_fails_closed() {
        assert_eq!(
            mask_with(&["…"], "Say … now."),
            Err(VoiceMaskError::ConfidentialityUnproven)
        );
    }

    #[test]
    fn alias_budget_rejects_count_and_aggregate_chars() {
        let too_many: Vec<String> = (0..501).map(|index| format!("a{index}")).collect();
        assert_eq!(
            VoiceMask::new(&too_many).err(),
            Some(VoiceMaskError::AliasBudgetExceeded)
        );
        let too_long = vec!["a".repeat(MAX_VOICE_ALIAS_CHARS + 1)];
        assert_eq!(
            VoiceMask::new(&too_long).err(),
            Some(VoiceMaskError::AliasBudgetExceeded)
        );
    }

    #[test]
    fn nfkc_casefold_is_idempotent_for_dotted_i_cedilla() {
        let expected = "i\u{0327}\u{0307}";
        for form in ["\u{0130}\u{0327}", "i\u{0327}\u{0307}", "i\u{0307}\u{0327}"] {
            let once = nfkc_casefold(form);
            let twice = nfkc_casefold(&once);
            assert_eq!(once, expected, "first pass for {form:?}");
            assert_eq!(twice, expected, "second pass for {form:?}");
            assert_eq!(name(form), expected, "name single pass for {form:?}");
            assert_eq!(
                name(&name(form)),
                expected,
                "name repeated pass for {form:?}"
            );
            let folded = fold_with_spans(&format!("X{form}la"));
            assert_eq!(folded.text, format!("x{expected}la"), "folded {form:?}");
            let expected_end = 1 + form.len();
            let cluster_origins = &folded.origins[1..1 + expected.len()];
            assert!(
                cluster_origins
                    .iter()
                    .all(|span| *span == (1, expected_end)),
                "span mismatch for {form:?}: {cluster_origins:?}"
            );
        }
        let mask = VoiceMask::new(&["\u{0130}\u{0327}la".to_string()]).expect("valid alias");
        for form in [
            "\u{0130}\u{0327}la",
            "i\u{0327}\u{0307}la",
            "i\u{0307}\u{0327}la",
        ] {
            let sample = format!("Say {form} now.");
            assert_eq!(mask.mask(&sample).as_deref(), Ok("Say […] now."));
            let mut steps = 0usize;
            assert_eq!(
                mask.verify_masked(&sample, &mut steps),
                Err(VoiceMaskError::ConfidentialityUnproven),
                "post mask check missed {form:?}"
            );
        }
    }

    #[test]
    fn cumulative_mask_budget_fails_closed_across_calls() {
        let aliases: Vec<String> = (0..500).map(|index| format!("k{index:03}")).collect();
        let mask = VoiceMask::new(&aliases).expect("budget allows 500 aliases");
        let mut used_steps = 0usize;
        for _ in 0..250 {
            assert_eq!(
                mask.mask_with_budget("Neutral line.", &mut used_steps)
                    .as_deref(),
                Ok("Neutral line.")
            );
        }
        assert_eq!(used_steps, MAX_VOICE_MASK_STEPS);
        assert_eq!(
            mask.mask_with_budget("Neutral line.", &mut used_steps),
            Err(VoiceMaskError::MatchBudgetExceeded)
        );
    }
}

#[cfg(test)]
mod shared_budget_tests {
    use super::*;

    #[test]
    fn voice_signers_cannot_restart_the_authority_budget() {
        let c = DecisionContext::from_test_parts(
            json!({"graph_complete":true,"decision_at":"2026-11-22T00:00:00Z"}),
            String::new(),
            vec![],
            vec![],
            true,
            Default::default(),
        );
        let mut work = Evaluation::with_budget(3);
        work.charge().unwrap();
        let env = json!({"approval_refs":[null,"APR-01",false]});
        assert!(voice_lock_signers(&mut work, &env, &Value::Null, &c).is_empty());
        assert!(work.budget_exceeded && work.revocation_closure.is_none());
        let rows = narrative_bounded(&json!({}), Some(&c), &mut work);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].rule, "NAR-01");
        assert_eq!(rows[0].status, Status::Blocked);
    }
}
