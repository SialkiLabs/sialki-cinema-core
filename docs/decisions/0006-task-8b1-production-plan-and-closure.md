# ADR-0006: Task 8B.1 Production Plan and Closure Gate Contract

- Status: Accepted
- Date: 2026-12-31
- Decision Makers: Founder
- Accepted Baseline: `1479ac486efe60d9f3dcee7859d4710b4336ceb7` (Task 8A final clearance GRANTED, hosted CI run `52818821117` attempt 1, 3/3 green)
- Supersedes: Deferred MCP gate block for `production_plan`, `production plan`, `production_plan_gate`, `closure`, and `closure_gate`

## Context and Problem Statement

Task 8A cleared live `i-01`, `i-03`, and `voice-01` validation with 17 of 17 audit findings closed and zero regressions. Seven deferred Task 8B aliases remained fail closed in `cinema_gate_validate`. Read only discovery against the frozen schemas in `testdata/golden-083c784/` established that production planning (`production-plan.schema.json`) and timing closure (`timing.rs`) have complete structural contracts, whereas dispatch (`dispatch-manifest.schema.json`) lacks an authoritative independent dispatch store, `manifest_sha256` byte convention, and portable `root_file_id` serialization, and journal governance semantic admission lacks historical admission commitment contracts.

Implementing all three groups in one pass would force unverified assumptions into dispatch authority and risk breaking the 24 passing `journal_chain` regressions.

## Decision Drivers

- Preserve strict fail closed semantics: `PASS` (exit 0), `FAIL` (exit 2), `BLOCKED` (exit 3), where `BLOCKED` dominates `FAIL`.
- Preserve all six laws in `AGENTS.md` and keep all 12 protected paths at zero diff against `1479ac486efe60d9f3dcee7859d4710b4336ceb7`.
- Carry forward Task 8A resource hardening from day one: borrowed context accessors only, raw array metering before string conversion, bounded schema error collection, single lazy revocation closure reuse, and no caching of truncated evaluations.
- Never allow a candidate artifact to act as its own price, policy, or approval authority.

## Considered Options

1. Implement production plan, closure, and dispatch together in one Task 8B commit by inventing dispatch store conventions.
2. Split Task 8B into **Task 8B.1** (shared bounded evaluation, live production plan, and live I-16 closure) and **Task 8B.2** (dispatch after locking an independent dispatch authority ADR), while keeping `journal.rs` governance semantic admission deferred to **Task 8C**.

## Decision Outcome

Chosen option: **Option 2**. Task 8B.1 activates five live MCP gate spellings (`production_plan`, `production plan`, `production_plan_gate`, `closure`, `closure_gate`) and keeps `dispatch`, `dispatch_gate`, and `journal.rs` governance semantic admission strictly fail closed (`BLOCKED`, exit 3).

### Locked Contract Decisions (F01, F07 through F15, F19, and F20)

F02 through F06 and F16 through F18 are Dispatch decisions deferred to
Task 8B.2 (ADR-0007).

| ID | Topic | Locked Task 8B.1 Contract |
|---|---|---|
| F01 | Closure scope | `closure` and `closure_gate` evaluate **`I-16` timing and field closure** over the bound locked `production_bible`, matching `docs/ARCHITECTURE.md` Layer 4. `I-03` and `I-06` retain whole graph freshness and revocation closure. |
| F07 | Plan candidate carrier | Resolve exactly one admitted `breakdown`, `schedule`, or `budget` artifact envelope whose contained JSON validates against `production-plan#/$defs/ProductionPlan` and binds to the exact submitted script revision. Malformed carriers have no diagnostic exception and do not compete with a valid plan. Zero valid plans or ambiguous valid plans return `BLOCKED` (exit 3). |
| F08 | Production rule partition | Emit five canonical rules deterministically: `PROD-01` (exact baseline, requirement declarations, and parsed script spans), `PROD-02` (shot ownership, coverage, and requirement references), `PROD-03` (slot chronology, day grouping, and minute capacity), `PROD-04` (resource availability and nonoverlapping sweep), and `COST-01` (independent rate card arithmetic, approval, and trusted coverage). A passing plan emits five `PASS` findings. |
| F09 | Rate card certification | `ProductionPlan.rate_card` must resolve to a separate `APPROVED` or `LOCKED` `budget` envelope (never the candidate revision itself) whose contained JSON validates against `production-plan#/$defs/RateCard`. In `graph.rs`, a `budget` envelope containing a validated `RateCard` requires `COST-01` plus standard governance rules (`SCHEMA`, `I-01`, `I-02`, `I-03`, `I-04`, `I-06`) rather than `PROD-01` through `PROD-04`, eliminating circular certification. |
| F10 | Requirement and resource mapping | Every cost line's `resource_id` must resolve to the admitted rate card and check its referenced `requirement_id` and `slot_id`. If a required crosswalk cannot be independently established from admitted records, return `BLOCKED` (exit 3) rather than inferring a match. |
| F11 | Cost quantity arithmetic | Compute `quantity * unit_price_minor` and aggregate totals in checked `i128` bounded by the frozen safe integer ceiling (`9,007,199,254,740,991`). Timed rates use exact integer division for `exact` (rejecting any nonzero remainder with `FAIL`) and `quotient + (remainder != 0)` for `ceil`. Zero floating point arithmetic is permitted. |
| F12 | Currency scale conversion | Reconcile rate card `minor_per_major` (`1`, `10`, `100`, `1000`, `10000`) against two decimal string limits on `cost_admission` approvals and trusted `coverage` evidence via exact rational arithmetic. Unrepresentable conversions fail closed (`BLOCKED` or `FAIL` with zero implicit rounding). |
| F13 | Shot allocation multiplicity | Strict one allocation per shot across schedule slots. Duplicate allocation of the same shot fails `PROD-03`. |
| F14 | `day_id` semantics | Require valid `DAY-*` identifiers, consistent day ordering, and nonoverlapping slot assignment per day under checked minute offsets from `epoch_utc` (negative offsets relative to `epoch_utc` remain valid when `start_min < end_min`). |
| F15 | Closure certification profile | Live standalone `closure` and `closure_gate` require a unique bound `production_bible` with `status == LOCKED`, an effective script lock, and applicable storyboard or animatic registers for the declared track. Existing lower level `bible_timing.rs` development tests remain intact. |
| F19 | Empty production baselines | An empty baseline plan (missing required baseline declarations) cannot certify production readiness and returns `BLOCKED` (exit 3). |
| F20 | Snapshot freshness | All Task 8B.1 evaluators judge pinned evidence strictly against `context.decision_at`, matching Task 8A snapshot semantics. |

### Mandatory Resource and Defensive Invariants

- **Borrowed context reads:** Zero calls to owning `DecisionContext` accessors (`data()`, `records()`, `record()`, `resolve_revision()`, `trusted_evidence()`, `content_record()`) across all Task 8B.1 modules and reachable helpers.
- **Metering before work** requires charging raw JSON nodes before schema validation. Admission uses a 250,000 node structural limit. Live selection and nested authority helpers share a 50,000 step `Evaluation`. Draft 2020-12 `validator.validate()` returns the first diagnostic. Boolean selection uses `validator.is_valid()`.
- **Snapshot authority** requires sharing one lazy `RevocationClosure` and one lazy `InvalidationState` per invocation. Apply effective suspensions, staleness, revalidation and tombstones to every applicable pinned revision and attached approval ID at `decision_at`, including nested anchor rights, generation releases and recorded voice rights. Ignore future reports. Only I-03 requires whole graph certification. Never cache a partial build. Evaluation exhaustion returns `Status::Blocked` (exit 3).
- **Bounded span indexes** require one declared scene set per exact Bible revision and one source bounds result per exact script revision inside `Evaluation`. Bible readiness supplies the resolved Bible key to ranges, causality and format truth. Unbound candidates keep scene sets local. Index source paths once, charge every span and cache lookup, and never publish partial scene, path, line or pagination results.
- **Integer semantics** require classifying raw JSON number lexemes before any `f64` conversion. Materialize mathematically integral tokens as safe `i64` values, including exponent and signed zero forms. Reject unsafe integers. Parse mathematically nonintegral tokens as `f64` only when the result is finite and remains nonintegral. Reject fractions that collapse to an integral float. Reject duplicate keys and bound parser depth and nodes. `exact_i64` accepts only safe integer `i64` values from a `Value`, never a fractional or integral float. Require safe integers for capacity, prices, quantities and timing before arithmetic.
- **Timing repairs (`timing.rs`):** Eliminate 100 million frame cadence expansion via `O(supplied_samples)` modular arithmetic, return explicit nonpass findings on rational overflow or malformed UTC timestamps, and require unique (not first match) generation and output provenance resolution. Preserve all deliberate `BLOCKED` findings (`A5_UNREPRESENTED`, `A7_UNREPRESENTED`, unsupported media probes).

## Consequences

### Positive

- Ships two well specified production gates (`production_plan` and `closure`) with complete live MCP authorization, real Go process coverage, and zero invented authority contracts.
- Fixes existing arithmetic, cadence DoS, and owning context weaknesses in `timing.rs` before exposing it live.
- Preserves all 12 protected paths, zero new crates, zero production Go changes, and zero regressions across Task 8A and `journal_chain`.

### Negative

- `dispatch` and `dispatch_gate` remain `BLOCKED` (exit 3) until `ADR-0007` settles independent dispatch store authority in Task 8B.2.
- `journal.rs` governance semantic admission remains `BLOCKED` (exit 3) until Task 8C.

## Verification Criteria

- Local Windows verification (VS 2022 `vcvars64.bat`, `CARGO_INCREMENTAL=0`, `CI=true`, `CGO_ENABLED=0`): Clippy (`-D warnings`), unsandboxed workspace Rust tests, CRDT no default features tests, static CRT Windows release kernel, pure Go vet/build/CGO check/process tests (`TestMCPProcesses`, `TestReleaseBinaryDependencies`, and new Task 8B.1 process suites).
- Zero diff on all 12 protected paths against `1479ac486efe60d9f3dcee7859d4710b4336ceb7`.
- Hosted three OS CI (macOS including `Check iOS device libraries`, Windows, Ubuntu) requires 3/3 green runners, followed by one fresh strictly read only signoff audit. Bounded `--failed` reruns are allowed only for GitHub Actions hosted runner acquisition cancellations with `steps: []` and zero failed execution steps. A failed execution step never qualifies for this exception.