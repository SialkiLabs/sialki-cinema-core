# SIALKI Cinema Core Architecture

Status: Phase 1 Step 2 (deterministic gate port). See [HANDOFF.md](HANDOFF.md)
for live state.

## ADR Summary

### ADR-01: Strict Polyglot Quarantine Across Three Languages
Rust owns all deterministic kernel work; Go owns the MCP gateway and host
connectivity; Protobuf owns every payload that crosses language boundaries.
Users get zero Python, Node.js, or PowerShell runtime dependencies. Go ships
with `CGO_ENABLED=0` (no cgo, no C FFI). Rust statically compiles SQLite via
the rusqlite `bundled` feature: real WAL + FTS5, one binary with no external
dependencies at runtime. Approved by the founder on 2026-12-10.

### ADR-02: Contract First with Buf v2
`proto/sialki/cinema/v1/cinema.proto` is the single source of truth.
`task proto` runs `buf lint` (STANDARD) and `buf generate` (remote BSR
plugins: neoeinstein-prost for Rust, protocolbuffers/go for Go). Generated
code is committed under `crates/sialki-proto/src/gen/` and `go/gen/`; CI
regenerates and fails on any drift.

### ADR-03: Golden Oracle Immutability and Clean Room Porting
`_SIALKI-CINEMA-ENGINE` at commit `083c7841a0a905b2de27683a9f0d8d4b87904f88`
is immutable forever. Deterministic fixtures and JSON schemas are copied
byte for byte into `testdata/golden-083c784/` with `MANIFEST.sha256` (origin
path + SHA-256 per file). Gate logic is ported under the clean room policy
against those fixtures: exit 0 PASS, exit 2 VALIDATION_FAIL, exit 3 BLOCKED
(fails closed, stronger uncertainty dominates). Content from
`01_HARVESTED_REPOS` is never copied.

### ADR-04: Local First Authenticated Kernel IPC
The Rust kernel daemon (`sialki-kerneld`) exposes `KernelService` over an
authenticated local channel: Windows Named Pipe, macOS/Linux Unix Domain
Socket. Seat capability tokens are Ed25519 signed (SIALPHAW), bound to one
draft SHA-256 with a bounded TTL. The work journal is a SHA-256 hash chain;
verification recomputes every link. The Go MCP gateway is a client of the
kernel, never a reimplementation.

### ADR-05: Locked Desktop and Reserved Crates
Phase 3 desktop is stable Tauri v2.13.x only (never Tauri v3 alpha) with
shared React 19 + TypeScript in `packages/ui`. `crates/sialki-pdf`
(Typst v0.15.1) is reserved for Phase 2; `crates/sialki-crdt` (Loro) for
Phase 3. Neither exists before its phase.

## MCP Contract With 12 Tools

Transport: stdio, plus Streamable HTTP on 127.0.0.1 (protocol 2026-07-28)
with Origin 403 validation and binding restricted to loopback. Official
Tier 1 SDK: `github.com/modelcontextprotocol/go-sdk`.

| # | Tool | Purpose |
|---|---|---|
| 1 | project_create | Create a project with a privacy mode |
| 2 | project_list | List local projects |
| 3 | screenplay_submit_draft | Submit Fountain/FDX, receive gate report |
| 4 | screenplay_compile | Compile to canonical screenplay AST |
| 5 | gates_run | Run deterministic gates again |
| 6 | ledger_query | FTS5 query over the Narrative Causal Ledger |
| 7 | journal_append | Append a journal entry secured by the hash chain |
| 8 | journal_verify | Verify the journal hash chain |
| 9 | seat_token_issue | Broker Ed25519 capability seat tokens |
| 10 | blind_review_submit | Seat 3 blind review bound to a BlindPacket |
| 11 | export_request | Fountain/FDX now, PDF in Phase 2 |
| 12 | connect_configure | Configure a supported host automatically |

Supported hosts for `sialki connect`: Claude Code, Claude Desktop, OpenAI
Codex CLI, DeepSeek Harness, OpenCode, Cursor, Windsurf, Qoder.

In Phase 1 Step 1 all 12 tools were registered with honest unimplemented
errors; none fakes success. Kernel wiring follows in Phase 1 Step 3.

## Privacy Modes

- SOVEREIGN: everything local, zero network egress. Default.
- HYBRID: local kernel; cloud inference only with explicit consent.
- LITE: cloud first with a minimal local cache.

## Four Phase Roadmap

1. Phase 1: contracts, kernel (gates, Fountain/FDX AST, ledger, journal,
   seat tokens, IPC), MCP gateway. Step 1 was the bootstrap; Step 2 ports
   gate logic against the golden fixtures; Step 3 wires IPC and the MCP
   gateway.
2. Phase 2: export pipeline (`sialki-pdf`, Typst v0.15.1), cloud relay
   (`sialki-cloud`), HYBRID operation gated by consent.
3. Phase 3: Tauri v2.13.x desktop with React 19 + TypeScript shared UI,
   Loro CRDT collaboration (`sialki-crdt`).
4. Phase 4: certification, universal agent skill packs
   (`packages/skills/`), ecosystem hardening.

## Phase 1 Step 2b Blueprint: Admission Validator Subsystem

Founder sign off granted 2026-12-10 for the scope and the strict dependency
order below. All ports are clean room against the frozen oracle at
`083c784`; only schemas and deterministic fixtures are copied byte frozen.

### Dependency order (strict)

1. **Layer 1: schema foundation and context admission.**
   `gates/schemas.rs` loads the nine byte frozen kernel schemas and
   validates Draft 2020-12 instances with a pure Rust validator, offline
   only, with the 1.0.0 alias registry and remote retrieval denied.
   `gates/context.rs` ports `.cinema-council/context.json` admission:
   installation trust index (`trusted-evidence.json`, closed 1.1.0 shape),
   contained pinned reads, per record closed schema admission by tag or
   envelope kind, artifact content digest and typed payload checks,
   identity dedup, runtime evidence self commitment and expiry, 64 MiB
   aggregate limit. Fail closed: any invalid context raises
   `ContainmentError` with reason `CONTEXT_INVALID`; every context
   dependent gate then reports I-01 BLOCKED, process exit 3, even when its
   own fixture passes schema validation. A missing context file is
   unevaluable (None), never an admission. `graph_complete` is true only
   when the context pin is authenticated by the installation trust index
   AND the declared flag is true. Identity helpers (revision pointer,
   revision key, revision reference checks, ID prefix families) land here
   because every later layer resolves exact revisions through them.
2. **Layer 2: journal canonical chain (`cinema-cas-v1`).**
   Replaces the temporary newline delimited hash in `journal.rs` with the
   oracle chain: 12 digit zero padded sequence files, genesis
   `previous_event_sha256 = None`, `event_sha256` over RFC 8785 canonical
   JSON minus `event_sha256`, gapless sequences from 1, exclusive create
   commit with CAS conflict exits. Integrity gate emits I-07
   PASS/FAIL/BLOCKED (empty journal is BLOCKED `journal_empty_or_absent`)
   and I-09 BLOCKED for unresolved provider requests. Entry inventory,
   closed event shapes, LOCAL semantics, receipts and chain integrity
   port with the chain. The oracle checks admission commitment and
   trusted context history before any governance structural branch, and
   that branch depends on the lease, state, effects and dispatch gate
   subsystems, which are outside the Step 2b layer list. Governance
   events therefore fail closed at ADMITTED_CONTEXT_MISSING or
   HISTORICAL_CONTEXT_MISSING, never PASS, for the whole of Step 2b.
   Full semantic admission is deferred to the step that ports those
   subsystems (see deviations).
3. **Layer 3: routing (I-18) and blind packet (I-10).**
   Routing ports the manifest DAG, phase order, budget and measurement
   machinery with installation owned approved byte pins; the handoff
   token budget check requires an actual tokenizer and reports BLOCKED
   when none is available, exactly like the oracle CLI. Blind ports
   packet construction and validation: contained pointers, leakage and
   forbidden channel scans, three self hash commitments, exact preflight
   candidate binding, schema rejection of synthetic packets (exit 2),
   and I-10 BLOCKED (exit 3) when the decision context is incomplete.
   Read receipt Ed25519 host confinement verification lands with Step 3
   IPC.
4. **Layer 4: bible, narrative, storyboard, continuity export.**
   Bible readiness (I-14) with its sub-checkers: ranges (I-11), approvals
   (I-04), causality (I-12), continuity (I-13), format truth (I-15),
   timing and closure (I-16), rights clearance (I-05), digests (I-02) and
   revocation (I-06). Narrative ledger gate ports the StoryGraph checks
   (NAR-01/02/03, BEAT-01) with real FAIL rows; VOICE-01 stays UNTESTED
   (see deviations). Storyboard and animatic gates port the exact field
   closure, contiguous v1.1 sequence register, rational duration totals
   and anchor checks. Continuity export ports the change note preservation
   gate, which is where genuine I-17 FAIL rows originate (the HANDOFF
   label of narrative as I-17 was a mapping error; narrative emits
   NAR/BEAT/VOICE rules). The narrative sidecar contract (revision
   admission, locked Bible resolution, parsed source span map and the
   distinct sidecar Finding shape) lands in `gates/sidecar.rs`. Journal
   governance events stay fail closed (BLOCKED); full semantic admission
   is deferred with the lease/state/effects/dispatch gate subsystem.

### Verification contract

Every gate is ported test first: watch fail, minimal code, watch pass.
Positive and negative tests cover process exit 0 PASS, 2 VALIDATION_FAIL
and 3 BLOCKED, including populated valid contexts (`graph_complete: true`
with an authenticated installation pin) alongside fail closed canaries.

## Known Deliberate Deviations

- `go test -race` requires the cgo race runtime, so the race step runs with
  `CGO_ENABLED=1` as an exception for tests only. Production builds and
  `go vet` stay `CGO_ENABLED=0`. CI runners provide the C toolchain for
  tests only.
- `GateExitCode` enum values are a typed classification (PASS = 1) because
  Buf STANDARD forbids enum aliases and a design that fails closed forbids
  UNSPECIFIED = PASS. The exact oracle process numbers (0, 2, 3) travel in
  `GateReport.process_exit_code`.
- Step 2b VOICE-01: the oracle voice sampler uses Python `Random(seed)`
  (MT19937 shuffle/sample). Exact parity is not ported; the kernel reports
  VOICE-01 UNTESTED, which the report contract permits only for the
  narrative subcommand. UNTESTED is never PASS.
- Step 2b routing: the oracle library pins (286 files, 69 skills, 217
  references) are engine installation owned. Core ships the measurement
  machinery with installation owned approved baselines; skill packs
  arrive in Phase 4. With no tokenizer available the handoff budget check
  reports I-18 BLOCKED, matching the oracle CLI fail closed behavior.
- Step 2b journal: semantic admission of governance events depends on the
  oracle lease, state, effects and dispatch gate subsystems, which are not
  in the Step 2b layer list. Governance events stay fail closed (BLOCKED)
  and full semantic admission is deferred. The dispatch store gate
  (`dispatch_gate.py`) and production plan gate remain unported; anything
  that needs them fails closed.
- Step 2b narrative Unicode: faithful NFKC normalization and full Unicode
  casefold for speaker name matching require `icu_normalizer` and
  `icu_casemap` (pure Rust, no C FFI), added as workspace dependencies.
  Rust std provides neither, and the oracle uses Python
  `unicodedata.normalize("NFKC", ...)` plus `str.casefold()`.
- Step 2b identity/graph: the full declaration aware I-01 identity gate
  and the I-03 whole graph gate are not in the Step 2b layer list. The
  identity resolution helpers they share are ported; the standalone gates
  remain unported and are listed as not done in the handoff.