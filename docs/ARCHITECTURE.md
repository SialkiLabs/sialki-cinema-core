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

## Known Deliberate Deviations

- `go test -race` requires the cgo race runtime, so the race step runs with
  `CGO_ENABLED=1` as an exception for tests only. Production builds and
  `go vet` stay `CGO_ENABLED=0`. CI runners provide the C toolchain for
  tests only.
- `GateExitCode` enum values are a typed classification (PASS = 1) because
  Buf STANDARD forbids enum aliases and a design that fails closed forbids
  UNSPECIFIED = PASS. The exact oracle process numbers (0, 2, 3) travel in
  `GateReport.process_exit_code`.