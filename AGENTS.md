# SIALKI Cinema Core Agent Laws

This file is the entry point for every AI coding agent working in this repository
(Claude Code, Codex CLI, DeepSeek Harness, OpenCode, Cursor, Windsurf, Qoder, or any other).
Read this file, then `docs/HANDOFF.md`, then `docs/ARCHITECTURE.md` before touching code.

## The Six Repository Laws

### Law 1: Contract First
`proto/sialki/cinema/v1/cinema.proto` is the single source of truth for every
payload that crosses language boundaries. Never write a struct by hand that
duplicates a proto message. Change the `.proto` first, then run `task proto`
(which runs `buf lint` and `buf generate` inside `proto/`). Generated code is
committed; CI fails on drift.

### Law 2: Zero CGO, Zero External C Dependencies
All Go code builds and ships with `CGO_ENABLED=0`. No cgo, no C FFI, no Python,
no Node.js, no PowerShell in any runtime path for users. The Rust kernel
statically compiles SQLite from source via the rusqlite `bundled` feature
(approved decision: real WAL + FTS5, one binary with no external dependencies,
zero runtime dependencies for users). No dynamically linked C libraries may
be introduced.

### Law 3: Domain Quarantine
- Rust (`crates/`): deterministic screenplay gates, Fountain/FDX AST compiler,
  embedded SQLite WAL + FTS5 Narrative Causal Ledger, Ed25519 SIALPHAW blind
  seat sandbox, work journal secured by a hash chain, authenticated local IPC
  (Windows Named Pipe, macOS/Linux Unix Domain Socket).
  Reserved: `crates/sialki-pdf` (Typst v0.15.1, Phase 2), `crates/sialki-crdt`
  (Loro, Phase 3). Do not create them early.
- Go (`go/`): official Tier 1 `github.com/modelcontextprotocol/go-sdk` MCP
  server (stdio plus 127.0.0.1 Streamable HTTP, protocol 2026-07-28, Origin
  403 validation), capability seat token brokering, `sialki connect` automatic
  host configuration.
- Protobuf (`proto/`): contracts only. No business logic in any language that
  belongs to another domain.
- Desktop UI (Phase 3): stable Tauri v2.13.x only (never Tauri v3 alpha),
  shared React 19 + TypeScript in `packages/ui`.

### Law 4: Oracle Immutability
`C:\Users\Getko\SIALKI-LABS\_SIALKI-CINEMA-ENGINE` at commit
`083c7841a0a905b2de27683a9f0d8d4b87904f88` is an immutable golden oracle.
Never modify, write to, mount, or commit inside it. Never copy from
`01_HARVESTED_REPOS` (lineage evidence only; NOTICE excluded quotations and GPL
text must never enter this repo). Fixtures copied into `testdata/golden-083c784/`
are frozen byte for byte and hashed in `MANIFEST.sha256`. Verify the oracle is
clean (`git -C <oracle> status --porcelain` empty) at the start and end of every
session. Port gate logic under the clean room policy: reproduce behavior from
fixtures and schemas, never translate Python source line by line.

### Law 5: Dash and Hygiene Rule for Prose
In plain text writing, narrative prose, stories, and documentation paragraphs:
- Never use em dashes (U+2014) or en dashes (U+2013).
- Never place a hyphen (U+002D) between two words unless omitting it would
  change the actual meaning of the words. Prefer rephrasing over hyphenating:
  write "fails closed", "copied byte for byte", "for tests only", not
  hyphenated compounds.
- Standard hyphens remain exempt in source code, CLI flags, file paths,
  identifiers, URLs, algorithm names such as SHA-256, and byte frozen negative
  test fixtures.
This law applies to every document, comment, commit message, and generated
file authored in this repository.

### Law 6: Mandatory Handoff Updates
Every session that changes this repository MUST update `docs/HANDOFF.md` before
its final commit: what changed, exact verification commands run, observed results
(pass counts, commit hashes), what is NOT done, and the next concrete step.
Any agent must be able to resume from a cold start using `docs/HANDOFF.md` alone.

## Commands

| Purpose | Command |
|---|---|
| Regenerate contracts | `task proto` (or `cd proto && buf lint && buf generate`) |
| Rust lint + tests | `task test-rust` |
| Go vet + tests | `task test-go` |
| Full local gate | `task check` |

Toolchain pins: `rust-toolchain.toml`, `go/go.mod`, buf v1.76.0, task v3.55.0.
Never skip a check and report it as passed. Missing tooling is a blocker to report,
not something to fake.