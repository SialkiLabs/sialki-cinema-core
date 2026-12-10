# HANDOFF

Cold-resume entry point. Read [AGENTS.md](../AGENTS.md) (six laws) and
[ARCHITECTURE.md](ARCHITECTURE.md) first.

## Current State (2026-12-10)

Phase 1 Step 1 (repository bootstrap) is COMPLETE and pushed. Work is
PAUSED for founder review before porting gate logic (Phase 1 Step 2).

- Repository: `SialkiLabs/sialki-cinema-core`, visibility PRIVATE
  (`gh repo view` reported `visibility=PRIVATE`, `isPrivate=true`),
  default branch `main`.
- Bootstrap commit: `e931584f5cf86cdedd7187fe368e486b336c3354`
  (55 files, Phase 1 Step 1 scaffold). This handoff hash record follows
  in the next commit on `main`.
- Local path: `C:\Users\Getko\SIALKI-LABS\sialki-cinema-core`. The parent
  workspace excludes this directory via its local `.git/info/exclude`;
  it is not a submodule and does not dirty the parent repo.
- Golden oracle: `_SIALKI-CINEMA-ENGINE` verified clean
  (`git status --porcelain` empty) at start AND finish, HEAD
  `083c7841a0a905b2de27683a9f0d8d4b87904f88`. Zero writes to the oracle.

## Toolchain Status (observed, not assumed)

| Tool | Version | Notes |
|---|---|---|
| git | 2.55.0.windows.3 | |
| rustc / cargo | 1.98.0 | pinned by `rust-toolchain.toml` |
| go | go1.27.0 windows/amd64 | `CGO_ENABLED=0` default |
| buf | v1.76.0 | installed this session via `go install` |
| task | v3.55.0 | installed this session via `go install` |
| gcc | MISSING locally | blocks local race tests only (see below) |

buf and task live in `%USERPROFILE%\go\bin`; add that directory to PATH
or invoke with the full path.

## Verification Results (exact commands, observed outcomes)

| Command | Result |
|---|---|
| `buf lint` (in `proto/`) | PASS, zero findings |
| `buf generate` twice + SHA-256 compare | PASS, byte-identical (no drift) |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS |
| `cargo test --workspace` | PASS: 8 passed, 0 failed, 0 ignored |
| `CGO_ENABLED=0 go vet ./...` (in `go/`) | PASS |
| `CGO_ENABLED=0 go test ./...` (in `go/`) | PASS: 4 test functions across 3 packages (sialki-mcp 2, catalog 1, hostconfig 1) |
| `CGO_ENABLED=0 go test -race` | IMPOSSIBLE: `go: -race requires cgo; enable cgo by setting CGO_ENABLED=1` |
| `CGO_ENABLED=1 go test -race` locally | BLOCKED: `cgo: C compiler "gcc" not found` on this Windows machine |
| Oracle `git status --porcelain` at finish | EMPTY (clean) |
| Em/en dash scan of all authored files | ZERO U+2014/U+2013 outside byte-frozen fixtures |

Race coverage runs in CI on windows-latest, macos-latest, ubuntu-latest
(test-only `CGO_ENABLED=1` exception; production builds stay pure Go).
CI workflow: `.github/workflows/ci.yml` (buf lint, drift check, clippy,
cargo test, go vet, pure-Go build, race tests).

## Golden Fixtures

`testdata/golden-083c784/` holds 18 byte-frozen files copied read-only
from the oracle: 9 kernel schemas, 4 benchmark schemas, 2 hook templates,
2 Fountain preflight fixtures, 1 RFC 8785 vectors file. Every copy was
SHA-256 compared against its origin; `MANIFEST.sha256` records origin
path + digest per file. `.gitattributes` marks the tree `-text` so line
endings never change.

Exception to the dash law: `preflight_emdash.fountain` intentionally
contains an em dash (it is the negative fixture for the oracle's
LINT-EMDASH-001 rule). Byte-freeze outranks the dash law for fixtures.

Oracle gate semantics for the Step 2 port (from
`03_DETERMINISTIC_HOOKS/engine/report.py` and `PHASE_3_ENGINE_SPEC.md`
section 2.3): exit 0 PASS, exit 2 VALIDATION_FAIL (definitive FAIL, zero
BLOCKED), exit 3 BLOCKED (fail-closed; stronger uncertainty dominates).
Report contract: `report_type=validation_report`, `schema_version=1.1.0`,
`engine_version=3.0.0`, `report_sha256` over RFC 8785 canonical JSON.
Inline FDX/Fountain fixtures live in oracle `tests/test_interchange.py`
and `tests/test_cli_core.py` (clean-room originals, safe to consult).

## Decisions Made This Session (founder-approved)

1. rusqlite `bundled` (static SQLite C compiled into the Rust binary):
   real WAL + FTS5, zero end-user runtime dependencies. Zero-CGO/zero-FFI
   law applies to Go; Rust ships one self-contained binary.
2. `GateExitCode` is a typed classification (PASS=1) because Buf STANDARD
   forbids aliases and fail-closed design forbids UNSPECIFIED=PASS. Exact
   oracle process numbers travel in `GateReport.process_exit_code`.
3. Race tests use test-only `CGO_ENABLED=1` in CI; local Windows race run
   is blocked by missing gcc and was NOT counted as passed.
4. All 12 MCP tools are registered but return explicit unimplemented
   errors until kernel wiring lands. No tool fakes success.

## NOT Done (honest scope list)

- Gate logic port (Phase 1 Step 2), Fountain/FDX AST compiler.
- Authenticated local IPC (Named Pipe / UDS); kerneld only opens the ledger.
- Seat token brokering over IPC; `sialki connect` host config writers.
- Cloud relay (Phase 2), Typst PDF crate (Phase 2), Loro CRDT crate and
  Tauri desktop (Phase 3), skill packs (Phase 4).

## CI Results

- First run (48572782919): windows-latest SUCCESS, ubuntu-latest SUCCESS,
  macos-latest FAILURE in buf-setup-action due to unauthenticated GitHub
  API rate limiting (not a code defect). Fixed by supplying
  `github_token: secrets.GITHUB_TOKEN` to buf-setup-action (commit
  `30b09ae`). Rerun 48575444753: windows-latest SUCCESS, ubuntu-latest
  SUCCESS, macos-latest SUCCESS, including the race-detector step on all
  three platforms. Oracle re-verified clean after the rerun.

## Next Concrete Step

Founder review of this scaffold, then Phase 1 Step 2: port deterministic
gates clean-room into `crates/sialki-kernel`, validated against
`testdata/golden-083c784/` (exit 0/2/3 parity, RFC 8785 report hashing).