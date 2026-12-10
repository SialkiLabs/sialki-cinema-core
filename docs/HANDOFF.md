# HANDOFF

Cold resume entry point. Read [AGENTS.md](../AGENTS.md) (six laws) and
[ARCHITECTURE.md](ARCHITECTURE.md) first.

## Current State (2026-12-10)

Phase 1 Step 1 (repository bootstrap) is COMPLETE and pushed. Phase 1
Step 2a (the deterministic script, interchange, containment and report
gate pipeline) is COMPLETE, clean room ported and fully verified. Work is
PAUSED for founder review. Phase 1 Step 2b (the admission validator
subsystem) is STAGED and not started; it needs its own dependency ordered
blueprint before porting (see below).

- Repository: `SialkiLabs/sialki-cinema-core`, visibility PRIVATE,
  default branch `main`.
- Bootstrap commit: `e931584f5cf86cdedd7187fe368e486b336c3354`.
- Step 2a commit: `762ac45a06754d616ff1d04eb9c939fec3062b6e`
  (37 files, deterministic gate pipeline plus Law 5 sweep and proto
  regeneration).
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
| buf | v1.76.0 | installed via `go install` |
| task | v3.55.0 | installed via `go install` |
| gcc | MISSING locally | blocks local race tests only (see below) |

buf and task live in `%USERPROFILE%\go\bin`; add that directory to PATH
or invoke with the full path.

## What Step 2a Delivered (clean room, oracle exact)

All modules live in `crates/sialki-kernel/src/`. Each was ported test
first (watched fail, minimal code, watched pass) from observed oracle
behavior, never copied source.

| Module | Responsibility |
|---|---|
| `canonical.rs` | RFC 8785 JCS canonicalizer, I-JSON parse limits, exact ECMAScript number serialization |
| `gates/report.rs` | 14 key report contract, exit precedence 0/2/3, strict WARN to FAIL, decision hash |
| `gates/fountain.rs` | Fountain parser with source spans, dual dialogue, page labels, lint (CAMERA-001/002, EMDASH-001), separate hyphen hygiene advisory |
| `gates/fdx.rs` | Hardened FDX ingest: security before well formedness, byte/element/depth bounds, closed subset map |
| `gates/roundtrip.rs` | SequenceMatcher port, PRESERVED / TRANSFORMED_WITH_MAP / LOST classification under the documented map |
| `gates/paginator.rs` | Declared versioned pagination profile, explicit ESTIMATE discipline |
| `gates/containment.rs` | I-01 path security: lexical hazards, UNC / drive relative / ADS / reserved names, realpath escape, closed allowlist, bounded reads, cross project exit 2 |
| `gates/runner.rs` | Script preflight and interchange runners: byte exact candidate pins, dependency manifests, order preserving evidence dedup |

## Verification Results (exact commands, observed outcomes)

| Command | Result |
|---|---|
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS, zero warnings |
| `cargo test --workspace` | PASS: 100 kernel tests, 0 failed, 0 ignored |
| `CGO_ENABLED=0 go vet ./...` (in `go/`) | PASS |
| `CGO_ENABLED=0 go test ./...` (in `go/`) | PASS: sialki-mcp, catalog, hostconfig |
| `CGO_ENABLED=0 go test -race` | IMPOSSIBLE: `-race requires cgo` |
| `CGO_ENABLED=1 go test -race` locally | BLOCKED: `gcc` not found on this Windows machine |
| Oracle `git status --porcelain` at finish | EMPTY (clean) |
| Em/en dash scan of authored prose | ZERO U+2014/U+2013 outside byte frozen fixtures |

### Kernel Test Inventory (100 total)

| Test binary | Count |
|---|---|
| unit (`src/lib.rs`) | 8 |
| `canonical_boundaries` | 6 |
| `canonical_vectors` (golden RFC 8785) | 5 |
| `containment` | 15 |
| `fdx_ingest` | 11 |
| `fountain_parser` | 12 |
| `golden_fixtures` | 5 |
| `interchange` | 8 |
| `report_contract` | 16 |
| `script_runner` | 11 |
| `sqlite_runtime` | 3 |

`sqlite_runtime` proves the bundled SQLite meets the 3.54.1 floor and
that WAL journal mode and FTS5 full text search are available at runtime.
`golden_fixtures` verifies all 18 fixtures byte for byte against
`MANIFEST.sha256`, parses every JSON fixture as I-JSON, and exercises the
two frozen Fountain fixtures through the runner (clean PASS, em dash
FAIL).

Race coverage runs in CI on windows-latest, macos-latest, ubuntu-latest
(test only `CGO_ENABLED=1` exception; production builds stay pure Go).
CI workflow: `.github/workflows/ci.yml`.

## Golden Fixtures

`testdata/golden-083c784/` holds 18 byte frozen files copied read only
from the oracle: 9 kernel schemas, 4 benchmark schemas, 2 hook templates,
2 Fountain preflight fixtures, 1 RFC 8785 vectors file. Every copy is
SHA-256 compared against its origin; `MANIFEST.sha256` records origin
path and digest per file. `.gitattributes` marks the tree `-text` so line
endings never change.

Exception to the dash law: `preflight_emdash.fountain` intentionally
contains an em dash (the negative fixture for LINT-EMDASH-001). Byte
freeze outranks the dash law for fixtures.

## Step 2b Scope (STAGED, not started)

The admission validators are not isolated gates. In the oracle they form
one interconnected subsystem that loads a cross artifact decision context
(`.cinema-council/context.json`) through a context admission layer:

- `bible.py` (I-14) depends on `context`, `ranges`, `approvals`,
  `causality`, `continuity`, `formats`, `timing`, `rights`.
- `narrative.py` (I-17, 744 lines) fails closed with CONTEXT_INVALID when
  the decision context is empty or incomplete.
- `routing.py` (I-18), `blind.py` (blind packet), `storyboard_cli.py`,
  and the `journal.py` hash chain gate (I-07 / I-09, 946 lines) share the
  same context, graph and identity foundations.

Observed fail closed behavior: when the decision context carries an empty
records list and `graph_complete=false`, admission raises
`ContainmentError CONTEXT_INVALID` and every context dependent gate
reports I-01 BLOCKED exit 3 even if its fixture passes schema validation.
Format only gates (script, interchange) do not load decision context and
yield genuine PASS or VALIDATION_FAIL. This is correct fail closed
behavior, not a fixture defect.

Known deviation to resolve in Step 2b: the current kernel
`journal.rs` primitive uses a simplified newline delimited hash, NOT the
oracle canonical JSON chain (`cinema-cas-v1`, genesis
`previous_event_sha256=None`, event hash over canonical JSON minus
`event_sha256`, gapless sequences from 1). Step 2b must port the oracle
chain semantics and the context admission layer together.

Step 2b requires a dependency ordered blueprint and founder sign off on
scope and sequence before porting, per the constitution.

## Decisions Made (founder approved)

1. rusqlite `bundled` (static SQLite compiled into the Rust binary): real
   WAL + FTS5, zero end user runtime dependencies. The zero CGO / zero FFI
   law applies to Go; Rust ships one self contained binary.
2. `GateExitCode` is a typed classification (PASS=1) because Buf STANDARD
   forbids aliases and fail closed design forbids UNSPECIFIED=PASS. Exact
   oracle process numbers travel in `GateReport.process_exit_code`.
3. Race tests use test only `CGO_ENABLED=1` in CI; the local Windows race
   run is blocked by missing gcc and was NOT counted as passed.
4. All 12 MCP tools are registered but return explicit unimplemented
   errors until kernel wiring lands. No tool fakes success.
5. LINT-HYPHEN-001 is a kernel advisory ADDITION beyond the oracle, kept
   as a separate function so the script runner dependency manifest stays
   oracle exact for golden decision hash parity.
6. Documented fail closed deviations: FDX rejects nested elements inside
   Text (stricter than oracle); round trip case fold uses Unicode
   lowercase and conservatively reports LOST where full case fold would
   differ (for example sharp s).
7. Containment rejects every symlink and reparse component plus multiply
   linked files and canonicalizes both sides of the escape check. Full
   ancestor handle pinning (Windows no share handles, POSIX O_NOFOLLOW
   dirfd walks) lands with the authenticated kerneld IPC step.

## NOT Done (honest scope list)

- Admission validator subsystem (Phase 1 Step 2b): bible, narrative,
  storyboard, blind packet, routing, journal canonical chain, context
  admission layer.
- Authenticated local IPC (Named Pipe / UDS); kerneld only opens the ledger.
- Seat token brokering over IPC; `sialki connect` host config writers.
- Cloud relay (Phase 2), Typst PDF crate (Phase 2), Loro CRDT crate and
  Tauri desktop (Phase 3), skill packs (Phase 4).

## CI Results

- Bootstrap run 48572782919: macos-latest FAILURE in buf-setup-action due
  to unauthenticated GitHub API rate limiting (not a code defect). Fixed
  by supplying `github_token: secrets.GITHUB_TOKEN` (commit `30b09ae`).
- Rerun 48575444753 and latest `d2cd80c` run 48576185112: windows-latest,
  ubuntu-latest, macos-latest all SUCCESS, including the race detector
  step on all three platforms.
- Step 2a run 48588245427 (commit `762ac45`): windows-latest SUCCESS
  (2m32s), ubuntu-latest SUCCESS (1m9s), macos-latest SUCCESS (1m6s),
  including Buf lint, drift check, clippy deny warnings, Rust tests, Go
  vet, pure Go build purity and the race detector on all three platforms.
  Only annotation is a Node.js 20 deprecation notice on the actions
  runners (not a code defect).

## Next Concrete Step

Founder review of the verified Step 2a pipeline. Then approve a Step 2b
blueprint for the admission validator subsystem (context admission layer
first, then journal canonical chain, then bible / narrative / routing /
blind / storyboard). After Step 2b, Phase 1 Step 3 wires authenticated
IPC and `sialki-mcp` to the kernel gates.