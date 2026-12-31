# HANDOFF

Cold resume entry point. Read [AGENTS.md](../AGENTS.md) (six laws) and
[ARCHITECTURE.md](ARCHITECTURE.md) first.

## Resume here | Draft digest binding (2026-12-31)

Checkpoint above 60400da4e8c4b36b63d3b160afb4fcb71f90b02c includes
Studio backups, close protection, project contracts and volatile storage.
Preserve local settings outside Git. Adapted generic Kimi
implementation, tests and review using workspace sha2 (desktop dependency
and lock entry). Desktop project_input::bind_draft computes the digest
and rejects retry mismatch. See PROJECT_STORAGE_PROPOSAL.md for v1.
No wire change, runtime wiring, receipt authority or disk work.

Windows VS setup and five commands under Desktop draft limits passed
with 11 library, 14 draft and 8 Studio tests. Sandbox had three Studio
Worker failures also seen with cargo test -p sialki-desktop --test studio
--locked --offline. Full desktop tests and Clippy passed outside sandbox.
Git warned about line endings.

Final Windows verification supersedes earlier local results. Used the
VS setup, release builds and SIALKI_TEST paths under Task 8B.1 below.
Initial task check reached Go without the required CI binary paths.
After cargo build-kernel-release-windows and the three Go builds below,
go build ./... from go, task test-go and task check passed with those
paths set. Final counts were 27 UI tests, 629 Rust tests and seven Go
packages with tests (cached on repeat). Clippy and vet passed.
cargo test --locked -p sialki-crdt --no-default-features passed 23.
task proto produced no unstaged drift. git diff --cached --check passed.
cargo fmt --check -p sialki-crdt -p sialki-proto -p sialki-desktop
passed. cargo fmt --all -- --check reported existing differences outside
the changed packages. Verify hosted CI for the new commit after push.
Independent Task 8B.1 signoff remains open.

Next pin independent save and clear digest vectors and test mutation of
each nested receipt field before receipt lookup or writer exclusion.
Keep evidence private. Check usage first and stop at 5 to 10 percent left.

## Earlier | Draft operation identity (2026-12-31)

Uncommitted above 60400da. Preserve all edits. Adapted generic Kimi
implementation, tests and review to generated enum values. Desktop
project_input::decode_draft checks identity shape after bounded decode.
See PROJECT_STORAGE_PROPOSAL.md for prototype policy. No wire change.

Windows with VS setup below passed the five commands under Desktop draft
limits. 10 library, 14 draft and 8 Studio tests passed. No workspace
or hosted run. No runtime wiring, receipt authority or disk storage.

Next define and test isolated canonical digest computation for draft
save and clear. Bind project, revision presence, action and full payload
including clear evidence. Keep operation ID, mode and session outside.
Verify dependency availability first. Preserve private evidence and
defer receipt lookup and writer exclusion. Stop at 5 to 10 percent left.

## Earlier | Project input bounds (2026-12-31)

Uncommitted above 60400da. Preserve all edits. Kimi supplied generic
scanner implementation, boundary cases and deep review adapted locally.
Desktop project_input::decode checks borrowed bytes before Prost.
See PROJECT_STORAGE_PROPOSAL.md for limits. No contract change.

Windows with VS setup below passed the five commands under Desktop draft
limits. 9 library, 14 draft and 8 Studio tests passed. Git warned about
line endings. No workspace or hosted run. No runtime wiring or disk work.

Next define and test operation identity validation for draft save and
clear after bounded decode in isolation. Review proto rules for new and
retry operations first. Keep coverage evidence private. Digest binding,
receipt authority and writer exclusion remain open. Stop at 5 to 10
percent remaining usage.

## Earlier | Volatile draft sessions (2026-12-31)

Uncommitted above 60400da. Preserve all edits. Kimi provided generic
implementation, tests and deep review. Adapted with existing getrandom.
See PROJECT_STORAGE_PROPOSAL.md for DraftSessions. Close preserves
drafts and floors. Reopen rejects stale reads, saves, clears and closes.
CommittedDraft borrows the owner privately. Only tests construct it.

Windows with VS setup below passed all five commands under Desktop draft
limits. 6 library, 14 draft and 8 Studio tests passed. Git reported CRLF
warnings for default.json and cinema.proto. No workspace or hosted run.
No wire changes this step, runtime wiring, durable authority or disk work.

Next define and test a bounded ProjectRequest input before protobuf
decoding in the isolated desktop prototype. Inspect existing Studio
transport and proto first. Keep evidence private. Operation identity,
receipts and runtime writer exclusion remain open. Stop at 5 to 10 percent
remaining usage per latest instruction.

## Earlier | Isolated draft coverage (2026-12-31)

Uncommitted above 60400da. Preserve edits. Kimi provided generic Rust,
mutation tests and design review adapted locally. Desktop draft_limits
now hides callback clear. CommittedDraft checks exact evidence per
PROJECT_STORAGE_PROPOSAL.md. Only tests construct evidence. Two clear
tests moved to private unit coverage. Added 16 negative cases and success.

Windows with VS setup below passed all five commands under Desktop draft
limits. 6 library, 13 draft integration and 8 Studio tests passed. No wire
changes this step, workspace or hosted run, disk authority or runtime wiring.

Next define and test session fencing for volatile draft operations across
close and reopen of the same project. Inspect proto first. Keep evidence
construction private. Transport bounds before decoding remain open.

## Earlier | Exact draft clear (2026-12-31)

Uncommitted above 60400da. Preserve all edits. Desktop VolatileDrafts now
checks exact clear and keeps bounded replay floors. See PROJECT_STORAGE_PROPOSAL.md.
Kimi supplied generic Rust implementation, tests and design review adapted
locally. Automatic review rejected one private source delegation. Another
worker hit its length limit. Use generic exercises without repository data.

Windows passed the five commands under Desktop draft limits with VS setup
below. 3 library, 15 draft and 8 Studio tests passed. No workspace or hosted
run. No wire changes this step, runtime integration or persistence.

Next define and test a trusted coverage verifier in isolation. Bind project,
operation receipt and exact draft contents to authoritative commit evidence.
Never accept a caller assertion alone. Session fencing and transport bounds
before decoding remain open.

## Earlier | Recovered draft classification (2026-12-31)

Uncommitted above 60400da. Preserve all edits. Kimi supplied implementation,
tests and deep review. Desktop draft_limits::classify_recovered validates
the decoded batch and labels bases against the opened revision. See
PROJECT_STORAGE_PROPOSAL.md for duplicate, metadata and fallback rules.
No wire change, runtime integration, disk recovery or workspace or hosted run.

Windows with the VS setup below passed the five commands under Desktop
draft limits. First 3 library, 12 draft and 8 Studio tests passed. After
adding boundary coverage all five checks passed with 3 library, 13 draft
and 8 Studio tests.

Next define and test exact version clear and delayed replay protection
in VolatileDrafts per proto. Bound retained version history. Transport
limits before decoding and project identity checks remain open.

## Earlier | Volatile draft freshness (2026-12-31)

Uncommitted above 60400da. Preserve all edits. Kimi supplied implementation,
tests and deep review. See PROJECT_STORAGE_PROPOSAL.md for the new policy.
Desktop VolatileDrafts::replace takes the authoritative revision, permits
exact replay and rejects stale bases or conflicting versions atomically.
No wire change. No runtime wiring, operation receipts, clear or disk recovery.

Windows passed the five commands under Desktop draft limits with the VS
setup below. 3 library, 9 draft and 8 Studio tests passed. After strengthening
the stale base test with a higher version, reran
`cargo test -p sialki-desktop --test draft_limits --locked --offline`
and all 9 passed. No workspace or hosted run.

Next add separate semantic validation for recovered_drafts in the isolated
prototype. Check sizes first, reject duplicates and invalid metadata,
preserve stale text separately and never silently apply it. Define behavior
for bases ahead of a fallback revision. Bound transport before integration.

## Earlier | Borrowed draft validation (2026-12-31)

Uncommitted above 60400da. Preserve all edits. Kimi supplied implementation,
tests and review. Desktop VolatileDrafts validates borrowed records before
mutation without cloning the store. Three simultaneous violation tests
verify error priority and unchanged contents. See PROJECT_STORAGE_PROPOSAL.md.

Windows passed the five commands under Desktop draft limits below with
the documented VS setup. 3 library, 7 draft and 8 Studio tests passed.
No workspace or hosted run. No runtime integration or disk recovery.

Next inspect the proto and define freshness rules for base_revision and
draft_version including retries and conflicts before enforcing them in
the isolated prototype. Bound transport before decoding at integration.

## Earlier | Atomic volatile draft replacement (2026-12-31)

Uncommitted above 60400da. Preserve all edits. Kimi supplied code, tests
and review. Desktop draft_limits::VolatileDrafts replaces by exact block_id
in place in a temporary copy, validates and swaps. Tests fill 64 records
and 1048576 bytes together and compare full state after rejection.

Windows passed the five commands below under Desktop draft limits with
the same VS setup. 3 library, 4 draft and 8 Studio tests passed. No
workspace or hosted run. No runtime wiring, freshness or disk recovery.

Next validate a borrowed proposal before mutation to avoid cloning up to
1 MiB on rejection. Preserve error order and test simultaneous violations.
Bound transport before decoding when integrating.

## Earlier | Desktop draft limits (2026-12-31)

Uncommitted above 60400da. Preserve all edits. Kimi supplied implementation,
tests and review. See PROJECT_STORAGE_PROPOSAL.md and desktop draft_limits.
Tests exercise generated save and recovery messages, UTF8, empty recovery,
exact limits and rejection one byte or record over. No runtime wiring.

Windows with VS setup below passed on the normal account after three
Studio WORKER failures in the sandbox. 3 library, 2 draft and 8 Studio
tests passed. No workspace or hosted run.

```powershell
cargo fmt -p sialki-desktop
cargo fmt --check -p sialki-desktop
cargo test -p sialki-desktop --locked --offline
cargo clippy -p sialki-desktop --all-targets --locked --offline -- -D warnings
git diff --check
```

Next implement and test atomic candidate replacement in a volatile draft
set. Preserve prior drafts on rejection and avoid counting replaced bytes
twice. Session freshness, transport bounds and disk recovery remain open.

## Earlier bounded volatile receipts (2026-12-31)

Uncommitted above 60400da. Preserve all edits. Kimi supplied implementation,
tests and review. Memory retains 4096 publications without eviction.
The test seeds intermediate receipts and exercises real first and final
writes, lost final reply, reconciliation, reopen, replay and rejection
with unchanged snapshots, revision, receipt map and pending fault.

Windows passed cargo fmt -p sialki-crdt then the four commands listed
under Earlier volatile project storage with the VS setup below. 29 passed,
zero failed. No workspace or hosted run. No disk persistence or Studio
integration. Next define draft count and byte limits against the wire
contract and test boundary rejection. Stale sessions remain open.

## Earlier volatile edit receipts (2026-12-31)

Uncommitted above 60400da. Preserve all local edits. Kimi supplied code,
tests and focused review. Session now computes the SHA-256 digest from
the leased project, expected revision and ordered edits. See the encoding
in PROJECT_STORAGE_PROPOSAL.md. Changed title and insert retries conflict,
including after reopening and advancing the head.

Windows passed the four commands listed immediately below with the VS
setup later in this file. Ran cargo fmt -p sialki-crdt first. 28 tests
passed, zero failed. Only line ending warnings from git diff --check.
No workspace or hosted run. No disk or command integration.

Receipt retention completed above. Keep draft limits and stale session handling
open. Check usage before work and at checkpoints. Use the local LiteLLM
Kimi worker for implementation, tests and review with MaxTokens 4096.

## Earlier volatile project storage (2026-12-31)

Local uncommitted checkpoint above 60400da. Preserve all prior edits
listed below. Kimi supplied the storage prototype and tests and reviewed
the integration. See crates/sialki-crdt/src/storage.rs and lib.rs.
Each Memory instance represents one project. Its exclusive lease guards
the current and previous snapshots and all operation receipts until drop.
Session edits an isolated candidate and freezes on uncertain publication.
Reconciliation reloads the head. No disk guarantees or Studio wiring.

Windows with the VS setup below passed after correcting initialization
and Fountain newline expectations. 25 tests passed including four new
storage tests. No workspace or hosted run for this checkpoint.

```powershell
cargo fmt --check -p sialki-crdt
cargo test -p sialki-crdt --locked --offline
cargo clippy -p sialki-crdt --all-targets --locked --offline -- -D warnings
git diff --check
```

Digest work completed above. Specify bounded evidence retention,
draft limits and stale session handling before commands. All disk and
privacy blockers below remain. Keep the unsaved warning.

## Previous checkpoint | Local project wire contract (2026-12-31)

On main at 60400da4e8c4b36b63d3b160afb4fcb71f90b02c. Local and
uncommitted. Preserve the previous desktop, CRDT, UI and documentation
edits below, both CloseGuard files and the storage proposal. Leave
.claude/ alone. Added project messages in cinema.proto, regenerated
Rust, Go and TypeScript, formatted the proto crate final newline,
added crates/sialki-proto/tests/project_wire.rs and documented lifecycle
invariants in ARCHITECTURE.md. No production storage or UI changes.

Next implement a Rust storage interface with an injectable memory backend
and tests for exclusive ownership, isolated candidates, precommit failure,
uncertain publication and reconciliation after a lost reply. Keep it
outside the renderer. Read PROJECT_STORAGE_PROPOSAL.md. Specify digest
encoding, evidence retention, draft limits and session validation before
wiring commands. Wire tests only verify serialization. Disk durability,
OS locks, crash recovery, autosave, private draft handling, native smoke
for this revision, full Rust workspace and hosted CI remain open.

Windows verification from root with the VS setup below

```powershell
task proto
cargo fmt -p sialki-proto
cargo fmt --check -p sialki-proto -p sialki-desktop
cargo clippy -p sialki-proto -p sialki-desktop --all-targets --locked --offline -- -D warnings
cargo test -p sialki-proto -p sialki-desktop --locked --offline
git diff --check
```

Passed including 5 wire and 11 desktop tests. In packages/ui ran
`npm.cmd run typecheck && npm.cmd test && npm.cmd run build` successfully
with 27 tests. In go the sandbox denied cache access and tests failed.
Reran under the Windows account with CGO_ENABLED=0.
`go vet ./... && go test ./...` passed in go with seven packages
passing and three without tests. The MCP package took 278.143 seconds.

## Previous checkpoint | Windows Studio manual backups and close protection (2026-12-31)

Local changes on `main` above `60400da4e8c4b36b63d3b160afb4fcb71f90b02c`.
Preserve the existing edits and untracked files. Include both CloseGuard
files when staging Studio. No commit, push or release in this session.
The base revision is already on GitHub and [run 52892179815](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/52892179815)
passed Windows, macOS and Ubuntu. That evidence covers only the base.
Independent Task 8B.1 clearance is still unconfirmed.

In Sync, Save backup writes a new binary `.sckd` file to
`Sialki Studio Exports` in the user's home folder. The local export
command accepts `format = sckd` using existing protobuf fields. Clipboard
export still fills a field only. Choose a backup, then Restore backup
to replace the session under a fresh peer. Apply block drafts and save
title fields first. The files are unencrypted and include deleted text.
Use trusted files only. A digest does not authenticate a writer.

The former CloseGuard prototype is wired into Studio. Rust builds the
main window hidden, prevents ordinary close requests and shows it after
construction. The local main capability adds event listen, unlisten and
window destroy. Keep working preserves the draft. Explicit discard waits
for active commands. An early request may require another close after
the UI loads. A failed renderer can leave the window unable to close
normally. No protection against process termination or system shutdown.

### Verification on Windows

From `packages/ui`, `npm.cmd run typecheck`, `npm.cmd test` and
`npm.cmd run build` passed. The initial close regressions failed before
integration. Final result was 27/27 in three files. From the root, use
the VS environment and single Cargo job described in the Task 8B.1
Windows commands below.

```powershell
cargo fmt --check -p sialki-desktop
cargo clippy -p sialki-desktop --all-targets --locked --offline -- -D warnings
cargo test -p sialki-desktop --locked --offline
cargo build -p sialki-desktop --locked --offline
git diff --check
```

Formatting and Clippy passed. Two existing export tests failed under the
sandbox account with WORKER. With the normal account, all 3 library and
8 integration tests passed. The new test restores history after dropping
the writer, edits again, checks out older text, rejects stale exports and
preserves the session on truncated input. Rebuilt after final UI changes.

Interactive smoke used PowerShell UI Automation on a fresh
`target/debug/sialki-desktop.exe` process with USERPROFILE scoped to a
new `target/studio-check-*` folder, including Desktop and Documents.
Send CloseMainWindow only to the titled Studio window. The initial
visible startup could exit before handlers were installed. With hidden
construction the immediate close was held. Requested close again, chose
Keep working, opened Sync, saved the empty session and matched the 213
byte file against the displayed digest with `Get-FileHash -Algorithm SHA256`.
Selected that file in the owned Open dialog. Peer stayed unchanged until
Restore backup, then changed. Close without saving exited 0. Native smoke
covered an empty document. The Rust test covered nonempty history.

Next define the project lifecycle contract in protobuf and test exclusive
ownership, isolated commits, draft recovery, disk failure, lost replies
and restart per [the proposal](PROJECT_STORAGE_PROPOSAL.md). Manual files
do not provide automatic project persistence. Review protection of private
history before release. Native macOS and Linux, full workspace checks and
hosted CI for these edits remain open. Earlier local notes below are history.

## Historical local UI snapshot warning (2026-12-31)

Studio now says the session is not saved and explains that snapshot export
fills the SCKD field rather than writing a file. The Sync panel directs users
to copy the envelope to a secure file and distinguishes interchange exports
from session history. A UI test covers the notice and instructions.
The block badge now distinguishes unapplied draft changes from the in-memory session; it no longer says "Saved".
Sync compares the last generated snapshot's captured UI revision with the current view and warns about unapplied drafts or revision mismatch. Edited or non-snapshot envelopes and VECTOR conflicts are treated as unknown. This is advisory, not proof of a current or durable backup.
After a VECTOR error, Refresh revision is disabled while the block draft is dirty; the UI asks the writer to copy it before discard and keeps refresh available after discard. This does not save the draft. A failed retry keeps the stale alert until an accepted document response; the regression covers retry failure and successful refresh.
A thrown or rejected operation also invalidates the snapshot's currentness hint; this is conservative and does not resolve an uncertain mutation outcome. Regression: a rejected export warned, then a successful re-export cleared the warning. UI suite passed 23/23 and typecheck exited 0. Direct error responses and post-import validation errors now also invalidate that hint conservatively. The direct non-VECTOR error regression failed before this change and passes after re-export; a nested post-import non-VECTOR case also passes. Latest UI suite passed 23/23 and typecheck exited 0.

Validation on Windows: UI tests passed (19/19); UI typecheck exited 0. Regression exercises VECTOR from both normal commands and post-import validation.
The focused offline desktop studio suite passed 7/7 before this UI-only change.

This is not durable storage or a close guard. Crash-safe save/reopen, recovery,
single-writer ownership, failure testing and full release signoff remain open.

A draft local project persistence proposal is in `docs/PROJECT_STORAGE_PROPOSAL.md`; it is not an approved or implemented design. It outlines revision-bound acknowledgements, isolated candidates, single-writer ownership, recovery, unapplied drafts, and platform/failure evidence.
The CRDT isolated-candidate test checks same-peer snapshot restore, independent edits, and history in memory. On Windows, `cargo test -p sialki-crdt --locked --offline` passed 21/21 plus doc-tests (0). This does not establish filesystem durability or crash recovery.

An experimental `CloseGuard.tsx` and `CloseGuard.test.tsx` are untracked and not wired into the desktop entry point or capabilities. Mock tests cover repeated close requests, listener failure and late cleanup, and modal/destroy failure recovery. On Windows, UI tests passed 23/23 and typecheck exited 0. Native Tauri permissions, lifecycle, and close behavior remain unverified; this is not a working close guard and cannot protect crashes, shutdown, or force quit. A late callback now prevents the default close after unmount in a mock regression; the initial asynchronous listener-registration race remains unresolved. The registration-failure alert now offers manual review of close options; mock tests cover keep/leave. A native event hook is a candidate for the startup race, not implemented or validated. A synchronous ref now blocks duplicate leave and a same-batch keep action while destruction is pending; mock regressions failed before the fixes and passed afterward. Latest UI tests passed 23/23 and typecheck exited 0.

## Historical workspace before manual backups (2026-12-31)

- Worktree is intentionally uncommitted on `main` at `60400da`; do not reset or clean it. Review `git status --short`, tracked diffs, and untracked files before changing anything. The untracked storage proposal and close-guard prototype are part of this handoff.
- Start with `AGENTS.md` and this section. Preserve the existing UI warning and draft-loss regressions; they are mitigations, not persistence or a release gate.
- Next priority: validate the storage proposal and define a proto-first project contract, then implement and test a single-writer, revision-bound, recoverable save/reopen path. Include unapplied drafts, failed or uncertain commits, corruption, low disk and competing processes. Do not claim durability until platform crash/failure evidence exists.
- The close-guard prototype is unfinished and not connected to the app. Resolve startup and listener failure races, scope permissions, and test real native lifecycle before integrating; it cannot protect crashes or force quits.
- C: had about 14 GB free; check space before builds. No commit, push or deployment was made. Complete release gates remain open.

## Task 8B.1 | Final local clearance above 5706bed

This section describes the immediate local child of
`5706bedb09e4972fe3d893750fa5dc111c4c5087` on `main`. Identify it with
`git log -1 --format=%H -- docs/HANDOFF.md` at this checkout. Its subject is
`Complete Task 8B.1 clearance remediation`.

The owner supplied [run 52872211538](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/52872211538)
for the parent. On attempt 1, `macos-latest` job `163680214517` was cancelled
with `steps: []` during hosted runner acquisition. Attempt 2 passed 3/3:
`macos-latest` job `163688967594` in 11m55s, `ubuntu-latest` job
`163688970229` in 7m01s and `windows-latest` job `163689011141` in 15m44s.
Astra reported **15 CLOSED, 5 OPEN, 0 reopened and 2 regressions** (`R-01`
and `R-02`). That result does not grant signoff on this local revision.

### Seven remediated items

| Finding | Remediation |
|---|---|
| H-01 | Parse raw JSON number lexemes before any `f64` conversion. Materialize exact safe integers, reject unsafe integers and collapsed fractions, reject duplicate keys, and bound parser depth and nodes. `exact_i64` accepts only safe integer `i64` values. |
| H-02 | Apply the shared invalidation snapshot to nested anchor, generation and recorded voice authorities and their attached approvals. Effective suspensions block, future reports are ignored, and unrelated stale revisions remain outside standalone closure. |
| M-01 | Cache declared scene sets by exact Bible revision and source bounds by exact script revision. Index source paths once, charge every span and lookup, and never publish partial results. Bible readiness passes the resolved key to ranges, causality and format truth. |
| R-01 | Use the admitted normalized `content_record_shared` value for contained Bible, contract and disposition JSON. Preserve raw bytes for content digest verification and source parsing. A raw Bible containing `3.0` and `1.5` passes standalone voice validation. |
| R-02 | Require full `ProductionPlan` schema validation for candidate selection. Malformed carriers do not cause false ambiguity, and zero valid plans returns `BLOCKED` with missing baseline precedence. |
| L-01 | Reconcile the architecture, ADR, hosted chronology, test inventory and local verification record. |
| I-01 | Require 3/3 hosted green runners. Permit bounded `--failed` reruns only for runner acquisition cancellations with `steps: []` and zero failed execution steps. |

The adversarial review covered the raw parser, every nested approval and rights
path, candidate selection, normalized content resolution, all span callers,
cache key isolation, exact charges and fixed cap behavior. The interrupted
range code resolved and metered Bible bodies again for each new span scope.
The final code removes that resolver from span lookup. Standalone spans use a
local scene set, while Bible readiness supplies an exact revision key for
shared completed sets. A new range accounting test initially expected eight
steps instead of the observed nine. Its expectation was corrected to the
documented charges before the final workspace run. No existing test was
removed.

### New tests above 5706bed

Eight library tests:

- `canonical::ijson::tests::strict_json_structure_and_number_grammar`
- `gates::context::tests::raw_numbers_are_classified_before_rounding`
- `gates::evaluation::tests::source_indexes_charge_once_and_preserve_ambiguous_paths`
- `gates::evaluation::tests::source_bounds_charge_once_and_never_publish_partial_scans`
- `gates::ranges::tests::repeated_spans_reuse_scene_and_source_indexes`
- `gates::ranges::tests::revision_keyed_scene_sets_isolate_and_share_complete_entries`
- `gates::ranges::tests::fixed_caps_do_not_publish_partial_scene_or_source_scans`
- `service::tests::voice_gate_resolves_locked_bible_with_decimal_dimensions`

Five integration tests:

- `suspended_anchor_clearance_blocks_standalone_closure`
- `suspended_voice_clearance_blocks_standalone_closure`
- `future_nested_suspensions_preserve_closure`
- `malformed_carrier_does_not_compete_with_a_valid_plan`
- `malformed_carrier_alone_blocks_for_missing_plan`

The existing `day_ids_require_the_full_kernel_grammar`,
`integral_capacity_cannot_disappear` and
`integral_prices_and_quantities_match_across_records` tests now distinguish
schema invalid candidates from valid plans with isolated rule failures.

### Windows verification commands

Run these PowerShell commands from the repository root. The completed runs
used VS 2022 Build Tools, one Cargo build job after a parallel rustc build
exhausted memory, and unsandboxed test execution. Stop if a command fails.

```powershell
$ErrorActionPreference='Stop'
if(Get-Process -Name sialki-desktop -ErrorAction SilentlyContinue){throw 'desktop running'}
$env:PATH="C:\Program Files (x86)\Microsoft Visual Studio\Installer;$env:PATH"
$vsEnv=cmd.exe /d /c 'call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul && set'
if($LASTEXITCODE){throw 'vcvars64'}
foreach($line in $vsEnv){if($line -match '^([^=]+)=(.*)$'){[Environment]::SetEnvironmentVariable($Matches[1],$Matches[2],'Process')}}
$env:CARGO_INCREMENTAL='0'; $env:CI='true'; $env:CGO_ENABLED='0'; $env:CARGO_BUILD_JOBS='1'
cargo clippy --workspace --all-targets --locked -- -D warnings
if($LASTEXITCODE){throw 'clippy'}
cargo test --workspace --locked
if($LASTEXITCODE){throw 'workspace'}
cargo test --locked -p sialki-crdt --no-default-features
if($LASTEXITCODE){throw 'crdt'}
cargo build-kernel-release-windows
if($LASTEXITCODE){throw 'kernel'}
$repo=(Get-Location).Path
$env:SIALKI_TEST_KERNEL="$repo\target\x86_64-pc-windows-msvc\release\sialki-kerneld.exe"
$env:SIALKI_TEST_CLI="$repo\target\release\sialki.exe"
$env:SIALKI_TEST_GATEWAY="$repo\target\release\sialki-mcp.exe"
$env:SIALKI_TEST_RELEASE_GATEWAY=$env:SIALKI_TEST_GATEWAY
$env:SIALKI_TEST_CLOUD="$repo\target\release\sialki-cloud.exe"
Set-Location go
go build -trimpath -o $env:SIALKI_TEST_CLI ./cmd/sialki
if($LASTEXITCODE){throw 'cli'}
go build -trimpath -o $env:SIALKI_TEST_GATEWAY ./cmd/sialki-mcp
if($LASTEXITCODE){throw 'gateway'}
go build -trimpath -o $env:SIALKI_TEST_CLOUD ./cmd/sialki-cloud
if($LASTEXITCODE){throw 'cloud'}
go vet ./...
if($LASTEXITCODE){throw 'vet'}
go build ./...
if($LASTEXITCODE){throw 'build'}
$deps=@(go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./...)
if($LASTEXITCODE -or $deps.Count){throw 'CGO dependencies'}
"CGO_DEPS=[$deps]"
go test -count=1 -v ./...
if($LASTEXITCODE){throw 'Go tests'}
Set-Location $repo
$protected=@('proto/','Cargo.toml','Cargo.lock','.cargo/audit.toml','vendor/','testdata/','crates/sialki-kernel/src/gates/report.rs','crates/sialki-kernel/src/gates/fdx.rs','.github/workflows/ci.yml','apps/desktop/','packages/ui/','go/cmd/sialki-mcp/packaging_test.go')
$quarantine=@('crates/sialki-kernel/src/journal.rs','crates/sialki-kernel/src/service.rs','crates/sialki-kernel/src/service/blind.rs','crates/sialki-kernel/tests/bible_timing.rs','go/',':(exclude,glob)go/**/*_test.go')
foreach($base in @('1479ac486efe60d9f3dcee7859d4710b4336ceb7','d6b0d3f52712099b1144b15454a02b7572b659a4')) {git diff --exit-code $base -- $protected; if($LASTEXITCODE){throw 'protected'}; "protected $base exit 0"}
git diff --exit-code 1479ac4 -- $quarantine
if($LASTEXITCODE){throw 'quarantine'}
'quarantine exit 0'
git diff --check
if($LASTEXITCODE){throw 'diff'}
git diff --cached --check
if($LASTEXITCODE){throw 'cached'}
$gates='approvals bible causality closure continuity cost evaluation formats graph identity narrative production_plan ranges revocation rights sidecar timing'.Split(' ') | ForEach-Object {"crates/sialki-kernel/src/gates/$_.rs"}
$gates+='crates/sialki-kernel/src/service/operations.rs'
$own=rg -n '\.(data|records|record|resolve_revision|trusted_evidence|content_record)\(' $gates
$own
if($LASTEXITCODE -gt 1 -or ($own | Where-Object {$_ -notmatch 'self\.record\('})){throw 'owning'}
$rust=@(git diff --name-only 5706bed -- '*.rs') + @(git ls-files --others --exclude-standard '*.rs')
rg -n '\.as_[iu]64\(\)\.unwrap_or|\.filter_map\(Value::as_str\)|\.iter_errors\(' $rust
if($LASTEXITCODE -ne 1){throw 'forbidden patterns'}
git diff -U0 5706bed | Select-String '^\+.*[\u2013\u2014]|^\+\s*//.*\w-\w'
git diff -U0 5706bed -- docs | Select-String '^\+[^+].*\w-\w'
```

### Observed Rust results

Clippy passed with warnings denied. The first parallel workspace build failed
inside rustc with memory allocation errors before producing test results. The
remaining Rust gates ran with `CARGO_BUILD_JOBS=1`. The completed workspace
run passed **592 tests across 48 suites**, with 0 failed, 0 ignored, 0
measured and 0 filtered out. This includes 128 kernel library tests, 24
`journal_chain` tests, 37 `identity_gate` tests, 37 `graph_gate` tests, 11
`closure_gate` tests, 9 `cost_gate` tests, 15 `production_plan_gate` tests
and 7 `task_8b_bounds` tests. Every new regression listed above passed. CRDT
without default features passed 14 tests across 2 suites with the same zero
failure, ignore, measurement and filter counts.

The Windows kernel release build passed in 10m13s. All three pure Go release
builds passed. Go vet and build passed, and the dependency query returned
`CGO_DEPS=[]`. The uncached Go run passed **70 top level tests and 81
subtests across 7 packages**, with 0 failures, 0 skips and no cached results.
Three additional packages had no test files. `TestMCPProcesses` passed in
13.16s, `TestTask8BProcesses` in 2.91s and
`TestVoiceLeakageDistinguishesDigestSubstringsFromDialogue` passed. All four
`TestReleaseBinaryDependencies` subtests passed for `sialki-kerneld`,
`sialki-mcp`, `sialki` and `sialki-cloud`.

The 12 protected paths returned exit 0 with empty diffs against both required
bases. The four quarantined Rust files and all production Go files were
unchanged against `1479ac4`. No test was removed. The 18 gate and service
consumers have zero owning context calls apart from `Service::record`. The 18
changed Rust files have zero direct `.as_i64().unwrap_or`,
`.as_u64().unwrap_or`, `.filter_map(Value::as_str)` or `.iter_errors(`
matches. The added line scan found no prohibited dashes or unnecessary prose
hyphens. Git whitespace checks passed.

### Remaining work

Owner push, hosted three OS CI including Go race, and a fresh independent
read only signoff are pending. No push or workflow trigger was requested or
performed. No oracle access occurred. Keep Dispatch deferred to Task 8B.2 and
journal semantic admission to Task 8C. Review this local commit before
publication.

## Task 8B.1 | Local signoff remediation

This section describes the immediate local child of
`9fc9cf9038ace51de3c837ab7e0a74ec3d6598f4` on `main`. Identify it with
`git log -1 --format=%H -- docs/HANDOFF.md` at this checkout. Its subject is
`Enforce Task 8B.1 snapshot authority and bounded validation`.

The owner supplied the hosted results for the parent and its signoff audit.
[Run 52859339306](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/52859339306)
attempt 1 passed on `ubuntu-latest` job `163636584879` in 7m51s,
`macos-latest` job `163636585210` in 13m18s and `windows-latest` job
`163636585397` in 15m55s. The audit reported **10 CLOSED, 10 OPEN,
0 REGRESSION**. The prior Task 8A clearance covered 17 findings. Neither
result grants signoff on this local revision.

### Changes and self audit

| Finding | Remediation |
|---|---|
| H-01 | Normalize integral JSON in indexed and contained values. Use exact safe integers for capacity, quantities, prices and timing. Unsafe integers fail admission. Invalid numeric fields at evaluation fail explicitly. |
| H-02 | Share the graph invalidation builder and cache a completed snapshot. Enforce effective suspensions, staleness, revalidation and tombstones for the selected authorities. Ignore future reports. Closure remains I-16. |
| H-03 | Use `validate` for the first diagnostic and `is_valid` for selection. A counted format checks one item in a 100,000 item invalid array. Separate tests cover input metering. |
| M-01 | Pass one 50,000 step evaluation from live selection into nested gate, sidecar, Bible, authority and rights helpers. Reuse one lazy revocation closure. Exhaustion blocks without publishing a partial build. |
| M-02 | Meter raw schema inputs before validation. Admission shares a 250,000 node counter. Schema helpers guard individual inputs. I-01 keeps its structural traversal cap. |
| M-03 | Require both the kernel ID grammar and the DAY prefix. Retain contiguous chronological groups without lexical sorting. |
| M-04 | Isolate the availability gap, rate boundaries, slot overlap and duplicate allocation. Retain the combined pricing case with all five statuses asserted. Count actual validator visits. |
| L-01 | Reconcile the architecture, parent chronology, test inventory and local evidence here. |
| L-02 | Correct the operator skill to distinguish protobuf PASS 1 from process PASS 0. |
| I-01 | Correct ADR-0006 and defer Dispatch decisions F02 through F06 and F16 through F18 to ADR-0007. |

The local review covered the diff from `9fc9cf9`, including the authority
paths, schema calls and negative fixtures. The installed jsonschema 0.40.2 library
routes `validator.rs` to `node.rs`. The inspected `items.rs` and
`properties.rs` validation loops propagate the first failure. Their iterator
paths collect child errors. No assertion about all keyword internals or
wall clock latency follows from the counted test.

The first library run exposed a control fixture whose old 300 step limit
no longer covered raw envelope and governance nodes. Its test allowance is
now 500 steps. Both excess cases still require a block on step 501 and empty
freshness caches. Production limits did not increase. A focused cost test
initially expected one finding for a fractional card price. It now checks
all five rules. A new sidecar budget test initially stopped on a null ID.
It now uses string IDs to reach exhaustion. The final runs below supersede
those development runs.

### Test inventory

#### Prior 14 unit tests

- `currency_scales_are_exact`
- `checked_cost_and_timed_remainders`
- `exact_step_limit_and_raw_nulls`
- `lazy_closure_and_digests_never_publish_truncated_results`
- `adjacent_bookings_share_a_boundary`
- `availability_windows_cannot_bridge_a_gap`
- `days_group_without_lexicographic_order`
- `validation_stops_at_error_limit`
- `hundred_million_frames_need_only_supplied_samples`
- `ambiguous_generation_subjects_do_not_select_a_first_match`
- `canonical_gate_aliases_are_exact`
- `live_aliases_pass_for_controller_and_four_seats`
- `live_aliases_reject_critic_expiry_revocation_and_close`
- `live_aliases_block_missing_invalid_and_mismatched_snapshots`

#### Prior 20 integration tests

- `locked_storyboard_and_exact_profile_pass`
- `sequence_and_delivery_rate_fail_separately`
- `standalone_requires_unique_lock_register_and_profile`
- `exact_and_ceil_use_admitted_minutes`
- `price_cap_and_coverage_fail_independently`
- `resource_mapping_requires_an_independent_match`
- `only_current_approved_and_trusted_costs_certify`
- `rate_must_be_effective_at_decision_time`
- `fountain_and_all_plan_carriers_pass`
- `validated_plan_and_card_have_local_identifiers`
- `fdx_spans_resolve_on_the_exact_revision`
- `each_production_failure_is_isolated`
- `empty_and_ambiguous_plans_block`
- `graph_distinguishes_card_and_plan_certification`
- `duplicate_shot_fails_allocation_and_repeated_resource_pricing`
- `days_group_without_lexicographic_order_or_slot_overlap`
- `availability_gap_fails_only_resource_coverage`
- `malformed_plan_does_not_relax_pointer_validation`
- `fixed_cap_precedes_invalid_plan_and_card_schema`
- `fixed_cap_precedes_invalid_bible_schema`

#### New 7 unit tests

- `admission_stops_before_the_schema_callback_on_aggregate_exhaustion`
- `exact_integer_boundaries_reject_fractional_and_unsafe_values`
- `invalidations_are_shared_only_after_a_complete_scan`
- `repeated_rights_and_raw_ids_share_remaining_steps`
- `sidecar_lock_and_anchor_exhaust_the_callers_counter`
- `voice_signers_cannot_restart_the_authority_budget`
- `live_voice_selection_blocks_before_oversized_ledger_validation`

#### New 17 integration tests

- `effective_script_suspension_blocks_both_standalone_gates`
- `future_suspension_and_unrelated_staleness_leave_authority_intact`
- `revalidation_is_scoped_to_the_pinned_bible_and_plan`
- `integral_timing_is_identical_in_body_and_index`
- `tombstones_apply_only_at_the_snapshot_and_to_their_authority`
- `integral_prices_and_quantities_match_across_records`
- `cost_suspension_blocks_only_independent_pricing`
- `stale_card_cannot_certify_a_current_plan`
- `safe_price_boundary_and_quantity_overflow_fail_only_cost`
- `duplicate_shot_with_both_bookings_priced_fails_only_allocation`
- `day_ids_require_the_full_kernel_grammar`
- `integral_capacity_cannot_disappear`
- `schema_returns_only_the_first_invalid_array_pointer`
- `structural_budget_precedes_even_a_malformed_schema`
- `graph_and_identity_meter_unknown_arrays_before_schema_selection`
- `bible_helpers_block_before_converting_oversized_raw_ids`
- `candidate_arrays_cannot_restart_the_budget_between_carriers`

#### New Go test

- `TestVoiceLeakageDistinguishesDigestSubstringsFromDialogue`

The first full Go run failed `TestMCPProcesses` because the substring
`d15` occurred only in `report_sha256`. The test helper now requires two
valid 32 byte hex digests and scans the rest of the report for every
original forbidden string. The regression checks both digest substrings,
actual message disclosure and a truncated digest. Only
`go/cmd/sialki-mcp/process_test.go` changed in Go. The pure Go builds,
vet, dependency query and uncached tests were repeated after this fix.

The existing Go test `TestTask8BProcesses` also exercises the live aliases.
Both that test and `TestMCPProcesses` assert process exit 3 for `dispatch`
and `dispatch_gate`.

### Windows verification

Run these PowerShell commands from the repository root on Windows with
VS 2022 Build Tools. The local tests ran outside the sandbox. The release
build and workspace verification used separate shells with the same setup.
Stop if a command fails.

```powershell
$ErrorActionPreference='Stop'
if(Get-Process -Name sialki-desktop -ErrorAction SilentlyContinue){throw 'desktop running'}
Push-Location 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build'
cmd.exe /d /c 'call vcvars64.bat >nul && set' | ForEach-Object {if ($_ -match '^([^=]+)=(.*)$'){[Environment]::SetEnvironmentVariable($Matches[1],$Matches[2],'Process')}}
Pop-Location
$env:CARGO_INCREMENTAL='0'; $env:CI='true'; $env:CGO_ENABLED='0'
cargo clippy --workspace --all-targets --locked -- -D warnings
if($LASTEXITCODE){throw 'clippy'}
cargo test --workspace --locked
if($LASTEXITCODE){throw 'workspace'}
cargo test --locked -p sialki-crdt --no-default-features
if($LASTEXITCODE){throw 'crdt'}
cargo build-kernel-release-windows
if($LASTEXITCODE){throw 'kernel'}
$repo=(Get-Location).Path
$env:SIALKI_TEST_KERNEL="$repo\target\x86_64-pc-windows-msvc\release\sialki-kerneld.exe"
$env:SIALKI_TEST_CLI="$repo\target\release\sialki.exe"
$env:SIALKI_TEST_GATEWAY="$repo\target\release\sialki-mcp.exe"
$env:SIALKI_TEST_RELEASE_GATEWAY=$env:SIALKI_TEST_GATEWAY
$env:SIALKI_TEST_CLOUD="$repo\target\release\sialki-cloud.exe"
Set-Location go
go build -trimpath -o $env:SIALKI_TEST_CLI ./cmd/sialki
if($LASTEXITCODE){throw 'cli'}
go build -trimpath -o $env:SIALKI_TEST_GATEWAY ./cmd/sialki-mcp
if($LASTEXITCODE){throw 'gateway'}
go build -trimpath -o $env:SIALKI_TEST_CLOUD ./cmd/sialki-cloud
if($LASTEXITCODE){throw 'cloud'}
go vet ./...
if($LASTEXITCODE){throw 'vet'}
go build ./...
if($LASTEXITCODE){throw 'build'}
$deps=@(go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./...)
if($LASTEXITCODE -or $deps.Count){throw 'CGO dependencies'}
"CGO_DEPS=[$deps]"
go test -count=1 -v ./...
if($LASTEXITCODE){throw 'Go tests'}
Set-Location $repo
$protected=@('proto/','Cargo.toml','Cargo.lock','.cargo/audit.toml','vendor/','testdata/','crates/sialki-kernel/src/gates/report.rs','crates/sialki-kernel/src/gates/fdx.rs','.github/workflows/ci.yml','apps/desktop/','packages/ui/','go/cmd/sialki-mcp/packaging_test.go')
$quarantine=@('crates/sialki-kernel/src/journal.rs','crates/sialki-kernel/src/service.rs','crates/sialki-kernel/src/service/blind.rs','crates/sialki-kernel/tests/bible_timing.rs','go/',':(exclude,glob)go/**/*_test.go')
foreach($base in @('1479ac486efe60d9f3dcee7859d4710b4336ceb7','d6b0d3f52712099b1144b15454a02b7572b659a4')) {git diff --exit-code $base -- $protected; if($LASTEXITCODE){throw 'protected'}; "protected $base exit 0"}
git diff --exit-code 9fc9cf9 -- $quarantine
if($LASTEXITCODE){throw 'quarantine'}
'quarantine exit 0'
git diff --check
if($LASTEXITCODE){throw 'diff'}
git diff --cached --check
if($LASTEXITCODE){throw 'cached'}
git diff --check 9fc9cf9
if($LASTEXITCODE){throw 'all'}
$gates='approvals bible causality closure continuity cost evaluation formats graph identity narrative production_plan ranges revocation rights sidecar timing'.Split(' ') | ForEach-Object {"crates/sialki-kernel/src/gates/$_.rs"}
$gates+='crates/sialki-kernel/src/service/operations.rs'
$rust=git diff --name-only 9fc9cf9 -- '*.rs'
$own=rg -n '\.(data|records|record|resolve_revision|trusted_evidence|content_record)\(' $gates
$own
if($LASTEXITCODE -gt 1 -or ($own | Where-Object {$_ -notmatch 'self\.record\('})){throw 'owning'}
"gate files=$($gates.Count) changed Rust=$($rust.Count)"
rg -n '\.as_[iu]64\(\)\.unwrap_or|\.filter_map\(Value::as_str\)|\.iter_errors\(' $rust
if($LASTEXITCODE -ne 1){throw 'forbidden patterns'}
rg -n 'unwrap_or\(0\)' $rust
"desktop=$(@(Get-Process sialki-desktop -ErrorAction SilentlyContinue).Count)"
git diff -U0 9fc9cf9 | Select-String '^\+.*[\u2013\u2014]|^\+\s*//.*\w-\w'
git diff -U0 9fc9cf9 -- docs packages | Select-String '^\+[^+].*\w-\w'
```

Clippy passed with warnings denied. The workspace passed 579 tests
across 48 suites. It recorded 0 failed, 0 ignored, 0 measured
and 0 filtered out. This includes 120 kernel library tests, 24
`journal_chain` tests, 37 `identity_gate` tests, 37 `graph_gate` tests,
8 `closure_gate` tests, 9 `cost_gate` tests, 13 `production_plan_gate`
tests and 7 `task_8b_bounds` tests. CRDT without default features passed
14 tests across 2 suites with 0 failed, 0 ignored, 0 measured
and 0 filtered out.

The Windows kernel release build and three pure Go release builds passed.
Go vet and build passed, and the dependency query returned `CGO_DEPS=[]`.
Go passed 70 top level tests and 81 subtests across 7 packages with
0 failures, 0 skips and no cached results. `TestMCPProcesses`,
`TestTask8BProcesses` and all four `TestReleaseBinaryDependencies` subtests
passed. The dependency checks covered `sialki-kerneld`, `sialki-mcp`,
`sialki` and `sialki-cloud`.

The 12 protected paths returned exit 0 with empty diffs against both
specified bases. The four quarantined Rust files and all production Go files
were unchanged against `9fc9cf9`. No test was removed. The 18 gate and
service consumers have zero owning context calls. The only name match
was `Service::record`. The 27 changed Rust files have zero direct
`.as_i64().unwrap_or`, `.as_u64().unwrap_or`, `.filter_map(Value::as_str)`
or `.iter_errors(` matches. The only literal `unwrap_or(0)` in that
broader scan is the unchanged UTC year conversion in `context.rs`.
The added line scan found no prohibited dashes or unnecessary prose
hyphens. Git whitespace checks passed.

### Remaining work

Owner push, hosted three OS CI including Go race, and a fresh independent
read only signoff are pending. No push or workflow trigger was requested
or performed. No oracle access occurred. Keep Dispatch deferred to
Task 8B.2 and journal semantic admission to Task 8C. Review this local
commit before publication.

## Task 8B.1 | Historical production planning and timing closure

Base commit: `1479ac486efe60d9f3dcee7859d4710b4336ceb7`.
ADR: [0006-task-8b1-production-plan-and-closure.md](decisions/0006-task-8b1-production-plan-and-closure.md).
This section records the original local delivery before the hosted run and
signoff audit described above.

Task 8A final clearance at `1479ac486efe60d9f3dcee7859d4710b4336ceb7`
passed hosted CI run
[52818821117](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/52818821117)
attempt 1: `macos-latest` job `163499029770` in 20m29s, `windows-latest`
job `163499030488` in 25m07s and `ubuntu-latest` job `163499030619` in
10m55s. Astra reported 17 of 17 CLOSED, 0 OPEN and 0 REGRESSION.
Task 8A is GRANTED and Task 8B is GO.

The interrupted session left Task 8B.1 gate implementations, physical fixtures
and MCP process tests in the worktree. This session resumed after the focused
Windows tests, fixed resource availability gaps, day grouping and chronology,
rate validity at the decision instant, closure schema admission, and bounded
production loops. The previous FDX fixture and shared fixture import issues
were already resolved in the worktree. No file named `timing_indexes.tmp`
exists in this worktree; `timing.rs` contains the current timing index changes.

The live MCP gate spellings are `production_plan`, `production plan`,
`production_plan_gate`, `closure`, and `closure_gate`. Production planning
emits `PROD-01` through `PROD-04` and `COST-01`. Standalone closure evaluates
I-16 against a unique current locked Bible, an effective script lock and
applicable timing registers. Graph certification distinguishes a production
plan from an independently approved rate card. Dispatch and dispatch_gate
remain BLOCKED pending Task 8B.2. Journal semantic admission remains deferred
to Task 8C. Public MCP findings do not expose source or planning evidence.

The shared evaluation state uses borrowed context reads, a 50,000 step
semantic budget, one lazy revocation closure and no caching of truncated
results. Structural identity traversal retains its separate 250,000 node cap.
Timing cadence validation uses supplied samples rather than frame expansion.
Resource availability must cover every booking continuously, including across
adjacent windows but never across a gap. Slots must be chronological and each
day forms one contiguous group without lexical ordering of numeric day IDs.

### Windows verification

VS 2022 Build Tools `vcvars64.bat` initialized the environment with
`CARGO_INCREMENTAL=0`, `CI=true` and `CGO_ENABLED=0`. Filesystem fixture tests
were run outside the sandbox because the sandbox returned `SAFE_IO_FAILED`.
Clippy passed with `-D warnings`. The CRDT no default features suite passed
14 tests. Focused Windows tests passed 113 library tests, 3 closure tests,
5 cost tests, 10 production plan tests and 2 bounded work tests.

`go vet ./...`, `go build ./...`, the pure Go dependency query and
`go test -count=1 -v ./...` passed outside the sandbox. The dependency query
returned no packages. `TestMCPProcesses`, `TestTask8BProcesses` and
`TestReleaseBinaryDependencies` all passed with no skips.
`TestReleaseBinaryDependencies` passed for all four binaries: the kernel
imports only Windows system libraries and each Go binary imports only
`kernel32.dll`. The release kernel was built by the process test with static
CRT under `.cargo/config.toml`.

The final pure Go run passed 69 top level tests and 81 subtests across 7
packages, with 0 skips and 0 cached results. `TestMCPProcesses` passed in
12.83s, `TestReleaseBinaryDependencies` in 0.24s and `TestTask8BProcesses`
in 2.86s. `cargo build-kernel-release-windows` passed in 2m 12s with
static CRT for `x86_64-pc-windows-msvc`.

The final `cargo clippy --workspace --all-targets --locked -- -D warnings`
and `cargo test --workspace --locked` commands passed. The workspace run
passed 555 tests across 48 suites with 0 failed, 0 ignored and 0 measured,
including 113 kernel library tests and all Task 8B.1 integration tests.
The 12 protected paths have no diff against the base commit. `git diff
--check` passed. The oracle was clean at session start and end using a per
command `safe.directory` setting.

### Modified files and new tests

Modified: `gates/approvals.rs`, `bible.rs`, `causality.rs`, `context.rs`,
`continuity.rs`, `formats.rs`, `graph.rs`, `identity.rs`, `mod.rs`,
`narrative.rs`, `ranges.rs`, `schemas.rs`, `sidecar.rs`, `timing.rs`,
`service/operations.rs`, `service/tests.rs`, `docs/ARCHITECTURE.md`,
`docs/HANDOFF.md`, `go/cmd/sialki-mcp/process_test.go` and
`packages/skills/sialki-cinema-operator/SKILL.md`.

Added: `gates/evaluation.rs`, `production_plan.rs`, `cost.rs`, `closure.rs`,
`tests/closure_gate.rs`, `cost_gate.rs`, `production_plan_gate.rs`,
`task_8b_bounds.rs`, `tests/common/physical.rs`, `scenario.rs`, `task_8b.json`,
`go/cmd/sialki-mcp/task_8b_process_test.go` and ADR-0006.
All paths beginning `gates/` are under `crates/sialki-kernel/src/`, and paths
beginning `tests/` are under `crates/sialki-kernel/`.

New Rust gate tests: `locked_storyboard_and_exact_profile_pass`,
`sequence_and_delivery_rate_fail_separately`,
`standalone_requires_unique_lock_register_and_profile`,
`exact_and_ceil_use_admitted_minutes`, `price_cap_and_coverage_fail_independently`,
`resource_mapping_requires_an_independent_match`,
`only_current_approved_and_trusted_costs_certify`,
`rate_must_be_effective_at_decision_time`, `fountain_and_all_plan_carriers_pass`,
`validated_plan_and_card_have_local_identifiers`,
`fdx_spans_resolve_on_the_exact_revision`, `each_production_failure_is_isolated`,
`empty_and_ambiguous_plans_block`, `graph_distinguishes_card_and_plan_certification`,
`duplicate_shot_fails_allocation_and_repeated_resource_pricing`,
`days_group_without_lexicographic_order_or_slot_overlap`,
`availability_gap_fails_only_resource_coverage`,
`malformed_plan_does_not_relax_pointer_validation`,
`fixed_cap_precedes_invalid_plan_and_card_schema` and
`fixed_cap_precedes_invalid_bible_schema`.

New Go process test: `TestTask8BProcesses`. Its in test fixture loops exercise
PASS, FAIL and BLOCKED for all five aliases, the four delegated seat roles,
critic denial, dispatch deferral and closed session denial. The verbose log
has no named `TestTask8BProcesses/...` subtests. `TestMCPProcesses` retains
the two dispatch aliases.

### Not done and next step

Hosted three OS CI, owner push, the Go race suite and fresh read only signoff
remain pending. Task 8B.2 requires independent dispatch authority ADR-0007.
Task 8C retains journal semantic admission work. Local verification is
complete. The next step is owner review and publication approval.

## Task 8A | Live identity, whole graph, and voice gates

Base on local `main` was `d6b0d3f52712099b1144b15454a02b7572b659a4`.
Initial Task 8A commit is `e5a6ff85e6dc31dc1c2fda26ec799aa62c514bfd`.
Published Task 8A remediation commit
`3261c5ce98d57920d93d3d980ed418c614b5d67a` passed hosted CI run
[51195892184](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/51195892184)
(`attempt 1`) across all three runners: `ubuntu-latest` job `158126405440`
in 7m29s, `windows-latest` job `158126405683` in 10m32s, and `macos-latest`
job `158126404953` in 14m11s.

Task 8A signoff clearance remediation (Waves 1 through 4) was published as
commit `b62ab2c2d278428654757a51abbb16e517112aa8` and passed hosted CI run
[51381807351](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/51381807351)
(`attempt 1`) across all three runners: `ubuntu-latest` job `158753248694`
in 8m40s, `windows-latest` job `158753248657` in 10m57s, and `macos-latest`
job `158753248283` in 15m23s. Codex signoff on `b62ab2c` closed 12 of 17
findings, leaving 5 residual findings open (`H-02`, `M-02`, `M-03`, `L-03`,
and `I-01`).

The next published commit was
`4ccac26684e363fddd45c35ebe8a1f3e8f04c9c2`. The owner supplied the following
hosted history for [run 51409556467](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/51409556467).
On attempt 3, `ubuntu-latest` job `158880397747` succeeded in 10m20s and
`windows-latest` job `158880398741` succeeded in 12m49s. Runner capacity
caused cancellation of `macos-latest` on attempts 1 through 3. Astra
reported 13 CLOSED, 4 OPEN, 0 REGRESSION. This closed `L-03` and left
`H-02`, `M-02`, `M-03` and `I-01` open.

### Task 8A local clearance above 4ccac26

Resolve this commit with
`git log --reverse --format=%H 4ccac26..main -- crates/sialki-kernel/src/gates/rights.rs`
and take the first result.

#### Eight modified files

- `crates/sialki-kernel/src/gates/approvals.rs`
- `crates/sialki-kernel/src/gates/graph.rs`
- `crates/sialki-kernel/src/gates/identity.rs`
- `crates/sialki-kernel/src/gates/rights.rs`
- `crates/sialki-kernel/tests/graph_gate.rs`
- `crates/sialki-kernel/tests/identity_gate.rs`
- `docs/ARCHITECTURE.md`
- `docs/HANDOFF.md`

#### Remediation

- `H-02` isolates the invalid tagged approval at schema selection and
  asserts one I-01 finding at `/validation_report_ref`. Admission rejects
  malformed tagged records, so the integration fixture uses an untagged
  body without a dangling ID. The anchor guard checks the actual message.
- `M-02` charges raw evidence before string conversion, including nulls.
  Exhaustion during authority checks now yields one I-01 `BLOCKED`
  finding and exit 3. The existing string case checks the same result.
  Structural errors retain their separate `FAIL` result.
- `M-03` shares one lazy graph closure and one step counter across rights,
  nested approvals, direct approvals and revocation. The existing borrowed
  `DecisionContext::revision` resolves subjects. The closure builder charges
  each entry of `indexed_records_slice()`. Direct lookups use `record_ref`.
  The graph charges raw invalidation, dependency and approval entries.
  It reserves report evidence work before integrity verification and
  discards incomplete results on exhaustion.
- `I-01` reconciles all six defensive refinements in
  [ARCHITECTURE.md](ARCHITECTURE.md) and records the previous CI and audit.

#### Five new regression tests

- `invalid_inferred_approval_uses_all_revision_pointer_slots`
- `nonstring_authority_evidence_exhausts_the_shared_budget`
- `rights_and_locked_approvals_share_one_revocation_closure`
- `fixed_cap_blocks_rights_and_nested_approval_evidence_without_caching`
- `malformed_report_exhausts_raw_evidence_budget_before_integrity`

#### Windows verification above 4ccac26

VS 2022 Build Tools `vcvars64.bat` initialized the environment with
`CARGO_INCREMENTAL=0`, `CI=true` and `CGO_ENABLED=0`. Process checks
found zero running `sialki-desktop` processes. Local verification logs
are in the ignored directory `target/clearance-4ccac26/`.

Before production edits, a sandbox run of
`cargo test --locked -p sialki-kernel --lib --test identity_gate --test graph_gate --no-fail-fast -- invalid_inferred_approval nonstring_authority malformed_report_exhausts rights_and_locked fixed_cap_blocks_rights unvalidated_approval_lookalike`
passed one test and hit five Windows fixture access errors. Running the
same compiled tests outside the sandbox passed both pointer cases and
reproduced four accounting failures. After the initial changes,
`cargo test --locked -p sialki-kernel --lib --test identity_gate --test graph_gate --test governance_gates --no-fail-fast -- gates::identity::tests gates::approvals::tests gates::graph::tests nonstring_authority malformed_report_exhausts unvalidated_approval_lookalike oversized_authority rights`
passed 18 tests across 4 suites with 0 failed, 0 ignored and 173 filtered
out. Review then added the revoked subject control, charged governance
arrays before validation and made the malformed report fixture remove
`report_sha256`, the actual field produced by `decision_hash`.

The final local checks used the following commands.

- `cargo clippy --workspace --all-targets --locked -- -D warnings` passed
  in 20.11s with zero warnings.
- `cargo test --workspace --locked` ran outside the sandbox. All 521
  tests passed across 44 suites, with 0 failed, 0 ignored, 0 measured
  and 0 filtered out. Counts include 99 kernel unit tests, 37 in
  `graph_gate`, 37 in `identity_gate` and 18 in `governance_gates`.
  All five new tests passed. `deferred_task_8b_gates_remain_blocked`
  verified all seven requested gate spellings return `BLOCKED` and exit 3.
- `cargo test --locked -p sialki-crdt --no-default-features` passed 14
  tests across 2 suites, with 0 failed, 0 ignored, 0 measured and 0
  filtered out.
- `cargo build-kernel-release-windows` passed in 1m 54s with static CRT
  for `x86_64-pc-windows-msvc`.

From `go/` the following commands all exited 0. The dependency query
returned no packages, giving `CGO_DEPS=[]`.

```text
go build -trimpath -o ../target/release/sialki.exe ./cmd/sialki
go build -trimpath -o ../target/release/sialki-mcp.exe ./cmd/sialki-mcp
go build -trimpath -o ../target/release/sialki-cloud.exe ./cmd/sialki-cloud
go vet ./...
go build ./...
go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./...
```

The Go tests used these absolute paths.

```text
SIALKI_TEST_KERNEL=C:\Users\Getko\SIALKI-LABS\sialki-cinema-core\target\x86_64-pc-windows-msvc\release\sialki-kerneld.exe
SIALKI_TEST_GATEWAY=C:\Users\Getko\SIALKI-LABS\sialki-cinema-core\target\release\sialki-mcp.exe
SIALKI_TEST_RELEASE_GATEWAY=C:\Users\Getko\SIALKI-LABS\sialki-cinema-core\target\release\sialki-mcp.exe
SIALKI_TEST_CLI=C:\Users\Getko\SIALKI-LABS\sialki-cinema-core\target\release\sialki.exe
SIALKI_TEST_CLOUD=C:\Users\Getko\SIALKI-LABS\sialki-cinema-core\target\release\sialki-cloud.exe
```

From `go/`, `go test -count=1 -v ./...` ran outside the sandbox
and exited 0. Seven packages passed, three had no test files and none
were cached. All 68 top level tests and 81 subtests passed with zero
failures and zero skips. `TestMCPProcesses` passed in 13.61s and
`TestReleaseBinaryDependencies` passed in 0.24s. All four subtests
passed for `sialki-kerneld`, `sialki-mcp`, `sialki` and `sialki-cloud`.
The kernel imported `advapi32.dll`, `api-ms-win-core-synch-l1-2-0.dll`,
`bcryptprimitives.dll`, `kernel32.dll` and `ntdll.dll`. Each Go binary
imported only `kernel32.dll`.

The following checks exited 0.

```text
git diff --no-ext-diff --no-textconv --exit-code d6b0d3f52712099b1144b15454a02b7572b659a4 -- proto/ Cargo.toml Cargo.lock .cargo/audit.toml vendor/ testdata/ crates/sialki-kernel/src/gates/report.rs crates/sialki-kernel/src/gates/fdx.rs .github/workflows/ci.yml apps/desktop/ packages/ui/ go/cmd/sialki-mcp/packaging_test.go
git diff --check
git diff --cached --check
```

The review of `git diff 4ccac26` found no changes in the 12 protected
paths against `d6b0d3f`, no deleted tests and no owning context calls
across the six files listed in the architecture notes. The added line
scan found zero U+2013 or U+2014 characters. Hyphens in the additions
occur only in identifiers, paths, URLs and commands.

The local review found no regression in the 13 previously closed
findings. All 17 are ready for independent review. The Windows checks
did not include `go test -race` or the hosted macOS build.

Owner push to `origin/main`, hosted CI on all three operating systems
and fresh read only signoff remain pending. Keep Task 8B closed until
those checks succeed. This session did not access the oracle, push or
request any hosted run.

### Historical clearance pass published as 4ccac26

Modified files in the final clearance pass (10 total):

- `crates/sialki-kernel/src/gates/approvals.rs`
- `crates/sialki-kernel/src/gates/context.rs`
- `crates/sialki-kernel/src/gates/graph.rs`
- `crates/sialki-kernel/src/gates/identity.rs`
- `crates/sialki-kernel/src/gates/revocation.rs`
- `crates/sialki-kernel/src/service/operations.rs`
- `crates/sialki-kernel/tests/graph_gate.rs`
- `crates/sialki-kernel/tests/identity_gate.rs`
- `docs/ARCHITECTURE.md`
- `docs/HANDOFF.md`

Remediated residual findings:

- `H-02`: every inferred schema from `schema_for` must pass full schema
  validation via `validated_schema` before narrowing `pointer_slots`;
  unvalidated lookalikes fall back to `all_revision_pointer_slots()`.
  Regressions added in `identity_gate.rs`
  (`unvalidated_journal_lookalike_keeps_all_pointer_slots_active` and
  `unvalidated_approval_lookalike_keeps_all_pointer_slots_active`).
- `M-02`: `DecisionContext` pre indexes unique `record_ref` and
  `trusted_evidence_ref` lookups at admission; `identity.rs` streams authority
  authentication through `check_human_authentication_borrowed` without
  premature `Vec` collection or owning context reads (with the temporary
  `#[allow(dead_code)]` attribute removed from `approvals.rs`);
  `service/operations.rs` uses borrowed live gate reads; `identity_gate.rs`
  adds `oversized_authority_evidence_refs_exceeds_shared_traversal_budget`.
- `M-03`: zero owning context calls remain in `graph.rs`
  (`context.record(identity)` in `check_approval_refs` replaced with
  `context.record_ref(identity)`). `GraphCache` adds lazy decision scoped
  `revocation_closure: Option<RevocationClosure>` and
  `revocation_closure_builds: usize` via `ensure_revocation_closure`, builds
  the closure at most once per graph check, wires both `check_approval_refs`
  and the `evaluate_fresh_revision` `"approval"` JSON branch through budgeted
  `check_human_approval_in_graph` (with the temporary `#[allow(dead_code)]`
  attribute removed from `approvals.rs`), meters every check, required rule,
  and nested `evidence` entry inside `exact_output_report` without early exit
  on `evidence` iteration, and aborts with `Status::Blocked` (exit code 3)
  without caching truncated results when the shared 50,000 step budget is
  exceeded. Added unit tests in `graph.rs`
  (`revocation_closure_stays_none_without_approvals`,
  `closure_builds_once_and_meters_approval_and_report_evidence`, and
  `independent_fixed_step_cap_blocks_excess_approval_evidence`) and an
  integration test in `tests/graph_gate.rs`
  (`excess_nested_report_evidence_blocks_with_exit_code_3`).
- `L-03`: tightened the `anchor` mutation assertion in
  `crates/sialki-kernel/tests/identity_gate.rs` to declare `ART-OTHER`,
  forbid unexpected undeclared logical identity findings, and assert
  `findings.len() == 1`.
- `I-01`: recorded hosted CI run `51381807351` (`attempt 1`) for `b62ab2c`
  and reconciled all six defensive refinement bullets in
  [ARCHITECTURE.md](ARCHITECTURE.md).

#### Final clearance pass local verification on Windows

All Cargo commands ran with `CARGO_INCREMENTAL=0`, `CI=true`, `CGO_ENABLED=0`,
and VS 2022 Build Tools `vcvars64.bat`. No `sialki-desktop` process was
running. Zero owning context calls (`context.record(`, `context.records(`,
`context.data(`, `context.trusted_evidence(`, `context.resolve_revision(`,
`context.content_record(`) remain across `graph.rs`, `identity.rs`,
`approvals.rs`, `revocation.rs`, and `service/operations.rs`.

- `cargo clippy --workspace --all-targets --locked -- -D warnings`: passed
  with zero warnings (14.41s).
- Focused graph tests (`cargo test --locked -p sialki-kernel --lib gates::graph::tests`
  and `cargo test --locked -p sialki-kernel --test graph_gate`): 6 passed, 0
  failed, 0 ignored, 90 filtered out (5.77s) and 36 passed, 0 failed, 0
  ignored, 0 filtered out (9.53s).
- `cargo test --workspace --locked` (unsandboxed because
  `studio::redirected_export_directory_is_refused` requires `mklink /J`):
  516 passed, 0 failed, 0 ignored, 0 filtered out across 44 suites (including
  `sialki-kernel` 96 lib, 36 `graph_gate`, 36 `identity_gate`, and
  `sialki-pdf` 15 lib, 1 `cache`, and 5 `pdf_output`).
- `cargo test --locked -p sialki-crdt --no-default-features`: 14 passed, 0
  failed, 0 ignored, 0 filtered out across 2 suites (0.87s).
- `cargo build-kernel-release-windows`: passed in 1m41s (static CRT binary at
  `target/x86_64-pc-windows-msvc/release/sialki-kerneld.exe`).
- Go pure (`CGO_ENABLED=0`) release builds (`sialki.exe`, `sialki-mcp.exe`,
  `sialki-cloud.exe` with `-trimpath`), `go vet ./...`, and `go build ./...`:
  passed with `CGO_DEPS=[]`.
- `go test -count=1 -v ./...` (`CGO_ENABLED=0`, unsandboxed because the
  sandbox blocks loopback TCP and private fixture directories under
  `C:\Users\Getko`): 7 packages passed (3 packages have no test files), 68
  top level tests and 81 subtests passed, 0 failures, 0 skips, 0 cached
  (`GO_PURE_EXIT=0`). `TestMCPProcesses` passed (13.06s).
  `TestReleaseBinaryDependencies` passed (0.24s) for `sialki-kerneld`
  (`advapi32.dll`, `api-ms-win-core-synch-l1-2-0.dll`, `bcryptprimitives.dll`,
  `kernel32.dll`, `ntdll.dll`), `sialki-mcp` (`kernel32.dll`), `sialki`
  (`kernel32.dll`), and `sialki-cloud` (`kernel32.dll`).
- `go test -race -count=1 ./...` (`CGO_ENABLED=1`): failed locally because
  `gcc` is not installed on this Windows host (`cgo: C compiler "gcc" not
  found: exec: "gcc": executable file not found in %PATH%`, `GO_RACE_EXIT=1`).
  Hosted three OS CI runs the race suite after push.
- `git diff --exit-code d6b0d3f -- proto/ Cargo.toml Cargo.lock .cargo/audit.toml vendor/ testdata/ crates/sialki-kernel/src/gates/report.rs crates/sialki-kernel/src/gates/fdx.rs .github/workflows/ci.yml apps/desktop/ packages/ui/ go/cmd/sialki-mcp/packaging_test.go`:
  exit 0 (`PROTECTED_EXIT=0`).
- Not executed in this final clearance pass: `cargo audit --deny warnings`,
  oracle inspection (`..\_SIALKI-CINEMA-ENGINE` excluded by strict boundary),
  publication push, and hosted three OS CI for the final clearance commit.

### Earlier Task 8A signoff clearance remediation (published as b62ab2c)

Modified files in the clearance commit (10 total):

- Waves 1 through 3 (untouched in Wave 4):
  `crates/sialki-kernel/src/gates/context.rs`,
  `crates/sialki-kernel/src/gates/graph.rs`,
  `crates/sialki-kernel/src/gates/identity.rs`,
  `crates/sialki-kernel/src/gates/narrative.rs`,
  `crates/sialki-kernel/tests/graph_gate.rs`,
  `crates/sialki-kernel/tests/identity_gate.rs`, and
  `crates/sialki-kernel/tests/narrative_ledger.rs`.
- Wave 4: `crates/sialki-kernel/src/service/tests.rs`,
  `docs/ARCHITECTURE.md`, and `docs/HANDOFF.md`.

Closed findings:

- `H-02`: schema derived `PointerSlotSpec` (`allows_object`, `allows_array`,
  `allows_null`) validated before the nonobject early return in I-01,
  structural malformed pointer checks active on contained JSON body roots
  (exempting only admitted envelope roots and schema validated
  `production-bible` roots), and the authenticated `validation_report`
  `/candidate` exception preserved.
- `H-03`: freshness and validity enforced on active nonstale `APPROVED` and
  `LOCKED` candidates and admitted revisions (plus required parents,
  predecessor reports, and predecessor final manifests) via cached
  `check_mandatory_revision_evidence`, keeping complete graph deterministic
  edge failures at exit code 2.
- `H-04` and `M-04`: one idempotent NFKC, full Unicode casefold, then NFKC
  pipeline per Unicode starter cluster shared across alias preparation
  (`CanonicalAlias`), dialogue and profile masking, and post mask
  confidentiality verification, with a cumulative 250,000 match step budget
  across each `sample_voice` call.
- `M-01`: full schema validation required before disabling global kernel
  prefix checks on standalone `narrative-ledger` bodies; `story_contract`
  `/narrative` scoping tracked structurally on `VisitFrame` (depth 0 exact key
  `"narrative"`) with RFC 6901 escaping (`~0`, `~1`).
- `M-02` and `M-03`: borrowed and `Arc` `DecisionContext` accessors,
  incremental streaming under the shared 250,000 node identity budget with
  bounded logical ID slice iteration, lazy `captured_digests` initialization,
  cached predecessor completion and causal target sets, and an aggregate
  50,000 step graph budget failing closed with `BLOCKED` (exit code 3).
- `M-06`: all six invalidation effect categories collected and enforced,
  including `suspended_approval_ids` against active candidates, active
  revisions, required parents, and active work item
  `cost_reservation.cost_approval_id` (`READY`, `RUNNING`, and `SUCCEEDED`).
- `L-03`: tightened negative and positive assertions in
  `crates/sialki-kernel/src/service/tests.rs` (lines 2250 onward) without
  modifying `service/operations.rs`. `wrong_draft_id`, `wrong_format`, and
  `altered_bytes` now verify `service.admitted_context(PROJECT)` admits a
  complete authenticated context with only the intended binding predicate
  failing (`(false, true, true, true)`, `(true, false, true, true)`, and
  `(true, true, false, false)`), forbid `CONTEXT_INVALID`, and assert exit
  code 3, `GateExitCode::Blocked`, `blocked_count == 1`, `failure_count == 0`,
  single rule matching the requested gate, `CheckStatus::Blocked`, and the
  exact shared message emitted by `operations.rs`. Missing, malformed,
  unauthenticated, and incomplete contexts assert exact admission state,
  `exit_code`, rule ID, `CheckStatus::Blocked`, and exact failure reason
  strings; remaining Task 8A service tests assert exact check counts, rule
  IDs, statuses, and messages.
- `I-01`: reconciled Task 8A defensive refinements and recorded hosted CI run
  `51195892184` in [ARCHITECTURE.md](ARCHITECTURE.md).

#### Wave 4 local verification on Windows

All Cargo commands ran with `CARGO_INCREMENTAL=0`, `CI=true`, and VS 2022
Build Tools `vcvars64.bat`. No `sialki-desktop` process was running. Note
that `sialki-pdf` is a library crate embedded in `sialki-kerneld.exe` rather
than a standalone executable.

- Focused `service::tests::` (`cargo test --locked -p sialki-kernel --lib service::tests:: -- --nocapture`, unsandboxed): 32 passed, 0 failed, 0 ignored, 55 filtered out (19.56s).
  An initial sandboxed attempt on `service::tests::live_gate` failed with
  Windows `PermissionDenied` (OS error 5) in `state/tests.rs:30` before
  rerunning unsandboxed.
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: passed
  with zero warnings (4.09s).
- `cargo test --workspace --locked`: 503 passed, 0 failed, 0 ignored, 0
  filtered out across 44 suites (including `sialki-pdf` 15 lib, 1 `cache`,
  and 5 `pdf_output`).
- `cargo test --locked -p sialki-crdt --no-default-features`: 14 passed, 0
  failed, 0 ignored, 0 filtered out across 2 suites.
- `cargo build-kernel-release-windows`: passed in 2m04s (static CRT binary at
  `target/x86_64-pc-windows-msvc/release/sialki-kerneld.exe`).
- Go pure (`CGO_ENABLED=0`) release builds (`sialki.exe`, `sialki-mcp.exe`,
  `sialki-cloud.exe` with `-trimpath`), `go vet ./...`, and `go build ./...`:
  passed with `CGO_DEPS=[]`.
- `go test -count=1 -v ./...` (`CGO_ENABLED=0`, unsandboxed): 7 packages
  passed (3 packages have no test files), 68 top level tests and 81 subtests
  passed, 0 failures, 0 skips, 0 cached (`GO_PURE_EXIT=0`).
  `TestMCPProcesses` passed (13.63s). `TestReleaseBinaryDependencies` passed
  (0.25s) for `sialki-kerneld` (`advapi32.dll`,
  `api-ms-win-core-synch-l1-2-0.dll`, `bcryptprimitives.dll`, `kernel32.dll`,
  `ntdll.dll`), `sialki-mcp` (`kernel32.dll`), `sialki` (`kernel32.dll`), and
  `sialki-cloud` (`kernel32.dll`).
- `go build -race` and `go test -race -count=1 -v ./...` (`CGO_ENABLED=1`):
  failed locally because `gcc` is not installed on this Windows host (`cgo: C
  compiler "gcc" not found: exec: "gcc": executable file not found in %PATH%`,
  `GO_RACE_BUILD_EXIT=1`, `GO_RACE_TEST_EXIT=1`). Hosted three OS CI must run
  the race suite after push.
- `git diff --exit-code d6b0d3f -- proto/ Cargo.toml Cargo.lock .cargo/audit.toml vendor/ testdata/ crates/sialki-kernel/src/gates/report.rs crates/sialki-kernel/src/gates/fdx.rs .github/workflows/ci.yml apps/desktop/ packages/ui/ go/cmd/sialki-mcp/packaging_test.go`:
  exit 0 (`PROTECTED_EXIT=0`).
- Not executed in Wave 4: `cargo audit --deny warnings`, oracle inspection
  (`..\_SIALKI-CINEMA-ENGINE` excluded by Wave 4 boundary), publication push,
  and hosted three OS CI for the clearance commit.

Next concrete step: push `main` to `origin/main`, verify hosted three OS CI
(including `go test -race` and macOS iOS library builds), and complete final
read only Codex signoff before admitting Task 8B.

### Earlier Task 8A baseline summary (published as 3261c5c)

`cinema_gate_validate` admits `i-01`, `i-03`, and `voice-01` during an
active project session. Controller proof and the existing chair,
architect, writer, and preproduction seats use the same evaluators. A
critic receives `BLIND_ENVELOPE_VIOLATION`; a closed session returns
`CAPABILITY_DENIED`.

All three gates require one admitted script envelope matching the stored
project, draft ID, source format, SHA-256, and contained bytes. Missing
or ambiguous candidates block with process exit 3. Evaluators retain the
actual envelope revision ID and dependency manifest digest rather than
synthesizing candidate pins.

I-01 validates the complete supported candidate schema, exact five field
revision references, declaration ownership, semantic ID families,
artifact history, authority proof, and references into the admitted
index. External model, provider request, and tokenizer strings remain
external identifiers.

I-03 checks every admitted envelope and the current work journal head.
It reuses `routing::check_dag` for revision and work graphs, so
disconnected work cycles are visible. Depth 64 passes and depth 65
fails. `DERIVES_FROM` and `CONTAINS` propagate `TRANSITIVE_STALE`;
`REFERENCES` requires reference revalidation; `RESPONDS_TO`, `APPROVES`,
and `SUPERSEDES` are audit edges. Freshness includes exact PASS report
coverage, approvals, revocations, tombstones, invalidation reports,
predecessor completion, and final events.

VOICE-01 uses a private pure Rust CPython compatible MT19937 replay.
Integer seeds use CPython `init_by_array`; `getrandbits`, bounded draws,
both sample branches, and shuffle are vector tested. NFKC masking covers
normalized speaker aliases in profiles and dialogue. The answer key
remains local and no unmasked dialogue enters a standalone gate report.
The narrative evaluator preserves `UNTESTED` when no locked sample or
verified review exists; standalone blocks without a verified PASS or
FAIL review.

Service integration enforces D1 (unique admitted script envelope), D2
(unique narrative ledger validated against the schema), D4 (VOICE-01
prerequisite blocking), and D6 (active project session). Go process
tests exercise the live gates through the actual gateway and kernel with
clean, dangling, ambiguous, passing review, and failing review contexts.

### Task 8A audit remediation

All 4 High, 6 Medium, 4 Low, and 3 Info findings against `e5a6ff8` were
remediated across Waves 1 through 4:

- High (`H-01` through `H-04`): closed identity, graph freshness,
  validation report and predecessor manifest revocation checks, and
  narrative custody and independence enforcement (signed off in Waves 1
  through 3).
- Medium (`M-01` through `M-06`): scoped local narrative ledger IDs
  (`S1`, `Open`, `Learn`) away from global kernel prefix checks in
  `identity.rs` including schema validated `/narrative` projections
  (`narrative-ledger#/$defs/LockedNarrative`) inside `story_contract`
  envelopes uncovered by the combined M-01 + M-05 service test (with
  negative coverage proving kernel checks stay active outside
  `/narrative` and on non conforming narrative objects); reconciled all
  effective invalidation report effects and fixed two `graph.rs` edge
  cases so `revalidation_required` propagates through a child already
  marked stale and a superseded blocked export cannot fail a fresh
  successor graph; completed full end to end Rust MCP service tests
  (`M-05`) covering wrong `draft_id`, wrong source format, altered
  bytes, missing versus malformed (`CONTEXT_INVALID`), unauthenticated,
  and incomplete contexts, wrong and duplicate ledgers, missing,
  passing, and failing independent reader reviews with zero answer key
  or dialogue leakage, combined M-01 + M-05 context passing `i-01`,
  `i-03`, and `voice-01`, FDX script binding, all four delegated seats
  across all three live gates, closed session denial, and deferred Task
  8B gates.
- Low (`L-01` through `L-04`): hardened `assertGate()` in
  `go/cmd/sialki-mcp/process_test.go` to require matching rule ID, check
  status, and `process_exit_code` together (message substring additive
  only) and reject unexpected `CONTEXT_INVALID` rows during ordinary
  missing prerequisite checks; exercised passing (`exit 0`) and failing
  (`exit 2`) standalone `voice-01` reviews through real `sialki-mcp`
  and `sialki-kerneld` processes with zero leakage assertions; clarified
  standalone MCP `voice-01` evidence versus internal evaluator scores
  and `max_depth=64` as the maximum permitted depth in
  `packages/skills/sialki-cinema-operator/SKILL.md`.
- Info (`I-01` through `I-03`): documented the four deliberate defensive
  refinements in [ARCHITECTURE.md](ARCHITECTURE.md), updated Task 7
  publication and hosted CI evidence below, removed the erroneous UCRT
  baseline failure claim and proposed allowlist change, and recorded
  exact reproducible Windows verification commands and counts here.

### Task 8A verification on Windows

All checks ran with `CARGO_INCREMENTAL=0`, `CI=true`, and
`CGO_ENABLED=0`. No `sialki-desktop` process was running.

- `cargo clippy --workspace --all-targets --locked -- -D warnings`:
  passed with zero warnings.
- `cargo test --workspace --locked`: passed 480 tests across 44 suites
  with 0 failed, 0 ignored, and 0 filtered out.
- `cargo test --locked -p sialki-crdt --no-default-features`: passed 14
  tests across 2 suites with 0 failed, 0 ignored, and 0 filtered out.
- `cargo audit --deny warnings`: passed with live fetch from
  `https://github.com/RustSec/advisory-db.git`, loading 1,683 security
  advisories, updating the crates.io index, and scanning 687 crate
  dependencies with exit 0.
- `cargo build-kernel-release-windows`: passed (static CRT binary at
  `target/x86_64-pc-windows-msvc/release/sialki-kerneld.exe`).
- Go release builds (`sialki.exe`, `sialki-mcp.exe`, `sialki-cloud.exe`
  with `-trimpath`), `go vet ./...`, and `go build ./...`: passed. The
  cgo dependency list was empty (`CGO_DEPS=[]`).
- `go test -count=1 -v ./...` with all five `SIALKI_TEST_*` absolute
  paths: 7 packages passed (3 packages have no test files), 68 top level
  tests and 81 subtests passed, 0 failures, 0 skips, 0 cached.
  `TestReleaseBinaryDependencies` passed for all four binaries:
  `sialki-kerneld` (`advapi32.dll`, `api-ms-win-core-synch-l1-2-0.dll`,
  `bcryptprimitives.dll`, `kernel32.dll`, `ntdll.dll`), `sialki-mcp`
  (`kernel32.dll`), `sialki` (`kernel32.dll`), and `sialki-cloud`
  (`kernel32.dll`).
- Protected paths matched `d6b0d3f` with zero diff. Both diff checks
  and the Law 5 scan passed. The immutable oracle stayed clean at
  `083c7841a0a905b2de27683a9f0d8d4b87904f88`.

```powershell
$env:CARGO_INCREMENTAL='0'
$env:CI='true'
$env:CGO_ENABLED='0'
Get-Process sialki-desktop -ErrorAction SilentlyContinue
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --locked -p sialki-crdt --no-default-features
cargo audit --deny warnings
cargo build-kernel-release-windows
$root=$pwd.Path
$env:SIALKI_TEST_KERNEL = Join-Path $root 'target/x86_64-pc-windows-msvc/release/sialki-kerneld.exe'
$env:SIALKI_TEST_CLI = Join-Path $root 'target/release/sialki.exe'
$env:SIALKI_TEST_GATEWAY = Join-Path $root 'target/release/sialki-mcp.exe'
$env:SIALKI_TEST_RELEASE_GATEWAY = $env:SIALKI_TEST_GATEWAY
$env:SIALKI_TEST_CLOUD = Join-Path $root 'target/release/sialki-cloud.exe'
Push-Location go
go build -trimpath -o $env:SIALKI_TEST_CLI ./cmd/sialki
go build -trimpath -o $env:SIALKI_TEST_GATEWAY ./cmd/sialki-mcp
go build -trimpath -o $env:SIALKI_TEST_CLOUD ./cmd/sialki-cloud
go vet ./...
go build ./...
go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./...
go test -count=1 -v ./...
Pop-Location
git diff --exit-code d6b0d3f -- proto/ Cargo.toml Cargo.lock .cargo/audit.toml vendor/ testdata/ crates/sialki-kernel/src/gates/report.rs crates/sialki-kernel/src/gates/fdx.rs .github/workflows/ci.yml apps/desktop/ packages/ui/ go/cmd/sialki-mcp/packaging_test.go
git diff --check
git diff --cached --check
git --no-optional-locks -C ..\_SIALKI-CINEMA-ENGINE status --porcelain
git --no-optional-locks -C ..\_SIALKI-CINEMA-ENGINE rev-parse HEAD
```

See the Task 8A section of [ARCHITECTURE.md](ARCHITECTURE.md) for the
full gate specification and deliberate defensive refinements.

## Task 7 | Audit remediation

Local Windows clearance against parent
`d6211bc56e4d5e3baaec8aeb208b1244ad36b86b`. Published as commit
`d6b0d3f52712099b1144b15454a02b7572b659a4`. Hosted CI run
[50510861473](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50510861473)
passed on all three runners: `ubuntu-latest` job `155854622568` in
7m39s, `macos-latest` job `155854622820` in 12m8s, and `windows-latest`
job `155854622830` in 13m20s.

M-01 reduces unsigned magnitudes before restoring the sign, checks
floor bounds and compares full 256 bit products. Addition and
multiplication retain checked intermediates. M-02, M-03 and L-01
apply uniform text admission and normalize FDX line endings in OTIO.
The five line ending cases produced identical bytes, 2,880 frames,
SHA-256 and export ID. M-04 bounds structure before timeline allocation
and streams JSON into the 4 MiB writer. The canonical five clip sample
remained 3,054 bytes with SHA-256
`5acad4b1f0f9ebbe95988537856793627335da8c373ac1ff77cc38e4758161ff`.

L-02 through L-05 cover isolated FDX metadata changes, two live projects
with identical draft bytes, explicit chair credentials and recovery
across all four formats. L-06, L-07 and I-01 through I-03 are covered
in the architecture and operator guidance. M-05 remains open separately
for legacy Fountain and FDX response duplication.

### Remediation verification on Windows 11 Pro

Rust 1.98.0 passed Clippy and 404 workspace tests across 42 suites.
CRDT without default features passed 14 tests across two suites.
Both runs had zero failures, ignored tests or filtered tests.
A focused speech fixture initially combined adjacent parentheticals.
Alternating dialogue and parentheticals exercised 4,097 parts and
returned `CAPACITY_EXCEEDED`. The final focused library run passed 63
tests before the full workspace run. Cargo audit initially reported
a registry timeout despite exit zero. The repeat completed cleanly
with 1,663 advisories loaded and 687 dependencies scanned.

The desktop process was absent. The Windows kernel release and all
three Go releases built. Go 1.27.0 passed vet and build. The cgo
listing was empty. Seven packages passed 68 top level tests and 81 subtests
with zero failures, skips or cached results. Three packages had no tests.
Protected paths matched `007bff1`, including `gates/fdx.rs`. Both diff
checks passed. The added lines passed dash scanning and manual review
of prose hyphens. The oracle was clean at
`083c7841a0a905b2de27683a9f0d8d4b87904f88`.

```powershell
$env:CARGO_INCREMENTAL='0'
$env:CI='true'
$env:CGO_ENABLED='0'
Get-Process sialki-desktop -ErrorAction SilentlyContinue
cargo test --locked -p sialki-kernel otio
cargo test --locked -p sialki-kernel --lib
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --locked -p sialki-crdt --no-default-features
cargo audit --deny warnings
cargo build-kernel-release-windows
$root=$pwd.Path
$env:SIALKI_TEST_KERNEL = Join-Path $root 'target/x86_64-pc-windows-msvc/release/sialki-kerneld.exe'
$env:SIALKI_TEST_CLI = Join-Path $root 'target/release/sialki.exe'
$env:SIALKI_TEST_GATEWAY = Join-Path $root 'target/release/sialki-mcp.exe'
$env:SIALKI_TEST_RELEASE_GATEWAY = $env:SIALKI_TEST_GATEWAY
$env:SIALKI_TEST_CLOUD = Join-Path $root 'target/release/sialki-cloud.exe'
Push-Location go
go build -trimpath -o $env:SIALKI_TEST_CLI ./cmd/sialki
go build -trimpath -o $env:SIALKI_TEST_GATEWAY ./cmd/sialki-mcp
go build -trimpath -o $env:SIALKI_TEST_CLOUD ./cmd/sialki-cloud
go vet ./...
go build ./...
go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./...
go test -count=1 -v ./...
Pop-Location
git diff --exit-code 007bff1 -- proto/ Cargo.toml Cargo.lock .cargo/audit.toml vendor/ testdata/ crates/sialki-kernel/src/gates/report.rs crates/sialki-kernel/src/gates/fdx.rs .github/workflows/ci.yml apps/desktop/ packages/ui/
git diff --check
git diff --cached --check
git diff --cached --no-color -U0 | Where-Object {$_ -match '^\+(?!\+\+)'} | Select-String '[\u2013\u2014]|[A-Za-z]-[A-Za-z]'
git --no-optional-locks -C ..\_SIALKI-CINEMA-ENGINE status --porcelain
git --no-optional-locks -C ..\_SIALKI-CINEMA-ENGINE rev-parse HEAD
```

## Task 7 | Deterministic OTIO and active export sessions

Base on local `main` was `007bff1e799a5a627806aedc009e9d5823623918`.
The original implementation commit was `d6211bc56e4d5e3baaec8aeb208b1244ad36b86b`.
No push was performed.

The Rust kernel exports `EXPORT_FORMAT_OTIO` through the existing
interchange contract. The estimate uses 24 fps, semantic line counts
and 55 lines per page. Each nonempty section separated by `===` rounds
up independently to whole pages of 1,440 frames. Checked `i128`
rational boundaries close each section exactly. Dual dialogue shares a
clip. Titles and section positions are metadata. See the Task 7 section
of [ARCHITECTURE.md](ARCHITECTURE.md) for the allocation and schema.

The PDF script report policy applies to OTIO. Unsupported content and
invalid timing return `I-16`. The renderer bounds input and output at
4 MiB each with `CAPACITY_EXCEEDED`. All four interchange formats now
require a live session even for controller proof. The Go catalog and
operator skill document OTIO. PDF and OTIO success always carry the
complete Protobuf JSON once in `content[0].text` without
`structuredContent`. Decode base64 before verifying SHA-256.

### Task 6 hosted evidence

[Task 6 run 50483932230](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50483932230)
passed on macOS, Ubuntu and Windows at
`007bff1e799a5a627806aedc009e9d5823623918`.
[macos-latest job 155771773933](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50483932230/job/155771773933)
passed step 20, `Check iOS device libraries`. Its log records Clippy and
builds for `aarch64-apple-ios`, including CRDT without default features,
and `sandbox_chain_starts_at_the_admitted_directory ... ok` on macOS.
Runtime behavior on an iOS device remains unverified.

### Task 7 verification on Windows

Windows verification passed 397 workspace tests in 42 suites and 14
CRDT tests in two suites without default features. Both had zero failures,
ignored tests or filtered tests. Seven Go packages passed 68 top level
tests and 81 subtests with no failures, skips or cached results. Three
packages had no test files. The maximum OTIO response survived the HTTP
bridge intact. The final JSON line check measured 5,592,793 bytes including
the newline against 6,291,456 allowed. This is a measured example, not
a fixed envelope length.

Clippy, Cargo audit under the existing policy (1,663 advisories and 687
dependencies), the Windows kernel release, all three Go release builds,
Go vet and Go build passed. The cgo dependency listing was empty. The
desktop process was absent. The protected paths had no diff. Both diff
checks passed. The added lines were scanned for both forbidden dash
characters and reviewed for prose hyphens. The oracle stayed clean at
`083c7841a0a905b2de27683a9f0d8d4b87904f88`.

The focused Rust run established the expected artifact digest before
the full runs. Two initial Go assertions were corrected. The gateway
reports `CONSENT_SCOPE_MISMATCH` before dispatch for a disallowed mode.
Rejected drafts have no stored ID. The final process test submits a
valid FDX copy, confirms identical controller output and denies the
chair bound to the original Fountain draft. It also covers the alias,
preproduction access, revocation, public and critic denial and closure.
The maximum transport case uses synthetic bytes through the actual bridge.
The separate process case runs the release kernel and gateway.

```powershell
gh run view 50483932230 --json jobs
gh run view 50483932230 --job 155771773933 --log
$env:CARGO_INCREMENTAL='0'
$env:CI='true'
$env:CGO_ENABLED='0'
Get-Process sialki-desktop -ErrorAction SilentlyContinue
cargo test --locked -p sialki-kernel otio
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --locked -p sialki-crdt --no-default-features
cargo audit --deny warnings
cargo build-kernel-release-windows
$root=$pwd.Path
$env:SIALKI_TEST_KERNEL = Join-Path $root 'target/x86_64-pc-windows-msvc/release/sialki-kerneld.exe'
$env:SIALKI_TEST_CLI = Join-Path $root 'target/release/sialki.exe'
$env:SIALKI_TEST_GATEWAY = Join-Path $root 'target/release/sialki-mcp.exe'
$env:SIALKI_TEST_RELEASE_GATEWAY = $env:SIALKI_TEST_GATEWAY
$env:SIALKI_TEST_CLOUD = Join-Path $root 'target/release/sialki-cloud.exe'
Push-Location go
go build -trimpath -o $env:SIALKI_TEST_CLI ./cmd/sialki
go build -trimpath -o $env:SIALKI_TEST_GATEWAY ./cmd/sialki-mcp
go build -trimpath -o $env:SIALKI_TEST_CLOUD ./cmd/sialki-cloud
go vet ./...
go build ./...
go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./...
go test -count=1 -v ./...
Pop-Location
git diff --exit-code 007bff1 -- proto/ Cargo.toml Cargo.lock .cargo/audit.toml vendor/ testdata/ crates/sialki-kernel/src/gates/report.rs .github/workflows/ci.yml
git diff --exit-code 007bff1 -- apps/desktop/ packages/ui/
git diff --check
git diff --cached --check
git diff --no-color -U0 007bff1 -- | Where-Object {$_ -match '^\+(?!\+\+)'} | Select-String '[\u2013\u2014]|[A-Za-z]-[A-Za-z]'
git --no-optional-locks -C ..\_SIALKI-CINEMA-ENGINE status --porcelain
git --no-optional-locks -C ..\_SIALKI-CINEMA-ENGINE rev-parse HEAD
```

Next, after owner publication, compare the pinned digest on hosted
macOS and Linux with Windows. Task 7 hosted CI, import in an external
editor and device runtime checks remain unverified.

## Task 6 | iOS App Sandbox and hosted compilation

Base on `main` was `96bfe0295595e79ac21440329d3b7f6c12751728`.
Use `git log -1 --format=%H -- .github/workflows/ci.yml` to identify
the local Task 6 commit. No push was performed.

On iOS the kernel rejects malformed roots before normalization and
retains one handle for the admitted directory. A separate Darwin open
excludes links in any component and must match the retained identity.
Every child still opens relative to its parent. Private state checks
the leaf even without ancestors. Provisioning checks the parent before
`mkdirat`. Private reads verify the first nested handle and every later
one. Desktop Unix retains the walk from `/`, mandatory ancestors and
its existing ACL and filesystem checks. See
[the architecture record](ARCHITECTURE.md#task-6--ios-app-sandbox-and-library-compilation).

### Fix A hosted evidence

Hosted run [50478563215](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50478563215)
passed on attempt 1 for Fix A at
`96bfe0295595e79ac21440329d3b7f6c12751728`.

| Runner | Job | Duration | Result |
|---|---|---|---|
| `windows-latest` | `155755409872` | 13m24s | Passed |
| `ubuntu-latest` | `155755410120` | 6m12s | Passed |
| `macos-latest` | `155755410196` | 9m38s | Passed |

Both Unix logs explicitly report
`state::tests::private_state_releases_lease_while_duplicate_remains_open`
as passed. This run predates the iOS step.

```powershell
gh run view 50478563215 --json jobs --jq '.jobs[] | [.databaseId,.name,.startedAt,.completedAt,.conclusion] | @tsv'
gh run view 50478563215 --json headSha,attempt,conclusion
foreach ($job in 155755410120,155755410196) {
    gh run view 50478563215 --job $job --log | Select-String 'private_state_releases_lease_while_duplicate_remains_open'
}
```

### Task 6 verification on Windows

The locked iOS graphs resolved. The CRDT core excludes the kernel
without default features. The source review covered the four libraries
and both CRDT configurations. The Apple bindings in `rustix 1.1.6` and
`libc 0.2.191` expose `fstatfs` and the Darwin flags needed here.
No dependency, lockfile or audit exception changed.

```powershell
$env:CARGO_INCREMENTAL='0'
$env:CI='true'
$env:CGO_ENABLED='0'
Get-Process sialki-desktop -ErrorAction SilentlyContinue
cargo tree --locked --target aarch64-apple-ios -p sialki-proto -p sialki-pdf -p sialki-crdt -p sialki-kernel -e normal,build --prefix none
cargo tree --locked --target aarch64-apple-ios -p sialki-crdt --no-default-features -e normal,build --prefix none
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --locked -p sialki-crdt --no-default-features
cargo audit --deny warnings
cargo build-kernel-release-windows
$root=$pwd.Path
$env:SIALKI_TEST_KERNEL = Join-Path $root 'target/x86_64-pc-windows-msvc/release/sialki-kerneld.exe'
$env:SIALKI_TEST_CLI = Join-Path $root 'target/release/sialki.exe'
$env:SIALKI_TEST_GATEWAY = Join-Path $root 'target/release/sialki-mcp.exe'
$env:SIALKI_TEST_RELEASE_GATEWAY = $env:SIALKI_TEST_GATEWAY
$env:SIALKI_TEST_CLOUD = Join-Path $root 'target/release/sialki-cloud.exe'
Push-Location go
go build -trimpath -o $env:SIALKI_TEST_CLI ./cmd/sialki
go build -trimpath -o $env:SIALKI_TEST_GATEWAY ./cmd/sialki-mcp
go build -trimpath -o $env:SIALKI_TEST_CLOUD ./cmd/sialki-cloud
go vet ./...
go build ./...
go test -count=1 -v ./...
Pop-Location
git diff --check
git diff --cached --check
git --no-optional-locks -C ..\_SIALKI-CINEMA-ENGINE status --porcelain
git -C ..\_SIALKI-CINEMA-ENGINE rev-parse HEAD
```

No desktop process was running. Clippy passed. An overlapping rebuild
locked the first run's `blind_packet` executable before it could start
(Windows error 32). The complete run on the final source passed 392
tests in 42 suites including all 13 in `blind_packet`. The separate
CRDT core run passed 14 tests in two suites. Both runs had zero failures,
ignored or filtered tests. The new Windows tests cover rejection of
malformed sandbox paths and the exact private read boundary.

Cargo audit passed under the existing policy with 1662 advisories loaded
and 687 dependencies scanned. The Windows kernel release, all three Go
release builds, vet and the Go build passed. Seven packages passed 67
top level tests and 81 subtests with zero failures, skips or cached results.
Three packages had no test files.

A local Node check parsed the workflow with `yaml` and passed the new
script to Git Bash with `bash -n`. Both passed.
Removing the last step from the parsed workflow reproduced the original
workflow exactly. Both diff checks and the Law 5 review of all added
lines passed. The oracle returned empty status at
`083c7841a0a905b2de27683a9f0d8d4b87904f88` at start and finish.

### Pending verification

After owner publication, inspect the Unix state tests, the macOS direct
open regression and the final `macos-latest` step. That step runs Clippy
and builds the four libraries for `aarch64-apple-ios`, then builds CRDT
without default features. No hosted Task 6 build or device test ran here.
Verify provisioning, reads, replacement rejection and lease recovery in
the app container on a device before claiming runtime support.

## Fix A | Private state lease release

Hosted CI run `50458698663` covered the parent commit
`45a9d7ec128aa263a6321525f267e9e36a3d4091`. On attempt 1, macOS job
`155693042933` failed at `state/tests.rs:41` during immediate lease
reacquisition. The following results precede Fix A.

| Runner | Job | Duration | Result |
|---|---|---|---|
| `windows-latest` | `155699955631` | 10m56s | Passed |
| `ubuntu-latest` | `155699956131` | 6m57s | Passed |
| `macos-latest` | `155699954766` | 10m56s | Passed on attempt 2 |

The failing test was
`state::tests::private_state_lease_pins_ancestor_and_excludes_second_daemon`.
A concurrent `posix_spawn` can keep a duplicate descriptor alive on macOS.
`PrivateState::drop` now explicitly unlocks the shared file description on
Unix and the first byte at offset zero on Windows. Cleanup ignores unlock
errors. Fixture names now include a process local `AtomicU64` sequence
using `Ordering::Relaxed`.

The new Unix test keeps a clone of the lease open across destruction,
reopens immediately, checks the exact error for a competing open and
reopens again after dropping the second owner.

### Local Windows verification

`Get-Process sialki-desktop -ErrorAction SilentlyContinue` found no running
desktop process before building. All gates used `CARGO_INCREMENTAL=0`,
`CI=true` and `CGO_ENABLED=0`.

```powershell
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --locked -p sialki-crdt --no-default-features
cargo build-kernel-release-windows
$root=$pwd.Path
$env:SIALKI_TEST_KERNEL = Join-Path $root 'target/x86_64-pc-windows-msvc/release/sialki-kerneld.exe'
$env:SIALKI_TEST_CLI = Join-Path $root 'target/release/sialki.exe'
$env:SIALKI_TEST_GATEWAY = Join-Path $root 'target/release/sialki-mcp.exe'
$env:SIALKI_TEST_RELEASE_GATEWAY = $env:SIALKI_TEST_GATEWAY
$env:SIALKI_TEST_CLOUD = Join-Path $root 'target/release/sialki-cloud.exe'
Push-Location go
go build -trimpath -o $env:SIALKI_TEST_CLI ./cmd/sialki
go build -trimpath -o $env:SIALKI_TEST_GATEWAY ./cmd/sialki-mcp
go build -trimpath -o $env:SIALKI_TEST_CLOUD ./cmd/sialki-cloud
go test -count=1 -v ./...
Pop-Location
git diff --check
git diff --cached --check
```

On Windows, Clippy passed with zero warnings. The workspace passed 390
tests in 42 suites and the separate CRDT run without default features
passed 14 tests in two suites. Both recorded zero failures, ignored tests
or filtered tests. The kernel release and all three Go builds passed.
Seven Go packages passed 67 top level tests and 81 subtests, with zero
failures, skips or cached results. Three packages had no test files.
The Unix regression adds no Windows tests. See the Task 6 record above
for the subsequent Unix results.

Both diff checks and the Law 5 scan of added lines passed. The oracle
remained clean at `083c7841a0a905b2de27683a9f0d8d4b87904f88`.
The local fix was committed as `96bfe0295595e79ac21440329d3b7f6c12751728`.

## Law 5 Comment Cleanup | Hosted CI run 50451455467 and legacy Rust and Go comment wave, 2026-12-19

Commit `7f8819f` (Task 5 Desktop Studio React 19 UI polish) passed on attempt 1
across all three operating systems on hosted
[CI run 50451455467](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50451455467).

| Runner | CI job | Duration | Outcome |
|---|---:|---:|---|
| `macos-latest` | `155670316558` | 8m47s | Passed on attempt 1 |
| `ubuntu-latest` | `155670316753` | 6m7s | Passed on attempt 1 |
| `windows-latest` | `155670316809` | 13m35s | Passed on attempt 1 |

### Legacy Law 5 comment cleanup wave (`crates/` and `go/`)

Scanned all 86 non generated `.rs` files under `crates/` and all 55 non
generated `.go` files under `go/` (excluding `crates/sialki-proto/src/gen/` and
`go/gen/`) for em dashes (`U+2014`), en dashes (`U+2013`), and hyphenated prose
compounds inside comments only.

- Cleaned 31 legacy comment lines across 14 Rust files under
  `crates/sialki-kernel/` (`src/gates/causality.rs`, `src/gates/continuity.rs`,
  `src/gates/continuity_export.rs`, `src/gates/fdx.rs`,
  `src/gates/fountain.rs`, `src/gates/narrative.rs`, `src/gates/paginator.rs`,
  `src/gates/rights.rs`, `src/gates/roundtrip.rs`, `src/gates/sidecar.rs`,
  `src/journal.rs`, `tests/bible_continuity.rs`, `tests/fdx_ingest.rs`, and
  `tests/interchange.rs`).
- Verified zero em dashes, zero en dashes, and zero prose hyphenated compounds
  in comments across all 55 non generated `.go` files under `go/`.
- Preserved all technical identifiers, binary and crate names, rule IDs (`I-01`
  through `I-18`, `VOICE-01`, `LINT-HYPHEN-001`), standards (`UTF-8`,
  `Draft 2020-12`, `I-JSON`), math expressions, file paths, URLs, and CLI flags
  without altering any executable code, string literal, error message, struct
  field, test assertion, generated file, fixture, UI, desktop shell, or CI
  configuration.
- Programmatically verified `git diff -U0 -- crates go` contains 100% comment
  lines only (31 removed comment lines, 31 added comment lines, 0 non comment
  diff lines).

### Local verification results (Law 5 comment cleanup)

All local verification ran with `CARGO_INCREMENTAL=0`, `CI=true`, and
`CGO_ENABLED=0`:

- `cargo clippy --workspace --all-targets --locked -- -D warnings`: passed with
  zero warnings.
- `cargo test --workspace --locked`: passed 390 tests (0 failed, 0 ignored, 0
  filtered) across 42 test suites including all 5 doc test targets.
- `go vet ./...` and `go build ./...` inside `go/`: passed with `CGO_ENABLED=0`.
- `git diff --check`, `git diff --cached --check`, programmatic comment only
  diff audit, and Law 5 dash and hyphen scan over all modified files passed.
- Oracle `_SIALKI-CINEMA-ENGINE` verified clean at
  `083c7841a0a905b2de27683a9f0d8d4b87904f88`.

### Remaining Phase 4 and platform items

- Owner review and push of this local `main` Law 5 comment cleanup commit.
- Remaining Phase 4 work: certification deliverables and ecosystem hardening.
- Interactive native save verification on macOS and Linux before platform
  clearance.
- Approval and provisioning of a live external blind host confinement attester
  (`host-attesters.json`); until provisioned, blind finding submission fails
  closed.
- Implementation of deferred MCP gates (`dispatch_gate`, `production_plan`,
  `closure`, standalone `I-01` and `I-03`, and `VOICE-01`) and `OTIO` export.

## Task 5 | Hosted CI run 50401442820 and Desktop Studio React 19 UI polish, 2026-12-19

Commit `a8aab92` (Phase 4A universal agent skill packs) passed on attempt 1
across all three operating systems on hosted
[CI run 50401442820](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50401442820).

| Runner | CI job | Duration | Outcome |
|---|---:|---:|---|
| `macos-latest` | `155504677000` | 8m19s | Passed on attempt 1 |
| `ubuntu-latest` | `155504676905` | 6m41s | Passed on attempt 1 |
| `windows-latest` | `155504676627` | 15m9s | Passed on attempt 1 |

### Task 5 deliverable (`packages/ui/src/`)

Polished Desktop Studio UI responsiveness, draft ergonomics, finding span
navigation, and Vitest coverage strictly inside `packages/ui/src/` without
modifying `packages/ui/src/bridge.ts`, `packages/ui/src/limits.ts`,
`packages/ui/src/gen/`, `apps/desktop/src-tauri/`, `crates/`, `go/`, `proto/`,
lockfiles, CI, or fixtures.

- Added [packages/ui/src/documentIndex.ts](../packages/ui/src/documentIndex.ts)
  with memoized canonical Fountain indexing, bounded textarea row counting
  (`boundedRowCount`), `extractLineContext`, client side outline filtering
  (`filterOutline`), and binary search `GateViolation` span resolution
  (`locateFinding`) aligned with `crates/sialki-crdt` canonical line rules.
- Updated [packages/ui/src/Studio.tsx](../packages/ui/src/Studio.tsx) with
  memoized `OutlinePanel`, `Findings`, `CanonicalPreview`, and isolated
  `ImportDialog` subcomponents; React 19 `useDeferredValue` and
  `useTransition` for deferred outline search, pagination, and canonical
  preview toggles; client side outline search preserving 80 block pagination
  and stable Loro container IDs (`data-block-id`); explicit `Saved` and
  `Unsaved changes` badges with `Ctrl+Enter` / `Cmd+Enter` apply and `Escape`
  discard keyboard shortcuts; stale revision (`VECTOR`) draft preservation
  with one click `Refresh revision` recovery; and clickable `GateViolation`
  evidence span jumps (`line` / `line_end`) to matching blocks, title fields,
  or preview lines without mutating the committed document. All existing UTF8
  byte ceilings (`4 MiB` Fountain/envelope, `64 KiB` block/title, `3,110` byte
  receiver vector, `256` history IDs) remain enforced before state commit or
  serialization.
- Updated [packages/ui/src/style.css](../packages/ui/src/style.css) for the
  new outline filter, dirty draft indicators, alert bar recovery controls, and
  validation finding span layouts while preserving strict `style-src 'self'`
  CSP (zero inline `style` attributes) and App Store Guideline 3.1.3(f)
  compliance.
- Added [packages/ui/src/Studio.test.tsx](../packages/ui/src/Studio.test.tsx)
  (9 new Vitest + Testing Library tests) alongside the 9 existing tests in
  `packages/ui/tests/studio.test.tsx`, bringing total Studio UI coverage to
  18 passing tests across 2 test files.

### Local verification results (Task 5)

- `npm run typecheck` in `packages/ui/`: passed (`tsc --noEmit`, exit 0).
- `npm run test` in `packages/ui/`: 2 test files passed, 18 tests passed
  (`tests/studio.test.tsx` 9 passed, `src/Studio.test.tsx` 9 passed).
- `npm run build` in `packages/ui/`: Vite `8.4.2` built `packages/ui/dist/`
  cleanly in 156ms with zero warnings, zero inline `style=` attributes in
  `packages/ui/src/`, and zero leaked test doubles in `packages/ui/dist/`.
- `git diff --check`, `git diff --cached --check`, and Law 5 prose hygiene
  scan passed; `_SIALKI-CINEMA-ENGINE` verified clean at
  `083c7841a0a905b2de27683a9f0d8d4b87904f88`.

### Remaining Phase 4 and platform items

- Owner push of this local `main` Task 5 commit.
- Remaining Phase 4 work: certification deliverables and ecosystem hardening.
- Interactive native save verification on macOS and Linux before platform
  clearance.
- Approval and provisioning of a live external blind host confinement attester
  (`host-attesters.json`); until provisioned, blind finding submission fails
  closed.
- Implementation of deferred MCP gates (`dispatch_gate`, `production_plan`,
  `closure`, standalone `I-01` and `I-03`, and `VOICE-01`) and `OTIO` export.

## Phase 4A | Hosted CI run 50395861097 and Universal Agent Skill Packs, 2026-12-19

Commit `b3a2233` (I2 CI workflow hardening and `sialki-crdt` core isolation)
passed on attempt 1 across all three operating systems on hosted
[CI run 50395861097](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50395861097)
with zero Node 20 deprecation annotations and `CRDT core tests (no default features)`
green on every runner.

| Runner | CI job | Duration | Outcome |
|---|---:|---:|---|
| `macos-latest` | `155485536397` | 9m14s | Passed on attempt 1, zero Node 20 annotations, CRDT core isolation green |
| `ubuntu-latest` | `155485536875` | 6m22s | Passed on attempt 1, zero Node 20 annotations, CRDT core isolation green |
| `windows-latest` | `155485537052` | 13m20s | Passed on attempt 1, zero Node 20 annotations, CRDT core isolation green |

### Phase 4A deliverable (`packages/skills/`)

Authored the universal agent skill packs clean room from
`proto/sialki/cinema/v1/cinema.proto`, `go/internal/catalog/`,
`go/internal/hostconfig/`, `go/cmd/sialki/`, `go/cmd/sialki-mcp/`,
`crates/sialki-kerneld/`, and `crates/sialki-kernel/src/service/` without
modifying any Rust, Go, TypeScript, Protobuf, CI, Taskfile, audit, vendor, or
fixture files.

- Replaced the placeholder in [packages/skills/README.md](../packages/skills/README.md)
  with a pack index, installation guidance for all eight supported hosts
  (`claude-code`, `claude-desktop`, `codex-cli`, `deepseek-harness`, `opencode`,
  `cursor`, `windsurf`, `qoder`), quickstart `sialki connect` commands, and
  explicit `SOVEREIGN` and fail closed boundaries.
- Added [packages/skills/sialki-cinema-operator/SKILL.md](../packages/skills/sialki-cinema-operator/SKILL.md)
  covering `cinema_project_init`, `cinema_mode_list`, `cinema_draft_submit`,
  `cinema_gate_validate`, `cinema_canon_query`, `cinema_ledger_check`,
  `cinema_export_interchange` (Fountain/FDX `I-16`, PDF single text response
  omitting `structuredContent`, and `OTIO` `UNIMPLEMENTED`),
  `cinema_provenance_export`, and `cinema_session_close` (`SESSION_UNSETTLED`
  recovery and fail closed deferred gates).
- Added [packages/skills/sialki-cinema-blind-review/SKILL.md](../packages/skills/sialki-cinema-blind-review/SKILL.md)
  covering `cinema_packet_mint`, `cinema_packet_read`,
  `cinema_blind_review_submit`, external `sialki-mcp seat-issue` and
  `sialki-mcp seat-revoke` CLI commands, 300 second critic TTL bounds,
  `<state-dir>/host-attesters.json` (`sialki-host-confinement-v1`), and strict
  fail closed behavior (`HOST_CONFINEMENT_UNVERIFIED`) without a live attester.
- Added [packages/skills/sialki-cinema-host-connect/SKILL.md](../packages/skills/sialki-cinema-host-connect/SKILL.md)
  covering `sialki-kerneld --provision-state`, disjoint workspace and state
  directory invariants, `sialki connect` across all eight hosts over `stdio` and
  loopback Streamable HTTP (`2026-07-28`), `--dry-run`, `--backup`,
  `--remove`/`--uninstall`, `--config-path`, and `SOVEREIGN`/`HYBRID`/`LITE`
  launch rules (`cinema_mode_list` as the sole remote operation).

### Remaining Phase 4 and platform items

- Owner push of this local `main` Phase 4A commit.
- Remaining Phase 4 work: certification deliverables and ecosystem hardening.
- Interactive native save verification on macOS and Linux before platform
  clearance.
- Approval and provisioning of a live external blind host confinement attester
  (`host-attesters.json`); until provisioned, blind finding submission fails
  closed.
- Implementation of deferred MCP gates (`dispatch_gate`, `production_plan`,
  `closure`, standalone `I-01` and `I-03`, and `VOICE-01`) and `OTIO` export.

## Phase 3 Step 2 | Hosted CI verification and I2 Actions upgrade, 2026-12-19

Documentation commit `7cd0d433bf644b29dae9db119b4fa0b9ae7022c4` passed all
three operating systems on hosted
[CI run 50387327748](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50387327748).
The `macos-latest` job passed on attempt 2 after one bounded hosted runner
capacity retry; attempt 1 (`155455805562`) was cancelled before any step ran.

| Runner | CI job | Duration | Outcome |
|---|---:|---:|---|
| `macos-latest` | `155467522251` | 12m42s | Passed after one bounded runner capacity retry |
| `ubuntu-latest` | `155467525968` | 9m44s | Passed on attempt 1 |
| `windows-latest` | `155467598744` | 16m22s | Passed on attempt 1 |

### I2 CI Actions upgrade

This local `main` commit hardens `.github/workflows/ci.yml` without modifying
any Rust, Go, TypeScript, Protobuf, Taskfile, audit configuration, vendor or
fixture files.

- Added minimal top level `permissions: contents: read` and set
  `persist-credentials: false` on `actions/checkout`.
- Replaced deprecated `bufbuild/buf-setup-action@v1` with
  `bufbuild/buf-action` configured with `version: 1.76.0`,
  `setup_only: true` and `github_token: ${{ secrets.GITHUB_TOKEN }}`.
- Upgraded Node runtime actions to Node 24 releases and pinned all six remote
  actions to verified 40 character commit SHAs with trailing version comments.
- Preserved every matrix runner (`windows-latest`, `macos-latest`,
  `ubuntu-latest`) and every existing verification step, including Buf lint,
  three language drift check, Studio UI, Linux WebView, Clippy deny warnings,
  Rust workspace tests (`CI=true`), pure Go vet and build purity check,
  release binaries, uncached pure Go tests (`-count=1`) and uncached Go race
  tests (`-count=1`).
- Added `cargo test --locked -p sialki-crdt --no-default-features` with
  `CI=true` alongside the workspace Rust tests so pure Rust CRDT core
  isolation runs on all three platforms.

| Action | Previous ref | Resolved ref | Pinned 40 character commit SHA |
|---|---|---|---|
| `actions/checkout` | `v4` | `v7.0.1` | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| `actions/setup-go` | `v5` | `v7.1.0` | `d8cbb8045d7f43706b9177cceb36c1f91a6644d5` |
| `bufbuild/buf-action` | `bufbuild/buf-setup-action@v1` | `v1.7.0` | `37ac33d8960807670a6e9719080e885197b09cc6` |
| `dtolnay/rust-toolchain` | `stable` | `stable` | `e3de266d830a87de7ef0d2a8fd0427848d6e58f1` |
| `Swatinem/rust-cache` | `v2` | `v2.9.3` | `d1527c8f67ef9af357290475d4af4b0fab8f12e0` |
| `actions/setup-node` | `v4` | `v7.2.0` | `8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce` |

### Local verification

- `git status --short` touched only `.github/workflows/ci.yml`,
  `docs/HANDOFF.md` and `docs/ARCHITECTURE.md`.
- `.github/workflows/ci.yml` parsed cleanly as YAML and every `uses:` commit
  SHA matched the upstream release tag or branch verified through `gh api`
  (including dereferencing the annotated `Swatinem/rust-cache` `v2.9.3` tag).
- `git diff --check` and the Law 5 PowerShell regex scan over added lines in
  all three modified files reported zero whitespace or prose dash violations.
- Oracle `_SIALKI-CINEMA-ENGINE` remained clean at
  `083c7841a0a905b2de27683a9f0d8d4b87904f88`.
- Not done yet: pushing this local `main` commit and observing hosted three
  OS CI on the upgraded workflow, interactive native save verification on
  macOS and Linux, and Phase 4 work.

## Phase 3 Step 2 | Local remediation on Windows, 2026-12-19

Audit baseline `74c6e5f7f4ae4bd163ed1aeecaa00c99460fb0c3`.
Studio implementation `ffce4aaf27d8fd47f98c9ec93db9800d9be0491e`.
Remediation parent `474e91ecb3f1952ff68224e7f01c564e50935362`.
Verified code `17d0534e28622b8ff19c03ffae7d7cdb48f721d2`.
The following documentation commit completes this wave on local `main`.
The owner controls the push. No hosted CI, Actions upgrades (I2), Phase 4
work or payment UI was included.

### Current contract and corrections

1. Build the production UI before the shell. `task test-rust` now does
   this. CI already prepares the UI and installs Linux WebKitGTK headers.
   Windows local results do not establish hosted or Unix results.
   Law 2 allows the system WebView stack, including WebView2, WKWebView
   and WebKitGTK. The four DLL checks cover the kernel and three Go
   executables. They do not cover the desktop WebView.
2. Studio accepts raw Protobuf up to 6 MiB. The permit begins at the
   borrowed command body, after possible WebView and Tauri buffering.
   Only local IPC endpoints are allowed for connections. Styles must come
   from the app. React DOM production code contains references to
   `__REACT_DEVTOOLS_GLOBAL_HOOK__` (I3). No Studio hook or mock is
   installed. DevTools are disabled. There was no traffic capture.
3. The oracle decision hash is unchanged. The timestamp is part of the
   service hash. MCP schema `1.1.0` omits the optional end even with
   default values enabled. Studio schema `2.0.0` hashes the end as zero
   for unlocated evidence. FDX spans describe opening tags. See
   [ARCHITECTURE.md](ARCHITECTURE.md) for the exact rules.
4. The older Blob preview did not prove a disk save. Studio now writes
   PDF, Fountain or FDX under `Sialki Studio Exports` in the user's home
   folder. Only Rust selects names, prepares bytes and hashes the output.
   The Windows integration suite verified file bytes, digest, collision
   refusal and junction rejection. The session itself is volatile.
   Export a trusted snapshot before closing or replacing a script.

### Observed verification

| Check | Result |
|---|---|
| Free space on C at entry | 15,490,560,000 bytes, 14.43 GiB |
| Buf 1.76.0 | Lint and generation passed. Zero tracked or untracked drift across all four paths |
| npm and Vite | 110 packages installed, 111 audited, zero vulnerabilities, types passed, 9 tests passed, 88 modules built |
| Cargo audit | 1,662 advisories loaded, 687 dependencies scanned, exit 0 with warnings denied and yank checks enabled |
| Clippy and builds | All targets passed. Desktop debug build and Windows release kernel built |
| Rust workspace with CI enabled | 390 passed, zero ignored, including 3 desktop unit tests and 7 desktop integration tests |
| CRDT without default features | 14 passed, zero ignored, counted separately |
| Go | Vet and build passed. Zero dependencies with cgo files. 148 tests and subtests passed, zero skipped or cached |
| Release binaries | Four DLL checks passed. All three Go build records show `CGO_ENABLED=0` |
| Billing stress | 20 passes each for TestLifecycle and TestLifecycleWindowsReopen. The latter ran 640 open and close cycles with 20 linked file controls |
| Integrity | 19 local fixture hashes matched. Frozen report source, fixtures, audit configuration and vendor patches unchanged from `74c6e5f`. Workflow unchanged from `474e91e` |

The original billing failure at the old `billing_test.go:127` did not
recur. Its cause remains unknown. Internal reason codes distinguish
verification stages while callers receive the same generic error.
No ACL relaxation or retry was added. Early native save tests exposed
a Windows sharing conflict and missing metadata access. The fixed code
uses an exclusive staging handle with attribute access and renames
within the same directory. The initial registry check timed out during
the yank query. The complete audit then succeeded with a longer timeout.

### Windows measurements

A temporary test harness drove the actual Vite UI in the debug desktop
binary with isolated WebView2 profiles. It timed synthetic DOM input,
button activation and animation frames with `performance.now()`. It
polled completion at roughly 80 ms intervals. These are observations
from individual runs. The harness was removed before the final build.
The memory numbers are Windows `PeakWorkingSet64` for the native process
and the largest individual WebView2 child through each operation in
separate fresh sessions. They are neither aggregate nor private memory.

| Workload | Native peak | Largest child peak | Timing |
|---|---|---|---|
| 4,194,304 byte Fountain, 64 lines of 21,845 copies of U+6625 and LF | 129,519,616 B | 190,402,560 B | Input through two frames 314.3 ms. Replace and validate 3,209.8 ms. Frame gap p95 10.1 ms, maximum 40.1 ms |
| 500 page PDF, 499 repetitions of `Rain.\n\n===\n\n` then `Rain.\n` | 90,230,784 B | 112,791,552 B | Save 778.3 ms. Eight drawer clicks to verified state at the next frame, maximum 12.4 ms. Frame gap p95 11.3 ms, maximum 15.7 ms |

The 371,310 byte PDF reached the page cap, below the artifact byte cap.
Independent SHA-256 on disk matched the UI receipt
`c9289fc23344d9458bcac1f771bdca3b8a3dd96e0ea2b8c37e01420fe752365a`.
The equal size ASCII input with 65,535 letters and LF per line hit the
separate Loro memory limit. The prior 5,994 byte script remained active.
Large text input still has visible latency. No universal frame budget,
device performance, signing, mobile support or store approval is claimed.

### Reproduction

Close Studio before building on Windows. The commands below reproduce
the local gates from the root. The stress command runs separately.
Regeneration was compared to the staged bindings before the code commit.

```powershell
Get-PSDrive C
$env:CARGO_INCREMENTAL = '0'
$env:CI = 'true'
$env:CGO_ENABLED = '0'
Push-Location proto
buf lint
buf generate
Pop-Location
git diff --exit-code -- proto crates/sialki-proto/src/gen go/gen packages/ui/src/gen
git ls-files --others --exclude-standard -- proto crates/sialki-proto/src/gen go/gen packages/ui/src/gen
Push-Location packages/ui
npm ci
npm run typecheck
npm run test
npm run build
Pop-Location
$env:CARGO_HTTP_TIMEOUT = '120'
cargo audit --deny warnings
git diff --exit-code 74c6e5f -- .cargo/audit.toml vendor/ crates/sialki-kernel/src/gates/report.rs testdata/
git diff --exit-code 474e91e -- .github/workflows/ci.yml
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --locked -p sialki-crdt --no-default-features
cargo test --workspace --locked
cargo build -p sialki-desktop --locked
cargo build-kernel-release-windows
$root=$pwd.Path
$env:SIALKI_TEST_KERNEL = Join-Path $root 'target/x86_64-pc-windows-msvc/release/sialki-kerneld.exe'
$env:SIALKI_TEST_CLI = Join-Path $root 'target/release/sialki.exe'
$env:SIALKI_TEST_GATEWAY = Join-Path $root 'target/release/sialki-mcp.exe'
$env:SIALKI_TEST_RELEASE_GATEWAY = $env:SIALKI_TEST_GATEWAY
$env:SIALKI_TEST_CLOUD = Join-Path $root 'target/release/sialki-cloud.exe'
Push-Location go
go vet ./...
go build ./...
go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./...
go build -trimpath -o $env:SIALKI_TEST_CLI ./cmd/sialki
go build -trimpath -o $env:SIALKI_TEST_GATEWAY ./cmd/sialki-mcp
go build -trimpath -o $env:SIALKI_TEST_CLOUD ./cmd/sialki-cloud
go test -count=1 -v ./...
go test -count=20 -v ./internal/billing -run '^TestLifecycle(WindowsReopen)?$'
Pop-Location
git diff --check
git diff --cached --check
git diff --check 74c6e5f HEAD
git diff -U0 474e91e -- docs apps packages/ui crates go proto Taskfile.yml | Where-Object { $_ -match '^\+.*[\u2013\u2014]|^\+.*[A-Za-z]-[A-Za-z]' }
git --no-optional-locks -C ../_SIALKI-CINEMA-ENGINE status --porcelain
git --no-optional-locks -C ../_SIALKI-CINEMA-ENGINE rev-parse HEAD
```

Check each local path in column three of
`testdata/golden-083c784/MANIFEST.sha256` with `Get-FileHash -Algorithm SHA256`.
The Law 5 review found no new authored prose violations. Five Go binding
index comments retain the original generator wording with updated
indices. Editing them would cause Buf drift. The only Git exception for
a final blank line is `packages/ui/src/gen/sialki/cinema/v1/cinema_pb.ts`.
The two inherited proto comments are corrected in source and bindings.

The oracle pin is `083c7841a0a905b2de27683a9f0d8d4b87904f88`. Check the
pin and porcelain status at session entry and exit. The only oracle
operations in this wave are the two read only Git queries above.

## Phase 3 Step 2 | Historical verification on 2026-12-13

Base `74c6e5f7f4ae4bd163ed1aeecaa00c99460fb0c3`.
Implementation `ffce4aaf27d8fd47f98c9ec93db9800d9be0491e`.

The workspace locks Tauri 2.13.0, tauri-build 2.8.0, tauri-runtime 2.13.1,
tauri-runtime-wry 2.13.0, Wry 0.58.2 and Loro 1.19.1. The npm lock
pins @tauri-apps/api 2.13.0, React and React DOM 19.3.1, TypeScript
6.0.3, Vite 8.4.2, Vitest 4.1.12, Testing Library React 16.3.3
and @bufbuild/protobuf 2.17.0.

This entry records the original implementation before audit. Its build
instructions and measurements apply to that revision only.

Build the UI before checking or testing the Rust workspace. Open
`target/debug/sialki-desktop.exe` after building it. Close Studio
before rebuilding or testing because Windows locks the executable.
The app starts offline with a new document. Export a snapshot to
keep history before closing or replacing it. Use trusted data only.
The new contract and commands cover title and block edits, validation,
manual sync, history previews and PDF, Fountain and FDX export.
See [ARCHITECTURE.md](ARCHITECTURE.md) for command limits and trust.

Windows results at the implementation revision

| Check | Observed result |
|---|---|
| Disk at entry | 18,319,687,680 bytes free on C, 17.06 GiB |
| npm ci, strict types, Vite | Passed, zero npm vulnerabilities, 86 modules |
| Vitest | 5 passed, 0 skipped |
| Buf lint and generation | Passed, no drift in Rust, Go or TypeScript |
| Clippy, desktop check and debug build | Passed with the production bundle |
| Workspace | 386 passed, 0 ignored, including 3 desktop unit and 5 integration tests |
| CRDT without default features | 14 passed, 0 ignored |
| Cargo audit | Passed, 687 dependencies, 1641 advisories loaded, yanked checks enabled, unchanged ignores |
| Windows release kernel | Passed with static CRT |
| Pure Go | Vet and build passed, empty cgo list, 147 passed including subtests, 0 skipped, 0 cached |
| DLL checks | Passed for sialki-kerneld, sialki-mcp, sialki and sialki-cloud |
| Git and Law 5 | No new prose dash violations or whitespace errors after the generator rule |

The native Windows smoke test showed SOVEREIGN, a numeric peer and
an I-16 result. Applying one block with a scene heading and action
updated the outline. PDF export showed one page, a Blob link in the UI and
digest `13fc92b4442799b2638657fb1dc5c394ffa44a7005876af3469a6e5c344e4425`.
No file save, traffic capture, frame timing, device testing, macOS,
Linux, iOS, signing or store review was performed. The UI has safe
area padding and a narrow layout. Native mobile behavior is unverified.

The first Go run failed TestLifecycle on private file verification
at billing_test.go:127. The uncached rerun passed all 147 with the
same binaries and no Go logic changes. A further clean build of all
four executables at `ffce4aa` also passed all 147. The cause of
the first failure remains unresolved.
An early desktop check lacked the Vite assets and exposed a digest
format error. The shell now uses the kernel hash helper. Two UI test
failures led to distinct control labels and dialog error handling.
A workspace rerun hit a locked executable during native inspection.
Closing the test window allowed the complete suite to pass.

Buf emitted protoc-gen-es 2.17.0 with a final blank separator.
Only the generated `packages/ui/src/gen/sialki/cinema/v1/cinema_pb.ts` has the Git blank line at EOF
exception. Regeneration remains byte exact. The Tauri manifest uses
the stable 2.8.0 build helper paired with 2.13.0. An unversioned
metadata query cached a prerelease helper during discovery. It is
absent from the workspace dependency graph.

Reproduction commands from the repository root in PowerShell

```powershell
Get-PSDrive C
$env:CARGO_INCREMENTAL = '0'
$env:CI = 'true'
$env:CGO_ENABLED = '0'
Push-Location proto
buf lint
buf generate
Pop-Location
git diff --exit-code -- proto crates/sialki-proto/src/gen go/gen packages/ui/src/gen
git ls-files --others --exclude-standard -- proto crates/sialki-proto/src/gen go/gen packages/ui/src/gen
Push-Location packages/ui
npm ci
npm run typecheck
npm run test
npm run build
Pop-Location
cargo audit --deny warnings
git diff --exit-code 74c6e5f -- .cargo/audit.toml
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo check -p sialki-desktop --locked
cargo build -p sialki-desktop --locked
cargo test --locked -p sialki-crdt --no-default-features
cargo test --workspace --locked
cargo build-kernel-release-windows
$root=$pwd.Path
$env:SIALKI_TEST_KERNEL = Join-Path $root 'target/x86_64-pc-windows-msvc/release/sialki-kerneld.exe'
$env:SIALKI_TEST_CLI = Join-Path $root 'target/release/sialki.exe'
$env:SIALKI_TEST_GATEWAY = Join-Path $root 'target/release/sialki-mcp.exe'
$env:SIALKI_TEST_RELEASE_GATEWAY = $env:SIALKI_TEST_GATEWAY
$env:SIALKI_TEST_CLOUD = Join-Path $root 'target/release/sialki-cloud.exe'
Push-Location go
go vet ./...
go build ./...
go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./...
go build -trimpath -o $env:SIALKI_TEST_CLI ./cmd/sialki
go build -trimpath -o $env:SIALKI_TEST_GATEWAY ./cmd/sialki-mcp
go build -trimpath -o $env:SIALKI_TEST_CLOUD ./cmd/sialki-cloud
go test -count=1 -v ./...
Pop-Location
git diff --check
git diff --cached --check
git diff --check 74c6e5f HEAD
git diff -U0 74c6e5f -- docs apps packages/ui/src crates proto | Where-Object { $_ -match '^\+.*[\u2013\u2014]|^\+.*[A-Za-z]-[A-Za-z]' }
git --no-optional-locks -C ../_SIALKI-CINEMA-ENGINE status --porcelain
git -C ../_SIALKI-CINEMA-ENGINE rev-parse HEAD
```

The oracle remained clean at `083c7841a0a905b2de27683a9f0d8d4b87904f88`.
Audit from `74c6e5f` through the local tip. The owner controls the push.

## Phase 3 Step 1 | Offline collaboration and studio

Base `d400fd51bd9cccbe3f225bade8ddf07aebc75d08`.
Implementation `f29cafb0bde42f21d63188343fc30d7ec7b50b52`.
Audit baseline `4c0d4bb8696619ccc4cbbdab7b9bd9d75e4f186e`.
Clearance fixes `6c1fc42e6959cae6af6850e737bebc2bcc83802d`.

All three Step 1 findings are closed locally. Staged edits, snapshots
and updates check the title boundary and deterministic mergeable text
IDs. Studio compares parsed title text and spans with the projection.
Use `checkout_ids` for raw IDs before Loro collapses duplicates. Checkout
rejects redundant ancestors. The single PDF worker can retry a failed
spawn and recover after disconnection without expanding the queue.
Seven new regressions cover admission, rollback, history and recovery.

`sialki-crdt` adds Loro 1.19.1 snapshots, incremental sync, deterministic
Fountain projection, stable block IDs, explicit commits, forks and read
only history. The default studio feature adds kernel validation and a
bounded PDF worker with a 4 MiB stack. ADR-05 describes the format and
limits. See `vendor/README.md` for the two manifest patches required by
the denied warnings policy. The audit configuration and proto contract
did not change. All 26 vendored Rust source files matched the extracted
archives allowing only Git line ending normalization. Neither patch
changed during clearance.

Local Windows gates passed. Buf showed no tracked or untracked drift.
Clippy denied warnings. All 378 workspace tests passed with zero ignores,
including 20 studio and collaboration tests. All 14 core tests also passed
without default features. Cargo audit passed with yanked checks enabled.
The static CRT release built. Go vet and build passed. The cgo package
list was empty. All 147 Go tests and subtests passed with zero skips or
cached results. TestReleaseBinaryDependencies passed for the current
release kernel and three rebuilt Go executables. Law 5 and Git
whitespace checks passed. Local race tests
and other operating systems were outside the Windows matrix.

Windows verification used the default TEMP and the following commands.
C had 18.66 GB free at entry. No clean was needed.

```powershell
Get-PSDrive C
$env:CARGO_INCREMENTAL = '0'
$env:CI = 'true'
$env:CGO_ENABLED = '0'
cargo fmt -p sialki-crdt
cargo test --locked -p sialki-crdt
Push-Location proto
buf lint
buf generate
Pop-Location
git status --porcelain --untracked-files=all -- proto crates/sialki-proto/src/gen go/gen
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --locked -p sialki-crdt --no-default-features
git diff --exit-code 4c0d4bb -- .cargo/audit.toml Cargo.lock Cargo.toml vendor
cargo audit --deny warnings
cargo build-kernel-release-windows
$root=(Get-Location).Path
$env:SIALKI_TEST_KERNEL = Join-Path $root 'target/x86_64-pc-windows-msvc/release/sialki-kerneld.exe'
$env:SIALKI_TEST_CLI = Join-Path $root 'target/release/sialki.exe'
$env:SIALKI_TEST_GATEWAY = Join-Path $root 'target/release/sialki-mcp.exe'
$env:SIALKI_TEST_RELEASE_GATEWAY = $env:SIALKI_TEST_GATEWAY
$env:SIALKI_TEST_CLOUD = Join-Path $root 'target/release/sialki-cloud.exe'
Push-Location go
go vet ./...
go build ./...
go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./...
go build -trimpath -o $env:SIALKI_TEST_CLI ./cmd/sialki
go build -trimpath -o $env:SIALKI_TEST_GATEWAY ./cmd/sialki-mcp
go build -trimpath -o $env:SIALKI_TEST_CLOUD ./cmd/sialki-cloud
go test -count=1 -v ./...
Pop-Location
git diff --check
git diff --cached --check
git diff -U0 4c0d4bb -- crates/sialki-crdt docs/ARCHITECTURE.md docs/HANDOFF.md | Where-Object { $_ -match '^\+.*[\u2013\u2014]|^\+.*[A-Za-z]-[A-Za-z]' }
git --no-optional-locks -C ../_SIALKI-CINEMA-ENGINE status --porcelain
git -C ../_SIALKI-CINEMA-ENGINE rev-parse HEAD
```

The oracle remained clean at `083c7841a0a905b2de27683a9f0d8d4b87904f88`.
No iOS build, device measurements, desktop shell, UI, skill packs or
OTIO work. The owner will push local `main`. Hosted CI is pending.

## Phase 2 Step 2 | Ledger v2 and private file checks

Base `be9fced9133dfc080ced90b0b09ba67536ed9442`.
Implementation `f3af643ebcdbbf8ca96ab580409cb7245a21f683`.

[CI run 49022257040](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/49022257040)
passed all three jobs. Logs showed zero Rust ignores, Go skips or
cached Go results. Counts include Go subtests.

| Runner | Rust | Pure Go | Go race |
| --- | ---: | ---: | ---: |
| Windows | 358 | 147 | 147 |
| Ubuntu | 358 | 147 | 147 |
| macOS | 358 | 154 | 154 |

Only a newly created ledger initializes schema v2. Existing ledgers
must carry the version marker and matching business and indexes.
Startup rejects old databases before the relay listens. Preserve the
original and reconcile authoritative Dodo Payments history into a fresh
v2 ledger before enabling traffic. See [recovery instructions](ARCHITECTURE.md#ledger-retention-and-recovery).

Unresolved denials and subscription states have no age limit. Tests
fill all 50000 pending slots with denials aged 401 days, verify HTTP 503
and rollback, then link one payment, verify revocation and retry.
Fresh initialization, refusal without changing historical bytes,
restart, a live snapshot and concurrent pause ordering are covered.
Unix requires exact 0600 files and 0700 private directories. macOS
also rejects extended ACL entries, including inherited deny entries.

Local Windows verification used default TEMP, `CI=true`,
`CARGO_INCREMENTAL=0` and `CGO_ENABLED=0`. All 358 Rust tests and
147 Go tests and subtests passed with zero ignores, skips or cached
Go results. No generated drift or cgo packages were found. Race
testing runs in CI. Commands below start at the repository root.

```powershell
$env:CARGO_INCREMENTAL = '0'
$env:CI = 'true'
$env:CGO_ENABLED = '0'
Push-Location proto
buf lint
buf generate
Pop-Location
git status --porcelain --untracked-files=all -- proto crates/sialki-proto/src/gen go/gen
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo audit --deny warnings
cargo build-kernel-release-windows
$root = (Get-Location).Path
$env:SIALKI_TEST_KERNEL = Join-Path $root 'target/x86_64-pc-windows-msvc/release/sialki-kerneld.exe'
$env:SIALKI_TEST_CLI = Join-Path $root 'target/release/sialki.exe'
$env:SIALKI_TEST_GATEWAY = Join-Path $root 'target/release/sialki-mcp.exe'
$env:SIALKI_TEST_RELEASE_GATEWAY = $env:SIALKI_TEST_GATEWAY
$env:SIALKI_TEST_CLOUD = Join-Path $root 'target/release/sialki-cloud.exe'
Push-Location go
go test -count=1 -v ./internal/billing
go vet ./...
go build ./...
go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./...
go build -trimpath -o $env:SIALKI_TEST_CLI ./cmd/sialki
go build -trimpath -o $env:SIALKI_TEST_GATEWAY ./cmd/sialki-mcp
go build -trimpath -o $env:SIALKI_TEST_CLOUD ./cmd/sialki-cloud
go test -count=1 -v ./...
Pop-Location
git diff --cached --check
gh run watch 49022257040 --exit-status --interval 30 --compact
gh run view 49022257040 --log
git --no-optional-locks -C ../_SIALKI-CINEMA-ENGINE status --porcelain
git -C ../_SIALKI-CINEMA-ENGINE rev-parse HEAD
```

F1 through F6 are closed for Phase 2 Step 2. The oracle remained
clean at `083c7841a0a905b2de27683a9f0d8d4b87904f88`. No deployment,
live billing or Phase 3 work occurred. Next step is separate approval
of the Phase 3 scope.

## Phase 2 Step 2 | Earlier remediation before schema v2

Implementation `92da28e732ce4d8d380b94fb2cb8d798f1579470` on base
`7e241aaf0846e3ca14da3e7985237211619ea52e` passed
[CI run 49017785852](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/49017785852).
Each platform passed 358 Rust tests. Go tests and subtests passed in
both ordinary and race runs with 140 per run on Windows, 139 on
Ubuntu and 143 on macOS. Zero Rust ignores, Go skips or cached Go
results.

Both config paths and bbolt now use verified private handles. Payment
IDs on subscription events resolve pending denials. Pause revokes
access and unpause requires a valid grant. Bearer verification scans
every digest. Both hops enforce 24 hours and strict config encoding.
The v2 rules above supersede the original automatic upgrade.

Local Windows verification used default TEMP, CI=true for tests,
CARGO_INCREMENTAL=0 throughout Cargo and CGO_ENABLED=0 throughout Go.
The following passed with 358 Rust and 140 Go passes, zero ignored or
skipped tests, zero cached Go results, no cgo packages and no generated
drift. The three Go releases imported only kernel32.dll. Race testing
ran in CI. Use the release environment paths in the previous entry.

```text
# proto/
buf lint
buf generate
# repository root
git status --porcelain --untracked-files=all -- proto crates/sialki-proto/src/gen go/gen
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo audit --deny warnings
cargo build-kernel-release-windows
# go/
go test -count=1 ./internal/billing ./internal/cloud ./internal/hostconfig
go vet ./...
go build ./...
go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./...
go build -trimpath -o $env:SIALKI_TEST_CLI ./cmd/sialki
go build -trimpath -o $env:SIALKI_TEST_GATEWAY ./cmd/sialki-mcp
go build -trimpath -o $env:SIALKI_TEST_CLOUD ./cmd/sialki-cloud
go test -count=1 -v ./...
# repository root
git diff --cached --check
gh run watch 49017785852 --exit-status --interval 30 --compact
gh run view 49017785852 --log
git --no-optional-locks -C ../_SIALKI-CINEMA-ENGINE status --porcelain
git -C ../_SIALKI-CINEMA-ENGINE rev-parse HEAD
```

Oracle clean at `083c7841a0a905b2de27683a9f0d8d4b87904f88`.
The subsequent audit identified the three issues addressed above.
No deployment, live billing, Phase 3 or oracle changes.

## Phase 2 Step 2 | Remote relay and entitlements

Base `720726e`. The Go gateway defaults to SOVEREIGN. Explicit HYBRID
and LITE launches can relay only `cinema_mode_list`. See Privacy Modes in
[ARCHITECTURE.md](ARCHITECTURE.md) for the credential contract, signed
consent, TLS boundary and Dodo ledger recovery requirements. CI builds
and inspects the cloud release alongside the other three binaries.
No protobuf changes, live payment events, deployment, inference, desktop
or CRDT work. The next gate is the read only security audit.

Windows verification used the default TEMP and `CARGO_INCREMENTAL=0`.
From `proto/`, `buf lint` and `buf generate` passed. From the root,
`git status --porcelain --untracked-files=all -- proto crates/sialki-proto/src/gen go/gen`
returned no drift. The following passed with `CI=true`:

```text
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo audit --deny warnings
cargo build-kernel-release-windows
```

Rust passed 358 tests with zero ignored. From `go/` with `CGO_ENABLED=0`:

```text
go mod tidy
go vet ./...
go build ./...
go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./...
go build -trimpath -o ../target/release/sialki.exe ./cmd/sialki
go build -trimpath -o ../target/release/sialki-mcp.exe ./cmd/sialki-mcp
go build -trimpath -o ../target/release/sialki-cloud.exe ./cmd/sialki-cloud
go test -count=1 -v ./...
```

Set `SIALKI_TEST_KERNEL` to the release daemon under
`target/x86_64-pc-windows-msvc/release` and `SIALKI_TEST_CLI`,
`SIALKI_TEST_GATEWAY`, `SIALKI_TEST_RELEASE_GATEWAY` and `SIALKI_TEST_CLOUD`
to the matching absolute release paths. No cgo packages were listed.
All 124 tests and subtests passed with no skips or cached results. Each
Go release imported only `kernel32.dll`. Race tests run in CI. The
oracle was clean at `083c784`.

Implementation `d66e6089cda082253551f815cbeaa67fc329962e` passed
[CI run 49009001734](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/49009001734).
Verified with `gh run watch 49009001734 --exit-status --interval 30`
and `gh run view 49009001734 --log`. Both `go test -count=1 -v ./...`
and `go test -race -count=1 -v ./...` passed the release dependency
checks for all four binaries on each runner. The logs showed zero Rust
ignores, Go skips or cached Go results.

| Runner | Rust | Pure Go | Go race |
|---|---:|---:|---:|
| Windows | 358 | 124 | 124 |
| Ubuntu | 358 | 123 | 123 |
| macOS | 358 | 127 | 127 |

## Phase 2 Step 1 | PDF export hardening

The implementation at `19f292d` follows `653ec13`. It embeds Typst 0.15.1
and DejaVu Sans Mono. The world denies other source, file, package and
font lookups. The document clock and PDF creation timestamp are fixed.
US Letter layout uses 55 lines per page. The title page is unnumbered.

The renderer quotes every field. Flat Typst blocks replace binary addition
for multiline content and dual dialogue. Before source generation it limits
each element and each consecutive dual run to 4,096 segments, total text
to 4 MiB and body elements to 20,000. Up to 32 title fields must fit the
estimated title page including its offset, gaps and wrapping. Admission
counts that page, explicit breaks, block spacing and column widths toward
500 pages. Generated source is capped at 8 MiB before compilation. Actual
pages and output bytes remain limited to 500 and 4 MiB. A serialized
render clears the global memoization cache on every return, including
errors. This bounds cache lifetime without promising a fixed process size.

The deterministic ID hashes the generated source. The change in syntax
changed the sample digest from `215ecf80` to `f7c252b7` (prefixes).
The initial focused run detected the change. Layout, text and repeatability
checks passed before the new digest was pinned. The renderer suite includes
1,024 explicit line breaks, a large dual run, rejection of excess segments,
break bursts, title overflow, escaped source expansion and a cache observer
in `crates/sialki-pdf/tests/cache.rs`.

The Rust daemon and Go client each allow 64 MiB. A full PDF uses 4,194,451
bytes in a protobuf response. Its base64 text uses 5,592,408 bytes. Two
copies would exceed the 8 MiB bridge limit. PDF clients must read the
complete JSON from the single text result. Only PDF omits the duplicate
`structuredContent`. The gateway regression uses the actual HTTP bridge
response limiter and checks the encoded line against 6 MiB. The process
test exports the same draft with a chair token, closes the session and
requires denial with that exact token. It retains public and critic
denial coverage. OTIO still returns `UNIMPLEMENTED`.

### Dependency exceptions

Reassess all eight exceptions whenever dependencies or renderer features
change. Cargo checks the current index for yanked crates. Advisory IDs
apply across the workspace, so verify the dependency paths again on every
update. The kernel uses `quick-xml 0.41.0` for FDX.

| RustSec ID | Scope of the accepted risk |
|---|---|
| `RUSTSEC-2026-0194` | Duplicate attribute checks in `quick-xml 0.38.4` via `hayagriva` and `citationberg`. The fixed template accepts no citation style XML. |
| `RUSTSEC-2026-0195` | Namespace allocation in that same XML reader. No screenplay text reaches the citation style loader. |
| `RUSTSEC-2025-0141` | Unmaintained `bincode`. The template accepts no serialized assets. |
| `RUSTSEC-2024-0436` | Unmaintained `paste` macro used during compilation. |
| `RUSTSEC-2026-0206` | Unmaintained `rustybuzz` shapes screenplay text at runtime with the trusted embedded font. |
| `RUSTSEC-2026-0192` | Unmaintained `ttf-parser` parses trusted embedded font data at runtime. The world exposes only DejaVu Sans Mono. |
| `RUSTSEC-2024-0449` | Unmaintained `unsafe-libyaml`. The template accepts no bibliography or YAML input. |
| `RUSTSEC-2024-0320` | Unmaintained `yaml-rust`. Screenplays cannot supply syntax definitions or invoke YAML loaders. |

### Local verification on Windows

The initial unrestricted build at `19f292d` exhausted the paging file.
Development dependencies and test binaries now omit debug information.
Release settings are unchanged. Verification used the default `TEMP`,
`CARGO_INCREMENTAL=0`, `CGO_ENABLED=0`, `CI=true`, no manual `RUSTFLAGS`
and no manual Cargo job limit.

| Command | Observed result |
|---|---|
| `buf lint` and `buf generate` in `proto/`, then `git status --porcelain --untracked-files=all -- proto crates/sialki-proto/src/gen go/gen` | Passed with no drift |
| `cargo test --locked -p sialki-pdf --quiet` | 21 passed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Passed |
| `cargo test --workspace --locked` | 358 passed, zero failed, ignored or filtered |
| `cargo audit --deny warnings` | Passed with the eight documented exceptions, 386 locked dependencies and yanked crate detection enabled |
| `cargo build-kernel-release-windows` | Passed with static CRT |
| `go vet ./...` and `go build ./...` in `go/` | Passed |
| `go build -trimpath -o ../target/release/sialki-mcp.exe ./cmd/sialki-mcp` and `go build -trimpath -o ../target/release/sialki.exe ./cmd/sialki` | Fresh gateway and CLI |
| `go test -count=1 -v ./...` | 44 tests and 53 subtests passed, zero skips or cached results. DLL checks passed. The maximum PDF JSON line measured 5,592,793 bytes. |

The process suite used absolute paths. `SIALKI_TEST_KERNEL` selected
`target/x86_64-pc-windows-msvc/release/sialki-kerneld.exe`.
`SIALKI_TEST_GATEWAY` and `SIALKI_TEST_RELEASE_GATEWAY` selected
`target/release/sialki-mcp.exe`. `SIALKI_TEST_CLI` selected
`target/release/sialki.exe`. The race suite runs in CI.

### Phase 2 Step 1 verification

The renderer and export wiring landed in
`19f292dcf52841dfa827be5a9478ebbc4dbc9a20`. The resource, dependency,
linker, transport and authorization fixes landed in
`6a47a896a01c32fd6ad9a3941d7595afb20e4910`.
[CI run 49001147480](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/49001147480)
passed every step of `.github/workflows/ci.yml` on that revision.
The Go columns show tests and subtests separately.

| Runner | Rust tests | Pure Go tests | Pure Go subtests | Race tests | Race subtests |
|---|---:|---:|---:|---:|---:|
| `windows-latest` | 358 | 44 | 53 | 44 | 53 |
| `ubuntu-latest` | 358 | 43 | 53 | 43 | 53 |
| `macos-latest` | 358 | 44 | 56 | 44 | 56 |

Each job passed Buf lint and regeneration, Clippy, Rust tests, Go vet,
the pure Go build, release packaging and both process suites. The logs
show zero ignored or filtered Rust tests, zero Go skips and zero cached
Go results. Both Go suites used `-count=1`. Only the race suite enabled
cgo. The maximum PDF round trip preserved every byte in all six Go runs.

### Next step

Phase 2 Step 1 is cleared. Await separate instructions for Phase 2 Step 2.
No cloud relay, payment or CRDT work was done in this step.

## Current State (2026-12-12)

The final Phase 1 Step 4 changes on `main` are in
`a666fc3479e2c38a6e5bae18eedef3966d4d3e5d`, based on
`b3bb809950cc79fc28d2c3b3413dc37781bbee22`. The scope is limited to
three residual findings and their regression tests.

* **2. State separation.** Compare the suffixes below a verified shared
  directory in both directions. The test supplies the unresolved
  components directly so filesystem case handling cannot mask a failure.
* **4. OpenCode.** An existing empty `mcp` object stops dry run and apply
  without changing the file or creating a backup. A missing key permits
  V2 creation and preserves unrelated settings.
* **6. Windows imports.** Validate the full regular and delay directory
  ranges against mapped and available file data before reading descriptors.
  Synthetic images exercise the release allowlist separately for each
  prohibited DLL and cover early terminators and exact section boundaries.

### Local verification on Windows

The run used the default `TEMP`, `CI=true` and `CGO_ENABLED=0`. The
commands below ran from the repository root unless a directory is given.

| Command | Observed result |
|---|---|
| `buf lint` and `buf generate` in `proto/`, then `git status --porcelain --untracked-files=all -- proto crates/sialki-proto/src/gen go/gen` | Passed with zero tracked or untracked drift |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Passed |
| `CI=true cargo test --workspace --locked` | 328 passed, zero failures or ignores |
| `cargo build-kernel-release-windows` | Passed with static CRT |
| `go vet ./...` and `go build ./...` in `go/` | Passed |
| `go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./...` in `go/` | Zero packages with cgo files |
| `go build -trimpath -o "$env:SIALKI_TEST_GATEWAY" ./cmd/sialki-mcp` and `go build -trimpath -o "$env:SIALKI_TEST_CLI" ./cmd/sialki` in `go/` | Passed. Each Go binary imported only `kernel32.dll` |
| `go test -count=1 -v ./...` in `go/` | 43 tests and 53 subtests passed, all 16 host and transport cases ran, zero skips or cached results |

`SIALKI_TEST_KERNEL` pointed to
`target/x86_64-pc-windows-msvc/release/sialki-kerneld.exe`.
`SIALKI_TEST_GATEWAY` and `SIALKI_TEST_RELEASE_GATEWAY` both pointed to
`target/release/sialki-mcp.exe`. `SIALKI_TEST_CLI` pointed to
`target/release/sialki.exe`. All four values used absolute paths.

### Final Phase 1 Step 4 CI verification

[CI run 48974202745](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48974202745)
passed on `main` for `a666fc3479e2c38a6e5bae18eedef3966d4d3e5d`.
Each job passed Buf lint, the generated code drift check, Clippy, Rust
tests, pure Go vet and build, release packaging and both Go test modes.

| Platform | CI job | Rust tests | Pure Go tests and subtests | Go race tests and subtests |
|---|---:|---:|---:|---:|
| `windows-latest` | `150631722589` | 328 | 43 + 53 | 43 + 53 |
| `ubuntu-latest` | `150631722789` | 328 | 42 + 53 | 42 + 53 |
| `macos-latest` | `150631722776` | 328 | 43 + 56 | 43 + 56 |

Each job ran `go test -count=1 -v ./...` and
`go test -race -count=1 -v ./...`. Each suite passed all 16 host and
transport combinations and the four focused regression tests for
suffix comparison, OpenCode layout, DLL rejection and PE bounds.
The logs contain zero Rust ignores, Go skips or cached Go results.
Only the race suite uses cgo. The oracle remained clean at
`083c7841a0a905b2de27683a9f0d8d4b87904f88`.

All six Step 4 findings are closed. Phase 2 Step 1 is recorded above.

## Earlier Phase 1 Step 4 clearance (2026-12-12)

Phase 1 Step 4 clearance covers the six audit blockers reported
against `ae88566486b48a79d20f74353fceece5b4442090`. The installer
checks settings permissions, keeps private backups, validates workspace
and state separation, and checks rendered sizes before applying
`--host all`. The Claude Desktop bridge limits response bytes, time
and discovery work and cancels startup when stdin closes. OpenCode
and Codex preserve unrelated settings, and the Windows release gate
checks the regular and delay import tables.

The clearance uses the Sialki enterprise architecture skill and private
vault revision `00241a5bbe243db963237df9718e6304b353197b`. The vault
guidance covered Go services and cancellation, MCP, code review,
security regressions, GitHub Actions, and Markdown.

| Local command | Result on Windows |
|---|---|
| `buf lint` and `buf generate` in `proto/`, then `git status --porcelain --untracked-files=all -- proto crates/sialki-proto/src/gen go/gen` | PASS. Zero tracked or untracked drift |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS |
| `CI=true cargo test --workspace --locked` | PASS. 328 tests, zero failures or ignores |
| `cargo build-kernel-release-windows` | PASS. Static CRT release daemon |
| `CGO_ENABLED=0 go vet ./...` and `CGO_ENABLED=0 go build ./...` in `go/` | PASS |
| `CGO_ENABLED=0 go build -trimpath -o <binary>` for `./cmd/sialki-mcp` and `./cmd/sialki` in `go/` | PASS |
| `CGO_ENABLED=0 go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./...` in `go/` | PASS. Zero packages with cgo files |
| `CGO_ENABLED=0 go test -count=1 -v ./...` in `go/` | PASS. 40 tests and 53 subtests, zero skips or cached results |

The Go test suite used the release daemon, gateway and CLI via
`SIALKI_TEST_KERNEL`, `SIALKI_TEST_GATEWAY`, `SIALKI_TEST_RELEASE_GATEWAY`
and `SIALKI_TEST_CLI`. All 16 host and transport combinations ran.
The Windows DLL gate saw five allowed libraries in the daemon and only
`kernel32.dll` in each Go executable. The oracle was clean at
`083c7841a0a905b2de27683a9f0d8d4b87904f88`.

### Clearance CI verification

Implementation commit `ea696cc16339559b1cf2da3fb2586d7f70444f83` is on
`main`. [CI run 48971515867](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48971515867)
passed on all three platforms.

| Platform | CI job | Rust tests | Pure Go tests and subtests | Go race tests and subtests |
|---|---:|---:|---:|---:|
| `windows-latest` | `150623222453` | 328 | 40 + 53 | 40 + 53 |
| `ubuntu-latest` | `150623222594` | 328 | 39 + 53 | 39 + 53 |
| `macos-latest` | `150623222570` | 328 | 40 + 56 | 40 + 56 |

Each job regenerated the contracts and checked for tracked or untracked
drift. The logs show zero Rust ignores, Go skips or cached Go test
results. Each Go suite ran all 16 host and transport combinations.
The Windows regressions exercised the settings DACL and both PE import
tables. The macOS regressions exercised both writable ACL refusal
and refusal of inherited read grants on private files.

The subsequent review of `ae88566..b3bb809` reopened findings 2, 4 and 6.

## Initial Phase 1 Step 4 verification (2026-12-12)

Phase 1 Step 4 resumes from `563763c32b68a84bccec826211d946e14c38478e`.
`sialki connect` supports eight hosts over stdio and Streamable HTTP.
The process tests read each generated configuration and exercise all
16 host and transport combinations against the native daemon. The
Windows tests verify the directory ancestry before creating fixtures and
fall back to the user profile when the temporary directory fails the
privacy check. The Windows regression rejects an ancestor that grants
Everyone permission to delete children. The release daemon links the
CRT statically for `x86_64-pc-windows-msvc`.

The Sialki enterprise architecture skill and private vault revision
`00241a5bbe243db963237df9718e6304b353197b` guided the work. The vault
packages were `rust-backend-service`, `go-backend-service`,
`backend-contract-security-tests` and its regression matrix,
`github-actions-templates`, `reviewing-code`, `writing-commit-messages`
and `verifying-markdown-formatting`.

| Local command | Result on Windows |
|---|---|
| `buf lint` and `buf generate` in `proto/` | PASS. Zero tracked or untracked drift |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS |
| `CI=true cargo test --workspace --locked` | PASS. 328 tests, zero failures or ignores |
| `cargo audit --deny warnings` | PASS |
| `cargo build-kernel-release-windows` | PASS. Static CRT release daemon |
| `CGO_ENABLED=0 go vet ./...` and `CGO_ENABLED=0 go build ./...` in `go/` | PASS |
| `CGO_ENABLED=0 go build -trimpath -o <binary>` in `go/` for `./cmd/sialki-mcp` and `./cmd/sialki` | PASS |
| `CGO_ENABLED=0 go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./...` in `go/` | PASS. Zero packages with cgo files |
| `CGO_ENABLED=0 go test -count=1 -v ./...` in `go/` | PASS. 28 tests and 46 subtests, zero skips or cached results |

The Go suite ran with the existing `TEMP` and fresh binaries supplied
through `SIALKI_TEST_KERNEL`, `SIALKI_TEST_GATEWAY` and `SIALKI_TEST_CLI`.
The daemon imported `advapi32.dll`, `api-ms-win-core-synch-l1-2-0.dll`,
`bcryptprimitives.dll`, `kernel32.dll` and `ntdll.dll`. Both Go binaries
imported `kernel32.dll` and recorded `CGO_ENABLED=0` in their build info.

[CI run 48966176713](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48966176713)
passed on Ubuntu and macOS and exposed a Windows process test assertion.
The runner supplied mixed path separators and the CLI wrote native
Windows paths. The test now cleans the executable paths before deriving
the expected configuration. The full local suite passed again with
the runner's separator pattern, including all 16 connect subtests.

### Step 4 CI verification

Implementation commit `c694c0b90ff43c5b54913a06f9d0aa92ec8a252f` and
Windows test correction `7499a88c58c8702d5490dfc1a6b7194c0ac0029b` are on
`main`. The resulting code passed
[CI run 48967406366](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48967406366).

| Platform | CI job | Rust tests | Pure Go tests and subtests | Go race tests and subtests |
|---|---:|---:|---:|---:|
| `windows-latest` | `150610235657` | 328 | 28 + 46 | 28 + 46 |
| `ubuntu-latest` | `150610235435` | 328 | 28 + 46 | 28 + 46 |
| `macos-latest` | `150610235669` | 328 | 27 + 46 | 27 + 46 |

Each Go suite ran all 16 host and transport combinations and inspected
all three release binaries. Both Windows Go suites passed the writable
ancestor refusal test and observed the same five system imports in the
static CRT daemon as the local test. The three jobs recorded zero Rust
ignores, Go skips or cached Go results. Buf generation showed zero
tracked or untracked drift. The oracle was clean at
`083c7841a0a905b2de27683a9f0d8d4b87904f88` before and after verification.

The subsequent read only clearance audit identified six blockers at
`ae88566`. The current clearance record appears above.

## Phase 1 Step 3 closeout (2026-12-12)

Phase 1 Step 3 clearance closeout covers the four findings reported
against `3a34fd8abe92da4e8842af868eb95a1f1cc4380a`.
The remaining issue in Finding 2 from the signoff at `f97bc21` has been
fixed and verified. The final read only signoff for that item gates Step 4.

- At the exact ordinary ceiling, recovery drains queued `seat_revoked`
  events, records closure and clears the prior session obligation. A
  fault during queue removal verifies that a retry does not append a
  second copy. The next session opens and closes, and replay rejects
  the directory above the hard ceiling.
- Context admission shares one cache for indexed JSON and JSON envelope
  content. The decode counter checks an approval used in both roles in
  each index order. The approval decodes once by raw digest, and the two
  packet evidence references add zero decodes during validation.
- Mint reconciles the audit queue before the final expiry check. The
  expiry regression drains a real pending audit row and verifies that
  the denied mint writes no packet. Read checks both expiry deadlines
  against one UTC receipt timestamp. The regression covers a new
  delivery and a repeated request at the capability deadline.

- Rust and Go check an explicit Linux filesystem allowlist on open
  descriptors. The regression tests include AFS and unknown types,
  including a value whose low bits match an allowlisted type.
- `cinema_ledger_check` builds its report from the one replay that
  matched the protected head. The regression changes the workspace
  journal after validation and checks the result from the retained replay.
- Blind packet mint and read check approval expiry against live UTC.
  Optional evidence must match the exact admitted revision and its
  content path. The process test checks an unchanged pin before and
  after approval expiry and rejects mismatched evidence.
- The private ledger records a closure obligation before admitting a
  session. Revocation and closure still disable capabilities immediately.
  The recovery test interrupts the queue insert, reopens the service
  under a new launch with an empty queue, and verifies the obligation,
  audit records and subsequent project reopen. A separate test refuses
  to open a session when the obligation insert fails. The daemon process
  test also checks controller recovery after launcher death.
- FDX admission rejects predefined entity references outside the root.
  MCP accepts exact integral decimal and exponent forms and rejects
  fractions, strings, null and values outside the allowed range.

### Finding 2 verification

The expanded regression counted two decodes for `approval.json` at
`f97bc21`. It passed in both index orders after the shared cache fix.
The Sialki enterprise architecture skill and private vault revision
`00241a5bbe243db963237df9718e6304b353197b` guided the work. Vault packages
included `rust-backend-service`, `backend-contract-security-tests` and its
regression matrix, `reviewing-code`, `writing-commit-messages` and
`verifying-markdown-formatting`.

| Local command | Result on Windows |
|---|---|
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS |
| `cargo build --locked -p sialki-kerneld` | PASS |
| `CI=true cargo test --workspace --locked` | PASS. 328 tests, zero failures or ignores |
| `CGO_ENABLED=0 go build -o "$env:SIALKI_TEST_GATEWAY" ./cmd/sialki-mcp` in `go/` | PASS |
| `CGO_ENABLED=0 go vet ./...` in `go/` | PASS |
| `CGO_ENABLED=0 go test -count=1 -v ./...` in `go/` with fresh `SIALKI_TEST_KERNEL` and `SIALKI_TEST_GATEWAY` binaries | PASS. 19 tests and 3 subtests, zero skips or cached results |
| `CGO_ENABLED=0 go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./...` in `go/` | PASS. Zero packages with cgo files |
| `git diff --check` and scan of added prose and comments | PASS |

The oracle was clean at `083c7841a0a905b2de27683a9f0d8d4b87904f88`
before and after verification.

Commit `ebba93fc3099ec1ff692b2f7cb5ba445e402496a` passed
[CI run 48911054026](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48911054026).

| Platform | CI job | Rust tests | Pure Go tests and subtests | Go race tests and subtests |
|---|---:|---:|---:|---:|
| `windows-latest` | `150426220877` | 328 | 19 + 3 | 19 + 3 |
| `ubuntu-latest` | `150426220895` | 328 | 20 + 3 | 20 + 3 |
| `macos-latest` | `150426220485` | 328 | 19 + 3 | 19 + 3 |

Each job ran the expanded regression and showed zero ignored Rust tests,
zero Go skips and zero cached Go results. The next step is the founder's
read only signoff for Finding 2 on `main`.

### Session recovery

If `cinema_project_init` returns `SESSION_UNSETTLED`, the controller
uses the prior session ID from that response in `cinema_session_close`.
On recovery the daemon checks the protected journal, drains the
pending revocations and writes one `session_close` event with the
outstanding token IDs through the private audit queue. It then clears
the obligation. Retry project initialization after closure succeeds.
The journal reserves room for recovery and the next open and close
even when the ordinary budget is exhausted. A persisted closure
that the daemon can already verify is settled during initialization.

This build creates the obligation table when it opens an existing private
database. The table tracks sessions opened by this build. Journal
baseline requirements for earlier installations still apply.

### Verification for the four clearance findings

The Sialki enterprise architecture skill and private vault revision
`00241a5bbe243db963237df9718e6304b353197b` guided the work. The selected
packages covered journal replay, Rust service boundaries, authorization,
failure handling, debugging, code review, regression tests and Markdown.

| Local command | Result on Windows |
|---|---|
| `buf lint` and `buf generate` in `proto/` | PASS. Zero tracked or untracked drift in the contract and generated paths |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS |
| `CI=true cargo test --workspace --locked` | PASS. 328 tests, zero failures or ignores |
| `cargo audit --deny warnings` | PASS. 171 locked dependencies checked |
| `cargo build --locked -p sialki-kerneld` | PASS |
| `CGO_ENABLED=0 go vet ./...` and `CGO_ENABLED=0 go build ./...` in `go/` | PASS |
| `CGO_ENABLED=0 go build -o ../target/debug/sialki-mcp.exe ./cmd/sialki-mcp` in `go/` | PASS |
| `CGO_ENABLED=0 go test -count=1 -v ./...` in `go/` with fresh `SIALKI_TEST_KERNEL` and `SIALKI_TEST_GATEWAY` binaries | PASS. 19 tests and 3 subtests, zero skips or cached results |
| `git diff --check` and scan of authored prose and comments | PASS |

The pure Go dependency listing showed zero packages with cgo files.
The gateway and kernel communicate through local IPC. The oracle was
clean at `083c7841a0a905b2de27683a9f0d8d4b87904f88` before and after
local verification.

Commit `de46bce13578e25920cee11d9a0fda8b050f7611` passed
[CI run 48907711541](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48907711541).

| Platform | CI job | Rust tests | Pure Go tests and subtests | Go race tests and subtests |
|---|---:|---:|---:|---:|
| `windows-latest` | `150414822089` | 328 | 19 + 3 | 19 + 3 |
| `ubuntu-latest` | `150414821252` | 328 | 20 + 3 | 20 + 3 |
| `macos-latest` | `150414821587` | 328 | 19 + 3 | 19 + 3 |

Every runner showed zero ignored Rust tests, zero Go skips and zero
cached Go test results. Both Go modes exercised the gateway and daemon
process tests. The next step is the founder's read only clearance
review of `main` before Step 4.

### Prior Medium verification

Base commit `c48e31219bc27023dcfd12e8a2a824b3c9f4242b`. Private skills
catalogue revision `00241a5bbe243db963237df9718e6304b353197b`. The work
used its Rust and Go service, Rust concurrency, error handling, code
review, security requirements and audit, regression testing, Markdown,
build monitoring and commit guidance.

| Local command | Result on Windows |
|---|---|
| `buf lint` and `buf generate` in `proto/` | PASS. Zero tracked or untracked drift in the contract and generated paths |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS |
| `CI=true cargo test --workspace --locked` | PASS. 325 tests, zero failures or ignores |
| `cargo audit --deny warnings` | PASS. 171 locked dependencies checked |
| `cargo build --locked -p sialki-kerneld` | PASS |
| `CGO_ENABLED=0 go vet ./...` and `CGO_ENABLED=0 go build ./...` in `go/` | PASS |
| `CGO_ENABLED=0 go build -o ../target/debug/sialki-mcp.exe ./cmd/sialki-mcp` in `go/` | PASS |
| `CGO_ENABLED=0 go test -count=1 -v ./...` in `go/` with fresh `SIALKI_TEST_KERNEL` and `SIALKI_TEST_GATEWAY` binaries | PASS. 19 tests and 3 subtests, zero skips or cached results |
| `git diff --check` and scan of authored prose and comments | PASS. Zero em dashes, en dashes or unnecessary prose hyphens |

The pure Go dependency listing for the gateway and cloud binaries showed
zero packages with cgo files. Go communicates with Rust through local
IPC. The boundary fixture lowers the journal capacity and fills it to one
event below the ordinary limit. A separate regression verifies replay of
a closure larger than the ordinary byte limit.

### Prior Medium CI results

Code commit `e6d6b3f425ba969cf6d14730526612e43b2f0138` passed every
step of the three platform workflow.
[CI run 48872968692](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48872968692)

| Platform | CI job | Rust tests | Pure Go tests and subtests | Go race tests and subtests |
|---|---:|---:|---:|---:|
| `windows-latest` | `150294090211` | 325 | 19 + 3 | 19 + 3 |
| `ubuntu-latest` | `150294096871` | 325 | 20 + 3 | 20 + 3 |
| `macos-latest` | `150294091356` | 325 | 19 + 3 | 19 + 3 |

Each job log shows zero ignored Rust tests, zero Go skips and zero
cached Go results. Both Go modes exercised the gateway and daemon
process tests. The oracle was clean at
`083c7841a0a905b2de27683a9f0d8d4b87904f88` before and after verification.
The founder read only signoff remains the gate for Step 4.

### Clearance verification

Base commit `26e20837ec7fde84caed472302e0fc1e99580b2c`. The private
skills catalogue revision was `00241a5bbe243db963237df9718e6304b353197b`.
The selected guidance covered Rust and Go backend services, security
requirements and auditing, failure handling, regression testing,
Markdown review, build monitoring and commit messages.

| Local command | Result on Windows |
|---|---|
| `buf lint` and `buf generate` in `proto/` | PASS. No tracked or untracked changes to the contract or generated output |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS |
| `CI=true cargo test --workspace --locked` | PASS. 322 tests, zero failures or ignores |
| `cargo audit --deny warnings` | PASS |
| `cargo build --locked -p sialki-kerneld` | PASS |
| `CGO_ENABLED=0 go vet ./...` and `CGO_ENABLED=0 go build ./...` in `go/` | PASS |
| `CGO_ENABLED=0 go build -o ../target/debug/sialki-mcp.exe ./cmd/sialki-mcp` in `go/` | PASS |
| `CGO_ENABLED=0 go test -count=1 -v ./...` in `go/` with fresh `SIALKI_TEST_KERNEL` and `SIALKI_TEST_GATEWAY` binaries | PASS. 19 tests and 3 subtests, zero skips or cached result lines |
| `GOOS=linux GOARCH=386 CGO_ENABLED=0 go test -c -o ../target/clearance-ipc-linux-386.test ./internal/ipc` in `go/` | PASS. The Linux 386 IPC test binary compiled |
| `git diff --check` and scan of authored prose and comments | PASS. Zero em dashes, en dashes or unnecessary prose hyphens |

### Clearance CI results

The initial clearance commit was
`454cedf57ec8de2d94a7517fff9052877c2526f1`.
[CI run 48861234694](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48861234694)
passed on all three platforms. The final code commit
`5184d04036b0e4d086e8b4f1cf7a0da214e02c7d` preserves the full Linux
filesystem type width.
[CI run 48861771678](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48861771678)
passed on all three platforms.

| Platform | CI job | Rust tests | Pure Go tests and subtests | Go race tests and subtests |
|---|---:|---:|---:|---:|
| `windows-latest` | `150254298761` | 322 | 19 + 3 | 19 + 3 |
| `ubuntu-latest` | `150254298889` | 322 | 20 + 3 | 20 + 3 |
| `macos-latest` | `150254298942` | 322 | 19 + 3 | 19 + 3 |

The job logs show zero ignored Rust tests, zero Go skips and zero cached
Go result lines. Ubuntu ran both Linux filesystem tests. The process
suites in both Go modes exercised daemon restart recovery and the
unchanged approval pin across expiry.

The oracle was clean at
`083c7841a0a905b2de27683a9f0d8d4b87904f88` before the work and after
verification. The final read only clearance signoff remains the gate
for Step 4.

## Prior Remediation (2026-12-11)

Phase 1 Step 3 security remediation is verified on Windows, Ubuntu and
macOS. It extends base `07fd9b197661416dde40b7ba3743c8c027bff0ba`.
The read only clearance audit gates Step 4. The earlier results and
failure diagnoses below are historical.

### Remediation Verification

- `buf lint` and `buf generate` passed. Generated file bytes and tracked
  and untracked paths matched the resumed contract outputs.
- `cargo clippy --workspace --all-targets --locked -- -D warnings`
  passed on Windows. `cargo test --workspace --locked` passed 318 tests,
  including the required symlink fixtures with `CI=true`.
- `CGO_ENABLED=0 go vet ./...` passed. `CGO_ENABLED=0 go test -count=1 -v ./...`
  passed 18 tests and 3 subtests with fresh daemon and gateway binaries.
  The Go run had zero cached result lines.
- CI requires those binaries and runs the Go tests and the test only
  race build on Windows, Ubuntu and macOS. Each Go run uses `-count=1`.
- The Sialki Labs private skills catalogue revision was
  `00241a5bbe243db963237df9718e6304b353197b`.
- The first remediation commit was
  `9ffea28fe09ad0a5958e1a9520f0c0eaa7aec5fd`, CI run `48758013368`.
  Windows and Ubuntu passed. macOS stopped at Clippy on the access list
  parser. The follow up uses `as_chunks` for the fixed size entries.
- The follow up updates `quick-xml` from `0.38.4` to `0.41.0` for
  `RUSTSEC-2026-0194` and `RUSTSEC-2026-0195`. FDX uses the existing
  decode and entity handling semantics with the patched reader.
  `cargo audit --deny warnings` passed on the updated lockfile.
- The tested code commit was
  `ae6cdec27031b304736f156713d18b0d00b1be3a`. All jobs in
  [CI run 48758662441](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48758662441)
  passed. The logs show zero cached Go result lines and zero Go skips.
- The oracle was clean at the beginning and end of verification at
  `083c7841a0a905b2de27683a9f0d8d4b87904f88`. The authored prose and
  comments passed the dash scan.

| Platform | CI job | Rust tests | Pure Go tests and subtests | Go race tests and subtests |
|---|---:|---:|---:|---:|
| `windows-latest` | `149892582597` | 318 | 18 + 3 | 18 + 3 |
| `ubuntu-latest` | `149892582791` | 317 | 18 + 3 | 18 + 3 |
| `macos-latest` | `149892582246` | 318 | 18 + 3 | 18 + 3 |

### Prior Step 3 State

Phase 1 Step 1 (repository bootstrap) is COMPLETE and pushed. Phase 1
Step 2a (the deterministic script, interchange, containment and report
gate pipeline) is COMPLETE and pushed. Phase 1 Step 2b (the admission
validator subsystem) is COMPLETE and pushed. The founder approved Phase 1
Step 3, including a separate external attestation contract and a controller
proof generated at launch. Step 3 is pushed. Its implementation and
verification are recorded below. The Step 3 CI evidence spans two runs
(see "CI Results"). Windows and Linux passed on the Step 3 commit, and
macOS failed there on one ledger unit test. A later commit corrects that
test (test code only, see "Step 3 macOS Ledger Test Failure") and passed
every step on all three platforms. The founder security diff audit of
Step 3 gates Step 4. Step 4 has not started.

- Repository: `SialkiLabs/sialki-cinema-core`, visibility PRIVATE,
  default branch `main`.
- Bootstrap commit: `e931584f5cf86cdedd7187fe368e486b336c3354`.
- Step 2a commit: `762ac45a06754d616ff1d04eb9c939fec3062b6e`.
- Step 2b commit: `49517c20cfa1001ca16e90f8d8547daed6f69074`.
- Step 3 commit: `d9dace62550db5e671ff12f2aff285eef2594910`.
- Step 3 ledger test fix commit:
  `18031fb4ce628521694a7b085b5c3dfc165dba61`.
- Local path: `C:\Users\Getko\SIALKI-LABS\sialki-cinema-core`. The parent
  workspace excludes this directory via its local `.git/info/exclude`;
  it is not a submodule and does not dirty the parent repo.
- Golden oracle: `_SIALKI-CINEMA-ENGINE` verified clean
  (`git status --porcelain` empty) at start AND finish, HEAD
  `083c7841a0a905b2de27683a9f0d8d4b87904f88`. Zero writes to the oracle.

## Step 3 Operator Contract

- Provision a private directory under a trusted local parent with
  `sialki-kerneld --provision-state <absolute-state-path>`. Start
  `sialki-mcp --root <workspace> --state-dir <absolute-state-path> --kernel <sialki-kerneld>`.
  Use `--controller-proof-file <new-path>` and
  `--control-endpoint-file <new-path>` to publish private credentials and
  an endpoint descriptor for trusted controller commands. Both paths
  belong directly under `<absolute-state-path>/control`. The proof is reserved for
  the owner or controller. Supply delegated seat claims as the
  `seat_token` tool argument.
- Commands `seat-issue` and `seat-revoke` read Protobuf JSON from stdin and
  take `--control-endpoint-file` and `--controller-proof-file`. A critic
  needs a project session, the draft hash, a packet ID and a TTL from 1
  to 300 seconds. `cinema_session_close` records the revoked token IDs.
- Optional loopback HTTP uses `--http 127.0.0.1:<port>`. The gateway uses
  the SDK stateless protocol and rejects a foreign Origin with HTTP 403.
- Put operator approved host public keys in
  `<absolute-state-path>/host-attesters.json` before launch. The exact outer fields
  are `version` (numeric 1) and `keys` (an array). Each key has
  `key_id`, `project_id`, `policy_sha256`, `host_instance_id`, and
  `public_key_hex`. The signature input is UTF-8
  `sialki-host-confinement-v1`, a zero byte, then RFC 8785 JSON of the
  snake case attestation claims. The fields in the nested delivery object
  match `PacketDeliveryReceipt`. Use JSON numbers for timestamps and byte
  count in the signing body. Protobuf JSON may represent those values as
  decimal strings on the wire.
- Put the decision context in the project directory under
  `.cinema-council/context.json` and its trusted hashes under the private
  state directory in `.cinema-council/trusted-evidence.json`. Context
  admission and parent lock verification must pass to mint or serve a
  blind packet. The kernel delivers only the requested blind projection. A finding
  requires an external attestation bound to that delivery and a matching
  closed review. A successful journal commit consumes that delivery for
  finding submission. The daemon can settle a prepared append by
  checking the protected head against the journal. A journal from an
  earlier installation requires an independently verified baseline
  before it can be resumed. The controlled CI signer is for tests only.

## What Step 3 Delivered

| Area | Change |
|---|---|
| `proto/sialki/cinema/v1/cinema.proto` | One `Kernel` RPC carrying `KernelRequest` and `KernelResponse` with typed operations: project init, mode list, packet mint and read, gate validation, ledger check, blind finding, provenance export, session close, seat issue and revoke, ping. Adds `PacketDeliveryReceipt`, `HostConfinementClaims` and `HostConfinementAttestation`. Generated Rust and Go code is committed |
| `crates/sialki-kernel/src/service.rs`, `service/` | Authorized dispatch bound to one kernel launch: sessions, seat tokens, blind delivery records, host attester trust, interchange export, provenance export |
| `gates/containment.rs`, `gates/containment/windows.rs`, `gates/containment/unix.rs` | Ancestor handle pinning. Each directory from the volume root down is opened relative to its held parent. Windows opens with `OBJ_DONT_REPARSE` and holds every chain handle with `FILE_SHARE_READ` only. POSIX uses `openat` with `O_NOFOLLOW` and `O_DIRECTORY`. A registered root is anchored by file identity and a replaced root reports `PATH_ESCAPE` |
| `crates/sialki-kerneld` | Daemon on a Windows Named Pipe or a Unix Domain Socket, secrets passed over an inherited pipe, exit when the launcher closes that pipe or dies |
| `go/internal/ipc` | Pure Go client: launch, attach, framing, private controller proof file |
| `go/cmd/sialki-mcp` | All 12 tools forward typed requests to the kernel. Operator commands `seat-issue` and `seat-revoke`. Loopback HTTP with Origin validation |
| `.github/workflows/ci.yml` | Builds `sialki-kerneld` and `sialki-mcp`, then runs the Go process integration tests in pure Go and again under the race detector |

New direct dependencies: `subtle`, `time`, `tokio`, `rustix` (Unix),
`libc` (Unix), `windows-sys` (Windows), `github.com/Microsoft/go-winio`
and `golang.org/x/sys`. None adds cgo or a bundled C library. The three
platform crates bind operating system interfaces only.

## Step 3 Windows Daemon Startup Failure

Symptom: on native Windows `sialki-kerneld` exited before readiness
(`kernel daemon exited before readiness: exit status 1`). The kernel
reported `SAFE_IO_FAILED` ("Contained I/O failed") while registering the
installation root, and both `pin_tests` unit tests failed the same way.

Root cause: `Directory::anchor()` duplicated the pinned leaf directory
handle with the Win32 `ReOpenFile` call. `ReOpenFile` refuses a directory
handle with `ERROR_ACCESS_DENIED` (os error 5) whatever the share mode or
flags, and succeeds on a regular file. The cause was not a `\\?\` verbatim
prefix mismatch, a UNC path, a reparse point or a sharing conflict.

Fix (`crates/sialki-kernel/src/gates/containment/windows.rs`): the anchor
is opened by name relative to the pinned parent handle through
`NtCreateFile` with `OBJ_DONT_REPARSE`, `FILE_OPEN_REPARSE_POINT` and
`FILE_DIRECTORY_FILE`, requesting `FILE_READ_ATTRIBUTES` only. A drive
root is opened by its own path. The new handle must match the pinned leaf
by volume serial number and 128 bit file ID, otherwise the open fails.
Chain handles keep `FILE_SHARE_READ` only, so ancestor pinning is intact,
and no rejection path was relaxed.

Evidence: a standalone probe outside the repository rebuilt the same
pinned chain. `ReOpenFile` failed with os error 5 for the pinned leaf, for
an unpinned leaf opened with share read and for an unpinned leaf opened
with full sharing. It succeeded for a regular file, and the relative open
succeeded. The fix was already in the working tree when the finishing
session began, so the failure was recovered from the earlier session logs
and reproduced in isolation only.

Two Windows only tests now guard the path forms:

- `only_plain_disk_roots_are_opened` (unit): `strip_verbatim` converts
  only a verbatim disk prefix and leaves verbatim UNC untouched.
  `open_absolute` refuses UNC, verbatim UNC, verbatim disk, device
  namespace, drive relative and rootless paths with `InvalidInput`.
- `verbatim_disk_root_is_admitted_and_network_roots_fail_closed`
  (`tests/containment.rs`): a `\\?\C:\` root is admitted and normalized,
  a verbatim candidate path is `UNC_REJECTED`, and loopback share forms of
  the same directory fail with `SAFE_IO_FAILED`.

Caveat: the loopback admin share is unreachable from the local session, so
the second test exercised only the branch where the network path cannot be
resolved. The lexical refusal is proven by the unit test either way.

## Step 3 macOS Ledger Test Failure

Symptom: on macOS the CI step "Rust tests" failed for commit `d9dace6` in
`ledger::tests::file_database_uses_wal` with SQLite `CannotOpen`, extended
code 1550 (`SQLITE_CANTOPEN_SYMLINK`). Windows and Linux passed the same
test.

Root cause: Step 3 made `Ledger::open` pass `SQLITE_OPEN_NOFOLLOW`. In the
bundled SQLite 3.55.0 Unix VFS, `unixFullPathname` runs `lstat` on every
component of the database path and returns `SQLITE_OK_SYMLINK` when any
component is a symbolic link. The pager turns that result into
`SQLITE_CANTOPEN_SYMLINK` when the flag is set. The macOS temporary
directory sits under `/var`, a symbolic link to `/private/var`, and the
test opened a database at that unresolved path. Production was never
affected: `Service::open` joins the ledger file name to
`ProjectRoot::real_path()`, a fully resolved path.

Fix (test code only, `crates/sialki-kernel/src/ledger.rs`): the test now
creates a private directory and opens the ledger under its resolved root,
the same way the service does. `Ledger::open` and its flag are unchanged.
Resolving the path inside `Ledger::open` was rejected because it would
follow the very links the flag exists to refuse.

A new Unix only test, `database_path_through_a_symlink_is_refused`, pins
the refusal: a ledger path through a directory symlink must fail with
extended code 1550. It does not compile on Windows, so only CI runs it.

## Step 3 Verification

Local results on Windows x64 from the final tree:

| Command | Result |
|---|---|
| `buf lint` (in `proto/`) | PASS, exit 0 |
| `buf generate` (in `proto/`), SHA-256 of both generated files before and after | PASS, no drift |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS, zero warnings |
| `cargo test --workspace --locked` | PASS: 307 tests, 0 failed, 0 ignored |
| `CGO_ENABLED=0 go vet ./...` (in `go/`) | PASS |
| `CGO_ENABLED=0 go build ./...` (in `go/`) | PASS |
| `CGO_ENABLED=0 go test ./... -count=1 -v` (in `go/`) with `SIALKI_TEST_KERNEL` and `SIALKI_TEST_GATEWAY` naming fresh `target/debug` binaries | PASS: 14 tests, 0 failed, 0 skipped |
| `CGO_ENABLED=1 go test -race ./...` locally | BLOCKED: `gcc` not found. NOT counted as passed, covered by CI |
| Em and en dash scan of all 128 tracked and new files | ZERO U+2014 and U+2013 outside the one byte frozen negative fixture |
| Hyphen scan of authored docs and Step 3 comments | ZERO prose compounds. Every hit in `docs/` is an identifier |
| `gitleaks protect --staged --redact` | PASS, no leaks found |
| Oracle `git status --porcelain` at start and finish | EMPTY, HEAD `083c7841a0a905b2de27683a9f0d8d4b87904f88` |

Without `SIALKI_TEST_KERNEL` the daemon process tests skip, so a bare
`go test ./...` does not prove the cross process path. Build both binaries
first, as the CI step "Build process test binaries" does.

Every row above was run again on the tree that holds the ledger test fix,
with the same results. The hyphen scan covered the two files that tree
changes.

### Step 3 Kernel Test Inventory (307 on Windows)

| Test binary | Count |
|---|---|
| unit (`src/lib.rs`) | 18 |
| `bible_causality` | 7 |
| `bible_continuity` | 7 |
| `bible_continuity_export` | 6 |
| `bible_formats` | 5 |
| `bible_ranges` | 9 |
| `bible_readiness` | 4 |
| `bible_timing` | 6 |
| `blind_packet` | 13 |
| `canonical_boundaries` | 6 |
| `canonical_vectors` | 5 |
| `containment` | 20 |
| `context_admission` | 25 |
| `digest_helpers` | 4 |
| `digests_gate` | 10 |
| `fdx_ingest` | 11 |
| `fountain_parser` | 12 |
| `golden_fixtures` | 5 |
| `governance_gates` | 18 |
| `identity_helpers` | 12 |
| `interchange` | 8 |
| `journal_chain` | 24 |
| `narrative_ledger` | 15 |
| `report_contract` | 16 |
| `routing_gate` | 16 |
| `schema_foundation` | 11 |
| `script_runner` | 11 |
| `sqlite_runtime` | 3 |

Change from the Step 2b baseline of 294: unit 12 to 18, `containment` 15
to 20, `journal_chain` 22 to 24. `sialki-kerneld` and `sialki-proto` have
no unit tests. The two Windows only tests do not compile on Linux or
macOS, and the one Unix only ledger test does not compile on Windows. The
unit binary therefore holds 18 tests on every platform, `containment`
holds 19 on Linux and macOS, and the total there is 306, as CI run
48666446976 confirmed on both. The Step 3 commit `d9dace6` ran 305 on
Linux, before the Unix only test existed.

### Step 3 Go Test Inventory (14)

| Package | Count | Tests |
|---|---|---|
| `cmd/sialki-mcp` | 6 | `TestNonLoopbackBindRejected`, `TestStreamableHandlerRejectsCrossOriginPost`, `TestStreamableHandlerRejectsReboundHost`, `TestStreamableHandlerNegotiatesCurrentProtocol`, `TestDecodeToolArgumentsProtectsEnvelope`, `TestMCPProcesses` |
| `internal/catalog` | 1 | `TestExactlyTwelveUniqueTools` |
| `internal/hostconfig` | 1 | `TestEightUniqueHosts` |
| `internal/ipc` | 6 | `TestFrameEncoding`, `TestFrameRejectsInvalidSizesAndTruncation`, `TestControllerProofRequiresPrivateExactFile`, `TestDaemonRejectsWrongTransportBearer`, `TestDaemonGeneratesFreshControllerProofOnEachLaunch`, `TestDaemonStopsAfterLauncherIsKilled` |

`cmd/sialki-cloud` and `gen` have no test files.

## Step 3 Audit Findings Before Remediation

- The founder security diff audit of the Step 3 diff. It gates Step 4.
- OPEN AUDIT FINDING, not fixed: on native Windows the
  `SQLITE_OPEN_NOFOLLOW` flag in `Ledger::open` refuses nothing. The
  bundled SQLite 3.55.0 pager acts on the flag only when the VFS returns
  `SQLITE_OK_SYMLINK`, and only the Unix VFS returns it. The Windows VFS
  never passes a reparse point flag to its opens. A temporary local probe
  (removed, never committed) confirmed it: `Ledger::open` succeeded through
  a directory junction and on a file symlink, creating the database at the
  link target. The directories above the ledger remain covered by
  `ProjectRoot` (resolved real path, pinned ancestor handles). The exposure
  is the final component: a symlink planted as `sialki-ledger.db` inside
  the installation root is followed on Windows (probed). Unix refuses it
  (source reading: the path check above plus `O_NOFOLLOW` on the open).
  By source reading alone, the Windows VFS also follows a link planted as
  the `-wal` or `-shm` sibling. No code was changed, because the remedy is
  a security design decision for the audit. One option: before SQLite
  opens the ledger, confirm through the pinned root handle that each name
  is absent or a regular file with one link, on every platform. A check
  followed by an open by path leaves a race window that the design must
  close.
- OPEN AUDIT FINDING, not fixed: the two CI Go test steps run
  `go test ./...` without `-count=1`. Go then replays a cached result
  whenever the Go test binary and the environment variables it consults
  are unchanged. The daemon under test lives outside the Go module and is
  executed, not opened, so a rebuilt `sialki-kerneld` does not invalidate
  that cache. Run 48666446976 shows it: the daemon was recompiled on all
  three platforms, yet windows-latest and ubuntu-latest printed `(cached)`
  for all four packages in both Go test steps. A commit that changes only
  Rust code can therefore pass both steps without one process test
  executing. Remedy for the founder to approve: add `-count=1` to both
  `go test` commands in `.github/workflows/ci.yml`. The workflow was not
  edited.
- `sialki connect` host configuration writers and smoke tests across
  hosts (Step 4).
- Provisioning of a live external attester. Until then finding submission
  fails closed. The controlled CI signer is for tests only.
- PDF and OTIO export return `UNIMPLEMENTED`.
- The dispatch, production plan, closure, standalone I-01, I-03 and
  VOICE-01 gates remain unported and fail closed through MCP.
- Local race tests: blocked by the missing C compiler on this machine.
- Source comments committed in Steps 2a and 2b still hold 34 hyphenated
  words across 17 files (for example `cross-process` in `journal.rs` and
  `Per-check` in `cinema.proto`). Step 3 added none. Rewording the proto
  comments changes generated code, so the cleanup needs its own commit.

## Step 2b Toolchain Status

| Tool | Version | Notes |
|---|---|---|
| git | 2.55.0.windows.3 | |
| rustc / cargo | 1.98.0 | pinned by `rust-toolchain.toml`, edition 2021 |
| go | go1.27.0 windows/amd64 | `CGO_ENABLED=0` default |
| buf | v1.76.0 | installed via `go install` |
| task | v3.55.0 | installed via `go install` |
| gcc | MISSING locally | blocks local race tests only (see below) |

buf and task live in `%USERPROFILE%\go\bin`; add that directory to PATH
or invoke with the full path.

## What Step 2b Delivered (clean room, oracle exact)

All modules live in `crates/sialki-kernel/src/gates/` unless noted. Each
was ported test first (watched fail, minimal code, watched pass) from
observed oracle behavior, never copied source. Only schemas and
deterministic fixtures are copied byte frozen.

| Module | Responsibility |
|---|---|
| `schemas.rs` | Nine byte frozen kernel schemas, Draft 2020-12 validation, offline only, 1.0.0 alias registry, remote retrieval denied |
| `context.rs` | `.cinema-council/context.json` admission: installation trust index, contained pinned reads, closed per record admission, digest and typed payload checks, identity dedup, evidence self commitment and expiry, 64 MiB cap, fail closed CONTEXT_INVALID |
| `identity.rs` | Revision pointer/key/reference checks and ID prefix families shared by every later layer |
| `digests.rs` | I-02 content and dependency manifest digest gates |
| `journal.rs` (src) | `cinema-cas-v1` canonical JSON chain: zero padded sequences, genesis None, event hash over canonical JSON minus event_sha256, gapless from 1, exclusive create CAS commit, I-07/I-09 integrity |
| `routing.rs` | I-18 manifest DAG, phase order, budget and measurement machinery; tokenizer absent reports BLOCKED |
| `blind.rs` | I-10 blind packet construction/validation: contained pointers, leakage and forbidden channel scans, three self hash commitments, synthetic rejection exit 2, incomplete context exit 3 |
| `rational.rs` | Exact i128 rational frame arithmetic (gcd normalized, checked_add/checked_mul), never floating point |
| `ranges.rs` | I-11 span/source binding and exact revision checks plus shared finding/finish/closed_bible helpers |
| `approvals.rs` | I-04 human approval and authenticated human gates |
| `revocation.rs` | I-06 revision revocation gate |
| `rights.rs` | I-05 rights and consent clearance gate |
| `causality.rs` | I-12 causality and source evidence gate |
| `continuity.rs` | I-13 continuity and anchor gate |
| `formats.rs` | I-15 format truth: documentary, stage play, commercial hybrid |
| `timing.rs` | I-16 storyboard/animatic field closure, contiguous v1.1 sequence, rational duration totals, drift audit, WAV audio shape, LUFS, generation request |
| `bible.rs` | I-14 lifecycle readiness orchestrator: locked locks, department reviews, AI completeness, exit 0/2/3 |
| `continuity_export.rs` | I-17 change note preservation across two closed revisions; genuine I-17/I-11/I-13/I-04 FAIL rows |
| `sidecar.rs` | Sidecar contract: revision admission, locked Bible resolution, parsed source span map, distinct sidecar Finding shape |
| `narrative.rs` | Narrative ledger gate: StoryGraph barriers/transitive reduction/reachability budget, state history, beat dispositions (NAR-01/02/03, BEAT-01); VOICE-01 UNTESTED |

## Verification Results (exact commands, observed outcomes)

| Command | Result |
|---|---|
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS, zero warnings |
| `cargo test --workspace` | PASS: 294 kernel tests, 0 failed, 0 ignored |
| `CGO_ENABLED=0 go vet ./...` (in `go/`) | PASS |
| `CGO_ENABLED=0 go test ./...` (in `go/`) | PASS: sialki-mcp, catalog, hostconfig |
| `CGO_ENABLED=0 go test -race` | IMPOSSIBLE: `-race requires cgo` |
| `CGO_ENABLED=1 go test -race` locally | BLOCKED: `gcc` not found on this Windows machine |
| Oracle `git status --porcelain` at finish | EMPTY (clean) |
| Em/en dash scan of authored prose | ZERO U+2014/U+2013 outside byte frozen fixtures |

### Kernel Test Inventory (294 total)

| Test binary | Count |
|---|---|
| unit (`src/lib.rs`) | 12 |
| `bible_causality` | 7 |
| `bible_continuity` | 7 |
| `bible_continuity_export` | 6 |
| `bible_formats` | 5 |
| `bible_ranges` | 9 |
| `bible_readiness` | 4 |
| `bible_timing` | 6 |
| `blind_packet` | 13 |
| `canonical_boundaries` | 6 |
| `canonical_vectors` (golden RFC 8785) | 5 |
| `containment` | 15 |
| `context_admission` | 25 |
| `digest_helpers` | 4 |
| `digests_gate` | 10 |
| `fdx_ingest` | 11 |
| `fountain_parser` | 12 |
| `golden_fixtures` | 5 |
| `governance_gates` | 18 |
| `identity_helpers` | 12 |
| `interchange` | 8 |
| `journal_chain` | 22 |
| `narrative_ledger` | 15 |
| `report_contract` | 16 |
| `routing_gate` | 16 |
| `schema_foundation` | 11 |
| `script_runner` | 11 |
| `sqlite_runtime` | 3 |

Real FAIL/BLOCKED rows are proven for I-01 through I-18 (context
admission, digests, approvals, rights, revocation, journal integrity,
blind packet, ranges, causality, continuity, bible readiness, format
truth, timing, continuity export, routing) and for the narrative
NAR-01/02/03 and BEAT-01 rules. Positive tests include populated valid
contexts with `graph_complete: true` and an authenticated installation
pin (exit 0), alongside fail closed canaries (exit 2 VALIDATION_FAIL,
exit 3 BLOCKED). VOICE-01 and the narrative motivation rules report
UNTESTED, never PASS.

`sqlite_runtime` proves the bundled SQLite meets the 3.54.1 floor and
that WAL journal mode and FTS5 full text search are available at runtime.
`golden_fixtures` verifies all 19 fixtures byte for byte against
`MANIFEST.sha256`, parses every JSON fixture as I-JSON, and exercises the
two frozen Fountain fixtures through the runner (clean PASS, em dash
FAIL).

Race coverage runs in CI on windows-latest, macos-latest, ubuntu-latest
(test only `CGO_ENABLED=1` exception; production builds stay pure Go).
CI workflow: `.github/workflows/ci.yml`.

## Golden Fixtures

`testdata/golden-083c784/` holds 19 byte frozen files copied read only
from the oracle: 9 kernel schemas, 1 routing manifest contract
(`SKILL_ROUTING_MANIFEST.json`), 4 benchmark schemas, 2 hook templates,
2 Fountain preflight fixtures, 1 RFC 8785 vectors file. Every copy is
SHA-256 compared against its origin; `MANIFEST.sha256` records origin
path and digest per file. `.gitattributes` marks the tree `-text` so line
endings never change.

Exception to the dash law: `preflight_emdash.fountain` intentionally
contains an em dash (the negative fixture for LINT-EMDASH-001). Byte
freeze outranks the dash law for fixtures.

## Decisions Made (founder approved)

1. rusqlite `bundled` (static SQLite compiled into the Rust binary): real
   WAL + FTS5, zero end user runtime dependencies. The zero CGO / zero FFI
   law applies to Go; Rust ships one self contained binary.
2. `GateExitCode` is a typed classification (PASS=1) because Buf STANDARD
   forbids aliases and fail closed design forbids UNSPECIFIED=PASS. Exact
   oracle process numbers travel in `GateReport.process_exit_code`.
3. Race tests use test only `CGO_ENABLED=1` in CI; the local Windows race
   run is blocked by missing gcc and was NOT counted as passed.
4. Through Step 2b all 12 MCP tools were registered but returned explicit
   unimplemented errors. Step 3 wired them to the kernel. No tool fakes
   success.
5. LINT-HYPHEN-001 is a kernel advisory ADDITION beyond the oracle, kept
   as a separate function so the script runner dependency manifest stays
   oracle exact for golden decision hash parity.
6. Documented fail closed deviations: FDX rejects nested elements inside
   Text (stricter than oracle); round trip case fold uses Unicode
   lowercase and conservatively reports LOST where full case fold would
   differ (for example sharp s).
7. Containment rejects every symlink and reparse component plus multiply
   linked files and canonicalizes both sides of the escape check. Full
   ancestor handle pinning (Windows handles shared for read only, POSIX
   O_NOFOLLOW dirfd walks) landed in Step 3.
8. Step 2b narrative Unicode: faithful NFKC normalization and full
   Unicode casefold for speaker name matching use `icu_normalizer` and
   `icu_casemap` (pure Rust, no C FFI), added as workspace dependencies.
   Rust std provides neither; the oracle uses Python
   `unicodedata.normalize("NFKC", ...)` plus `str.casefold()`.
9. Step 2b rational arithmetic methods are named `checked_add` and
   `checked_mul` (they return Result on overflow), matching the std
   checked arithmetic convention rather than the std::ops traits.

## Scope Deferred at the Step 2b Handoff (Historical Snapshot)

The bullets below record what was deferred at the historical Step 2b
handoff. Items marked ported in Task 8A are now complete locally in the
working tree (see the Task 8A section at the top of this file).

- Journal governance semantic admission: the oracle structural branch
  depends on the lease, state, effects and dispatch gate subsystems,
  which are outside the Step 2b layer list. Governance events fail closed
  (ADMITTED_CONTEXT_MISSING / HISTORICAL_CONTEXT_MISSING, BLOCKED) and
  full semantic admission is deferred to the step that ports those
  subsystems.
- `dispatch_gate.py` (dispatch store gate), production plan gate and
  closure gate: unported; anything needing them fails closed.
- Full declaration aware I-01 identity gate and I-03 whole graph gate:
  historically deferred at Step 2b; now ported and remediated in Task
  8A. I-01 validates declaration ownership, semantic ID families,
  authority proof, and five field revision references. I-03 checks every
  admitted envelope and the work journal head with depth 64/65 boundary
  validation.
- Routing library pins (286 files, 69 skills, 217 references) are engine
  installation owned; Core ships the measurement machinery with
  installation owned approved baselines. Skill packs arrived in Phase 4.
  With no tokenizer the handoff budget check reports I-18 BLOCKED.
- Blind read receipt Ed25519 host confinement verification landed with
  Step 3 IPC.
- VOICE-01 narrative voice sampling: historically deferred at Step 2b;
  now ported and remediated in Task 8A with CPython compatible MT19937,
  NFKC masking, and verified reader review scoring. Narrative beat
  disposition exception path is ported but has no dedicated negative
  test yet.
- Authenticated local IPC (Named Pipe / UDS); landed in Step 3.
- Seat token brokering over IPC; `sialki connect` host config writers;
  landed in Steps 3 and 4.
- Cloud relay (Phase 2), Typst PDF crate (Phase 2), Loro CRDT crate and
  Tauri desktop (Phase 3), skill packs (Phase 4): landed in subsequent
  waves above.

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
- Step 2b run 48612334765 (commit `49517c2`): windows-latest SUCCESS
  (4m18s), ubuntu-latest SUCCESS (2m21s), macos-latest SUCCESS (2m48s)
  after one bounded rerun of the failed job. The first macOS attempt was
  cancelled before any step ran ("job was not acquired by Runner of type
  hosted"), a documented GitHub hosted macOS arm64 capacity outage, not a
  code defect. The Step 2a docs commit runs 48589768477 and 48588310415
  hit the same capacity outage on macOS only; windows and ubuntu passed
  every step there, including the race detector.
- Step 3 run 48656520092 (commit `d9dace6`): windows-latest SUCCESS
  (4m48s, 307 Rust tests) and ubuntu-latest SUCCESS (2m48s, 305 Rust
  tests). Both passed all 19 steps. The Go process integration tests
  executed there in pure Go and under the race detector: the log shows
  real durations, and the step environment named both test binaries. The
  Go output is not verbose, so it cannot list skips. The only skip in the
  Go tests triggers on an empty `SIALKI_TEST_KERNEL`, which was set.
  macos-latest FAILURE. Attempts 1 and 2 were cancelled before any step
  ran (the hosted runner capacity outage seen in Step 2b). Attempt 3 ran
  and failed at "Rust tests" in `ledger::tests::file_database_uses_wal`,
  with 16 of 17 unit tests passing (see "Step 3 macOS Ledger Test
  Failure"). `cargo test` stops at the first failing test binary, so the
  kernel integration tests and all five Go steps did not run on macOS for
  that commit.
- Step 3 fix run 48666446976 (commit `18031fb`): windows-latest SUCCESS
  (3m44s, 307 Rust tests), ubuntu-latest SUCCESS (1m42s, 306 Rust tests)
  and macos-latest SUCCESS (3m43s, 306 Rust tests), all on the first
  attempt, 57 of 57 steps. `database_path_through_a_symlink_is_refused`
  passed on Linux and macOS, and `file_database_uses_wal` passed on all
  three. macOS executed the Go tests in pure Go and under the race
  detector (real durations, no Go cache found). Windows and Linux did NOT
  execute them in this run: all four packages printed `(cached)` in both
  Go test steps (see the open audit finding on CI caching). Real
  execution of the Go process and race tests against Step 3 production
  code therefore comes from run 48656520092 for Windows and Linux and
  from this run for macOS. The two commits differ only in the ledger test
  module and this file.

## Next Concrete Step

Task 8A is GRANTED at `1479ac486efe60d9f3dcee7859d4710b4336ceb7`.
Task 8B.1 is locally verified and awaits owner push and hosted three OS CI.
Task 8B.2 dispatch and dispatch_gate await ADR-0007. Task 8C journal.rs
governance remains deferred. Tasks 9 and 10 remain open. Keep Task 7 M-05
separate. External editor import, native saves on macOS and Linux, device
runtime and live blind host confinement remain unverified. Finding submission
requires a provisioned external attester under `host-attesters.json`.
