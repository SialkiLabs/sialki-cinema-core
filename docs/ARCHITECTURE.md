# SIALKI Cinema Core Architecture

Phase 1 Step 3 was cleared at `563763c`.
Phase 1 Step 4 clearance fixes are in `ea696cc` and `a666fc3`.
See [HANDOFF.md](HANDOFF.md) for the verification record.

## ADR Summary

### ADR-01: Strict Polyglot Quarantine Across Three Languages
Rust owns deterministic kernel work. Go owns the MCP gateway and host
connectivity. Protobuf owns every payload that crosses language boundaries.
Law 2 prohibits application dependencies on Python, Node.js, PowerShell,
cgo or external C libraries at runtime. Production Go uses `CGO_ENABLED=0`.
The Rust kernel compiles SQLite with rusqlite `bundled` for WAL and FTS5.
The approved desktop exception covers the native OS WebView stack only.
Windows uses WebView2, macOS uses WKWebView and Linux uses WebKitGTK.
Desktop deployment requires those platform components. Node.js prepares
assets at build time.

### ADR-02: Contract First with Buf v2
`proto/sialki/cinema/v1/cinema.proto` is the single source of truth.
`task proto` runs `buf lint` (STANDARD) and `buf generate` (remote BSR
plugins include neoeinstein-prost for Rust, protocolbuffers/go for Go
and bufbuild/es for TypeScript). Generated code is committed under
`crates/sialki-proto/src/gen/`, `go/gen/` and `packages/ui/src/gen/`.
CI regenerates all three and fails on drift.

### ADR-03: Golden Oracle Immutability and Clean Room Porting
`_SIALKI-CINEMA-ENGINE` at commit `083c7841a0a905b2de27683a9f0d8d4b87904f88`
is immutable forever. Deterministic fixtures and JSON schemas are copied
byte for byte into `testdata/golden-083c784/` with `MANIFEST.sha256` (origin
path + SHA-256 per file). Gate logic is ported under the clean room policy
against those fixtures: exit 0 PASS, exit 2 VALIDATION_FAIL, exit 3 BLOCKED
(fails closed, stronger uncertainty dominates). Content from
`01_HARVESTED_REPOS` is never copied.

### ADR-04: Local First Authenticated Kernel IPC
The Rust daemon (`sialki-kerneld`) handles `KernelService` operations over a
Windows Named Pipe or a macOS/Linux Unix Domain Socket. The gateway passes
independent random transport, controller and signing secrets to its child
over an inherited pipe. For every connection the client checks the daemon
PID supplied by the OS, then exchanges fresh nonces and distinct HMAC
proofs of the launch key. Prelude frames are limited to 128 bytes.
Authenticated clients may send a single operation frame. Prelude work
and authenticated dispatch have separate concurrency limits.

The gateway publishes controller proofs and endpoint descriptors relative
to a verified private directory handle. The Unix daemon independently
monitors the parent PID and exits even if a request is in progress. On
Windows a job terminates the child when the launcher handle closes.

Seat tokens use Ed25519 (SIALPHAW) with a maximum TTL of 300 seconds. A
critic token binds the session, project, draft hash, packet ID and delivered
packet hash. The controller is the only authority for issuance, revocation
and session closure. Revocation disables the live capability before
publishing the audit record. Failed publication returns
`AUDIT_WRITE_FAILED`. Before exposing a session, the daemon durably
records a closure obligation in the private SQLite ledger. The obligation
survives daemon restart, even when a failed audit insert leaves the queue
empty. The daemon clears it after it commits the queued closure and any
revocations to the protected journal. If closure is still missing after
queue recovery, the controller must close the prior session. The daemon
uses the verified journal to account for any remaining token issuances.
Recovered closure lists outstanding token IDs in a single
`session_close` record, including expired tokens. At the ordinary limit
of N events, the journal reserves up to N event slots for queued
`seat_revoked` events and three event slots for recovery closure, the
next session open and its close. Append and replay enforce the same
capacity rules. The hard ceiling is 2N + 3 events, which is 300,003
events at the service limit of 150,000 ordinary events. Each event uses
two files. Session open checks that its close will fit before recording
an obligation. A closure record has its own byte limit and can hold
the token IDs from a full ordinary journal.

The daemon keeps private state separate from the project workspace.
Provision it with `sialki-kerneld --provision-state <absolute-path>`
and select it with `--state-dir`. The directory uses mode `0700` on
POSIX and a protected operator DACL on Windows. It holds the SQLite
ledger and its sidecars, operator trust pins, controller files and a
protected journal head. The stock SQLite VFS opens only after checking
the database and its sidecars for ownership, permissions and links.
The state lease permits one active daemon per state directory. On Linux
the kernel and gateway admit ext2, ext3, ext4, XFS, Btrfs, F2FS, tmpfs,
ZFS and bcachefs by the filesystem type of the open descriptor. All other
types are refused. The comparison preserves the filesystem type's full
width on each Linux ABI.

Fix A makes `PrivateState::drop` release the lease before closing the file.
On macOS, a concurrent `posix_spawn` of `/bin/chmod` can temporarily copy
the descriptor before `CLOEXEC` takes effect. Closing the original descriptor
alone can leave the shared open file description locked. Unix now calls
`flock` with `FlockOperation::Unlock`. Windows uses `UnlockFileEx` on the
same byte at offset zero as `LockFileEx`. Both paths ignore unlock errors
during destruction and allow the file to close normally.

Hosted CI run `50458698663` covered the parent commit
`45a9d7ec128aa263a6321525f267e9e36a3d4091`. On attempt 1, macOS job
`155693042933` failed at `state/tests.rs:41` during immediate lease
reacquisition. The following results precede Fix A.

| Runner | Job | Duration | Result |
|---|---|---|---|
| `windows-latest` | `155699955631` | 10m56s | Passed |
| `ubuntu-latest` | `155699956131` | 6m57s | Passed |
| `macos-latest` | `155699954766` | 10m56s | Passed on attempt 2 |

On Windows, Clippy passed with zero warnings. The workspace passed 390
tests in 42 suites and the separate CRDT run without default features
passed 14 tests in two suites. Both recorded zero failures, ignored tests
or filtered tests. The kernel release and all three Go builds passed.
Seven Go packages passed 67 top level tests and 81 subtests, with zero
failures, skips or cached results. Three packages had no test files.
The Unix regression adds no Windows tests.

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

Each append starts with a protected intent that identifies the next
event. During recovery the daemon verifies the committed prefix, then
adopts an exact complete append or removes the documented interrupted
tail. A missing committed prefix or disagreement with the protected head
blocks ledger integrity checks, finding submission and provenance export.
`cinema_ledger_check` builds its report from the replay that matched the
protected head.

The delivery record identifies the exact projection bytes served by the
kernel. Mint and read require a complete operator pinned decision context
and an effective human approval for the exact parent story revision
under I-10. Admission shares one JSON parse cache between indexed records
and JSON envelope content, keyed by the SHA-256 of the contained bytes.
Each use still applies its own validation and byte accounting. The same
approval decodes once in either index order, including when its raw bytes
differ from RFC 8785 canonical form. Admission uses the parsed values for
canonicalization, approval checks and the revision lookup. Optional
evidence must resolve to the exact admitted revision and name its
contained content path. The daemon releases the service mutex while it
reads and validates the context and packet. Publication rechecks the
project root and session under the mutex. Mint reconciles the audit
queue before checking capability and approval expiry. Read uses the
same UTC instant to check both deadlines and timestamp a new delivery.
Finding submission needs a host confinement signature from an operator
approved external key, bound to the delivery record.
An accepted finding consumes its delivery. The Go gateway validates the
original JSON arguments against the published MCP tool schema before
decoding them as Protobuf JSON. Integer arguments are evaluated exactly
and normalized to decimal integers within the safe JSON integer range.
Protobuf enforces each field's declared range. FDX admission rejects
entity references before or after the XML document element.

Remediation starts at commit `9ffea28fe09ad0a5958e1a9520f0c0eaa7aec5fd`.
CI run [48758662441](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48758662441)
verified `ae6cdec27031b304736f156713d18b0d00b1be3a`. Rust passed 318
tests on Windows, 317 on Ubuntu and 318 on macOS. On each platform, the
pure Go suite and the race suite each passed 18 tests and 3 subtests,
with no cached results or skips.

The clearance fixes landed in `454cedf57ec8de2d94a7517fff9052877c2526f1`.
The full width filesystem comparison landed in
`5184d04036b0e4d086e8b4f1cf7a0da214e02c7d`.
[CI run 48861771678](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48861771678)
verified the resulting code. Windows, Ubuntu and macOS each passed 322
Rust tests. The pure Go and race suites each passed 19 tests and 3
subtests on Windows and macOS, and 20 tests and 3 subtests on Ubuntu.
The logs show zero cached Go results and zero test skips.

The final Medium fixes landed in
`e6d6b3f425ba969cf6d14730526612e43b2f0138`. Windows, Ubuntu and macOS
each passed 325 Rust tests. The pure Go and race suites each passed 19
tests and 3 subtests on Windows and macOS, and 20 tests and 3 subtests
on Ubuntu. The logs show zero cached Go results and zero test skips.
[CI run 48872968692](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48872968692)

The four clearance findings against `3a34fd8` were closed in
`de46bce13578e25920cee11d9a0fda8b050f7611`. Windows, Ubuntu and macOS
each passed 328 Rust tests. The pure Go and race suites each passed
19 tests and 3 subtests on Windows and macOS, and 20 tests and 3
subtests on Ubuntu. The logs show zero Go cache hits or skips.
[CI run 48907711541](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48907711541)

The remaining issue in Finding 2 from the signoff at `f97bc21` was fixed in
`ebba93fc3099ec1ff692b2f7cb5ba445e402496a`. Windows, Ubuntu and macOS
each passed 328 Rust tests, including the regression for both index
orders and zero additional decodes during packet evidence validation.
The pure Go and race suites each passed 19 tests and 3 subtests on Windows
and macOS, and 20 tests and 3 subtests on Ubuntu. The logs show zero ignored
Rust tests, zero Go skips and zero cached Go results.
[CI run 48911054026](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48911054026)

### ADR-05: Locked Desktop and Reserved Crates
Phase 3 desktop is stable Tauri v2.13.x only (never Tauri v3 alpha) with
shared React 19 + TypeScript in `packages/ui`. `crates/sialki-pdf` holds the
Phase 2 embedded Typst 0.15.1 renderer and produces deterministic screenplay
PDF bytes without any runtime dependency. Phase 3 Step 1 adds
`crates/sialki-crdt`. Step 2 adds the Tauri shell and shared Studio UI.

### Phase 3 Step 2 | Desktop Studio

#### Local project contract (2026-12-31)

ProjectRequest and ProjectResponse are reserved for a future local
storage adapter. No project commands are registered. Studio stays in
memory and manual backups remain separate. See
[storage design](PROJECT_STORAGE_PROPOSAL.md) for pending proof obligations.

Resolve location tokens through a trusted native picker. Never accept
renderer paths. Bind each writable session to one project and owner.
Reject missing or stale session identity before any mutation. Require
explicit expected revision on commits, including zero. The block id in
StudioRequest and its vector revision retain their existing meanings.

For each write, persist the operation id, a server verified digest of
the logical request and its result together. Exclude session identity
and retry mode from that digest so restart can replay a receipt. Reject
changed content and retries without evidence. Reconcile uncertain writes
under ownership before admitting more writes. A replayed receipt names
the original revision even when the current revision has advanced.

Only a matching durable receipt confirms a committed document. A draft
receipt protects only the indicated block and draft version. Recovery
offers unapplied text separately. Never clear a newer draft on an older
reply. Reject contradictory outcomes and unknown variants. These are
adapter requirements. Protobuf alone does not enforce them.

Base `74c6e5f7f4ae4bd163ed1aeecaa00c99460fb0c3`.
Implementation `ffce4aaf27d8fd47f98c9ec93db9800d9be0491e`.

The workspace locks Tauri 2.13.0, tauri-build 2.8.0, tauri-runtime 2.13.1,
tauri-runtime-wry 2.13.0, Wry 0.58.2 and Loro 1.19.1. The npm lock
pins @tauri-apps/api 2.13.0, React and React DOM 19.3.1, TypeScript
6.0.3, Vite 8.4.2, Vitest 4.1.12, Testing Library React 16.3.3
and @bufbuild/protobuf 2.17.0.

Build `packages/ui/dist` before the Rust workspace. The `studio-ui` task
installs the npm lock, checks types, runs Vitest and builds Vite before
`test-rust`. The production bundle includes the clipboard worker.
`packages/ui/src/bridge.ts` is the sole native adapter. The test double
lives outside the bundle. React DOM production code references
`__REACT_DEVTOOLS_GLOBAL_HOOK__` if present. Studio installs no such hook
and disables WebView DevTools. A search for the symbol alone will match.

The shell embeds local assets. Only local `main` receives the 16 Studio
commands plus event listen, event unlisten and window destroy for close
confirmation. Its navigation callback accepts the exact platform entry URL
or its `index.html`. New window requests are denied. There is no remote
capability, development server, application daemon, payment surface or
shell, filesystem, HTTP, dialog or opener plugin. The CSP uses
`style-src 'self'`, forbids objects, base changes and framing, and permits
connections only to `ipc://localhost` and `http://ipc.localhost`. Tauri
2.13.0 uses a local protocol fetch for binary IPC. Blocking it forces
the framework to try its message fallback. Studio rejects nonraw bodies.
These restrictions describe the app policy. Traffic capture and
redirect testing on each WebView remain outstanding.

#### Admission and recovery

The window and Rust binary must be built from the same contract.
Generated `StudioRequest` and `StudioResponse` cross as bytes via
`Uint8Array` and `ArrayBuffer`. Reserved tags prevent reuse of retired
string fields. Failures carry only `KernelError`. The UI maps known
codes to fixed text and ignores native message text. Transport failures
and unknown codes show a generic message.

Tauri receives the body before a command can inspect it. The WebView,
protocol handler and framework may allocate or copy that buffer and
schedule the invocation. The 6 MiB limit and single atomic permit bound
application work from the first borrowed `Request` body check. They do
not cap queued transport memory. Only the admitted operation copies
the raw bytes for the blocking worker. It checks tags, wire types,
lengths and scalar uniqueness before materializing each value. History
accepts at most 256 points. Each peer is decimal with at most 20 digits.
A missing counter means zero. An explicit counter must fit a nonnegative
signed 32 bit integer.

The UI checks UTF8 sizes before accepting edits and again before Protobuf
encoding. Fountain and sync envelopes allow up to 4 MiB each, block and
title values 64 KiB and receiver vectors 3,110 bytes. History scanning
stops at the first excess token. Only manual clipboard exchange uses
base64. A worker converts the large packets. The document memory,
snapshot and history limits below still apply to input within byte caps.

The permit covers revision checks, execution, encoding and recovery.
The session mutex protects only the current `Arc`. Mutations compare
the active peer and vector digest before applying a staged change.
Document reads use a separate lock. Rendering and gate validation use
a source copy. After an unwind the worker returns a fixed error and
releases its permit. A poisoned document must pass snapshot restoration
before reuse. If recovery fails the slot is cleared and the next request
starts a new session. Unsaved work can be lost.

A session lives in memory. Export a snapshot before closing or replacing
it. Restore assigns a fresh peer. Exchange updates only with trusted
writers who share a script lineage. The checksum cannot authenticate
writers or bind project identity. History preview leaves the document
unchanged. Drafts require Apply and the outline displays 80 blocks at once.

#### Studio UI responsiveness, outline filtering, and finding navigation

`packages/ui/src/documentIndex.ts` computes a memoized canonical Fountain line
index aligned with `sialki-crdt` projection rules, bounded editor row counts,
client side outline search across loaded blocks, and binary search span
resolution for `GateViolation` findings. `packages/ui/src/Studio.tsx`
isolates large 4 MiB Fountain imports inside a memoized dialog, memoizes the
outline, canonical preview, and validation table, and uses React 19
`useDeferredValue` and `useTransition` for outline filtering, 80 block
pagination, and preview toggles while enforcing every UTF8 byte cap before
state commit or serialization. Writers see explicit saved and dirty badges,
can apply (`Ctrl+Enter` or `Cmd+Enter`) or discard (`Escape`) drafts from the
keyboard, recover from stale revision (`VECTOR`) rejections with `Refresh
revision` while keeping their draft intact, and jump from any located
`GateViolation` span (`line` / `line_end`) to its matching block, title field,
or preview line without mutating the committed document. Vitest covers the UI
with 18 tests across `packages/ui/tests/studio.test.tsx` (9) and
`packages/ui/src/Studio.test.tsx` (9).

Commit `7f8819f` passed attempt 1 across all three operating systems on hosted
[CI run 50451455467](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50451455467):
`macos-latest` job `155670316558` in 8m47s, `ubuntu-latest` job `155670316753`
in 6m7s, and `windows-latest` job `155670316809` in 13m35s. A follow up legacy
Law 5 comment cleanup wave cleaned 31 comment lines across 14 Rust files under
`crates/sialki-kernel/` (zero prose violations found across `go/`) with zero
executable code changes.

#### Report contracts

The frozen decision hash in `gates/report.rs` and the 19 fixture files
are unchanged. Neither service digest is the oracle decision hash.
`GateReport.report_sha256` uses canonical JSON of the service projection
excluding the digest itself. It includes numeric exit codes, ordered
checks, counts, schema and engine versions, draft digest and
`generated_at_unix`. A new timestamp can change the service digest.

* MCP retains schema `1.1.0`. Check rows contain rule ID, numeric status,
  message, line and column. Both positions are zero. Optional `line_end`
  is absent even with ProtoJSON `EmitDefaultValues` and omitted from
  the digest.
* Studio uses schema `2.0.0`. Each hashed check also contains `line_end`.
  Missing evidence hashes as zero for both line fields and leaves the
  optional end unset on the wire. Column remains zero. Fixed vectors
  in `crates/sialki-kernel/src/service/tests.rs` cover both projections.

Studio takes the first valid evidence span in the exact form
`L1-L2@0:4`. Lines start at one and include both ends. Byte offsets
start at zero and exclude the end. They must match the raw line starts
and ends, split on LF. FDX spans run from the Paragraph opening tag to
the last Text opening tag as recorded by the XML reader. They do not
claim coverage of later text lines or closing tags.

#### Closing the desktop window

The shell builds the main window hidden and shows it after installing
its event handlers. On desktop, Rust prevents each normal close request
even before the UI subscribes. An early request may need to be repeated.
The UI also cancels the default action, keeps the same listener during
startup and offers explicit discard only after active commands finish.
If subscription fails, the UI offers manual close options. The local
renderer is trusted to request destruction only after confirmation.
This cannot recover a failed renderer or protect against process exit,
forced shutdown, reload or power loss.

#### Native exports

Rust prepares the artifact, computes SHA-256 and saves it under
`Sialki Studio Exports` in the user's home directory. The UI receives
only a generated name, digest and page count. It never supplies a path.
The filename is `screenplay-` plus 32 random hexadecimal digits and
`.pdf`, `.fountain`, `.fdx` or `.sckd`. The save limit is 4 MiB. Fountain
and FDX require lossless conversion. Typst runs on a dedicated worker with a
4 MiB stack and a 500 page limit.

Native code opens each directory component by handle and rejects links
and Windows reparse points. It creates an exclusive staging file and
flushes it before publication. Windows renames the handle in place with
replacement disabled. Unix requires a private folder owned by the user,
links the completed file to a new name and removes the temporary name.
Unsupported operations fail closed. No Blob download is required.
See [HANDOFF.md](HANDOFF.md) for observed Windows results and limits.

Save backup uses the existing desktop `studio_export_interchange`
command with `StudioRequest.format` set to `sckd`. Rust checks the
revision under the session permit and generates the binary snapshot
itself. This preserves applied history including deleted content in
plaintext. A lost reply leaves the outcome unknown. A retry creates
a separate file. No project path, ownership or automatic save is implied.

Restore accepts a user selected file up to 4 MiB. The UI reads it only
after confirmation and sends the bytes to `studio_sync_import` as a
snapshot. The existing decoder checks the envelope and restores a
document under a fresh peer before replacing the session. Only restore
trusted backups. A digest cannot identify the author. Clipboard snapshot
export remains separate and does not write a file.

#### Hosted CI and workflow hardening

Commit `7cd0d433bf644b29dae9db119b4fa0b9ae7022c4` passed all three operating
systems on hosted
[CI run 50387327748](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50387327748):
`macos-latest` job `155467522251` in 12m42s after one bounded runner capacity
retry, `ubuntu-latest` job `155467525968` in 9m44s and `windows-latest` job
`155467598744` in 16m22s.

The follow up I2 workflow hardening commit updates `.github/workflows/ci.yml`
with top level `permissions: contents: read`, `persist-credentials: false` on
checkout, Node 24 action releases pinned to verified 40 character commit SHAs
and `cargo test --locked -p sialki-crdt --no-default-features` across all
three runners:

* `actions/checkout` at `3d3c42e5aac5ba805825da76410c181273ba90b1` (`v7.0.1`)
* `actions/setup-go` at `d8cbb8045d7f43706b9177cceb36c1f91a6644d5` (`v7.1.0`)
* `bufbuild/buf-action` at `37ac33d8960807670a6e9719080e885197b09cc6`
  (`v1.7.0`, replacing deprecated `bufbuild/buf-setup-action@v1`, configured
  with `version: 1.76.0`, `setup_only: true` and
  `github_token: ${{ secrets.GITHUB_TOKEN }}`)
* `dtolnay/rust-toolchain` at `e3de266d830a87de7ef0d2a8fd0427848d6e58f1`
  (`stable`)
* `Swatinem/rust-cache` at `d1527c8f67ef9af357290475d4af4b0fab8f12e0` (`v2.9.3`)
* `actions/setup-node` at `8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce` (`v7.2.0`)

Commit `b3a2233` passed attempt 1 across all three operating systems on hosted
[CI run 50395861097](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50395861097)
with zero Node 20 annotations and `CRDT core tests (no default features)` green
everywhere: `macos-latest` job `155485536397` in 9m14s, `ubuntu-latest` job
`155485536875` in 6m22s, and `windows-latest` job `155485537052` in 13m20s.

### Phase 4A | Universal agent skill packs

`packages/skills/` ships three portable `SKILL.md` packs authored clean room
against `cinema.proto`, `go/internal/catalog/`, `go/internal/hostconfig/`, and
the live `sialki`, `sialki-mcp`, and `sialki-kerneld` binaries:

* `packages/skills/sialki-cinema-operator/SKILL.md`: production workflow across
  `cinema_project_init`, `cinema_mode_list`, `cinema_draft_submit`,
  `cinema_gate_validate`, `cinema_canon_query`, `cinema_ledger_check`,
  `cinema_export_interchange` (including `I-16`, PDF and OTIO single text
  responses omitting `structuredContent`),
  `cinema_provenance_export`, and `cinema_session_close` (`SESSION_UNSETTLED`
  recovery and fail closed deferred gates).
* `packages/skills/sialki-cinema-blind-review/SKILL.md`: SIALPHAW blind review
  workflow across `cinema_packet_mint`, `cinema_packet_read`,
  `cinema_blind_review_submit`, external `sialki-mcp seat-issue` and
  `sialki-mcp seat-revoke` CLI control, 300 second TTL critic tokens, and the
  `<state-dir>/host-attesters.json` (`sialki-host-confinement-v1`) contract.
* `packages/skills/sialki-cinema-host-connect/SKILL.md`: private state
  provisioning (`sialki-kerneld --provision-state`), `sialki connect` across
  all eight hosts (`claude-code`, `claude-desktop`, `codex-cli`,
  `deepseek-harness`, `opencode`, `cursor`, `windsurf`, `qoder`) over `stdio`
  and loopback Streamable HTTP (`2026-07-28`), and `SOVEREIGN`/`HYBRID`/`LITE`
  launch discipline (`cinema_mode_list` as the sole remote operation).

Commit `a8aab92` passed attempt 1 across all three operating systems on hosted
[CI run 50401442820](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50401442820):
`windows-latest` job `155504676627` in 15m9s, `ubuntu-latest` job
`155504676905` in 6m41s, and `macos-latest` job `155504677000` in 8m19s.

### Phase 3 Step 1 | Offline studio

`Document` owns one Loro 1.19.1 history. Give each independent writer a
unique persistent peer ID. Reserve `u64::MAX`. Resume a peer from its
latest snapshot only. A fork needs a fresh ID. A transport must bind
writers and document identity before accepting sync. SHA-256 detects
damage but cannot authenticate a sender or prevent peer impersonation.

The title map uses mergeable text so concurrent creation of the same
key retains both edits. Title prints first, then other keys in lexical
order. The movable list holds text containers with stable IDs. Splices
count Unicode scalars. Each block emits its source and one LF. Empty
blocks preserve blank lines. A caller can group a scene into one block
to move it together. Concurrent moves use Loro ordering. Concurrent
text can require editorial reconciliation. Compare Fountain bytes for
convergence. Binary history encoding is opaque.

Each batch commits on an independent fork. Imports verify the envelope,
Loro checksum, mode and history limits before staging. Missing history
requires a new sync from the actual receiver vector. Only a valid
projection with an exportable snapshot replaces the live document.
Checkout returns text from a separate copy. Storage stays with the host.

Admission checks each title child against the mergeable text ID for
its parent map and key. Both feature configurations reject values that
would lose surrounding whitespace and a first body line that Fountain
would treat as metadata in the absence of a title map. The scan handles
a leading byte order mark, blank lines and keys beyond the map limit.
With `studio`, the kernel also parses each staged projection. The title
count, text, line spans and byte offsets must match the ordered map
projection. The blank separator ends the header. A rejected edit or
import leaves the previous document intact.

Pass raw history IDs to `Document::checkout_ids` to reject duplicate
peers before Loro combines them. A constructed `Frontiers` has already
lost that information. Both checkout paths verify counter bounds and
require Loro minimization to preserve the entire set. Concurrent heads
are valid. An ancestor together with its descendant is invalid.

The 38 byte header contains `SCKD`, version byte 1, kind byte
(1 snapshot, 2 update, 3 vector) and SHA-256 of those six bytes followed
by the payload. Vector entries are strictly increasing by peer and use
big endian u64 peer IDs and positive i32 counters. Limits apply to the
complete envelope and to the projected source (4 MiB each), each field
(64 KiB), title keys (64 bytes), title entries (32), blocks (20,000),
source lines (20,033), peers (256), changes (100,000) and the sum of
operation counters (8,388,608). Loro estimates a 64 MiB budget per
document. Staging, temporary decoder allocations and rendering require
additional memory. The budget does not cap total process memory.

The default `studio` feature integrates the kernel. Disable default
features for the pure Rust document library alone. `Studio` serializes
staged admission including the projection check. Explicit AST,
validation and print requests use a copy outside the document lock.
Canonical Fountain input normalizes CRLF and a missing final LF.
It rejects title conversions that would rewrite source. Validation
returns kernel reports for caller inspection. PDF requests reuse the
kernel print gates and Typst renderer on one process worker with a
4 MiB stack, one waiting job and an explicit busy error. A failed spawn
leaves the worker slot empty. A disconnected request or reply retires
the matching worker under a separate mutex before the next spawn.
Late failures cannot retire a newer thread. Render panics that unwind
return a worker error. Call this synchronous API away from the UI thread.
Device stack headroom and interactive latency still require measurement.

Local Windows clearance from `4c0d4bb8696619ccc4cbbdab7b9bd9d75e4f186e`
through `6c1fc42e6959cae6af6850e737bebc2bcc83802d` passed 378 workspace
tests including 20 CRDT and studio tests, 14 core tests without default
features, and 147 uncached Go tests and subtests including all four
release binary dependency checks. See [verification details](HANDOFF.md).

The lock follows the published Loro 1.19.1 dependency set for
`loro-internal` 1.19.2, `loro-common` and `loro-delta` 1.19.0 and
`loro-kv-store` 1.19.1. Internal 1.20.0 broke compilation. Two local
manifest patches remove the old heapless dependency paths. See
[vendor provenance](../vendor/README.md). Audit exceptions are unchanged.

### Phase 2 Step 1 PDF export

The kernel shares the project, draft, session and capability checks for
all four export formats. Typst 0.15.1 sees
only the generated document and a trusted embedded font. Every field uses
a quoted string. Multiline text and dual dialogue use adjacent blocks at
constant syntax depth. The document clock and PDF timestamp are fixed at
`2000-01-01T00:00:00Z`.

Before building source, admission checks 20,000 elements, 4 MiB of text,
4,096 segments per element or consecutive dual run and 32 title fields.
The title budget reserves 16 of 55 lines for the offset and counts gaps
and wrapping. A title consumes one of 500 estimated pages. Explicit breaks
round each preceding run up to at least one page. The body estimate charges
both columns, indentation, line breaks and block spacing. The compiler
accepts at most 8 MiB of generated source. Exact layout and export checks
reject more than 500 pages or 4 MiB of PDF bytes. These checks bound
admission and output. They do not impose a process memory quota.

A single renderer lock spans compilation, export and cleanup. A drop guard
calls `typst::comemo::evict(0)` before releasing the lock on success or
error. This clears memoized results. The allocator may retain capacity.
Development dependencies and the test profile omit debug information to
limit Windows linker pressure. The release profile is unchanged.

Both local IPC implementations allow 64 MiB. A full PDF and its two
protobuf envelopes use 4,194,451 bytes including the export ID and digest.
The artifact occupies 5,592,408 base64 bytes. The gateway sends the
complete protobuf JSON once in MCP text content for PDF and OTIO and omits the
duplicate `structuredContent` field. Other tool responses are unchanged.
The maximum response regression exercises the 8 MiB HTTP bridge limit,
checks a JSON line against the 6 MiB input budget and compares all bytes.

#### Typst dependency exceptions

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

### Task 6 | iOS App Sandbox and library compilation

Desktop Unix still opens `/` and pins every directory down to the root
with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`. Private state
requires a nonempty ancestor list. The desktop owner and mode checks,
Linux filesystem allowlist and macOS extended ACL check are unchanged.

On iOS the caller supplies a canonical absolute directory in the app
container. The sandbox controls access above that directory. The kernel
does not open the volume root or pin the container's ancestors. It rejects
`/`, relative paths, empty components, dot components and NUL bytes before
normalization. Project registration rejects a changed canonical spelling.
Direct opens never admit a file or a link as the root.

Darwin rejects combining `O_NOFOLLOW_ANY` and `O_NOFOLLOW` in one call.
A temporary descriptor checks every component with `O_NOFOLLOW_ANY`.
The retained descriptor uses the ordinary directory flags. Both must
match by device and inode. The chain starts with that one retained handle.
Every descent rechecks the anchor and uses `openat` for each child.
Regular files still require `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and
one link. Exclusive creation and atomic publication via `linkat` are
unchanged.

Private state rejects an empty chain and the filesystem root. The iOS
leaf alone suffices when owned by the effective user with mode `0700`
including no special bits. Each opened parent must belong to that user
and deny group and other writes unless sticky. Provisioning requires
an opened parent and uses `mkdirat` relative to verified handles for
state and control. Existing directories undergo the same verification.
Darwin `fstatfs` must succeed with `MNT_LOCAL` (`0x1000`) for the leaf
and each opened parent. Only macOS queries extended ACLs. On iOS
`read_private` skips exactly the verified root, checks every nested
directory from index 1 and checks the file even for a direct read.
The exclusive nonblocking `flock` lease and explicit unlock on drop
are shared by both Unix paths.

The last step on `macos-latest` installs `aarch64-apple-ios` and uses
the iPhoneOS SDK with deployment target 15.0. Compiler, archiver and
sysroot flags apply to the device target. No global `CC` or `SDKROOT`
is set. Clippy and the build cover only the proto, PDF, CRDT and kernel
libraries. A second build omits CRDT default features. No daemon or
desktop executable is targeted.

[Task 6 run 50483932230](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50483932230)
passed on macOS, Ubuntu and Windows at
`007bff1e799a5a627806aedc009e9d5823623918`.
[macos-latest job 155771773933](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50483932230/job/155771773933)
passed step 20, `Check iOS device libraries`. Its log records Clippy and
builds for `aarch64-apple-ios`, including CRDT without default features,
and `sandbox_chain_starts_at_the_admitted_directory ... ok` on macOS.
Runtime behavior on an iOS device remains unverified.

### Task 7 | Deterministic OTIO export

`cinema_export_interchange` requires an active project session for every
format, including controller requests. Chair and preproduction seats must
also match the project and stored draft digest. The kernel verifies the
stored bytes before rendering. Session closure denies further exports.

`EXPORT_FORMAT_OTIO` (`otio`) produces an editorial estimate using
`SIALKI-OTIO-SCREENPLAY` version `1.0.0`. It makes no measured runtime
claim. A `Timeline.1` contains a `Stack.1` with one video `Track.1`.
Each `Clip.1` has a `MissingReference.1` and a `TimeRange.1` starting at
source frame zero. Integer `RationalTime.1` values use 24 fps. The track
places clips in order. Sialki metadata records absolute start frames,
ordinals, ordered titles, section starts and total frames. No media URLs,
markers, source positions, project IDs or clock values enter the bytes.

Split the body at each explicit page break. Reject empty sections. Count
text lines and one separator between printable elements using the
paginator constant of 55 lines per page. XML line positions do not count.
Round each section up to whole pages and multiply by 1,440 frames.
Scene headings, action, centered text and transitions each form one clip.
A speech groups the cue, parentheticals and dialogue. Dual speech keeps
both sides in one clip and uses the larger side weight. Count separators
within each speech and assign each gap between clips to the following
clip. The page budget counts both sides before grouping.

For a section with F frames, total weight W and cumulative weight C,
the next boundary is `floor(F * C / W)`. Subtract the previous boundary
to obtain the duration. Checked `i128` rational arithmetic verifies that
the sum of durations in seconds times 24 equals F exactly. Sections
start at the preceding section end. All durations must be positive.

The PDF and OTIO paths require a nonempty script report containing
only pass or warning checks. OTIO rejects markup, notes, unsupported
structure or FDX metadata, malformed speech, Unicode noncharacters and
arithmetic failure with `I-16`. Input and output each allow 4,194,304
bytes. A bounded writer stops excess output with `CAPACITY_EXCEEDED`.
Before building timeline vectors, OTIO checks the parsed script for at
most 20,000 elements, 32 title fields and 4,096 parts per speech clip,
including cues and both sides of a dual pair. Excess structure returns
`CAPACITY_EXCEEDED`. Every output write checks the remaining byte budget.
The writer emits sorted keys and exact decimal integers directly. Only
individual strings use JSON escaping. No JSON tree is built for emission.

Titles, continuations and body text in either format reject each of
`[[`, `]]`, `/*` and `*/` with `I-16`. Only LF and tab are allowed controls.
The OTIO projection normalizes XML 1.0 CRLF and standalone CR to LF in
parsed FDX text before validation and line counting. The shared FDX gate
is unchanged. OTIO applies stricter metadata checks than PDF, rejecting
comments, processing instructions, General paragraphs and attributes on
Content or TitlePage, even when the printable text would survive.

The general paginator uses declared page labels when explicit breaks
exist and otherwise counts source spans. OTIO rounds semantic lines in
each section independently, so estimates can differ (I-01). Export reads
the stored draft without appending a journal event. Exhausting ordinary
journal capacity alone does not prevent export in an active session or
remove the requirement for one (I-02).

The five clip fixture passes strict I-JSON parsing and RFC 8785
serialization with identical bytes. This checks the fixture, not every
possible output (I-03). Its 3,054 bytes have SHA-256
`5acad4b1f0f9ebbe95988537856793627335da8c373ac1ff77cc38e4758161ff`.
The export ID is `EXP-{sha256}` over the emitted bytes.

PDF and OTIO always return successful Protobuf JSON once in
`content[0].text` and omit `structuredContent`. A maximum artifact
occupies 5,592,408 base64 bytes. Tests send a synthetic maximum response
through the HTTP gateway, `runHTTPBridge` and a client with a 6 MiB line
limit. Separate process tests verify kernel output, digest and access.

The available space below 6 MiB depends on the serialized JSON-RPC
request ID and envelope. A longer ID consumes more of that space (L-06).
Legacy Fountain and FDX responses duplicate content in `structuredContent`.
That inherited behaviour remains separate work (M-05).

[Task 7 hosted run 50510861473](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50510861473)
passed at `d6b0d3f52712099b1144b15454a02b7572b659a4`.
[ubuntu-latest job 155854622568](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50510861473/job/155854622568)
completed in 7m39s,
[macos-latest job 155854622820](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50510861473/job/155854622820)
completed in 12m8s, and
[windows-latest job 155854622830](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/50510861473/job/155854622830)
completed in 13m20s.

Before remediation, Windows verification passed 397 workspace tests in 42 suites and 14
CRDT tests in two suites without default features. Both had zero failures,
ignored tests or filtered tests. Seven Go packages passed 68 top level
tests and 81 subtests with no failures, skips or cached results. Three
packages had no test files. The maximum OTIO response survived the HTTP
bridge intact. The final JSON line check measured 5,592,793 bytes including
the newline against 6,291,456 allowed. This is a measured example, not
a fixed envelope length.

### Task 8A | Live identity, whole graph, and voice gates

Final clearance commit `1479ac486efe60d9f3dcee7859d4710b4336ceb7`
passed hosted CI run
[52818821117](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/52818821117)
on attempt 1: `macos-latest` job `163499029770` in 20m29s,
`windows-latest` job `163499030488` in 25m07s and `ubuntu-latest` job
`163499030619` in 10m55s. Astra signoff closed all 17 findings with zero
open and zero regressions. Task 8A is GRANTED and Task 8B is GO.

Commit `3261c5ce98d57920d93d3d980ed418c614b5d67a` passed hosted CI run
[51195892184](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/51195892184)
on attempt 1 across all three runners: `ubuntu-latest` job `158126405440` in
7m29s, `windows-latest` job `158126405683` in 10m32s, and `macos-latest` job
`158126404953` in 14m11s.

Commit `b62ab2c2d278428654757a51abbb16e517112aa8` passed hosted CI run
[51381807351](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/51381807351)
(`attempt 1`) across all three runners: `ubuntu-latest` job `158753248694` in
8m40s, `windows-latest` job `158753248657` in 10m57s, and `macos-latest` job
`158753248283` in 15m23s.

`cinema_gate_validate` now admits `i-01`, `i-03`, and `voice-01` only during
an active project session. Controller proof and the existing chair, architect,
writer, and preproduction seats use the same evaluators. A critic receives
`BLIND_ENVELOPE_VIOLATION`; a closed session returns `CAPABILITY_DENIED`.

All three gates require one admitted script envelope matching the stored
project, draft ID, source format, SHA-256, and contained bytes. Missing or
ambiguous candidates block with process exit 3. Evaluators retain the actual
envelope revision ID and dependency manifest digest rather than synthesizing
candidate pins.

I-01 validates the complete supported candidate schema, exact five field
revision references, declaration ownership, semantic ID families, artifact
history, authority proof, and references into the admitted index. External
model, provider request, and tokenizer strings remain external identifiers.

I-03 checks every admitted envelope and the current work journal head. It
reuses `routing::check_dag` for revision and work graphs, so disconnected work
cycles are visible. Depth 64 passes and depth 65 fails. `DERIVES_FROM` and
`CONTAINS` propagate `TRANSITIVE_STALE`; `REFERENCES` requires reference
revalidation; `RESPONDS_TO`, `APPROVES`, and `SUPERSEDES` are audit edges.
Freshness includes exact PASS report coverage, approvals, revocations,
tombstones, invalidation reports, predecessor completion, and final events.

VOICE-01 uses a private pure Rust CPython compatible MT19937 replay. Integer
seeds use CPython `init_by_array`; `getrandbits`, bounded draws, both sample
branches, and shuffle are vector tested. Candidate lines and principals have
stable ordering. NFKC masking covers normalized speaker aliases in profiles
and dialogue. The answer key remains local and no unmasked dialogue enters a
standalone gate report.

The narrative evaluator preserves `UNTESTED` when no locked sample or verified
reader result exists. Standalone `voice-01` adds a prerequisite BLOCKED result
in that case. It requires one schema valid narrative ledger bound to the exact
script revision, proven lock signer and answer key custody, and one independent
reader review. Twenty samples contain ten per principal. PASS requires at least
16 correct overall and at least 6 correct per principal; a verified lower score
returns process exit 2. Missing or ambiguous ledgers and reviews return exit 3.

The default, `script`, and `preflight` forms are unchanged. Task 8A kept
all seven deferred Task 8B spellings fail closed with BLOCKED. Task 8B.1
subsequently activated production planning and closure, leaving `dispatch`
and `dispatch_gate` fail closed.

#### Deliberate defensive refinements

The following six refinements apply to Task 8A.

- `H-02` checks the shape allowed by `PointerSlotSpec` before returning
  from a nonobject node. Only a successful `validated_schema` check narrows
  the pointer slots inferred from `schema_for`. An invalid tagged approval
  falls back to `all_revision_pointer_slots()`, so a numeric
  `validation_report_ref` fails at its own path. The structural root
  exemption covers indexed roots and validated `production-bible` bodies.
  The `/candidate` exception requires a report that passes integrity checks.
- `H-03` uses `check_mandatory_revision_evidence` for active, current
  `APPROVED` and `LOCKED` revisions, including the candidate and required
  parents. It caches exact report and approval findings separately from
  unresolved revocation dependencies. A required parent includes those
  dependencies. Other active revisions omit that specific blocked result
  so a deterministic missing edge in a complete graph can still exit 2.
  Predecessor completion checks the final manifest and its validator report.
- `M-01` requires a valid standalone `narrative-ledger` schema to relax
  global kernel prefix checks. Inside a `story_contract`, only the exact
  root key `narrative` with a valid `LockedNarrative` enters that scope.
  `VisitFrame` tracks it structurally. Paths escape `~` and `/` as `~0`
  and `~1`. Authority, participant, project and pointer checks stay active.
- `M-02` and `M-03` use borrowed or shared context reads. No owning
  context accessors are called in `identity.rs`, `approvals.rs`,
  `graph.rs`, `rights.rs`, `revocation.rs` or `service/operations.rs`.
  The identity walk, logical arrays and authority checks share 250,000
  nodes. Authentication charges each raw `evidence_refs` entry before
  testing whether it is a string and separately charges each proof lookup.
  Authority budget exhaustion returns `BLOCKED` with exit 3. Structural
  traversal errors remain `FAIL`. In I-03, `GraphCache` shares 50,000 steps
  across the graph. It builds at most one lazy `RevocationClosure` through
  `ensure_revocation_closure`, charging the indexed record scan. Attached
  approvals, JSON approvals and JSON rights use this closure. The rights
  path charges scope, authentication, nested clearance approvals and subject
  revocation checks. Governance arrays are charged before schema validation.
  `exact_output_report` charges the report, every check and every raw
  evidence entry before `verify_report_integrity`. The later coverage
  pass reuses the evidence charge. Captured digests are lazy. The graph
  caches completed results and manifest targets. Exhaustion returns
  `BLOCKED` with exit 3 without caching a partial result.
- `H-04` and `M-04` share NFKC, full Unicode case folding and a final NFKC
  pass across alias preparation, dialogue and profile masking, and the
  confidentiality check after masking. Source spans follow Unicode starter
  clusters. Each `sample_voice` call shares a limit of 250,000 match steps.
- `M-06` applies `stale_revisions`, `suspended_approval_ids`,
  `blocked_work_item_ids`, `blocked_export_ids`, `rights_tombstone_id` and
  `revalidation_required` from effective invalidation reports. Suspensions
  cover active candidates, active revisions, required parents and the
  `cost_reservation.cost_approval_id` of work in `READY`, `RUNNING` or
  `SUCCEEDED`.

### Task 8B.1 | Production planning and timing closure

[ADR-0006](decisions/0006-task-8b1-production-plan-and-closure.md) locks
standalone closure to I-16 and activates production planning with `PROD-01`
through `PROD-04` and `COST-01`. Five gate spellings are live:
`production_plan`, `production plan`, `production_plan_gate`, `closure` and
`closure_gate`. `dispatch` and `dispatch_gate` remain BLOCKED until Task
8B.2, and journal semantic admission remains deferred to Task 8C. A validated
rate card uses `COST-01` plus governance rules, while a production plan uses
all five production rules.

Admission charges the trust index, decision context, indexed records and
tagged payloads against 250,000 raw JSON nodes before their schema checks.
Untagged JSON bodies are checked by the gate that selects them. The schema
helpers also guard each raw instance at 250,000 nodes. The walk counts the
root and each child, including unknown fields and nonstring array entries.
Diagnostic calls use Draft 2020-12 `validator.validate()` and return at most
one error. Boolean selection uses `validator.is_valid()`. The counted format
test observes one format call and pointer `/rows/0` for 100,000 invalid
items. This concerns the validator after the bounded input walk. It does
not imply constant work for every schema keyword.

After admission a live invocation shares one `Evaluation` with a 50,000 step
limit from script selection through the requested gate. This includes raw
schema inputs during selection, authority scans, rights checks and nested
approval and evidence lookups. Bible, timing, sidecar and voice helpers use
the caller's counter. A raw pass covers linear array reads. Repeated source
and ID lookups charge additional work. I-01 retains its separate 250,000
node traversal and authentication limit. Narrative reachability and masking
retain their own limits. Each source span and each cache lookup charges the
same counter. An unbound candidate builds its declared scene set once per
walk. Bible readiness supplies its resolved Bible revision key to ranges,
causality and format truth so those walks reuse only a completed set for that
exact revision. Source paths are indexed once per evaluation. Source line and
form feed counts are cached by exact script revision. No partial scene, path,
line or pagination result is published. Exhaustion of `Evaluation` yields
`BLOCKED` with process exit 3. A partial revocation closure or invalidation
snapshot is never published.

The snapshot applies journal changes and suspensions through `decision_at`,
including the boundary, and accounts for issued tombstones. Future reports
are skipped. Each invocation can build one lazy invalidation snapshot and
one lazy revocation closure. The standalone gates check the exact script
lock and bound Bible. Anchor rights, generation releases, recorded voice
rights and their attached clearance approvals use the same snapshot. Every
nested authority checks its exact subject and attached approval IDs for
effective suspension, staleness, revalidation and tombstones. Planning also
checks the plan and independent rate card, including its cost approval. A
missing effective authority blocks certification. Unrelated stale revisions
do not require a whole graph verdict. I-03 still checks the entire graph.

Indexed and contained JSON are parsed by a bounded pure Rust parser that
rejects duplicate keys and classifies each raw number lexeme before any
floating point conversion. Mathematically integral tokens, including `11.0`
and exponent forms, materialize directly as safe `i64` values. The safe range
is `[-9007199254740991, 9007199254740991]`. Unsafe integral input fails
admission. A nonintegral token must produce a finite `f64` that remains
nonintegral, so a fraction cannot collapse into an integer through rounding.
`exact_i64` accepts only safe integer `i64` values from programmatic `Value`
inputs. Capacity, quantity, pricing and timing never treat failed extraction
as zero or convert an integral float. Sidecar, ranges and narrative helpers
use the admitted normalized `content_record_shared` value for contained JSON.
Raw bytes remain authoritative for SHA-256 content verification and screenplay
parsing.

Timing uses supplied cadence samples, unique generation and output resolution,
checked rational arithmetic and explicit UTC failures. `PROD-03` requires a
kernel `DAY` ID and contiguous chronological groups. Candidate selection
admits only bodies that pass the full `ProductionPlan` schema and bind to the
exact script revision. Malformed carriers do not compete with a valid plan.
With zero valid plans, missing baseline precedence returns `BLOCKED`.

## MCP Contract With 12 Tools

Transport: stdio, plus Streamable HTTP on 127.0.0.1 (protocol 2026-07-28)
with Origin 403 validation and binding restricted to loopback. Official
Tier 1 SDK: `github.com/modelcontextprotocol/go-sdk`.

| # | Tool | Purpose |
|---|---|---|
| 1 | cinema_project_init | Initialize a project and open a session |
| 2 | cinema_mode_list | List available privacy modes |
| 3 | cinema_canon_query | Search the Narrative Causal Ledger |
| 4 | cinema_packet_mint | Create a closed blind projection for a validated draft |
| 5 | cinema_packet_read | Read the projection bound to a critic token |
| 6 | cinema_draft_submit | Submit Fountain or FDX and receive a gate report |
| 7 | cinema_gate_validate | Evaluate gates for a stored draft |
| 8 | cinema_ledger_check | Verify the journal chain for a project |
| 9 | cinema_blind_review_submit | Commit a finding with independently signed host evidence |
| 10 | cinema_export_interchange | Export Fountain or FDX, render PDF or estimate an OTIO timeline |
| 11 | cinema_provenance_export | Export the verified journal as canonical JSON |
| 12 | cinema_session_close | Close a session and revoke its seat tokens |

The gateway uses stateless Streamable HTTP for `2026-07-28` and accepts
explicit seat tokens with tool requests. Operator commands `seat-issue`
and `seat-revoke` use the private control endpoint.

### Phase 1 Step 4 host configuration

`sialki connect` installs the `sialki-cinema` entry. The workspace and
operator state paths must be absolute and disjoint. Provision the
private state with `sialki-kerneld --provision-state <path>` before
connecting a host. The installer checks permissions on existing
ancestors and compares directory identities. Below a shared directory,
it rejects either remaining path if it is a component prefix of the
other. For missing workspace paths on macOS and Windows, the comparison
folds case even on volumes that distinguish `STATE` from `state`.
By default the executables are
resolved beside `sialki` and `sialki-mcp`. Use `--gateway` and `--kernel`
for another layout.

| `--host` | Settings path | Streamable HTTP form |
|---|---|---|
| `claude-code` | Workspace `.mcp.json` | `mcpServers` entry with `type = http` and `url` |
| `claude-desktop` | `Claude/claude_desktop_config.json` in the OS user settings directory | Stdio command starts the native loopback bridge |
| `codex-cli` | `~/.codex/config.toml` or `$CODEX_HOME/config.toml` | `[mcp_servers.sialki-cinema]` with `url`. Stdio uses `command` and `args` |
| `deepseek-harness` | `~/.dsh/cordis.patch.yml` or `$DSH_HOME/cordis.patch.yml` | Cordis patch inserts a client with `transport: streamable-http` |
| `opencode` | Workspace `opencode.jsonc` or existing `opencode.json` | `mcp.servers` entry with `type: remote` and `url`. An existing V1 server map stays under `mcp` |
| `cursor` | Workspace `.cursor/mcp.json` | `mcpServers` entry with `url` |
| `windsurf` | `~/.codeium/windsurf/mcp_config.json` | `mcpServers` entry with `serverUrl` |
| `qoder` | `~/.qoder/settings.json` | `mcpServers` entry with `type: http`, `url` and `protocolVersion: "2026-07-28"` |

`--transport stdio` lets each host start its gateway. For
`--transport http --http 127.0.0.1:4137`, start the gateway separately with
`sialki-mcp --http 127.0.0.1:4137 --root <workspace> --state-dir <path>`.
The command prints the exact gateway arguments for this setup. Claude
Desktop's bridge forwards cinema tool calls to that running gateway.
It connects directly to the loopback URL without proxy or redirect
support. Each response must finish within 30 seconds and fit within
8 MiB. Startup connection and discovery share a 30 second deadline.
Discovery accepts up to 256 tools across 16 pages and rejects repeated
cursors. Closing stdin cancels startup even when input is buffered.
Hosts do not receive controller proofs, seat tokens or signing
secrets in their settings. An authorized operator supplies the proof
for project initialization and session closure through the tool request.

`--host all` checks every selected configuration before applying updates.
Both the input and rendered settings must fit within 4 MiB. Dry run and
apply enforce the same size check before any host write. Each file is
published atomically. Use `--dry-run` to see which files
would change, `--backup` to keep a private copy of changed existing
settings, and `--remove` or `--uninstall` to remove the cinema entry.
`--config-path` selects an isolated file for one host. The writers
refuse malformed documents and redirected paths. OpenCode distinguishes
a server named `servers` from a nested server map and refuses ambiguous
layouts. An absent `mcp` key allows V2 creation. An empty `mcp` object
provides no evidence of the layout, so the installer refuses the edit.
Codex edits the managed TOML byte spans and rejects constructs
that require rewriting unrelated content. Repeating a completed operation
leaves the resulting file untouched.

On Windows, the installer checks the existing file's DACL on the open
handle before reading it, including for a repeated operation. On macOS
it rejects directory ACL grants that permit mutation. Settings and
new private files, including backups, must have no extended ACL entries.
This also excludes inherited deny entries.

The release build checks compile and inspect all three executables on
Windows, Ubuntu and macOS. SQLite and the Windows C runtime are built
into the daemon. The Go release executables use `CGO_ENABLED=0`.
On Windows, `cargo build-kernel-release-windows` selects the explicit
`x86_64-pc-windows-msvc` target and applies `+crt-static` to that target.
Host build scripts, procedural macros and ordinary workspace tests use
their usual flags. The Windows import check allows the operating system
synchronization API set `api-ms-win-core-synch-l1-2-0.dll`. It enumerates
DLL names from both the regular and delay import descriptors, including
DLLs referenced only by ordinal, and rejects names outside the allowlist.
Before reading either table, the check verifies that the entire declared
range fits the mapped section and that the last byte exists in the file.
An early terminator cannot hide a truncated directory.

Windows host configuration tests use the temporary directory when it
passes the production directory checks and try the user profile when it
fails. Each fixture directory is checked after creation. A regression
test grants Everyone permission to delete children of a fixture ancestor
and verifies that configuration is refused before any file is written.

Process tests read each generated config, negotiate MCP `2026-07-28`,
discover the 12 tools and run a project session against the real daemon.

The final Step 4 changes from `b3bb809950cc79fc28d2c3b3413dc37781bbee22`
through `a666fc3479e2c38a6e5bae18eedef3966d4d3e5d` passed
[CI run 48974202745](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48974202745).
Each platform passed 328 Rust tests. In each of the pure Go and race
suites, Windows passed 43 tests and 53 subtests, Ubuntu passed 42 and 53,
and macOS passed 43 and 56. Every suite exercised all 16 host and
transport combinations. No Rust tests were ignored, no Go tests were
skipped and no Go test results came from cache.

The initial clearance fixes landed in `ea696cc`. The native matrix in
[CI run 48971515867](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48971515867)
passed on Windows, Ubuntu and macOS. Each platform exercised all 16
host and transport combinations in both Go suites. The logs confirm
zero Rust ignores, Go skips or cached Go test results.

Step 4 landed in `c694c0b90ff43c5b54913a06f9d0aa92ec8a252f`. The path
normalization for the Windows process test landed in
`7499a88c58c8702d5490dfc1a6b7194c0ac0029b`.
[CI run 48967406366](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/48967406366)
verified the resulting code. Each platform passed 328 Rust tests. The
pure Go and race suites each passed 28 tests and 46 subtests on Windows
and Ubuntu, and 27 tests and 46 subtests on macOS. Each suite ran all 16
host and transport combinations and inspected all three native release
executables. The logs show zero ignored Rust tests, Go skips or cached
Go results.

## Privacy Modes

SOVEREIGN is the default. The gateway rejects cloud configuration before
opening it. Local HTTP and its stdio bridge remain restricted to loopback.
Only an operator launch with `--privacy-mode HYBRID` or `--privacy-mode LITE`
and `--cloud-config` selects the remote path. Both modes use stdio. HYBRID
keeps the local kernel and restricts project arguments to the configured
project. LITE starts without the kernel. A tool cannot change the mode.

### Phase 2 Step 2 relay

The only permitted remote operation is `cinema_mode_list` with empty
arguments. LITE exposes just this tool. HYBRID keeps the other eleven local.
Both hops build a fresh MCP client request, discard incoming headers and
metadata, disable redirects and environment proxies, and validate the
structured result as `ModeListResult`. No draft, local proof, seat token,
signing key or state path belongs on either hop. Inference and storage of
remote project content remain outside this contract.

Keep both JSON files private, outside the workspace, with access limited
to their respective operators. Supply absolute local paths without links,
reparse points or writable ancestors. The gateway compares workspace
identity against the pinned configuration ancestry. Use regular files
with one link owned by the operator. On Unix use exactly 0600 for both
configuration files and the ledger, and exactly 0700 for their immediate
directories. Setuid, setgid and sticky bits are forbidden. On macOS
remove all extended ACL entries from those files and directories,
including inherited deny entries. On Windows grant file
access only to the operator, SYSTEM and Administrators. The drive root
may allow sibling directory creation. Protect all lower directories
against foreign writes and child deletion. The ledger opens through
the verified handle and creates new files with private permissions.
Configuration loads at startup. Replace
credentials and restart to rotate or revoke them. Use independent random
32 byte bearer values encoded as 64 lowercase hex characters.

* The gateway file contains `Tenant`, `Project`, `Mode`, `Endpoint` (the relay
  HTTPS URL ending in `/mcp`) and `Token`. HYBRID also requires `PublicKey`
  and a `Consent` object with Unix seconds `Expires` and `Signature`. Encode
  the 32 byte Ed25519 public key and 64 byte signature as canonical
  standard base64 JSON strings. Arrays are invalid. Both hops enforce
  a maximum of 24 hours at every check in UTC Unix seconds,
  `now < Expires <= now + 86400`. Keep the private
  key offline. Sign the following seven UTF8 lines with LF separators and
  no terminal newline. Substitute the configured identifiers and decimal
  expiry for the three bracketed fields.

```text
sialki/v1
[Tenant]
[Project]
HYBRID
cinema_mode_list
metadata
[Expires]
```

* Run `sialki-cloud --config` with a file containing `Relay`, `Billing`
  and `Ledger` (a private local bbolt file path). Set `Relay.Origin` to
  the exact HTTPS browser origin. Each entry in `Relay.Credentials`
  binds `Tenant`, `Project`, `Mode`, the operator `PublicKey` for HYBRID,
  the Dodo `Subscription` ID, RFC3339 `Expires`, boolean `Revoked`,
  `Digest` (lowercase SHA-256 hex of the ASCII bearer) and `Upstream`.
  The latter contains the trusted MCP HTTPS `Endpoint` ending in `/mcp`
  and a separate `Token`. Provision the subscription binding from a
  verified purchase. A subscription cannot span tenants.
* POST `/mcp` uses stateless Streamable HTTP version `2026-07-28`,
  bearer authorization with a constant time comparison against every decoded digest, `Sialki-Project`, `Sialki-Mode` and, for HYBRID,
  `Sialki-Consent` as decimal expiry, a dot and lowercase signature hex.
  The server checks access again before each upstream POST. It accepts
  JSON, limits MCP bodies to 64 KiB and allows ten requests per second
  per tenant with a burst of 30. GET `/healthz` reports process readiness.
  Terminate TLS at the trusted proxy. The default listener is
  `127.0.0.1:8787`. Use `--trusted-tls-termination` with `--http` only on
  a network restricted to that proxy. Forwarded headers confer no trust.

### Dodo subscription ledger

Configure `Billing.Business` and `Billing.Secret` for one business and one
environment per ledger. Optional `Previous` requires the actual RFC3339
`RotatedAt` and expires after 24 hours. POST `/webhooks/dodo` verifies
Standard Webhooks HMAC-SHA256 over the exact delivery before parsing
JSON. The body limit is 256 KiB and clock tolerance is 300 seconds in
either direction. See [Dodo webhooks](https://docs.dodopayments.com/developer-resources/webhooks).

A single writer commits the delivery ID, body digest, payment links and
subscription change in one bbolt transaction. Identical retries return
200. Conflicting reuse fails. Event time orders changes and denial wins
ties. Only active, renewed or unpaused subscriptions with active status and a
billing or expiry deadline grant access. The earlier deadline applies.
Pause, hold, cancellation, expiry, subscription failure, payment failure, refund
and dispute opening revoke access. Successful payments link payment IDs
without granting access. Every subscription event carrying a payment ID
links it and resolves earlier payment denials in the same commit.
Subscribe to payment events from inception. A refund or dispute without
a subscription ID needs this link. If it arrives first, the ledger keeps
the denial indefinitely until the matching payment link arrives.
Reconcile missing payment history before enabling existing subscriptions.
Monitor disk space and retain the ledger across restarts. Do not run
multiple replicas with independent ledgers.

### Ledger retention and recovery

For a fresh ledger, supply an unused file path in a private directory.
Only exclusive creation permits initialization. A single transaction
writes `metadata/schema_version` as `2`, the business ID, the billing
bucket and all retention indexes. On restart the relay checks the
version, business and required buckets before opening its listener.
An existing empty file, an unversioned database or any other schema
version blocks startup. There is no automatic upgrade.

Preserve the old database separately. Historical delivery digests
cannot reconstruct missing payment links or ignored pauses. Reconcile
authoritative Dodo Payments history into a fresh v2 ledger with relay
traffic suspended. Verify grants, pauses, refunds and disputes before
enabling access. Never add a version marker to an old database.

| Records | Ceiling | Retention from receipt |
| --- | ---: | --- |
| Delivery digests | 100000 | 24 hours and 600 seconds |
| Payment links | 250000 | 400 days |
| Unresolved denials | 50000 | Indefinite |
| Subscription states | 100000 | Indefinite |

The delivery interval includes both sides of the 300 second tolerance
and a full day of margin. Identical retries refresh it. Payment links
refresh on correlation. Indexed pruning runs inside each write and
removes only delivery digests and payment links strictly past expiry.
It never removes subscription state or denials. A matching payment
link resolves a pending denial and releases its slot in the same
transaction. Released pages can be reused without shrinking the
database file. A full class rejects new entries with HTTP 503 and
rolls back the entire delivery. Monitor capacity before these limits.

On failure suspend relay traffic, preserve the database and queue
provider retries. Take a consistent snapshot with bbolt Tx.WriteTo or
stop the writer before copying the file. Restore into a separate private
directory, verify the business and reconcile provider history including
refunds and disputes beyond the mapping horizon. Only delivery digests
and payment links free space through expiry. At the pending denial
limit, reconcile missing payment links. If necessary, deploy a reviewed
capacity increase with adequate disk space. Never delete replay records
or denial state to make room.
Replay missing deliveries with fresh provider signatures, verify access
and conflicting retry rejection, then resume one writer. Do not run an
older writer against a v2 ledger.

### Phase 2 Step 2 remediation evidence

Ledger v2 and private file checks in
`f3af643ebcdbbf8ca96ab580409cb7245a21f683` on base
`be9fced9133dfc080ced90b0b09ba67536ed9442` passed
[CI run 49022257040](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/49022257040).
Each platform passed 358 Rust tests. Both pure Go and race suites
passed 147 tests and subtests each on Windows and Ubuntu, and 154
each on macOS. Logs showed zero Rust ignores, Go skips or cached Go
results. The capacity regression retained 50000 denials for a simulated
401 days across restart, rejected overflow and revoked access when a
payment link arrived. The macOS suite verified inherited deny refusal.

Earlier implementation `92da28e732ce4d8d380b94fb2cb8d798f1579470` on base
`7e241aaf0846e3ca14da3e7985237211619ea52e` passed
[CI run 49017785852](https://github.com/SialkiLabs/sialki-cinema-core/actions/runs/49017785852).
Each platform passed 358 Rust tests. Go tests and subtests passed in
both ordinary and race runs with 140 per run on Windows, 139 on
Ubuntu and 143 on macOS. Zero Rust ignores, Go skips or cached Go
results.

## Four Phase Roadmap

1. Phase 1: contracts, kernel (gates, Fountain/FDX AST, ledger, journal,
   seat tokens, IPC), MCP gateway. Step 1 was the bootstrap; Step 2 ports
   gate logic against the golden fixtures; Step 3 wires IPC and the MCP
   gateway. Step 4 adds host configuration and native release checks.
2. Phase 2: export pipeline (`sialki-pdf`, Typst v0.15.1), cloud relay
   (`sialki-cloud`), HYBRID operation gated by consent.
3. Phase 3: Tauri v2.13.x desktop with React 19 + TypeScript shared UI,
   Loro CRDT collaboration (`sialki-crdt`).
4. Phase 4: universal agent skill packs (`packages/skills/`, Phase 4A
   complete), certification, ecosystem hardening.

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
   (NAR-01/02/03, BEAT-01) with real FAIL rows. Task 8A adds deterministic
   VOICE-01 sampling and verified reader scoring. Storyboard and animatic gates port the exact field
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
- Step 2b routing: the oracle library pins (286 files, 69 skills, 217
  references) are engine installation owned. Core ships the measurement
  machinery with installation owned approved baselines; skill packs
  arrive in Phase 4. With no tokenizer available the handoff budget check
  reports I-18 BLOCKED, matching the oracle CLI fail closed behavior.
- Step 2b journal: semantic admission of governance events depends on the
  oracle lease, state, effects and dispatch gate subsystems, which are not
  in the Step 2b layer list. Governance events stay fail closed (BLOCKED)
  and full semantic admission is deferred to Task 8C. The dispatch store
  gate (`dispatch_gate.py`) remains unported until an independent dispatch
  authority ADR is accepted for Task 8B.2. Anything that needs it fails
  closed. ADR-0006 activates production planning and standalone timing
  closure against exact script, locked Bible and independent rate card
  evidence. Those evaluators share bounded work and one lazy revocation
  closure, and their MCP responses contain no source or plan evidence.
- Step 2b narrative Unicode: faithful NFKC normalization and full Unicode
  casefold for speaker name matching require `icu_normalizer` and
  `icu_casemap` (pure Rust, no C FFI), added as workspace dependencies.
  Rust std provides neither, and the oracle uses Python
  `unicodedata.normalize("NFKC", ...)` plus `str.casefold()`.
