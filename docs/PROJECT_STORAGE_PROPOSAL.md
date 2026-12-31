# Proposal for local project persistence

Status: draft, not implemented or approved as an architecture decision. Studio currently keeps the session in memory. Snapshot export fills an envelope field; it is not a saved project or crash recovery. A checksum detects some corruption but does not authenticate a writer or project.

## Draft operation identity

Desktop project_input::decode_draft first runs the bounded decoder.
Accept only draft save and clear. For this prototype operation_id is
an opaque case sensitive token of 1 to 256 ASCII letters, digits,
underscores or hyphens. Never trim or normalize it. New requires an
empty operation_digest. Retry requires exactly 32 bytes. Reject unknown
and unspecified kinds. Proto bytes cannot distinguish absent from empty.

This checks shape only. Before acting, fence the session, validate the
payload and revision, and compute the digest locally. Reject reused new
IDs. A retry needs a matching digest and stored receipt. Missing evidence
must never permit a fresh write. The receipt covering a clear identifies
the earlier commit separately from the clear operation.

## Draft digest v1

Desktop project_input::bind_draft hashes decoded values with SHA-256.
Start with ASCII sialki.draft.v1 and one zero byte. Encode numbers
and byte lengths as unsigned 64 bit integers in big endian order.
Prefix each string (exact UTF8) and byte array with its byte length.
Prefix each optional value with one byte, zero for absent or one
followed by the value for present.

Write project_id and optional expected_revision. Write one action byte.
For save (1), append block_id, optional base_revision, draft_version
and text. For clear (2), append block_id, draft_version and optional
covered_by. A present receipt contains project_id, optional revision,
generation_id, commit_record_id, operation_id and operation_digest
in that order. Exclude outer operation ID, kind, digest and session.
Reject a retry mismatch. A match alone grants no authority.

## Draft size policy for the prototype

Desktop draft_limits::validate accepts up to 64 records per project.
Each block_id may occupy 256 UTF8 bytes and each text may occupy
65536 bytes (MAX_FIELD). Their combined budget is 1048576 bytes
across all records. Limits are inclusive. This allows about sixteen
full fields while bounding metadata count independently of text.
Validate the complete proposed set after replacement before publishing.
The isolated VolatileDrafts prototype matches exact block_id strings,
preserves record order and validates a borrowed view of the proposed set.
It replaces or appends only after validation, without cloning the store.
It checks count
first, then each record in order for identifier size, text size and
running total. Rejection leaves the previous set intact.
Validate recovered_drafts before offering recovery. The helper only
checks decoded sizes. Protobuf framing, numeric metadata and document
bytes require a separate transport bound before decoding. Identity,
document membership and durable storage remain open.

## Recovered draft classification

Pass the verified revision actually opened, including after fallback, to
classify_recovered. Never substitute zero for an unknown revision. Check
sizes across the entire batch first. Then in record order reject empty
IDs, missing bases or zero versions as InvalidRequest before checking
that record for an exact ID already seen. Even identical duplicates
yield DraftConflict. Reject the whole batch without discarding evidence.

Keep the returned labels paired by index with the unchanged input.
Current means the base equals the opened revision. Offer separately for
explicit review. Stale means an older base and requires reconciliation.
Future means a newer base, possible after fallback. Keep this text apart
for manual recovery without rebasing or advancing the project. No label
authorizes applying text, clearing a draft or replacing a live slot.

## Volatile draft freshness

Use one store per project under a single writer. Pass the authoritative
current revision while holding ownership. After size checks, reject an
empty block ID, absent base or zero version as InvalidRequest. Revision
zero is valid. An exact match of all stored fields returns success without
mutation even after the project advances. This confirms only the contents
of the volatile slot. It grants no permission to apply the text.

Otherwise a base different from the current revision yields RevisionConflict.
For the same block require a strictly higher version and a base at least
as recent as the stored base, or return DraftConflict. Allow gaps for
coalesced typing. A new base must represent an explicit editor rebase.
At u64::MAX only exact replay can succeed for that block. Never wrap.
The outer protocol still needs operation identity and receipt checks
before this helper. A superseded request cannot restore old text.

Clear requires an exact live block and version, a receipt revision above
the draft base and a trusted verifier that confirms durable inclusion of
that exact text and metadata in the owning project. Revision alone proves
nothing. Missing receipt or revision is invalid. Missing slots, repeated
clears and failed coverage conflict. Handle operation retries outside.

CommittedDraft exclusively borrows the store. Its private fields require
the opened project, authoritative receipt and applied draft. Compare every
receipt field and every draft field exactly. Require nonempty project,
generation, commit and operation IDs and assume a 32 byte operation digest
for this prototype. Equality alone cannot establish provenance. Only tests
construct this view today. A future owner must verify the published commit
and its applied draft under the same session lock as removal, reject
uncertain or expired evidence and persist the floor atomically with clear.

Reserve space on first save for up to 128 distinct IDs per store, including
64 possible live drafts. This allows one full set of replacements after
clearing a full set. Reject further new IDs with History. Never evict.
Clear retains only the ID, version and base. Revival requires a higher
version and no base regression. At maximum version revival is impossible.
Dropping the store loses these floors. Fence old sessions before reuse.

## Volatile session fencing

Keep one DraftSessions owner per project. Trusted open creates a fresh
128 bit random identifier encoded as 32 lowercase hex digits. Reject an
empty project, concurrent open or unavailable randomness. Require exact
project_id and session_id from ProjectRequest before reading, replacing,
checking clear evidence or closing. Check and act in one borrow. A stale
request fails even for an identical save. Never retag queued work.

Close invalidates access and retains drafts and version floors in memory.
Reopen rotates the identifier. The raw VolatileDrafts helper remains for
isolated algorithms only. Never expose it through a command. The owner
still needs external writer exclusion, trusted revision and commit data,
and durable recovery. This identifier checks freshness only.

## Volatile edit digest v1

Each Memory instance keeps up to 4096 operation receipts until drop.
This prototype limit bounds entry count only. No receipt expires or is
evicted. At capacity, valid new publications return Error::Capacity before
consuming a fault or changing storage. Matching retries still return the
original revision. Changed retries conflict and missing retries return
Unknown. Reopening a session retains the limit and evidence. Dropping
Memory loses all evidence. Durable retention remains undecided.

Session hashes the ASCII domain `sialki.project.edits.v1` followed by a
zero byte, the leased project string, expected revision, edit count and
ordered edits with SHA-256. Integers use big endian u64 except tags
and counters. Strings use byte length followed by exact UTF-8 bytes.
Block references require a normal Text container and encode peer then
signed i32 counter. Each tag occupies one byte.

| Tag | Edit | Fields in order |
|---|---|---|
| 0 | Title | key, value |
| 1 | Insert | index, source |
| 2 | Delete | block |
| 3 | Move | block, destination |
| 4 | Splice | block, offset, delete count, inserted text |

Operation ID selects the receipt. Session identity, writer peer and retry
mode stay outside the digest. The store creator supplies project identity.
This encoding covers only Rust edit batches. Other project commands need
distinct domains and validation before integration.

## Intended contract

A successful durable acknowledgement must identify the exact project and revision recoverable after reopening. Distinguish unapplied draft, applied in memory, saving, durable revision, failed save and uncertain outcome. Never label a draft or an exported field as saved. Keep the unsaved warning until durable storage is implemented and verified.

The first scope is a local project with one writer, not cloud sync. Hold an exclusive ownership handle provided by the OS for recovery and the whole writable session. A second process must fail visibly or open for reading only; do not infer ownership from a lockfile's existence, PID or age. Validate paths and reject reparse and symlink escapes. Define supported local filesystems explicitly; fail closed on unverified storage rather than silently weakening guarantees.

## Candidate transaction

Under the owner and a serialized command permit, validate the expected revision and apply a mutation to an isolated candidate restored from committed history. Never expose or synchronize that candidate before commit. Produce and validate a full snapshot that preserves history, publish it as a unique immutable generation, then publish a recoverable commit record binding project identity, generation, revision, format and integrity metadata.

Only after the commit record is durably published may the process install the candidate and acknowledge its revision. Keep at least the previous committed generation. Recovery follows validated commit records, never the highest generation or a stray temporary file. Preserve corrupt evidence; do not overwrite it while falling back. Recovery choice and any fallback must be visible.

A failure before the commit point leaves the previous live revision authoritative. Once publication may have crossed the commit point, treat the outcome as uncertain: stop further writes and reconcile under ownership before retrying. Use a stable operation ID bound to request and result, with a defined retention policy, so a retry cannot silently apply twice. Do not report failure as proof that no commit occurred. Specify durable deduplication evidence tied atomically to the commit and request digest. The protocol must distinguish new operations from retries whose evidence expired; never silently reapply an expired retry.

Candidates restored with the same CRDT peer can reuse operation IDs if abandoned. Orphans must never be merged, exported or promoted merely because they exist; only the committed branch may become live. Ownership and recovery rules must enforce this across processes. A mutex within one process is insufficient.

## Drafts and boundaries

Unapplied editor text is not in the CRDT snapshot. Design a bounded private draft journal with project, block identity and base revision. On reopen, offer recovery without silently applying stale text over a newer revision. Clear only the exact draft covered by a durable acknowledgement; preserve newer typing. Specify crash windows, write cadence, privacy and behavior when disk space runs low before claiming draft recovery.

## Evidence required before shipping

Specify and verify the actual OS and filesystem primitives for exclusive locks, atomic publication, file and metadata flushes, replacement, permissions and path confinement. Test supported Windows configurations and other targets separately; a rename or file sync alone is not proof of durability after power loss. Define encryption and trust boundaries; checksums are not authentication. No new dependency or filesystem guarantee is assumed here.

Required tests: close and reopen with full history and subsequent edits; dirty drafts and conflicts; competing processes; every write, flush, publish, swap and acknowledgement failure boundary; process termination and restart; truncation, corruption and mismatched identity; disk full and permission errors; migration and rollback; idempotent retries; and preservation of evidence during recovery. Use fault injection plus real filesystem and platform tests. Terminating a process does not establish behavior after power loss. Exercise a lost acknowledgement and restart, a reused ID with different request content, and retry after deduplication retention expires.

Next: define the project lifecycle, revision, operation ID and failure states in the protobuf contract first. Prototype the storage backend behind a test interface that supports fault injection, prove exclusive ownership and recovery behavior, then wire Studio and its UI. The isolated snapshot test using the same peer exercises only a premise in memory; it does not prove a disk transaction, draft recovery or release readiness. Existing StudioRequest.id is used to resolve a block for move/delete; define persistence operation identity separately rather than reinterpreting it.

## Project input bounds

The isolated desktop project_input::decode accepts one lifecycle in
at most 6 MiB. A borrowed scan rejects unknown tags, wrong wire types,
duplicate singular fields and competing lifecycle variants before Prost
decodes the same slice. IDs and location tokens allow 256 bytes each,
digests 32 bytes and draft text 64 KiB. These are ceilings. Nested
Studio source and envelope each allow 4 MiB within the total cap.
Revision, key, Studio ID and format allow 96, 64, 128 and 16 bytes.
At most 256 points may occupy 33 bytes each with 20 byte peer strings.

Update the scan and tests with any schema change. These checks leave
operation semantics, exact digest lengths and mutation specific limits
to validation. Never treat decoded receipts as authority. Future IPC
must reject oversized frames before copying or buffering the body.
