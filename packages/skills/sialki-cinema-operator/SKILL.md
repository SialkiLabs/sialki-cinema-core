---
name: sialki-cinema-operator
description: Drive the SIALKI Cinema Core MCP production workflow for screenplay projects, deterministic gates, canon ledger queries, exports, provenance, and session closure. Use when operating cinema_project_init, cinema_mode_list, cinema_draft_submit, cinema_gate_validate, cinema_canon_query, cinema_ledger_check, cinema_export_interchange, cinema_provenance_export, or cinema_session_close.
---

# SIALKI Cinema Operator

## Overview

Operate the local SIALKI Cinema Core MCP server (`sialki-mcp`) end to end while
honoring strict Protobuf JSON schemas, capability isolation, and fail closed
gate semantics.

## Authorization and Payload Rules

Follow these wire rules on every tool call:

- Supply either `controller_proof` (strict standard base64 of the 32 byte
  operator secret, 44 characters) or `seat_token` (`SeatTokenClaims` Protobuf
  JSON), never both. `cinema_mode_list` requires neither locally.
- Send only declared schema keys. Unknown fields and duplicate JSON keys fail
  validation before reaching the kernel.
- Encode `bytes` fields (`source`, `projection_json`, `finding_json`,
  `controller_proof`) as standard base64 strings, `int64` / `uint64` fields as
  decimal strings, and `int32` / `uint32` fields as exact JSON integers.
- Use 1 to 96 characters after `PRJ-`. Start with an uppercase ASCII letter
  or an ASCII digit. Later characters may also include hyphens and underscores.

### Role Matrix

| Tool | Required arguments | Allowed capability |
|---|---|---|
| `cinema_mode_list` | None | None locally (remote relay in `HYBRID` or `LITE`) |
| `cinema_project_init` | `project_id` (optional `privacy_mode`) | `controller_proof` only |
| `cinema_draft_submit` | `project_id`, `format`, `source` (optional `privacy_mode`) | `controller_proof`, `SEAT_ROLE_CHAIR`, `SEAT_ROLE_WRITER` (token `draft_sha256` must match SHA-256 of `source`) |
| `cinema_gate_validate` | `project_id`, `draft_id` (optional `gate`) | `controller_proof`, `SEAT_ROLE_CHAIR`, `SEAT_ROLE_STORY_ARCHITECT`, `SEAT_ROLE_WRITER`, `SEAT_ROLE_PREPROD` |
| `cinema_canon_query` | `project_id`, `query` (optional `limit`) | `controller_proof`, `SEAT_ROLE_CHAIR`, `SEAT_ROLE_STORY_ARCHITECT`, `SEAT_ROLE_PREPROD` |
| `cinema_ledger_check` | `project_id` | `controller_proof`, `SEAT_ROLE_CHAIR`, `SEAT_ROLE_STORY_ARCHITECT`, `SEAT_ROLE_PREPROD` |
| `cinema_export_interchange` | `project_id`, `draft_id`, `format` (optional `privacy_mode`) | `controller_proof`, `SEAT_ROLE_CHAIR`, `SEAT_ROLE_PREPROD` |
| `cinema_provenance_export` | `project_id` | `controller_proof`, `SEAT_ROLE_CHAIR`, `SEAT_ROLE_PREPROD` |
| `cinema_session_close` | `project_id`, `session_id` | `controller_proof` only |

An active `SEAT_ROLE_CRITIC` token on these tools triggers
`BLIND_ENVELOPE_VIOLATION`. Expired or revoked tokens and tokens from
closed sessions fail credential validation with `CAPABILITY_DENIED`.

## Standard Production Sequence

1. **Inspect modes**: Call `cinema_mode_list` with `{}` to confirm available
   privacy modes (`PRIVACY_MODE_SOVEREIGN`, `PRIVACY_MODE_HYBRID`,
   `PRIVACY_MODE_LITE`).
2. **Initialize session**: Call `cinema_project_init` with `controller_proof`,
   `project_id`, and `privacy_mode` (must match the gateway launch mode or the
   gateway returns `CONSENT_SCOPE_MISMATCH`). Record the returned `session_id`.
3. **Submit draft**: Base64 encode the UTF-8 screenplay bytes and call
   `cinema_draft_submit` with `format` set to `DRAFT_FORMAT_FOUNTAIN` or
   `DRAFT_FORMAT_FDX`. Record `draft_id`, `draft_sha256`, and inspect
   `gate_report`.
4. **Validate deterministic gates**: Call `cinema_gate_validate` with
   `project_id`, `draft_id`, and optional `gate`:
   - Active values: `""`, `"script"`, `"preflight"`, `"i-01"`, `"i-03"`,
     `"voice-01"`, `"production plan"`, `"production_plan"`,
     `"production_plan_gate"`, `"closure"`, and `"closure_gate"`.
   - The five live standalone gates (`i-01`, `i-03`, `voice-01`, production
     planning and closure) require an active project session for controller
     proof and allowed seats. Each requires exactly one admitted `script`
     envelope matching the project, stored draft ID, source format, draft
     SHA-256, and contained bytes. Missing or ambiguous binding returns
     `CHECK_STATUS_BLOCKED` and process exit `3`.
   - `"i-01"` validates declarations, logical references, exact five field
     revision pointers, and external identifier exclusions. `"i-03"` evaluates
     every admitted revision and the current work graph, including disconnected
     work cycles. Evidence reports `max_depth=64` as the maximum permitted
     dependency depth, not the measured depth of each passing graph.
   - `"voice-01"` also requires exactly one schema valid narrative ledger bound
     to that script revision. A verified independent reader review must contain
     20 guesses and produce PASS or FAIL, with at least 16 correct overall and
     at least 6 correct for each principal for PASS. Missing evidence, unproven
     custody, dependent readers, and ambiguous reviews return process exit `3`.
     Standalone MCP `voice-01` reports only the sample digest and controlled
     status message; internal score observations computed inside the narrative
     evaluator are omitted from standalone MCP findings to preserve answer key
     confidentiality, and answer keys or unmasked dialogue are never returned.
   - Production planning evaluates `PROD-01` through `PROD-04` and `COST-01`
     against the exact script, locked Bible and independently approved rate
     card. Standalone closure evaluates I-16 against a unique current locked
     Bible and applicable timing registers. Both return controlled findings
     with no source or planning evidence. `dispatch` and `dispatch_gate` remain
     deferred and return `CHECK_STATUS_BLOCKED` with process exit `3` and
     message `The requested gate has no admitted evaluator`.
   - Read `gate_report.exit_code` as a protobuf enum. `GATE_EXIT_CODE_PASS`
     is `1`, `GATE_EXIT_CODE_VALIDATION_FAIL` is `2` and
     `GATE_EXIT_CODE_BLOCKED` is `3`. The oracle `process_exit_code` is `0`
     for PASS, `2` for validation failure and `3` for BLOCKED. Any
     `CHECK_STATUS_BLOCKED` finding takes precedence over failures.
   - Any other `gate` value returns `INVALID_ARGUMENT`. Never fabricate or
     override a blocked gate.
5. **Query canon and verify ledger**:
   - Call `cinema_canon_query` with `project_id`, `query`, and optional `limit`
     to search the SQLite WAL + FTS5 Narrative Causal Ledger.
   - Call `cinema_ledger_check` with `project_id` to replay the hash chained
     work journal against its protected head. A mismatch reports rule `I-07` as
     `CHECK_STATUS_BLOCKED` (`process_exit_code` `3`).
6. **Export interchange or print artifacts**: Call `cinema_export_interchange`
   with `project_id`, `draft_id`, and `format`.
7. **Export provenance**: Call `cinema_provenance_export` with `project_id` to
   retrieve `canonical_json` (base64) and its `sha256` digest.
8. **Close session**: Call `cinema_session_close` with `controller_proof`,
   `project_id`, and the active `session_id` before ending the run.

## Export Interchange Rules (`cinema_export_interchange`)

All four formats require an active project session, including exports
with controller proof. Export before closing the session. Use the
Protobuf format name or its short alias.

- `EXPORT_FORMAT_FOUNTAIN` (`fountain`) and `EXPORT_FORMAT_FDX` (`fdx`):
  - Enforces rule `I-16` lossless interchange. Same format export returns the
    original bytes after interchange verification. Cross format conversion
    fails closed with `I-16` if the screenplay contains inline Fountain markup
    (`*`, `_`, escaped markup), explicit Fountain scene numbers (`#...#`),
    work notes (`[[...]]`), unsupported FDX metadata (`General` paragraphs,
    comments, processing instructions, extra `Content` or `TitlePage`
    attributes), or characters invalid in XML.
  - Subject to draft and IPC capacity ceilings (`CAPACITY_EXCEEDED`).
- `EXPORT_FORMAT_PDF` (`pdf_typst`):
  - Renders deterministically through embedded Typst 0.15.1 (US Letter, 55
    lines per page, fixed timestamp `2000-01-01T00:00:00Z`, ceiling 500 pages
    and 4 MiB PDF). Fails closed with `I-16` on inline Fountain markup,
    non printable structure such as notes, or any non pass/warn gate check.
  - **Single text response rule**: For `EXPORT_FORMAT_PDF`, `sialki-mcp`
    deliberately omits `structuredContent` to stay within the 6 MiB MCP payload
    budget. Parse the single JSON object inside `content[0].text` to read
    `export_id`, base64 `artifact`, and `artifact_sha256`.
- `EXPORT_FORMAT_OTIO` (`otio`):
  - Returns a deterministic `Timeline.1` editorial estimate at 24 fps.
    Each section between explicit page breaks rounds up to whole pages
    of 55 printable lines at 1,440 frames per page. Titles are metadata.
    Dual dialogue shares one clip. Media references are missing by design.
  - Rejects empty sections, markup, notes, unsupported structure, failed
    script checks or invalid timing with `I-16`. In both formats this includes
    any `[[`, `]]`, `/*` or `*/` delimiter in titles, continuations or body text,
    Unicode noncharacters and all control characters except LF and tab after
    line ending normalization. FDX converts CRLF and lone CR to LF.
  - Draft submission outside 1 byte through 4 MiB returns `INVALID_ARGUMENT`.
    Export input or output over 4 MiB returns `CAPACITY_EXCEEDED`, as do
    more than 20,000 elements, 32 title fields or 4,096 parts per speech clip.
  - As for PDF, every success omits `structuredContent`. Parse the single
    Protobuf JSON object in `content[0].text`. Decode `artifact` from
    base64, verify `artifact_sha256` against those bytes and save them
    unchanged as `.otio`. Treat timing as an estimate.

## `SESSION_UNSETTLED` Recovery

If `cinema_project_init` fails with error code `SESSION_UNSETTLED`, a previous
session left durable unsettled obligations on disk and the error message names
that prior `session_id`:

1. Do not delete or hand edit files in the state directory or project journal.
2. Call `cinema_session_close` with `controller_proof`, the same `project_id`,
   and the prior `session_id` reported in the error message.
3. Confirm `cinema_session_close` succeeds (it drains pending revocations,
   appends the `session_close` journal record, and clears the obligation).
4. Retry `cinema_project_init` to open a fresh session.
5. Run `cinema_ledger_check` if you need to verify journal head integrity after
   recovery.
