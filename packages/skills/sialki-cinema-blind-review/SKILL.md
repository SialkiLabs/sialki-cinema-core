---
name: sialki-cinema-blind-review
description: Run the SIALPHAW blind review workflow with redacted packet minting, short lived Ed25519 critic seat tokens, external seat-issue and seat-revoke CLI commands, and external Ed25519 host confinement attestation. Use when executing cinema_packet_mint, cinema_packet_read, cinema_blind_review_submit, or provisioning host-attesters.json.
---

# SIALKI Cinema Blind Review

## Overview

Execute Seat 3 adversarial blind critique under SIALPHAW cryptographic
confinement. Keep author identity, workspace paths, and controller secrets
strictly outside the critic context, and fail closed whenever an external host
confinement attester is not provisioned.

## Separation of Duties

Three distinct actors participate in a blind review:

1. **Operator / Chair** (holds `controller_proof` or a `SEAT_ROLE_CHAIR`
   token): mints a redacted packet through `cinema_packet_mint` and invokes the
   external `sialki-mcp seat-issue` and `sialki-mcp seat-revoke` CLI commands
   over the private kernel control endpoint.
2. **Blind Critic** (holds only a `SEAT_ROLE_CRITIC` token): may call only
   `cinema_packet_read` and `cinema_blind_review_submit`. Calling any other MCP
   tool with a critic token fails closed with `BLIND_ENVELOPE_VIOLATION`.
3. **External Host Confinement Attester** (holds an independent Ed25519 signing
   key trusted in `<state-dir>/host-attesters.json`): verifies critic runtime
   confinement and signs `HostConfinementClaims` over the live
   `PacketDeliveryReceipt`.

Never pass `controller_proof` to a critic session. Never invoke
`cinema_packet_read` or `cinema_blind_review_submit` with `controller_proof`
(both tools require `seat_token` and reject `controller_proof`).

## End to End Blind Review Sequence

### 1. Mint the Redacted Blind Packet (`cinema_packet_mint`)

Call `cinema_packet_mint` with `controller_proof` (or `SEAT_ROLE_CHAIR`
`seat_token`), `project_id`, `draft_id`, and base64 encoded `projection_json`:

- `projection_json` must decode to unambiguous UTF-8 JSON of at most 512 KiB
  with only these keys: `format`, `locked_parent_contract`, `rubric`,
  `redacted_source`, and optional `evidence`.
- The project must satisfy complete graph context and pass preflight checks, or
  the kernel refuses minting with `PREFLIGHT_BLOCKED`.
- `redacted_source` must strip author identity and workspace paths; leakage
  fails closed with `BLIND_ENVELOPE_VIOLATION`.
- Record the returned `packet_id` and `packet_sha256`.

### 2. Issue a Bounded Critic Seat Token (`sialki-mcp seat-issue`)

Seat issuance and revocation are operator CLI commands, not MCP tools. Pipe a
`SeatIssueRequest` Protobuf JSON payload (at most 64 KiB) to
`sialki-mcp seat-issue` using the private `--control-endpoint-file` and
`--controller-proof-file`:

```bash
sialki-mcp seat-issue \
  --control-endpoint-file /abs/path/to/sialki-state/control/endpoint.json \
  --controller-proof-file /abs/path/to/sialki-state/control/controller-proof.b64 <<'EOF'
{
  "project_id": "PRJ-EXAMPLE",
  "session_id": "<active-session-id>",
  "seat_role": "SEAT_ROLE_CRITIC",
  "draft_sha256": "<64-hex-draft-sha256>",
  "packet_id": "<minted-packet-id>",
  "ttl_seconds": 300
}
EOF
```

- `ttl_seconds` must be between `1` and `300` seconds (5 minute maximum).
- `SEAT_ROLE_CRITIC` binds the Ed25519 signed `SeatTokenClaims` to one
  `project_id`, `session_id`, `draft_sha256`, `packet_id`, and `packet_sha256`.
- Forward only the returned `claims` object to the isolated critic session.

### 3. Read the Bound Packet (`cinema_packet_read`)

Inside the isolated critic session, call `cinema_packet_read` with:

- `project_id`
- `packet_id`
- `seat_token` (the `SEAT_ROLE_CRITIC` `SeatTokenClaims`)

The kernel returns `projection_json` (base64) and `delivery`
(`PacketDeliveryReceipt` containing `session_id`, `project_id`, `draft_sha256`,
`packet_id`, `packet_sha256`, `delivery_id`, `delivered_at_unix`, and
`byte_count`).

### 4. Obtain External Host Confinement Attestation

Before calling `cinema_blind_review_submit`, an external attester registered in
`<state-dir>/host-attesters.json` must sign `HostConfinementClaims`:

#### Trust File Contract (`<state-dir>/host-attesters.json`)

- File size must not exceed 64 KiB and must live inside the private state
  directory verified by the kernel.
- Exact top level JSON object: `{"version": 1, "keys": [...]}` with at most
  256 key entries and no unknown fields.
- Each entry in `keys` must have exactly five fields:
  - `key_id`: attester key identifier
  - `project_id`: target `PRJ-` project (cannot be `PRJ-CANARY-01`)
  - `policy_sha256`: 64 lowercase hex SHA-256 of confinement policy
  - `host_instance_id`: confined host instance identifier
  - `public_key_hex`: 64 lowercase hex Ed25519 public key (must be distinct
    from the kernel signing key)

#### Signature Input (`sialki-host-confinement-v1`)

Sign the exact byte sequence:

```text
sialki-host-confinement-v1\0 || RFC8785_CANONICAL_JSON(claims)
```

Where `claims` uses snake case JSON keys:

- `version` (integer `1`)
- `key_id`, `policy_sha256`, `host_instance_id` (strings)
- `observed_at_unix` (JSON number inside the canonical signing payload; encoded
  as a decimal string in Protobuf JSON transport)
- `delivery` object with `session_id`, `project_id`, `draft_sha256`,
  `packet_id`, `packet_sha256`, `delivery_id`, and `delivered_at_unix` plus
  `byte_count` as JSON numbers inside the canonical signing payload

### 5. Submit Blind Findings (`cinema_blind_review_submit`)

Call `cinema_blind_review_submit` with:

- `project_id`
- `packet_id`
- `finding_json` (base64 encoded UTF-8 JSON matching the review finding schema)
- `attestation` (`HostConfinementAttestation` containing `claims` and base64
  `signature_ed25519`)
- `seat_token` (the bound `SEAT_ROLE_CRITIC` token)

Each critic token and delivery is single use; the kernel records the finding in
the hash chained journal and returns `review_id`, `accepted`, and
`journal_entry_sha256`.

### 6. Revoke Unused or Compromised Tokens (`sialki-mcp seat-revoke`)

To revoke any active token early, pipe `SeatRevokeRequest` Protobuf JSON to
`sialki-mcp seat-revoke`:

```bash
sialki-mcp seat-revoke \
  --control-endpoint-file /abs/path/to/sialki-state/control/endpoint.json \
  --controller-proof-file /abs/path/to/sialki-state/control/controller-proof.b64 <<'EOF'
{
  "project_id": "PRJ-EXAMPLE",
  "session_id": "<active-session-id>",
  "token_id": "<seat-token-id>"
}
EOF
```

## Strict Fail Closed Rules Without a Live Attester

- If `<state-dir>/host-attesters.json` is absent, the kernel boots with an
  empty attester trust map. `cinema_packet_mint` and `cinema_packet_read` may
  still operate, while `cinema_blind_review_submit` fails closed with
  `HOST_CONFINEMENT_UNVERIFIED`.
- Never forge an attester key, never reuse the kernel signing key in
  `host-attesters.json`, and never fabricate a `HostConfinementAttestation`.
- If no approved external attester is provisioned for the project, stop after
  reporting `HOST_CONFINEMENT_UNVERIFIED` and request operator provisioning.
