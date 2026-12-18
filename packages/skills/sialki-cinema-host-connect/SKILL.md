---
name: sialki-cinema-host-connect
description: Provision private kernel state, configure all eight AI coding hosts with sialki connect over stdio or loopback Streamable HTTP (2026-07-28), and launch sialki-mcp under SOVEREIGN, HYBRID, or LITE privacy modes. Use when setting up hosts, provisioning state directories, inspecting or removing host configs, or choosing transport and privacy flags.
---

# SIALKI Cinema Host Connect

## Overview

Provision an isolated private state directory, generate or remove MCP host
configuration entries with `sialki connect`, and launch `sialki-mcp` with strict
data sovereignty and loopback transport controls.

## Step 1: Provision Private State (`sialki-kerneld --provision-state`)

Before connecting any host, create a private state directory outside the
project workspace:

```bash
sialki-kerneld --provision-state /abs/path/to/sialki-state
```

Enforce these containment invariants:

- `--state-dir` and `--root` must be disjoint paths. Neither may equal, live
  inside, or resolve through symlinks or junctions into the other.
- `--provision-state` creates the directory and its `control` subdirectory with
  owner only permissions (POSIX `0700`, private Windows DACL, no extended
  ACLs). It never repairs an unsafe existing directory; create a fresh path if
  verification fails.
- Private files inside the state directory include `sialki-ledger.db`,
  `control/`, optional `host-attesters.json`, and
  `.cinema-council/trusted-evidence.json`.

## Step 2: Configure Hosts (`sialki connect`)

`sialki connect` writes the `sialki-cinema` server entry targeting MCP protocol
`2026-07-28`, validates private permissions and a 4 MiB config size cap, uses
atomic writes, and never writes `controller_proof`, seat tokens, or transport
secrets into any host configuration file.

### Flags

| Flag | Purpose |
|---|---|
| `--host <name\|all>` | Target one host ID or `all` eight supported hosts (required) |
| `--root <path>` | Workspace root path (defaults to `.`) |
| `--state-dir <path>` | Provisioned private state directory (required unless `--remove` or `--uninstall`) |
| `--gateway <path>` | Explicit `sialki-mcp` binary path override |
| `--kernel <path>` | Explicit `sialki-kerneld` binary path override |
| `--transport <stdio\|http>` | Transport mode (`stdio` default, or loopback Streamable HTTP `http`) |
| `--http <127.0.0.1:port>` | Required with `--transport http`; loopback IPv4 only |
| `--config-path <path>` | Explicit target config file; permitted for a single host only (rejected with `--host all`) |
| `--dry-run` | Print planned config output without modifying files |
| `--backup` | Write a private backup before replacing an existing host config |
| `--remove` / `--uninstall` | Remove only the `sialki-cinema` entry while preserving all other host settings |

### All Eight Supported Hosts

| Host ID | Default config path | `stdio` vs `http` (`2026-07-28`) behavior |
|---|---|---|
| `claude-code` | `<root>/.mcp.json` | `mcpServers.sialki-cinema` with `type: "stdio"` or `type: "http"` and `url` |
| `claude-desktop` | `<os.UserConfigDir>/Claude/claude_desktop_config.json` | `mcpServers.sialki-cinema`; `http` writes `sialki-mcp --bridge-http http://127.0.0.1:<port>/mcp` |
| `codex-cli` | `$CODEX_HOME/config.toml` or `~/.codex/config.toml` | `[mcp_servers.sialki-cinema]` with `command`/`args` or `url` |
| `deepseek-harness` | `$DSH_HOME/cordis.patch.yml` or `~/.dsh/cordis.patch.yml` | Cordis `insert` patch (`id: mcp-sialki-cinema`, `name: @deepseek-ai/dsh-mcp-client`, `transport: stdio` or `streamable-http`) |
| `opencode` | `<root>/opencode.jsonc` or existing `<root>/opencode.json` | V2 `mcp.servers.sialki-cinema` (`type: "local"` or `"remote"` with `oauth: false`); preserves V1; refuses empty `mcp: {}` |
| `cursor` | `<root>/.cursor/mcp.json` | `mcpServers.sialki-cinema` with `command`/`args` or `url` |
| `windsurf` | `~/.codeium/windsurf/mcp_config.json` | `mcpServers.sialki-cinema` with `command`/`args` or `serverUrl` |
| `qoder` | `~/.qoder/settings.json` | `mcpServers.sialki-cinema` with `type: "stdio"` or `"http"` and `protocolVersion: "2026-07-28"` |

### Common Workflows

```bash
# 1. Always preview first with --dry-run
sialki connect --host cursor --root /abs/workspace --state-dir /abs/sialki-state --dry-run

# 2. Install stdio configuration with backup
sialki connect --host cursor --root /abs/workspace --state-dir /abs/sialki-state --backup

# 3. Install to a custom config file for one host
sialki connect --host qoder --root /abs/workspace --state-dir /abs/sialki-state --config-path /abs/custom/settings.json --backup

# 4. Install loopback Streamable HTTP for all hosts
sialki connect --host all --root /abs/workspace --state-dir /abs/sialki-state --transport http --http 127.0.0.1:43120 --backup

# 5. Clean uninstall without touching unrelated MCP entries
sialki connect --host cursor --root /abs/workspace --uninstall
```

## Step 3: Transport and Launch Discipline (`sialki-mcp`)

### Local Streamable HTTP (`--http`) and Bridge (`--bridge-http`)

- Start the shared loopback daemon printed by `sialki connect --transport http`:
  `sialki-mcp --http 127.0.0.1:<port> --root <workspace> --state-dir <state-dir>`
  (plus optional `--kernel`, `--controller-proof-file`, and
  `--control-endpoint-file`).
- The HTTP listener serves `/mcp` in stateless mode, requires `127.0.0.1` Host
  and matching Origin (returning HTTP 403 on mismatch), and enforces a 6 MiB
  request body cap.
- `--bridge-http http://127.0.0.1:<port>/mcp` must be passed as the sole flag.
  It connects directly over loopback without proxies or redirects, negotiates
  MCP `2026-07-28`, and enforces an 8 MiB response limit.
- To attach a second gateway to a live kernel launch without spawning a new
  daemon, pass `--attach-endpoint-file <path>`. It is mutually exclusive with
  `--control-endpoint-file`, `--controller-proof-file`, and `--state-dir`.
- Pass `--version` to inspect the installed gateway build.

### Privacy Modes (`SOVEREIGN`, `HYBRID`, `LITE`)

| Mode | Allowed transport | `--cloud-config` | Remote operation scope | Local kernel tools |
|---|---|---|---|---|
| `SOVEREIGN` (default) | `stdio` or `--http` | Forbidden (startup fails if supplied) | None (zero network egress) | All 12 tools local |
| `HYBRID` | `stdio` only (rejects `--http` and `--bridge-http`) | Required private JSON file with Ed25519 signed consent (max 24 hour TTL) | `cinema_mode_list` only | Remaining 11 tools local, pinned to the configured single `Project` (`CONSENT_SCOPE_MISMATCH` otherwise) |
| `LITE` | `stdio` only (rejects `--http`, `--bridge-http`, and all kernel flags) | Required private JSON file (`Expires` and `Signature` must be omitted) | `cinema_mode_list` only | None registered (only `cinema_mode_list` is exposed) |

In both `HYBRID` and `LITE`, `cinema_mode_list` is the sole operation permitted
to touch a remote HTTPS `/mcp` relay (`sialki-cloud`). No screenplay source,
draft, ledger query, blind packet, or export ever leaves the local kernel.
