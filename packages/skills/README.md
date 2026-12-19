# Universal Agent Skill Packs

This directory holds portable `SKILL.md` packs that teach AI coding hosts how
to drive the SIALKI Cinema Core MCP server (`sialki-mcp`), kernel daemon
(`sialki-kerneld`), and host configurator (`sialki`) without violating data
sovereignty, blind review isolation, or deterministic gate guarantees.

Every pack is authored clean room from
[cinema.proto](../../proto/sialki/cinema/v1/cinema.proto),
[go/internal/catalog/catalog.go](../../go/internal/catalog/catalog.go), and
[go/internal/hostconfig/hosts.go](../../go/internal/hostconfig/hosts.go).

## Pack Index

| Pack | Path | Scope |
|---|---|---|
| `sialki-cinema-operator` | [sialki-cinema-operator/SKILL.md](sialki-cinema-operator/SKILL.md) | Production workflow across `cinema_project_init`, `cinema_mode_list`, `cinema_draft_submit`, `cinema_gate_validate`, `cinema_canon_query`, `cinema_ledger_check`, `cinema_export_interchange`, `cinema_provenance_export`, and `cinema_session_close` |
| `sialki-cinema-blind-review` | [sialki-cinema-blind-review/SKILL.md](sialki-cinema-blind-review/SKILL.md) | SIALPHAW blind critic workflow across `cinema_packet_mint`, `cinema_packet_read`, `cinema_blind_review_submit`, external `seat-issue` and `seat-revoke` CLI control, and `host-attesters.json` attestation |
| `sialki-cinema-host-connect` | [sialki-cinema-host-connect/SKILL.md](sialki-cinema-host-connect/SKILL.md) | Private state provisioning (`sialki-kerneld --provision-state`), `sialki connect` across all eight hosts over `stdio` and loopback Streamable HTTP (`2026-07-28`), and `SOVEREIGN` / `HYBRID` / `LITE` launch rules |

## Supported Hosts and Installation

Each pack is a standalone directory containing a `SKILL.md` file with YAML
frontmatter (`name` and single line `description`). Copy the three pack
directories into your host skill path or reference them directly in host
instructions, then wire the MCP server entry (`sialki-cinema`) with
`sialki connect`.

| Host ID | MCP config written by `sialki connect` | Skill pack loading pattern |
|---|---|---|
| `claude-code` | `<root>/.mcp.json` | Copy pack folders into `.claude/skills/` or `~/.claude/skills/` |
| `claude-desktop` | `<os.UserConfigDir>/Claude/claude_desktop_config.json` | Attach or load the needed `SKILL.md` file in project knowledge or skills |
| `codex-cli` | `$CODEX_HOME/config.toml` or `~/.codex/config.toml` | Copy pack folders into `.agents/skills/` or `$CODEX_HOME/skills/` |
| `deepseek-harness` | `$DSH_HOME/cordis.patch.yml` or `~/.dsh/cordis.patch.yml` | Load the pack `SKILL.md` files through the harness skill or prompt path |
| `opencode` | `<root>/opencode.jsonc` (or existing `<root>/opencode.json`) | Copy pack folders into `.opencode/skills/` or `~/.config/opencode/skills/` |
| `cursor` | `<root>/.cursor/mcp.json` | Copy pack folders into `.cursor/skills/` or include via workspace rules |
| `windsurf` | `~/.codeium/windsurf/mcp_config.json` | Copy pack folders into `.windsurf/skills/` or workspace rules |
| `qoder` | `~/.qoder/settings.json` | Copy pack folders into `.qoder/skills/` or `~/.qoder/skills/` |

## Quickstart Commands

Provision an absolute private state directory outside the workspace root first:

```bash
sialki-kerneld --provision-state /abs/path/to/sialki-state
```

Preview and install the `sialki-cinema` MCP server entry for one host or all
eight hosts over `stdio` (default) or loopback Streamable HTTP (`2026-07-28`):

```bash
# Preview one host without modifying files
sialki connect --host claude-code --root /abs/path/to/workspace --state-dir /abs/path/to/sialki-state --dry-run

# Configure one host with a private backup of any existing settings file
sialki connect --host qoder --root /abs/path/to/workspace --state-dir /abs/path/to/sialki-state --backup

# Configure all eight hosts over loopback Streamable HTTP
sialki connect --host all --root /abs/path/to/workspace --state-dir /abs/path/to/sialki-state --transport http --http 127.0.0.1:43120 --backup

# Remove only the sialki-cinema entry without disturbing other servers
sialki connect --host qoder --root /abs/path/to/workspace --remove
```

When `--transport http` is used, `sialki connect` prints the exact
`sialki-mcp --http 127.0.0.1:<port> ...` launch command. For `claude-desktop`,
HTTP mode configures `sialki-mcp --bridge-http http://127.0.0.1:<port>/mcp`
because Claude Desktop expects a stdio command.

## Privacy and Fail Closed Boundaries

- **Default `SOVEREIGN` mode**: `sialki-mcp` defaults to `--privacy-mode SOVEREIGN`,
  runs strictly locally with zero network egress, and rejects `--cloud-config`.
- **Bounded remote modes**: `HYBRID` and `LITE` run over `stdio` only, require a
  private `--cloud-config` file, and permit remote relay solely for
  `cinema_mode_list`. `LITE` rejects all kernel flags and exposes only
  `cinema_mode_list`.
- **Zero credentials in host configs**: `sialki connect` never writes
  `controller_proof`, seat tokens, or transport bearer secrets into any host
  configuration file. Operator proof files and control endpoints remain in
  private paths outside the workspace.
- **Fail closed by default**: Missing capabilities, unknown JSON fields,
  duplicate keys, unprovisioned blind host attesters (`host-attesters.json`),
  unsettled sessions (`SESSION_UNSETTLED`) and Task 8B deferred MCP gates block execution.
- **Live identity, graph, and voice gates**: `i-01`, `i-03`, and `voice-01`
  require an active project session and an admitted context with one exact
  script envelope. Voice also requires one bound narrative ledger and a verified
  independent reader review. Missing or ambiguous prerequisites block with exit 3.
- **OTIO export**: Use `cinema_export_interchange` with `otio` during an active
  session for a deterministic editorial estimate at 24 fps.
