// Package hostconfig lists the hosts that `sialki connect` must be able
// to configure automatically. Configuration writers land in a later Phase 1 step.
package hostconfig

var SupportedHosts = []string{
	"claude-code",
	"claude-desktop",
	"codex-cli",
	"deepseek-harness",
	"opencode",
	"cursor",
	"windsurf",
	"qoder",
}