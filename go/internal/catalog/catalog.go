// Package catalog defines the MCP contract surface with 12 tools. Names and
// descriptions here are the single registry on the Go side; payloads are owned
// by proto/sialki/cinema/v1/cinema.proto.
package catalog

type Tool struct {
	Name        string
	Description string
}

var Tools = []Tool{
	{"project_create", "Create a cinema project with a privacy mode (SOVEREIGN, HYBRID, LITE)."},
	{"project_list", "List cinema projects known to the local kernel."},
	{"screenplay_submit_draft", "Submit a Fountain or FDX draft and receive its deterministic gate report."},
	{"screenplay_compile", "Compile a draft into the canonical screenplay AST."},
	{"gates_run", "Run deterministic screenplay gates again on a stored draft."},
	{"ledger_query", "Full text query over the Narrative Causal Ledger (SQLite FTS5)."},
	{"journal_append", "Append a work journal entry secured by the hash chain."},
	{"journal_verify", "Verify the work journal hash chain for a project."},
	{"seat_token_issue", "Broker a capability-scoped Ed25519 seat token bound to one draft hash."},
	{"blind_review_submit", "Submit a Seat 3 blind review bound to a BlindPacket and seat token."},
	{"export_request", "Export a draft as Fountain, FDX, or PDF (PDF arrives in Phase 2)."},
	{"connect_configure", "Configure a supported host automatically to use this MCP server."},
}