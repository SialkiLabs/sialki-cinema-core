// Package catalog defines the MCP contract surface with 12 tools. Names and
// descriptions here are the single registry on the Go side; payloads are owned
// by proto/sialki/cinema/v1/cinema.proto.
package catalog

type Tool struct {
	Name        string
	Description string
	Required    []string
}

var Tools = []Tool{
	{"cinema_project_init", "Open a local project session in the requested privacy mode.", []string{"project_id"}},
	{"cinema_mode_list", "List the privacy modes understood by the kernel.", nil},
	{"cinema_canon_query", "Search the Narrative Causal Ledger for the current project.", []string{"project_id", "query"}},
	{"cinema_packet_mint", "Validate and bind a redacted blind packet to a draft.", []string{"project_id", "draft_id", "projection_json"}},
	{"cinema_packet_read", "Read the redacted packet bound to a critic token and obtain its delivery record.", []string{"project_id", "packet_id", "seat_token"}},
	{"cinema_draft_submit", "Submit Fountain or FDX source and receive the deterministic gate report.", []string{"project_id", "format", "source"}},
	{"cinema_gate_validate", "Run the named deterministic gate against a stored draft.", []string{"project_id", "draft_id"}},
	{"cinema_ledger_check", "Verify the local journal and ledger integrity for a project.", []string{"project_id"}},
	{"cinema_blind_review_submit", "Submit an attested critic finding for the delivered packet.", []string{"project_id", "packet_id", "finding_json", "attestation", "seat_token"}},
	{"cinema_export_interchange", "Export a stored draft as Fountain or FDX, render a PDF, or generate an estimated OTIO timeline (EXPORT_FORMAT_OTIO). An active project session is required.", []string{"project_id", "draft_id", "format"}},
	{"cinema_provenance_export", "Export the canonical JSON journal bytes and their SHA-256 digest.", []string{"project_id"}},
	{"cinema_session_close", "Close a project session and revoke its active seat tokens.", []string{"project_id", "session_id"}},
}
