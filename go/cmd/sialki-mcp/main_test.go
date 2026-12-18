package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	pb "github.com/sialki-labs/sialki-cinema-core/go/gen/sialki/cinema/v1"
)

func TestNonLoopbackBindRejected(t *testing.T) {
	for _, host := range []string{"0.0.0.0", "192.168.1.5", "example.com", "::1", "localhost"} {
		if isLoopbackHost(host) {
			t.Errorf("host %q must not be accepted for a 127.0.0.1 listener", host)
		}
	}
	if !isLoopbackHost("127.0.0.1") {
		t.Error("127.0.0.1 must be accepted")
	}
}

func TestStreamableHandlerRejectsCrossOriginPost(t *testing.T) {
	server := newServer(nil)
	handler := newStreamableHandler(server)
	ts := httptest.NewServer(handler)
	defer ts.Close()

	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}`
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin POST: expected 403, got %d", resp.StatusCode)
	}
}

func TestStreamableHandlerRejectsReboundHost(t *testing.T) {
	handler := newStreamableHandler(newServer(nil))
	req := httptest.NewRequest(http.MethodPost, "http://rebound.example:8765/mcp", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://rebound.example:8765")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusForbidden {
		t.Fatalf("rebound Host: expected 403, got %d", response.Code)
	}
}

type callKernelFunc func(context.Context, *pb.KernelRequest) (*pb.KernelResponse, error)

func (call callKernelFunc) Call(ctx context.Context, request *pb.KernelRequest) (*pb.KernelResponse, error) {
	return call(ctx, request)
}

func TestStreamableHandlerNegotiatesCurrentProtocol(t *testing.T) {
	kernel := callKernelFunc(func(_ context.Context, request *pb.KernelRequest) (*pb.KernelResponse, error) {
		draft := request.GetDraftSubmit()
		if draft.GetProjectId() != "project" || string(draft.GetSource()) != "Test" ||
			draft.GetFormat() != pb.DraftFormat_DRAFT_FORMAT_FOUNTAIN {
			t.Errorf("unexpected draft request: %v", draft)
		}
		return &pb.KernelResponse{Result: &pb.KernelResponse_DraftSubmit{DraftSubmit: &pb.SubmitDraftResponse{
			DraftId: "draft",
			GateReport: &pb.GateReport{
				ExitCode: pb.GateExitCode_GATE_EXIT_CODE_PASS,
				Checks:   []*pb.GateViolation{{RuleId: "I-16"}},
			},
		}}}, nil
	})
	server := httptest.NewServer(newStreamableHandler(newServer(kernel)))
	defer server.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "gateway-test", Version: "1"}, nil)
	ctx := t.Context()
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             server.URL + "/mcp",
		HTTPClient:           server.Client(),
		DisableStandaloneSSE: true,
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2026-07-28"})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if got := session.InitializeResult().ProtocolVersion; got != "2026-07-28" {
		t.Fatalf("MCP protocol = %q, want 2026-07-28", got)
	}
	toolList, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(toolList.Tools) != 12 {
		t.Fatalf("MCP tools = %d, want 12", len(toolList.Tools))
	}
	result, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "cinema_draft_submit",
		Arguments: json.RawMessage(`{"project_id":"project","format":"DRAFT_FORMAT_FOUNTAIN","source":"VGVzdA=="}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError || len(result.Content) != 1 {
		t.Fatalf("unexpected MCP call result: %v", result)
	}
	payload, ok := result.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("unexpected draft result: %v", result.Content)
	}
	var decoded struct {
		GateReport map[string]json.RawMessage `json:"gate_report"`
	}
	if err := json.Unmarshal([]byte(payload.Text), &decoded); err != nil {
		t.Fatal(err)
	}
	if got := string(decoded.GateReport["process_exit_code"]); got != "0" {
		t.Fatalf("process exit code = %q, want explicit 0", got)
	}
	var checks []map[string]json.RawMessage
	if err := json.Unmarshal(decoded.GateReport["checks"], &checks); err != nil || len(checks) != 1 {
		t.Fatal("missing MCP finding")
	}
	if _, emitted := checks[0]["line_end"]; emitted || string(checks[0]["line"]) != "0" {
		t.Fatal("unexpected MCP schema change")
	}
}

func TestDecodeToolArgumentsProtectsEnvelope(t *testing.T) {
	operation := (&pb.KernelRequest{}).ProtoReflect().Descriptor().Fields().ByName("export_interchange")
	for _, input := range []string{
		`{"controller_proof":null,"seat_token":null}`,
		`{"transport_bearer":"AAA="}`,
		`{"seat_issue":{}}`,
		`{"seat_token":null}`,
		`{"controller_proof":"AAA="}`,
		`{"format":"fdx","format":"pdf_typst"}`,
		`{"format":"fdx"}{}`,
	} {
		if _, err := decodeToolArguments(operation, json.RawMessage(input)); err == nil {
			t.Errorf("bad envelope accepted: %s", input)
		}
	}
	for wire, want := range interchangeFormats {
		request, err := decodeToolArguments(operation, json.RawMessage(`{"project_id":"PRJ-ONE","draft_id":"ART-ONE","format":"`+wire+`"}`))
		if err != nil || request.GetExportInterchange().GetFormat() != want {
			t.Errorf("format alias %q not accepted: %v, %v", wire, request, err)
		}
	}
}

func TestDecodeToolArgumentsAcceptsMathematicalIntegers(t *testing.T) {
	operation := (&pb.KernelRequest{}).ProtoReflect().Descriptor().Fields().ByName("canon_query")
	for _, tc := range []struct {
		raw  string
		want uint32
	}{
		{"1.0", 1},
		{"1e0", 1},
		{"1e2", 100},
		{"-0.0", 0},
		{"4294967295.0", 4294967295},
		{"0." + strings.Repeat("0", 99) + "1e100", 1},
	} {
		args := json.RawMessage(`{"project_id":"PRJ-X","limit": ` + tc.raw + `, "query":"x"}`)
		request, err := decodeToolArguments(operation, args)
		if err != nil || request.GetCanonQuery().GetLimit() != tc.want {
			t.Errorf("limit %s: got %v, %v, want %d", tc.raw, request, err, tc.want)
		}
	}
	for _, raw := range []string{
		"1.5", `"1"`, "null", "-1", "4294967296", "4294967296.0", "9007199254740992", "1e999999999",
	} {
		args := json.RawMessage(`{"project_id":"PRJ-X","query":"x","limit":` + raw + `}`)
		if _, err := decodeToolArguments(operation, args); err == nil {
			t.Errorf("accepted invalid limit %s", raw)
		}
	}
}

func TestMalformedToolArgumentsNeverReachKernel(t *testing.T) {
	kernel := callKernelFunc(func(_ context.Context, _ *pb.KernelRequest) (*pb.KernelResponse, error) {
		t.Error("schema rejection dispatched to the kernel")
		return nil, nil
	})
	server := newServer(kernel)
	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	if _, err := server.Connect(t.Context(), serverTransport, nil); err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "schema-test", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	for _, raw := range []string{
		`null`, `{}`, `[]`, `{"project_id":null,"query":"x"}`,
		`{"project_id":"PRJ-X","query":3}`,
		`{"project_id":"PRJ-X","query":"x","limit":"3"}`,
		`{"project_id":"PRJ-X","query":"x","limit":1.5}`,
		`{"project_id":"PRJ-X","query":"x","query":"y"}`,
		`{"project_id":"PRJ-X","query":"x","Query":"y"}`,
		`{"project_id":"PRJ-X","query":"x","transport_bearer":"AAA="}`,
		`{"project_id":"PRJ-X","query":"x","controller_proof":"AAA=","seat_token":{}}`,
		`{"project_id":"PRJ-X","query":"x","seat_token":{"token_id":"TOK-A","token_id":"TOK-B"}}`,
		`{"project_id":"PRJ-X","query":"x","seat_token":{"issued_at_unix":10}}`,
		`{"project_id":"PRJ-X","query":"x","seat_token":{"unknown":true}}`,
	} {
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "cinema_canon_query", Arguments: json.RawMessage(raw)})
		if err == nil && (result == nil || !result.IsError) {
			t.Errorf("accepted malformed arguments %s", raw)
		}
	}
}
func TestToolCannotSelectCloud(t *testing.T) {
	kernel := callKernelFunc(func(context.Context, *pb.KernelRequest) (*pb.KernelResponse, error) {
		t.Error("unexpected dispatch")
		return nil, nil
	})
	for _, project := range []string{"", "PRJ-X"} {
		c, s := mcp.NewInMemoryTransports()
		if _, err := scopedServer(kernel, project).Connect(t.Context(), s, nil); err != nil {
			t.Fatal(err)
		}
		session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(t.Context(), c, nil)
		if err != nil {
			t.Fatal(err)
		}
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "cinema_project_init", Arguments: map[string]string{"project_id": "PRJ-Y", "privacy_mode": "PRIVACY_MODE_HYBRID"}})
		session.Close()
		if err != nil || !result.IsError || !strings.Contains(result.Content[0].(*mcp.TextContent).Text, "CONSENT_SCOPE_MISMATCH") {
			t.Fatalf("%v %v", result, err)
		}
	}
}
