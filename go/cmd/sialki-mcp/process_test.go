package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	pb "github.com/sialki-labs/sialki-cinema-core/go/gen/sialki/cinema/v1"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/ipc"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const (
	processProject = "PRJ-MCP-E2E"
	processKeyID   = "test-attester"
	processHost    = "test-host"
)

func provisionProcessState(t *testing.T, kernel string) string {
	t.Helper()
	stateParent := t.TempDir()
	if runtime.GOOS == "windows" {
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatal(err)
		}
		stateParent, err = os.MkdirTemp(home, "sialki-test-state-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(stateParent) })
	}
	stateParent, err := filepath.EvalSymlinks(stateParent)
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(stateParent, "state")
	if output, err := exec.Command(kernel, "--provision-state", state).CombinedOutput(); err != nil {
		t.Fatalf("provision test state: %v\n%s", err, output)
	}
	return state
}

func TestMCPProcesses(t *testing.T) {
	gateway, kernel, repo := buildTestProcesses(t)
	root := t.TempDir()
	state := provisionProcessState(t, kernel)
	controls := filepath.Join(state, "control")
	proofPath := filepath.Join(controls, "controller")
	endpoint := filepath.Join(controls, "endpoint")
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policy := digestHex([]byte("Test host policy"))
	trust := fmt.Sprintf(`{"version":1,"keys":[{"key_id":%q,"project_id":%q,"policy_sha256":%q,"host_instance_id":%q,"public_key_hex":%q}]}`,
		processKeyID, processProject, policy, processHost, hex.EncodeToString(publicKey))
	if err := os.WriteFile(filepath.Join(state, "host-attesters.json"), []byte(trust), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 70*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, gateway, "--kernel", kernel, "--root", root, "--state-dir", state,
		"--controller-proof-file", proofPath, "--control-endpoint-file", endpoint)
	command.Stderr = os.Stderr
	client := mcp.NewClient(&mcp.Implementation{Name: "cinema-process-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: command},
		&mcp.ClientSessionOptions{ProtocolVersion: "2026-07-28"})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if got := session.InitializeResult().ProtocolVersion; got != "2026-07-28" {
		t.Fatalf("stdio negotiated %q", got)
	}
	proof, err := ipc.ReadControllerProof(proofPath)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(proof[:])
	observer, err := ipc.Attach(ctx, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()

	owner := processTools{t: t, ctx: ctx, session: session, proof: proof[:]}
	public := processTools{t: t, ctx: ctx, session: session}
	var modes pb.ModeListResult
	public.call("cinema_mode_list", &pb.ModeListRequest{}, &modes)
	if len(modes.GetModes()) != 3 {
		t.Fatal("expected all three privacy modes")
	}
	projectRequest := &pb.ProjectInitRequest{ProjectId: processProject, PrivacyMode: pb.PrivacyMode_PRIVACY_MODE_SOVEREIGN}
	public.reject("cinema_project_init", projectRequest, "CAPABILITY_DENIED")
	var project pb.ProjectInitResult
	owner.call("cinema_project_init", projectRequest, &project)
	if project.GetProjectId() != processProject || project.GetSessionId() == "" {
		t.Fatal("kernel did not open the requested project session")
	}

	clean := readFountainFixture(t, repo, "preflight_clean.fountain")
	rejected := readFountainFixture(t, repo, "preflight_emdash.fountain")
	var draft, badDraft pb.SubmitDraftResponse
	submit := &pb.SubmitDraftRequest{ProjectId: processProject, Format: pb.DraftFormat_DRAFT_FORMAT_FOUNTAIN,
		PrivacyMode: pb.PrivacyMode_PRIVACY_MODE_SOVEREIGN, Source: clean}
	owner.call("cinema_draft_submit", submit, &draft)
	assertGate(t, draft.GetGateReport(), 0, "", "")
	submit.Source = rejected
	owner.call("cinema_draft_submit", submit, &badDraft)
	assertGate(t, badDraft.GetGateReport(), 2, "LINT-EMDASH-001", "")

	contextDir := filepath.Join(root, "projects", processProject, ".cinema-council")
	if err := os.MkdirAll(contextDir, 0o700); err != nil {
		t.Fatal(err)
	}
	contextFile := filepath.Join(contextDir, "context.json")
	if err := os.WriteFile(contextFile, []byte(`{"untrusted":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var gate pb.RunGatesResponse
	owner.call("cinema_gate_validate", &pb.GateValidateRequest{ProjectId: processProject, DraftId: draft.GetDraftId()}, &gate)
	assertGate(t, gate.GetGateReport(), 3, "CONTEXT_INVALID", "")
	if err := os.Remove(contextFile); err != nil {
		t.Fatal(err)
	}
	for _, deferred := range []string{"dispatch_gate", "dispatch"} {
		owner.call("cinema_gate_validate", &pb.GateValidateRequest{ProjectId: processProject, DraftId: draft.GetDraftId(),
			Gate: deferred}, &gate)
		assertGate(t, gate.GetGateReport(), 3, deferred, "")
	}
	for _, live := range []string{"I-01", "I-03", "VOICE-01"} {
		owner.call("cinema_gate_validate", &pb.GateValidateRequest{ProjectId: processProject, DraftId: draft.GetDraftId(),
			Gate: live}, &gate)
		assertGate(t, gate.GetGateReport(), 3, live, "")
	}
	writeLiveProcessContext(t, contextDir, state, &draft, clean, "clean")
	for _, live := range []string{"I-01", "I-03"} {
		owner.call("cinema_gate_validate", &pb.GateValidateRequest{ProjectId: processProject, DraftId: draft.GetDraftId(),
			Gate: live}, &gate)
		assertGate(t, gate.GetGateReport(), 0, live, "")
	}
	owner.call("cinema_gate_validate", &pb.GateValidateRequest{ProjectId: processProject, DraftId: draft.GetDraftId(),
		Gate: "VOICE-01"}, &gate)
	assertGate(t, gate.GetGateReport(), 3, "VOICE-01", "narrative ledger")
	writeLiveProcessContext(t, contextDir, state, &draft, clean, "dangling")
	for _, live := range []string{"I-01", "I-03"} {
		owner.call("cinema_gate_validate", &pb.GateValidateRequest{ProjectId: processProject, DraftId: draft.GetDraftId(),
			Gate: live}, &gate)
		assertGate(t, gate.GetGateReport(), 2, live, "")
	}
	writeLiveProcessContext(t, contextDir, state, &draft, clean, "ambiguous")
	for _, live := range []string{"I-01", "I-03", "VOICE-01"} {
		owner.call("cinema_gate_validate", &pb.GateValidateRequest{ProjectId: processProject, DraftId: draft.GetDraftId(),
			Gate: live}, &gate)
		assertGate(t, gate.GetGateReport(), 3, live, "")
	}
	testVoiceProcessGates(t, owner, root, state)

	var canon pb.QueryLedgerResponse
	owner.call("cinema_canon_query", &pb.QueryLedgerRequest{ProjectId: processProject, Query: "latch"}, &canon)
	if len(canon.GetHits()) != 1 || canon.GetHits()[0].GetEntityId() != draft.GetDraftId() {
		t.Fatal("canon search did not find the committed draft")
	}

	exportReq := &pb.ExportRequest{ProjectId: processProject, DraftId: draft.GetDraftId(),
		Format: pb.ExportFormat_EXPORT_FORMAT_FDX, PrivacyMode: pb.PrivacyMode_PRIVACY_MODE_SOVEREIGN}
	var fdx pb.ExportResponse
	owner.call("cinema_export_interchange", exportReq, &fdx)
	if !bytes.Contains(fdx.GetArtifact(), []byte("<FinalDraft")) ||
		fdx.GetArtifactSha256() != digestHex(fdx.GetArtifact()) {
		t.Fatal("FDX export bytes did not match the result")
	}
	// PDF is a terminal render. It needs the same chair or preprod capability
	// as an interchange export and every run produces the same bytes.
	pdfReq := proto.CloneOf(exportReq)
	pdfReq.Format = pb.ExportFormat_EXPORT_FORMAT_PDF
	public.reject("cinema_export_interchange", pdfReq, "CAPABILITY_DENIED")
	var pdf, repeat pb.ExportResponse
	owner.call("cinema_export_interchange", pdfReq, &pdf)
	owner.call("cinema_export_interchange", pdfReq, &repeat)
	if !bytes.HasPrefix(pdf.GetArtifact(), []byte("%PDF-")) ||
		pdf.GetArtifactSha256() != digestHex(pdf.GetArtifact()) ||
		!bytes.Equal(pdf.GetArtifact(), repeat.GetArtifact()) {
		t.Fatal("PDF export was not a reproducible PDF artifact")
	}
	exportReq.Format = pb.ExportFormat_EXPORT_FORMAT_OTIO
	public.reject("cinema_export_interchange", exportReq, "CAPABILITY_DENIED")
	var timeline, repeated pb.ExportResponse
	owner.call("cinema_export_interchange", exportReq, &timeline)
	alias := owner
	alias.otioAlias = true
	alias.call("cinema_export_interchange", exportReq, &repeated)
	sha := digestHex(timeline.Artifact)
	if !proto.Equal(&timeline, &repeated) || timeline.ArtifactSha256 != sha || timeline.ExportId != "EXP-"+sha {
		t.Fatal("OTIO bytes or identity changed")
	}
	checkTimeline(t, timeline.Artifact)
	wrongMode := proto.CloneOf(exportReq)
	wrongMode.PrivacyMode = pb.PrivacyMode_PRIVACY_MODE_LITE
	owner.reject("cinema_export_interchange", wrongMode, "CONSENT_SCOPE_MISMATCH")

	var packet pb.PacketMintResult
	parentContent := []byte(`{"intent":"A closed parent contract"}`)
	projection := blindTestProjection(t, clean, digestHex(parentContent), digestHex([]byte("[]")))
	mint := &pb.PacketMintRequest{ProjectId: processProject, DraftId: draft.GetDraftId(), ProjectionJson: projection}
	owner.reject("cinema_packet_mint", mint, "I10_BLOCKED")
	writeMintContext(t, contextDir, state, parentContent, false, true)
	owner.reject("cinema_packet_mint", mint, "I10_BLOCKED")
	writeMintContext(t, contextDir, state, parentContent, true, false)
	owner.reject("cinema_packet_mint", mint, "I10_BLOCKED")
	writeMintContext(t, contextDir, state, parentContent, true, true)
	mint = checkPacketEvidence(t, owner, mint)
	at := time.Now().UTC().Truncate(time.Second)
	approvalExpiry := at.Add(12 * time.Second)
	writeMintContextAt(t, contextDir, state, parentContent, true, true, at, approvalExpiry)
	owner.call("cinema_packet_mint", mint, &packet)
	var issued pb.IssueSeatTokenResponse
	issue := &pb.SeatIssueRequest{ProjectId: processProject, SessionId: project.GetSessionId(),
		SeatRole: pb.SeatRole_SEAT_ROLE_CRITIC, DraftSha256: draft.GetDraftSha256(), PacketId: packet.GetPacketId(),
		TtlSeconds: 60}
	seatControl(t, ctx, gateway, endpoint, proofPath, "seat-issue", issue, &issued)
	if issued.GetClaims().GetPacketId() != packet.GetPacketId() ||
		issued.GetClaims().GetPacketSha256() != packet.GetPacketSha256() ||
		issued.GetClaims().GetSessionId() != project.GetSessionId() {
		t.Fatal("issued critic token omitted a packet or session binding")
	}
	critic := processTools{t: t, ctx: ctx, session: session, token: issued.GetClaims()}
	for _, live := range []string{"I-01", "I-03", "VOICE-01"} {
		critic.reject("cinema_gate_validate", &pb.GateValidateRequest{ProjectId: processProject, DraftId: draft.GetDraftId(),
			Gate: live}, "BLIND_ENVELOPE_VIOLATION")
	}
	critic.reject("cinema_export_interchange", pdfReq, "BLIND_ENVELOPE_VIOLATION")
	critic.reject("cinema_export_interchange", exportReq, "BLIND_ENVELOPE_VIOLATION")
	critic.reject("cinema_canon_query", &pb.QueryLedgerRequest{ProjectId: processProject, Query: "latch"},
		"BLIND_ENVELOPE_VIOLATION")
	critic.reject("cinema_ledger_check", &pb.LedgerCheckRequest{ProjectId: processProject}, "BLIND_ENVELOPE_VIOLATION")
	critic.reject("cinema_packet_read", &pb.PacketReadRequest{ProjectId: processProject, PacketId: "PKT-OTHER"},
		"BLIND_ENVELOPE_VIOLATION")
	read := &pb.PacketReadRequest{ProjectId: processProject, PacketId: packet.GetPacketId()}
	for _, replace := range []func(*pb.SeatTokenClaims){
		func(token *pb.SeatTokenClaims) { token.SessionId = "SES-OTHER" },
		func(token *pb.SeatTokenClaims) { token.ProjectId = "PRJ-OTHER" },
		func(token *pb.SeatTokenClaims) { token.DraftSha256 = strings.Repeat("0", 64) },
		func(token *pb.SeatTokenClaims) { token.PacketId = "PKT-OTHER" },
		func(token *pb.SeatTokenClaims) { token.PacketSha256 = strings.Repeat("0", 64) },
	} {
		tampered := critic
		tampered.token = proto.CloneOf(critic.token)
		replace(tampered.token)
		tampered.reject("cinema_packet_read", read, "CAPABILITY_DENIED")
	}
	var delivery pb.PacketReadResult
	critic.call("cinema_packet_read", read, &delivery)
	if delivery.GetDelivery().GetPacketSha256() != packet.GetPacketSha256() ||
		delivery.GetDelivery().GetByteCount() != uint64(len(delivery.GetProjectionJson())) {
		t.Fatal("delivery record did not bind the returned bytes")
	}
	attestation := attestTestDelivery(t, privateKey, policy, delivery.GetDelivery())
	finding := &pb.BlindFindingRequest{ProjectId: processProject, PacketId: packet.GetPacketId(),
		FindingJson: blindTestFinding(t, delivery.GetProjectionJson()), Attestation: attestation}

	_, wrongSigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	finding.Attestation = attestTestDelivery(t, wrongSigner, policy, delivery.GetDelivery())
	critic.reject("cinema_blind_review_submit", finding, "HOST_CONFINEMENT_UNVERIFIED")
	finding.Attestation = attestation
	finding.Attestation.SignatureEd25519[0] ^= 1
	critic.reject("cinema_blind_review_submit", finding, "HOST_CONFINEMENT_UNVERIFIED")
	finding.Attestation.SignatureEd25519[0] ^= 1
	finding.Attestation.Claims.PolicySha256 = strings.Repeat("0", 64)
	critic.reject("cinema_blind_review_submit", finding, "HOST_CONFINEMENT_UNVERIFIED")
	finding.Attestation.Claims.PolicySha256 = policy
	finding.Attestation.Claims.Delivery = proto.CloneOf(delivery.GetDelivery())
	finding.Attestation.Claims.Delivery.DeliveryId = "READ-OTHER"
	critic.reject("cinema_blind_review_submit", finding, "BLIND_ENVELOPE_VIOLATION")
	finding.Attestation.Claims.Delivery = delivery.GetDelivery()
	var review pb.SubmitBlindReviewResponse
	critic.call("cinema_blind_review_submit", finding, &review)
	if !review.GetAccepted() || review.GetReviewId() == "" || len(review.GetJournalEntrySha256()) != 64 {
		t.Fatal("verified external attestation did not produce a committed review")
	}
	critic.reject("cinema_blind_review_submit", finding, "BLIND_ENVELOPE_VIOLATION")

	var provenance pb.ProvenanceExportResult
	owner.call("cinema_provenance_export", &pb.ProvenanceExportRequest{ProjectId: processProject}, &provenance)
	verifyProvenance(t, &provenance, review.GetJournalEntrySha256())
	var ledger pb.LedgerCheckResult
	owner.call("cinema_ledger_check", &pb.LedgerCheckRequest{ProjectId: processProject}, &ledger)
	assertGate(t, ledger.GetGateReport(), 0, "I-07", "")

	time.Sleep(time.Until(approvalExpiry))
	critic.reject("cinema_packet_read", read, "I10_BLOCKED")
	owner.reject("cinema_packet_mint", mint, "I10_BLOCKED")

	seatControl(t, ctx, gateway, endpoint, proofPath, "seat-revoke", &pb.SeatRevokeRequest{
		ProjectId: processProject, SessionId: project.GetSessionId(), TokenId: issued.GetClaims().GetTokenId()},
		&pb.SeatRevokeResult{})
	critic.reject("cinema_packet_read", read, "CAPABILITY_DENIED")
	seatControl(t, ctx, gateway, endpoint, proofPath, "seat-issue", issue, &issued)
	critic.token = issued.GetClaims()
	var chairSeat pb.IssueSeatTokenResponse
	seatControl(t, ctx, gateway, endpoint, proofPath, "seat-issue", &pb.SeatIssueRequest{
		ProjectId: processProject, SessionId: project.GetSessionId(), SeatRole: pb.SeatRole_SEAT_ROLE_CHAIR,
		DraftSha256: draft.GetDraftSha256(), TtlSeconds: 300,
	}, &chairSeat)
	chair := processTools{t: t, ctx: ctx, session: session, token: chairSeat.GetClaims()}
	var chairPDF pb.ExportResponse
	chair.call("cinema_export_interchange", pdfReq, &chairPDF)
	if !proto.Equal(&pdf, &chairPDF) {
		t.Fatal("chair PDF differs from the controller export")
	}
	var chairTimeline, preprodTimeline pb.ExportResponse
	chair.call("cinema_export_interchange", exportReq, &chairTimeline)
	var alternate pb.SubmitDraftResponse
	owner.call("cinema_draft_submit", &pb.SubmitDraftRequest{
		ProjectId: processProject, Format: pb.DraftFormat_DRAFT_FORMAT_FDX,
		Source: fdx.GetArtifact(), PrivacyMode: exportReq.PrivacyMode,
	}, &alternate)
	assertGate(t, alternate.GetGateReport(), 0, "", "")
	wrongDraft := proto.CloneOf(exportReq)
	wrongDraft.DraftId = alternate.GetDraftId()
	var fromFDX pb.ExportResponse
	owner.call("cinema_export_interchange", wrongDraft, &fromFDX)
	if !proto.Equal(&timeline, &fromFDX) {
		t.Fatal("equivalent FDX changed the timeline")
	}
	chair.reject("cinema_export_interchange", wrongDraft, "CAPABILITY_DENIED")
	// Use identical bytes so only the project binding can distinguish the drafts.
	second := proto.CloneOf(projectRequest)
	second.ProjectId = "PRJ-MCP-SECOND"
	var secondSession pb.ProjectInitResult
	owner.call("cinema_project_init", second, &secondSession)
	var secondDraft pb.SubmitDraftResponse
	owner.call("cinema_draft_submit", &pb.SubmitDraftRequest{
		ProjectId: second.ProjectId, Format: submit.Format, Source: clean, PrivacyMode: second.PrivacyMode,
	}, &secondDraft)
	assertGate(t, secondDraft.GetGateReport(), 0, "", "")
	otherProject := proto.CloneOf(exportReq)
	otherProject.ProjectId = second.ProjectId
	otherProject.DraftId = secondDraft.GetDraftId()
	var secondTimeline pb.ExportResponse
	owner.call("cinema_export_interchange", otherProject, &secondTimeline)
	if secondDraft.GetDraftSha256() != draft.GetDraftSha256() || !proto.Equal(&timeline, &secondTimeline) {
		t.Fatal("controller exports differ across projects")
	}
	chair.reject("cinema_export_interchange", otherProject, "CAPABILITY_DENIED")
	var preprodSeat pb.IssueSeatTokenResponse
	seatControl(t, ctx, gateway, endpoint, proofPath, "seat-issue", &pb.SeatIssueRequest{
		ProjectId: processProject, SessionId: project.GetSessionId(), SeatRole: pb.SeatRole_SEAT_ROLE_PREPROD,
		DraftSha256: draft.GetDraftSha256(), TtlSeconds: 300,
	}, &preprodSeat)
	preprod := processTools{t: t, ctx: ctx, session: session, token: preprodSeat.GetClaims()}
	preprod.call("cinema_export_interchange", exportReq, &preprodTimeline)
	preprod.reject("cinema_export_interchange", otherProject, "CAPABILITY_DENIED")
	owner.call("cinema_session_close", &pb.SessionCloseRequest{
		ProjectId: second.ProjectId, SessionId: secondSession.GetSessionId(),
	}, &pb.SessionCloseResult{})
	if !proto.Equal(&timeline, &chairTimeline) || !proto.Equal(&timeline, &preprodTimeline) {
		t.Fatal("seat export differs from controller timeline")
	}
	seatControl(t, ctx, gateway, endpoint, proofPath, "seat-revoke", &pb.SeatRevokeRequest{
		ProjectId: processProject, SessionId: project.GetSessionId(), TokenId: preprod.token.GetTokenId(),
	}, &pb.SeatRevokeResult{})
	preprod.reject("cinema_export_interchange", exportReq, "CAPABILITY_DENIED")
	owner.call("cinema_session_close", &pb.SessionCloseRequest{ProjectId: processProject, SessionId: project.GetSessionId()},
		&pb.SessionCloseResult{})
	for _, live := range []string{"I-01", "I-03", "VOICE-01"} {
		owner.reject("cinema_gate_validate", &pb.GateValidateRequest{ProjectId: processProject, DraftId: draft.GetDraftId(),
			Gate: live}, "CAPABILITY_DENIED")
	}
	for _, format := range []pb.ExportFormat{pb.ExportFormat_EXPORT_FORMAT_FOUNTAIN, pb.ExportFormat_EXPORT_FORMAT_FDX, pb.ExportFormat_EXPORT_FORMAT_PDF, pb.ExportFormat_EXPORT_FORMAT_OTIO} {
		closed := proto.CloneOf(exportReq)
		closed.Format = format
		owner.reject("cinema_export_interchange", closed, "CAPABILITY_DENIED")
	}
	chair.reject("cinema_export_interchange", exportReq, "CAPABILITY_DENIED")
	chair.reject("cinema_export_interchange", pdfReq, "CAPABILITY_DENIED")
	critic.reject("cinema_packet_read", read, "CAPABILITY_DENIED")
	critic.reject("cinema_export_interchange", pdfReq, "CAPABILITY_DENIED")

	testProcessOrigin(t, ctx, gateway, endpoint)
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	if command.ProcessState == nil || !command.ProcessState.Success() {
		t.Fatalf("stdio gateway did not exit cleanly: %v", command.ProcessState)
	}
	_, err = observer.Call(ctx, &pb.KernelRequest{Operation: &pb.KernelRequest_Ping{Ping: &pb.PingRequest{}}})
	if err == nil {
		t.Fatal("kernel endpoint remained reachable after its gateway exited")
	}
	if _, err := os.Stat(endpoint); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owner endpoint descriptor was not removed: %v", err)
	}
	if _, err := os.Stat(proofPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owner controller proof was not removed: %v", err)
	}
}

type processTools struct {
	t         *testing.T
	ctx       context.Context
	session   *mcp.ClientSession
	proof     []byte
	token     *pb.SeatTokenClaims
	otioAlias bool
}

func (p processTools) call(name string, input, output proto.Message) {
	p.t.Helper()
	result, body := p.invoke(name, input)
	if result.GetError() != nil || result.IsError {
		p.t.Fatalf("%s: %s", name, body)
	}
	if err := protojson.Unmarshal([]byte(body), output); err != nil {
		p.t.Fatalf("%s result: %v", name, err)
	}
}

func (p processTools) reject(name string, input proto.Message, code string) {
	p.t.Helper()
	result, body := p.invoke(name, input)
	if !result.IsError || !strings.HasPrefix(body, code+": ") {
		p.t.Fatalf("%s: expected %s, got %s", name, code, body)
	}
	if strings.Contains(body, "sialki-ledger.db") || strings.Contains(body, os.TempDir()) {
		p.t.Fatalf("%s disclosed a local path", name)
	}
}

func (p processTools) invoke(name string, input proto.Message) (*mcp.CallToolResult, string) {
	p.t.Helper()
	raw, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(input)
	if err != nil {
		p.t.Fatal(err)
	}
	var arguments map[string]json.RawMessage
	if err := json.Unmarshal(raw, &arguments); err != nil {
		p.t.Fatal(err)
	}
	if p.otioAlias {
		arguments["format"] = json.RawMessage(`"otio"`)
	}
	if p.proof != nil {
		arguments["controller_proof"], err = json.Marshal(p.proof)
		if err != nil {
			p.t.Fatal(err)
		}
	}
	if p.token != nil {
		arguments["seat_token"], err = (protojson.MarshalOptions{UseProtoNames: true}).Marshal(p.token)
		if err != nil {
			p.t.Fatal(err)
		}
	}
	result, err := p.session.CallTool(p.ctx, &mcp.CallToolParams{Name: name, Arguments: arguments})
	if err != nil {
		p.t.Fatalf("%s: %v", name, err)
	}
	if req, ok := input.(*pb.ExportRequest); ok && req.Format == pb.ExportFormat_EXPORT_FORMAT_OTIO && !result.IsError && result.StructuredContent != nil {
		p.t.Fatal("OTIO must appear only in the text result")
	}
	if len(result.Content) != 1 {
		p.t.Fatalf("%s: expected one text result", name)
	}
	body, ok := result.Content[0].(*mcp.TextContent)
	if !ok {
		p.t.Fatalf("%s: expected text content", name)
	}
	return result, body.Text
}

func checkTimeline(t *testing.T, raw []byte) {
	t.Helper()
	type timeValue struct {
		Schema string `json:"OTIO_SCHEMA"`
		Rate   int
		Value  int
	}
	var timeline struct {
		Schema string `json:"OTIO_SCHEMA"`
		Tracks struct {
			Schema   string `json:"OTIO_SCHEMA"`
			Children []struct {
				Schema   string `json:"OTIO_SCHEMA"`
				Kind     string
				Children []struct {
					Schema string `json:"OTIO_SCHEMA"`
					Source struct {
						Schema   string `json:"OTIO_SCHEMA"`
						Duration timeValue
						Start    timeValue `json:"start_time"`
					} `json:"source_range"`
					Metadata struct {
						Sialki struct {
							Start int `json:"start_frame"`
						}
					}
				}
			}
		}
	}
	if err := json.Unmarshal(raw, &timeline); err != nil {
		t.Fatal(err)
	}
	if timeline.Schema != "Timeline.1" || timeline.Tracks.Schema != "Stack.1" || len(timeline.Tracks.Children) != 1 {
		t.Fatal("invalid OTIO hierarchy")
	}
	track := timeline.Tracks.Children[0]
	if track.Schema != "Track.1" || track.Kind != "Video" || len(track.Children) != 2 {
		t.Fatal("expected heading and action")
	}
	frames := 0
	for _, clip := range track.Children {
		d := clip.Source.Duration
		if clip.Schema != "Clip.1" || clip.Source.Schema != "TimeRange.1" || clip.Source.Start != (timeValue{"RationalTime.1", 24, 0}) ||
			d.Schema != "RationalTime.1" || d.Rate != 24 || d.Value <= 0 || clip.Metadata.Sialki.Start != frames {
			t.Fatal("invalid OTIO clip timing")
		}
		frames += d.Value
	}
	if frames != 1440 {
		t.Fatalf("got %d frames", frames)
	}
}

func TestMaximumOTIOResponseFitsTransport(t *testing.T) {
	const prefix = `{"OTIO_SCHEMA":"Timeline.1","name":"`
	const suffix = `","tracks":{"OTIO_SCHEMA":"Stack.1","children":[]}}`
	artifact := []byte(prefix + strings.Repeat("a", (4<<20)-len(prefix)-len(suffix)) + suffix)
	maximumExport(t, pb.ExportFormat_EXPORT_FORMAT_OTIO, artifact)
}

func TestMaximumPDFResponseFitsTransport(t *testing.T) {
	maximumExport(t, pb.ExportFormat_EXPORT_FORMAT_PDF, bytes.Repeat([]byte{0xff}, 4<<20))
}

func maximumExport(t *testing.T, format pb.ExportFormat, artifact []byte) {
	sha := digestHex(artifact)
	export := &pb.ExportResponse{ExportId: "EXP-" + sha, Artifact: artifact, ArtifactSha256: sha}
	response := &pb.KernelResponse{Result: &pb.KernelResponse_ExportInterchange{ExportInterchange: export}}
	if n := proto.Size(response); n != 4194451 || n > ipc.MaxFrameBytes {
		t.Fatalf("maximum export frame uses %d of %d bytes", n, ipc.MaxFrameBytes)
	}
	kernel := callKernelFunc(func(_ context.Context, req *pb.KernelRequest) (*pb.KernelResponse, error) {
		if req.GetExportInterchange().GetFormat() != format {
			t.Error("unexpected export format")
		}
		return response, nil
	})
	server := httptest.NewServer(newStreamableHandler(newServer(kernel)))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	input, send := io.Pipe()
	receive, output := io.Pipe()
	defer send.Close()
	defer receive.Close()
	done := make(chan error, 1)
	go func() {
		err := runHTTPBridge(ctx, server.URL+"/mcp", input, output)
		output.CloseWithError(err)
		done <- err
	}()
	client := mcp.NewClient(&mcp.Implementation{Name: "export-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.IOTransport{
		Reader: receive, Writer: send, MaxLineLength: maxMCPRequestBytes,
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2026-07-28"})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	tools := processTools{t: t, ctx: ctx, session: session}
	result, body := tools.invoke("cinema_export_interchange", &pb.ExportRequest{
		ProjectId: processProject, DraftId: "draft", Format: format,
	})
	wire, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
	if err != nil || len(wire)+1 > maxMCPRequestBytes || result.StructuredContent != nil {
		t.Fatalf("export envelope size %d, error %v", len(wire)+1, err)
	}
	var decoded pb.ExportResponse
	if err := protojson.Unmarshal([]byte(body), &decoded); err != nil || !proto.Equal(export, &decoded) {
		t.Fatalf("maximum export did not survive the transport intact: %v", err)
	}
	t.Logf("maximum %s JSON line uses %d bytes", format, len(wire)+1)
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func writeLiveProcessContext(
	t *testing.T,
	contextDir, state string,
	draft *pb.SubmitDraftResponse,
	source []byte,
	mutation string,
) {
	t.Helper()
	root := filepath.Dir(contextDir)
	write := func(path string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	at := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	var dependencies any = []any{}
	if mutation == "dangling" {
		dependencies = []any{map[string]any{
			"edge": "REFERENCES", "invalidation_policy": "REVALIDATE_REFERENCE",
			"target": map[string]any{
				"project_id": processProject, "artifact_id": "ART-MISSING", "revision_id": "REV-MISSING",
				"content_sha256": strings.Repeat("a", 64), "dependency_manifest_sha256": digestHex([]byte("[]")),
			},
		}}
	}
	script := map[string]any{
		"schema_version": "1.1.0", "project_id": processProject, "format": "feature", "kind": "script",
		"artifact_id": draft.GetDraftId(), "revision_id": "REV-LIVE-SCRIPT",
		"content_sha256": digestHex(source), "dependency_manifest_sha256": digestHex(encode(dependencies)),
		"content_path": "live-draft.fountain", "media_type": "text/plain", "lifecycle_state": "DRAFT",
		"dependencies": dependencies, "created_at": at,
		"creator": map[string]any{"seat": 0, "model": "Kimi-K3.1-Pro", "provider": "qoder_hosted",
			"correlation_group": "moonshot-kimi", "run_id": "RUN-LIVE", "host": "qoder_desktop", "skills": []string{}},
		"provenance": []string{}, "rights_refs": []string{}, "approval_refs": []string{},
		"data_classification": "INTERNAL", "permitted_providers": []string{"local_only"},
		"retention": map[string]any{"policy_id": "POL-LIVE", "delete_after": nil}, "validation_report_ref": nil,
	}
	write(filepath.Join(root, "live-draft.fountain"), source)
	raw := encode(script)
	write(filepath.Join(root, "live-script.json"), raw)
	records := []map[string]string{{"path": "live-script.json", "content_sha256": digestHex(raw)}}
	if mutation == "ambiguous" {
		second := make(map[string]any, len(script))
		for key, value := range script {
			second[key] = value
		}
		second["revision_id"] = "REV-LIVE-OTHER"
		raw = encode(second)
		write(filepath.Join(root, "live-script-other.json"), raw)
		records = append(records, map[string]string{"path": "live-script-other.json", "content_sha256": digestHex(raw)})
	}
	context := encode(map[string]any{
		"schema_version": "1.1.0", "project_id": processProject, "decision_at": at, "check_stage": "ADMISSION",
		"operation": "validate", "holder_run_id": nil, "current_fencing_token": nil,
		"records": records, "graph_complete": true, "requested_purpose": "local_authoring",
		"requested_medium": "text", "requested_provider": "local_only", "requested_territory": "WORLDWIDE",
		"retention_until": nil, "model_id": nil, "region": nil, "meter": nil,
	})
	write(filepath.Join(contextDir, "context.json"), context)
	private := filepath.Join(state, ".cinema-council")
	if err := os.MkdirAll(private, 0o700); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(private, "trusted-evidence.json"), encode(map[string]any{
		"schema_version": "1.1.0", "evidence": []map[string]string{},
		"contexts": []map[string]string{{"project_id": processProject, "content_sha256": digestHex(context)}},
	}))
}

func readFountainFixture(t *testing.T, repo, name string) []byte {
	t.Helper()
	path := filepath.Join(repo, "testdata", "golden-083c784", "03_DETERMINISTIC_HOOKS", "tests", "fixtures", "fountain", name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func assertGate(t *testing.T, report *pb.GateReport, exit uint32, ruleID, messageSubstring string) {
	t.Helper()
	if report == nil || report.GetProcessExitCode() != exit {
		t.Fatalf("expected gate exit %d, got %v", exit, report)
	}
	var expectedStatus pb.CheckStatus
	switch exit {
	case 0:
		expectedStatus = pb.CheckStatus_CHECK_STATUS_PASS
	case 2:
		expectedStatus = pb.CheckStatus_CHECK_STATUS_FAIL
	case 3:
		expectedStatus = pb.CheckStatus_CHECK_STATUS_BLOCKED
	default:
		t.Fatalf("unsupported gate exit code %d", exit)
	}
	if ruleID != "CONTEXT_INVALID" {
		for _, check := range report.GetChecks() {
			if check.GetRuleId() == "CONTEXT_INVALID" {
				t.Fatalf("unexpected CONTEXT_INVALID check in gate report: %v", report)
			}
		}
	}
	if ruleID == "" {
		return
	}
	for _, check := range report.GetChecks() {
		if check.GetRuleId() == ruleID &&
			check.GetStatus() == expectedStatus &&
			(messageSubstring == "" || strings.Contains(check.GetMessage(), messageSubstring)) {
			return
		}
	}
	t.Fatalf("gate result exit=%d missing rule=%q status=%s message~=%q: %v",
		exit, ruleID, expectedStatus, messageSubstring, report)
}

func testVoiceProcessGates(t *testing.T, owner processTools, root, state string) {
	t.Helper()
	const voiceProject = "PRJ-MCP-VOICE"
	var session pb.ProjectInitResult
	owner.call("cinema_project_init", &pb.ProjectInitRequest{
		ProjectId: voiceProject, PrivacyMode: pb.PrivacyMode_PRIVACY_MODE_SOVEREIGN,
	}, &session)
	defer owner.call("cinema_session_close", &pb.SessionCloseRequest{
		ProjectId: voiceProject, SessionId: session.GetSessionId(),
	}, &pb.SessionCloseResult{})

	source, headings, actions, dialogues := buildVoiceProcessScript()
	var draft pb.SubmitDraftResponse
	owner.call("cinema_draft_submit", &pb.SubmitDraftRequest{
		ProjectId: voiceProject, Format: pb.DraftFormat_DRAFT_FORMAT_FOUNTAIN,
		PrivacyMode: pb.PrivacyMode_PRIVACY_MODE_SOVEREIGN, Source: source,
	}, &draft)
	assertGate(t, draft.GetGateReport(), 0, "", "")

	contextDir := filepath.Join(root, "projects", voiceProject, ".cinema-council")
	if err := os.MkdirAll(contextDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		wrongA    int
		wrongB    int
		exit      uint32
		substring string
	}{
		{"pass", 0, 0, 0, "satisfies VOICE-01 thresholds"},
		{"fail", 0, 5, 2, "does not satisfy VOICE-01 thresholds"},
	} {
		writeVoiceProcessContext(t, voiceProject, contextDir, state, &draft, source, headings, actions, dialogues, tc.wrongA, tc.wrongB)
		var gate pb.RunGatesResponse
		owner.call("cinema_gate_validate", &pb.GateValidateRequest{
			ProjectId: voiceProject, DraftId: draft.GetDraftId(), Gate: "VOICE-01",
		}, &gate)
		assertGate(t, gate.GetGateReport(), tc.exit, "VOICE-01", tc.substring)
		assertNoVoiceLeakage(t, gate.GetGateReport())
	}
}

type voiceProcessSpan struct {
	lineStart int
	lineEnd   int
	byteStart int
	byteEnd   int
}

func (s voiceProcessSpan) id() string {
	return fmt.Sprintf("L%d-L%d@%d:%d", s.lineStart, s.lineEnd, s.byteStart, s.byteEnd)
}

func buildVoiceProcessScript() ([]byte, []voiceProcessSpan, []voiceProcessSpan, []voiceProcessSpan) {
	headingText := []string{"INT. LOCKER ROOM - NIGHT", "INT. FOYER - DAY", "INT. OFFICE - DAY"}
	actionText := [][2]string{
		{"Isha opens the locker.", "She takes the photograph."},
		{"Isha tests the keypad.", "The display goes black."},
		{"Isha reads the code.", "She buries the paper."},
	}
	var buf strings.Builder
	var headings, actions, dialogues []voiceProcessSpan
	lineNo := 1
	push := func(text string) voiceProcessSpan {
		startByte := buf.Len()
		startLine := lineNo
		buf.WriteString(text)
		endByte := buf.Len()
		buf.WriteString("\n")
		lineNo++
		return voiceProcessSpan{lineStart: startLine, lineEnd: lineNo - 1, byteStart: startByte, byteEnd: endByte}
	}
	blank := func() {
		buf.WriteString("\n")
		lineNo++
	}
	for scene := 0; scene < 3; scene++ {
		headings = append(headings, push(headingText[scene]))
		blank()
		actions = append(actions, push(actionText[scene][0]))
		blank()
		start := scene*6 + 1
		count := 6
		if scene == 2 {
			count = 8
		}
		for index := start; index < start+count; index++ {
			if index%2 == 1 {
				push("ISHA")
				dialogues = append(dialogues, push(fmt.Sprintf("Isha offers clue %02d to Ravi.", index)))
			} else {
				push("RAVI")
				dialogues = append(dialogues, push(fmt.Sprintf("Ravi answers clue %02d to Isha.", index)))
			}
			blank()
		}
		actions = append(actions, push(actionText[scene][1]))
		blank()
	}
	return []byte(buf.String()), headings, actions, dialogues
}

func writeVoiceProcessContext(
	t *testing.T,
	projectID, contextDir, state string,
	draft *pb.SubmitDraftResponse,
	source []byte,
	headings, actions, dialogues []voiceProcessSpan,
	wrongA, wrongB int,
) {
	t.Helper()
	const (
		at    = "2026-11-22T00:00:00Z"
		later = "2026-11-23T00:00:00Z"
	)
	frozenOrder := [20]struct {
		sampleID string
		alias    string
		lineIdx  int
		masked   string
	}{
		{"V01", "B", 15, "[…] offers clue 15 to […]."},
		{"V02", "B", 5, "[…] offers clue 05 to […]."},
		{"V03", "B", 13, "[…] offers clue 13 to […]."},
		{"V04", "B", 1, "[…] offers clue 01 to […]."},
		{"V05", "B", 17, "[…] offers clue 17 to […]."},
		{"V06", "A", 16, "[…] answers clue 16 to […]."},
		{"V07", "B", 19, "[…] offers clue 19 to […]."},
		{"V08", "A", 10, "[…] answers clue 10 to […]."},
		{"V09", "B", 7, "[…] offers clue 07 to […]."},
		{"V10", "A", 4, "[…] answers clue 04 to […]."},
		{"V11", "A", 8, "[…] answers clue 08 to […]."},
		{"V12", "A", 14, "[…] answers clue 14 to […]."},
		{"V13", "B", 11, "[…] offers clue 11 to […]."},
		{"V14", "A", 18, "[…] answers clue 18 to […]."},
		{"V15", "B", 3, "[…] offers clue 03 to […]."},
		{"V16", "A", 20, "[…] answers clue 20 to […]."},
		{"V17", "A", 2, "[…] answers clue 02 to […]."},
		{"V18", "A", 12, "[…] answers clue 12 to […]."},
		{"V19", "B", 9, "[…] offers clue 09 to […]."},
		{"V20", "A", 6, "[…] answers clue 06 to […]."},
	}
	root := filepath.Dir(contextDir)
	writeRaw := func(name string, raw []byte) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return digestHex(raw)
	}
	encode := func(v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var records []map[string]string
	var trusted []map[string]string
	addJSON := func(name string, v any) {
		raw := encode(v)
		sha := writeRaw(name, raw)
		records = append(records, map[string]string{"path": name, "content_sha256": sha})
	}
	mkPtr := func(env map[string]any) map[string]any {
		return map[string]any{
			"project_id":                 env["project_id"],
			"artifact_id":                env["artifact_id"],
			"revision_id":                env["revision_id"],
			"content_sha256":             env["content_sha256"],
			"dependency_manifest_sha256": env["dependency_manifest_sha256"],
		}
	}
	mkEnv := func(artifactID, revisionID, kind, contentPath, mediaType string, content []byte, deps any) map[string]any {
		return map[string]any{
			"schema_version": "1.1.0", "project_id": projectID, "format": "feature",
			"artifact_id": artifactID, "revision_id": revisionID, "kind": kind,
			"content_path": contentPath, "media_type": mediaType,
			"content_sha256":             digestHex(content),
			"dependency_manifest_sha256": digestHex(encode(deps)),
			"lifecycle_state":            "DRAFT", "dependencies": deps,
			"creator": map[string]any{
				"seat": 0, "model": "Kimi-K3.1-Pro", "provider": "qoder_hosted",
				"correlation_group": "moonshot-kimi", "run_id": "RUN-VOICE",
				"host": "qoder_desktop", "skills": []string{},
			},
			"created_at": at, "provenance": []string{}, "rights_refs": []string{},
			"approval_refs": []string{}, "data_classification": "INTERNAL",
			"permitted_providers": []string{"local_only"},
			"retention":             map[string]any{"policy_id": "POL-VOICE", "delete_after": nil},
			"validation_report_ref": nil,
		}
	}
	addEvidence := func(name, id, kind string, subject map[string]any, details map[string]any) {
		evd := map[string]any{
			"record_type": "runtime_evidence", "schema_version": "1.1.0", "project_id": projectID,
			"evidence_id": id, "kind": kind, "subject": subject,
			"checked_at": at, "expires_at": later, "issuer_id": "ISS-01",
			"verified": true, "details": details,
		}
		evd["content_sha256"] = digestHex(encode(evd))
		raw := encode(evd)
		sha := writeRaw(name, raw)
		records = append(records, map[string]string{"path": name, "content_sha256": sha})
		trusted = append(trusted, map[string]string{
			"project_id": projectID, "evidence_id": id, "issuer_id": "ISS-01", "content_sha256": sha,
		})
	}
	mkApproval := func(id, typ string, subject map[string]any, ops []string, evdID string) map[string]any {
		return map[string]any{
			"record_type": "approval", "schema_version": "1.1.0", "project_id": projectID,
			"approval_id": id, "approval_type": typ, "subject": subject,
			"approver":       map[string]any{"approver_type": "human", "human_id": "HUM-01", "authority": "founder"},
			"status":         "ACTIVE", "issued_at": at, "expires_at": later,
			"scope":          map[string]any{"format": "feature", "operations": ops, "artifact_ids": []any{subject["artifact_id"]}},
			"policy_version": "1.1.0", "evidence_refs": []string{evdID},
			"decision_reason": "Voice process test lock", "revocation": nil, "cost_terms": nil,
		}
	}

	writeRaw("voice-script.fountain", source)
	scriptEnv := mkEnv(draft.GetDraftId(), "REV-SCRIPT", "script", "voice-script.fountain", "text/plain", source, []any{})
	scriptEnv["lifecycle_state"] = "LOCKED"
	scriptEnv["approval_refs"] = []string{"APR-SCRIPT"}
	scriptRef := mkPtr(scriptEnv)
	scriptEnv["validation_report_ref"] = scriptRef
	addJSON("script-env.json", scriptEnv)
	addJSON("APR-SCRIPT.json", mkApproval("APR-SCRIPT", "script_lock", scriptRef, []string{"lock"}, "EVD-APR-SCRIPT"))
	addEvidence("EVD-APR-SCRIPT.json", "EVD-APR-SCRIPT", "human_authentication", scriptRef,
		map[string]any{"human_id": "HUM-01", "authority": "founder", "signer_key_id": "KEY-APR-SCRIPT", "authentication_method": "Process test pin"})

	visualRaw := []byte("{}")
	writeRaw("ART-VISUAL-content.json", visualRaw)
	visualEnv := mkEnv("ART-VISUAL", "REV-VISUAL", "canon_asset", "ART-VISUAL-content.json", "application/json", visualRaw, []any{})
	visualEnv["lifecycle_state"] = "LOCKED"
	visualEnv["approval_refs"] = []string{"APR-VISUAL"}
	visualRef := mkPtr(visualEnv)
	visualEnv["validation_report_ref"] = visualRef
	addJSON("ART-VISUAL.json", visualEnv)
	addJSON("APR-VISUAL.json", mkApproval("APR-VISUAL", "visual_canon_lock", visualRef, []string{"lock"}, "EVD-APR-VISUAL"))
	addEvidence("EVD-APR-VISUAL.json", "EVD-APR-VISUAL", "human_authentication", visualRef,
		map[string]any{"human_id": "HUM-01", "authority": "founder", "signer_key_id": "KEY-APR-VISUAL", "authentication_method": "Process test pin"})

	var bibleScenes, bibleEvents []map[string]any
	for i := 0; i < 3; i++ {
		sid := fmt.Sprintf("SCN-0%d", i+1)
		bibleScenes = append(bibleScenes, map[string]any{
			"scene_id": sid, "scene_number": fmt.Sprintf("%d", i+1), "presentation_order": 2 - i,
			"timeline_id": "TL-01", "story_day_id": "DAY-01", "location_id": "LOC-01",
			"character_ids": []string{"CHR-01"}, "shot_ids": []string{},
			"script_span": map[string]any{
				"path": "voice-script.fountain", "scene_id": sid,
				"start_line": headings[i].lineStart, "end_line": actions[2*i+1].lineEnd,
				"start_page": nil, "end_page": nil,
			},
			"facts": []any{}, "information_states": []any{},
		})
		bibleEvents = append(bibleEvents, map[string]any{
			"event_id": fmt.Sprintf("EVT-0%d", i+1), "scene_id": sid, "story_day_id": "DAY-01",
			"chronological_order": i + 1, "description": "A recorded event",
		})
	}
	bibleBody := map[string]any{
		"schema_version": "1.1.0", "project_id": projectID, "format": "feature",
		"bible_id": "BIB-01", "revision_id": "REV-BIBLE", "status": "LOCKED", "script_revision": scriptRef,
		"track_policy": map[string]any{"physical": "IN_SCOPE", "ai": "OUT_OF_SCOPE", "generation_authorized": false},
		"world_rules":  []any{},
		"timelines": []map[string]any{{
			"timeline_id": "TL-01", "label": "Main", "time_basis": "relative_story",
			"story_days": []map[string]any{{"day_id": "DAY-01", "label": "First", "ordinal": 1}},
			"events":     bibleEvents,
		}},
		"causality_edges": []any{}, "scenes": bibleScenes,
		"characters": []map[string]any{{
			"character_id": "CHR-01", "canonical_name": "CHR-01", "subject_type": "FICTIONAL",
			"drama": map[string]any{"want": "Find truth", "need": "Trust", "stakes": "Friendship", "opposition_ids": []string{}, "arc": "Growth", "relationship_ids": []string{}},
			"psychology": map[string]any{"values": []string{}, "belief": "Trust", "pressure_choices": []string{}, "evidence_ids": []string{}, "invented_diagnosis": false},
			"voice": map[string]any{"register": "Quiet", "cadence": "Even", "lexicon": []string{}, "subtext_tactics": []string{}, "pronunciation": []string{}, "voice_rights_ids": []string{}},
			"visual": map[string]any{"silhouette": "Upright", "physical_details": []string{}, "palette": []string{}, "hair_makeup": "Natural", "immutable_traits": []string{}, "permitted_variations": []string{}},
			"casting": map[string]any{"age_range": map[string]int{"minimum": 18, "maximum": 35}, "performance_requirements": []string{}, "language_dialect": []string{}, "physical_vocal_requirements": []string{}, "accessibility": []string{}, "intimacy_stunt_boundaries": []string{}, "availability_ids": []string{}},
			"likeness_consent_status": "NOT_REQUIRED", "rights_record_ids": []string{}, "ai_turnaround_anchors": []any{},
		}},
		"wardrobe": []any{}, "props": []any{},
		"locations": []map[string]any{{
			"location_id": "LOC-01", "name": "Room",
			"physical": map[string]any{"interior_exterior": "INT", "dimensions_m": []int{3, 3, 3}, "power_spec": "Test only", "acoustic_constraints": []string{}, "accessibility": []string{}, "permits_rights_ids": []string{}, "hazards": []string{}, "capacity": 2, "timezone": "UTC"},
			"ai":       map[string]any{"environment_anchors": []string{}, "lighting_anchors": []string{}, "geography": "Room", "immutable_features": []string{}, "lighting_states": []string{}, "lock_prompt": "Keep room"},
		}},
		"storyboards": []any{}, "animatic_keyframes": []any{}, "rights_record_ids": []string{},
		"approval_ids": []string{"APR-SCRIPT", "APR-VISUAL", "APR-SAFETY"},
		"documentary":  nil, "stage": nil, "commercial": nil,
		"continuity_exports": []any{}, "drift_audits": []any{}, "audio_certifications": []any{}, "generation_requests": []any{},
	}
	bibleRaw := encode(bibleBody)
	writeRaw("ART-BIBLE.json", bibleRaw)
	bibleDeps := []map[string]any{{"edge": "REFERENCES", "target": visualRef, "invalidation_policy": "REVALIDATE_REFERENCE"}}
	bibleEnv := mkEnv("ART-BIBLE", "REV-BIBLE", "production_bible", "ART-BIBLE.json", "application/json", bibleRaw, bibleDeps)
	bibleEnv["approval_refs"] = []string{"APR-SAFETY"}
	bibleRef := mkPtr(bibleEnv)
	addJSON("ART-BIBLE-env.json", bibleEnv)
	addJSON("APR-SAFETY.json", mkApproval("APR-SAFETY", "physical_safety_legal_clearance", bibleRef, []string{"physical_production"}, "EVD-APR-SAFETY"))
	addEvidence("EVD-APR-SAFETY.json", "EVD-APR-SAFETY", "human_authentication", bibleRef,
		map[string]any{"human_id": "HUM-01", "authority": "founder", "authentication_method": "Process test pin"})
	for _, dept := range []string{"production", "script", "camera", "lighting", "sound", "art", "costume", "safety", "legal"} {
		evdID := "EVD-" + dept
		addEvidence(evdID+".json", evdID, "department_review", bibleRef, map[string]any{"department": dept, "status": "APPROVED"})
	}

	contractBody := map[string]any{
		"narrative": map[string]any{
			"required_beats": []map[string]any{{"id": "Payoff", "prerequisites": []string{}, "outcome_event": "Open", "scene_id": "S1"}},
			"optional_beats": []map[string]any{{"id": "Seed", "prerequisites": []string{}, "outcome_event": "Learn", "scene_id": "S3"}},
			"initial_states": []any{},
			"voice": map[string]any{
				"seed": 42,
				"principals": []map[string]any{
					{"speaker": "Isha", "profile": "Isha measures each promise before acting."},
					{"speaker": "Ravi", "profile": "Ravi answers with a precise challenge."},
				},
				"answer_key_custodian": map[string]any{"human_id": "HUM-CUSTODIAN", "signer_key_id": "KEY-CUSTODIAN"},
			},
			"motivated_goal_changes": []any{},
		},
	}
	contractRaw := encode(contractBody)
	writeRaw("ART-CONTRACT-content.json", contractRaw)
	contractEnv := mkEnv("ART-CONTRACT", "REV-CONTRACT", "story_contract", "ART-CONTRACT-content.json", "application/json", contractRaw, []any{})
	contractEnv["lifecycle_state"] = "LOCKED"
	contractEnv["approval_refs"] = []string{"APR-CONTRACT"}
	contractRef := mkPtr(contractEnv)
	contractEnv["validation_report_ref"] = contractRef
	addJSON("ART-CONTRACT.json", contractEnv)
	addJSON("APR-CONTRACT.json", mkApproval("APR-CONTRACT", "story_contract_lock", contractRef, []string{"lock"}, "EVD-APR-CONTRACT"))
	addEvidence("EVD-APR-CONTRACT.json", "EVD-APR-CONTRACT", "human_authentication", contractRef,
		map[string]any{"human_id": "HUM-01", "authority": "founder", "signer_key_id": "KEY-APR-CONTRACT", "authentication_method": "Process test pin"})
	addEvidence("EVD-CUSTODY.json", "EVD-CUSTODY", "human_authentication", contractRef,
		map[string]any{"human_id": "HUM-CUSTODIAN", "authority": "founder", "signer_key_id": "KEY-CUSTODIAN", "authentication_method": "Process custody pin"})

	spanObj := func(s voiceProcessSpan) map[string]any {
		return map[string]any{"script": scriptRef, "first_line": s.lineStart, "last_line": s.lineEnd, "element_id": s.id()}
	}
	var scenes, lines []map[string]any
	for i := 0; i < 3; i++ {
		scenes = append(scenes, map[string]any{"id": fmt.Sprintf("S%d", i+1), "presentation": i + 1, "timeline": "Main", "span": spanObj(headings[i])})
	}
	for i, d := range dialogues {
		sceneNum := 1
		if i >= 12 {
			sceneNum = 3
		} else if i >= 6 {
			sceneNum = 2
		}
		speaker, recipient := "Isha", "Ravi"
		if (i+1)%2 == 0 {
			speaker, recipient = "Ravi", "Isha"
		}
		lines = append(lines, map[string]any{
			"id": fmt.Sprintf("D%02d", i+1), "speaker": speaker, "recipient": recipient,
			"scene_id": fmt.Sprintf("S%d", sceneNum), "span": spanObj(d),
			"tactic": "Press", "stated_goal": "Goal", "hidden_goal": nil,
		})
	}
	openEv := map[string]any{"id": "Open", "scene_id": "S1", "timeline": "Main", "story_tick": 30, "within_tick": 0, "world": "objective", "span": spanObj(actions[0])}
	revealEv := map[string]any{"id": "Reveal", "scene_id": "S2", "timeline": "Main", "story_tick": 10, "within_tick": 0, "world": "objective", "span": spanObj(actions[2])}
	learnEv := map[string]any{"id": "Learn", "scene_id": "S3", "timeline": "Main", "story_tick": 20, "within_tick": 0, "world": "objective", "span": spanObj(actions[4])}
	ledgerBody := map[string]any{
		"v": 1, "project_id": projectID, "script": scriptRef, "contract": contractRef, "bible": bibleRef,
		"scenes": scenes, "events": []map[string]any{openEv, revealEv, learnEv},
		"edges": []map[string]any{{"from_event": "Open", "to_event": "Reveal", "kind": "reveals_to_audience"}},
		"states": []map[string]any{
			{"event_id": "Open", "actor": "Isha", "fact": "LockerCode", "op": "use", "goal_id": nil, "span": spanObj(actions[0])},
			{"event_id": "Learn", "actor": "Isha", "fact": "LockerCode", "op": "learn", "goal_id": nil, "span": spanObj(actions[4])},
		},
		"beats": []map[string]any{{"id": "Payoff", "prerequisites": []string{}, "outcome_event": "Open", "scene_id": "S1", "contract_ref": contractRef, "required": true, "span": spanObj(actions[0])}},
		"lines": lines, "exceptions": []any{},
	}
	ledgerRaw := encode(ledgerBody)
	writeRaw("ART-LEDGER-content.json", ledgerRaw)
	addJSON("ART-LEDGER.json", mkEnv("ART-LEDGER", "REV-LEDGER", "research", "ART-LEDGER-content.json", "application/json", ledgerRaw, []any{}))

	scoringKey := make([]any, 20)
	packetLines := make([]map[string]any, 20)
	guesses := make([]string, 20)
	for i, slot := range frozenOrder {
		scoringKey[i] = []any{slot.alias, fmt.Sprintf("D%02d", slot.lineIdx), spanObj(dialogues[slot.lineIdx-1])}
		packetLines[i] = map[string]any{"sample_id": slot.sampleID, "dialogue": slot.masked}
		wrong := false
		if slot.alias == "A" && wrongA > 0 {
			wrongA--
			wrong = true
		} else if slot.alias == "B" && wrongB > 0 {
			wrongB--
			wrong = true
		}
		if wrong {
			if slot.alias == "A" {
				guesses[i] = "B"
			} else {
				guesses[i] = "A"
			}
		} else {
			guesses[i] = slot.alias
		}
	}
	selectionSHA := digestHex(encode(scoringKey))
	packet := map[string]any{
		"lines": packetLines,
		"profiles": map[string]string{
			"A": "[…] answers with a precise challenge.",
			"B": "[…] measures each promise before acting.",
		},
		"selection_sha256": selectionSHA,
	}
	packetSHA := digestHex(encode(packet))
	reviewBody := map[string]any{
		"v": 1, "script": scriptRef, "contract": contractRef,
		"sample_sha256": packetSHA, "guesses": guesses,
		"reader":        map[string]any{"approver_type": "human", "human_id": "HUM-READER", "authority": "founder"},
		"reader_key_id": "KEY-READER", "authentication_evidence_id": "EVD-READER",
	}
	reviewRaw := encode(reviewBody)
	writeRaw("ART-REVIEW-content.json", reviewRaw)
	reviewEnv := mkEnv("ART-REVIEW", "REV-REVIEW", "review", "ART-REVIEW-content.json", "application/json", reviewRaw, []any{})
	addJSON("ART-REVIEW.json", reviewEnv)
	addEvidence("EVD-READER.json", "EVD-READER", "human_authentication", mkPtr(reviewEnv),
		map[string]any{"human_id": "HUM-READER", "authority": "founder", "signer_key_id": "KEY-READER", "authentication_method": "Process reader pin"})

	ctxRaw := encode(map[string]any{
		"schema_version": "1.1.0", "project_id": projectID, "decision_at": at,
		"check_stage": "ADMISSION", "operation": "validate", "holder_run_id": nil,
		"current_fencing_token": nil, "records": records, "graph_complete": true,
		"requested_purpose": "local_authoring", "requested_medium": "text",
		"requested_provider": "local_only", "requested_territory": "WORLDWIDE",
		"retention_until": nil, "model_id": nil, "region": nil, "meter": nil,
	})
	if err := os.WriteFile(filepath.Join(contextDir, "context.json"), ctxRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(state, ".cinema-council")
	if err := os.MkdirAll(private, 0o700); err != nil {
		t.Fatal(err)
	}
	trustRaw := encode(map[string]any{
		"schema_version": "1.1.0", "evidence": trusted,
		"contexts": []map[string]string{{"project_id": projectID, "content_sha256": digestHex(ctxRaw)}},
	})
	if err := os.WriteFile(filepath.Join(private, "trusted-evidence.json"), trustRaw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertNoVoiceLeakage(t *testing.T, report *pb.GateReport) {
	t.Helper()
	if err := voiceLeakage(report); err != nil {
		t.Fatal(err)
	}
}

func voiceLeakage(report *pb.GateReport) error {
	// A short line ID can occur by chance in a hex digest.
	for _, digest := range []string{report.GetReportSha256(), report.GetDraftSha256()} {
		if data, err := hex.DecodeString(digest); err != nil || len(data) != sha256.Size {
			return errors.New("invalid VOICE-01 digest")
		}
	}
	content := proto.CloneOf(report)
	content.ReportSha256 = ""
	content.DraftSha256 = ""
	raw, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(content)
	if err != nil {
		return err
	}
	lower := strings.ToLower(string(raw))
	for _, forbidden := range []string{
		"isha", "ravi", "answer_key", "scoring_key",
		"isha offers clue", "ravi answers clue",
		"hum-custodian", "key-custodian", "key-apr-contract",
		"d01", "d15", "l60-l60",
	} {
		if strings.Contains(lower, forbidden) {
			return fmt.Errorf("unexpected leakage of %q in VOICE-01 report", forbidden)
		}
	}
	return nil
}

func TestVoiceLeakageDistinguishesDigestSubstringsFromDialogue(t *testing.T) {
	report := &pb.GateReport{
		ReportSha256: "d15" + strings.Repeat("0", 61),
		DraftSha256:  strings.Repeat("0", 61) + "d01",
	}
	assertNoVoiceLeakage(t, report)
	report.Checks = []*pb.GateViolation{{Message: "line D15"}}
	if err := voiceLeakage(report); err == nil || !strings.Contains(err.Error(), "d15") {
		t.Fatalf("expected disclosure of D15 to fail, got %v", err)
	}
	report.Checks = nil
	report.ReportSha256 = "d15"
	if err := voiceLeakage(report); err == nil || err.Error() != "invalid VOICE-01 digest" {
		t.Fatalf("expected truncated digest to fail, got %v", err)
	}
}

func digestHex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func verifyProvenance(t *testing.T, provenance *pb.ProvenanceExportResult, reviewHash string) {
	t.Helper()
	var exported struct {
		JournalFormat string `json:"journal_format"`
		Events        []struct {
			Event   map[string]json.RawMessage `json:"event"`
			Receipt map[string]json.RawMessage `json:"receipt"`
		} `json:"events"`
	}
	body := provenance.GetCanonicalJson()
	if err := json.Unmarshal(body, &exported); err != nil {
		t.Fatal(err)
	}
	if exported.JournalFormat != "cinema-cas-v1" || provenance.GetSha256() != digestHex(body) {
		t.Fatal("provenance envelope did not match its canonical hash")
	}
	prev := "null"
	for _, item := range exported.Events {
		link := item.Event["previous_event_sha256"]
		if string(link) != prev {
			t.Fatal("provenance event is disconnected from its predecessor")
		}
		hash := verifyCanonicalRecord(t, item.Event, "event_sha256")
		if string(item.Receipt["event_sha256"]) != hash {
			t.Fatal("provenance receipt belongs to a different event")
		}
		verifyCanonicalRecord(t, item.Receipt, "receipt_sha256")
		prev = hash
	}
	if prev != fmt.Sprintf("%q", reviewHash) {
		t.Fatal("canonical provenance did not commit the accepted review")
	}
}

func verifyCanonicalRecord(t *testing.T, record map[string]json.RawMessage, digestField string) string {
	t.Helper()
	hash := string(record[digestField])
	delete(record, digestField)
	// Test records use ASCII object keys and RFC 8785 canonical nested data.
	canonical, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if hash != fmt.Sprintf("%q", digestHex(canonical)) {
		t.Fatalf("provenance %s did not verify", digestField)
	}
	return hash
}

func buildTestProcesses(t *testing.T) (gateway, kernel, repo string) {
	t.Helper()
	repo, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	gateway, kernel = os.Getenv("SIALKI_TEST_GATEWAY"), os.Getenv("SIALKI_TEST_KERNEL")
	if gateway != "" || kernel != "" {
		if gateway == "" || kernel == "" {
			t.Fatal("SIALKI_TEST_GATEWAY and SIALKI_TEST_KERNEL must be set together")
		}
		return gateway, kernel, repo
	}
	if os.Getenv("CI") == "true" {
		t.Fatal("SIALKI_TEST_GATEWAY and SIALKI_TEST_KERNEL are required in CI")
	}
	bin := t.TempDir()
	gateway, kernel = "sialki-mcp", "sialki-kerneld"
	if runtime.GOOS == "windows" {
		gateway += ".exe"
		kernel += ".exe"
	}
	gateway = filepath.Join(bin, gateway)
	target := os.Getenv("CARGO_TARGET_DIR")
	if target == "" {
		target = filepath.Join(repo, "target")
	} else if !filepath.IsAbs(target) {
		target = filepath.Join(repo, target)
	}
	kernel = filepath.Join(target, "release", kernel)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	rust := exec.CommandContext(ctx, "cargo", "build", "--release", "--locked", "-p", "sialki-kerneld", "--target-dir", target)
	rust.Dir = repo
	if runtime.GOOS == "windows" {
		rust.Env = append(os.Environ(), "RUSTFLAGS=-C target-feature=+crt-static")
	}
	if output, err := rust.CombinedOutput(); err != nil {
		t.Fatalf("build kernel: %v\n%s", err, output)
	}
	goBuild := exec.CommandContext(ctx, "go", "build", "-o", gateway, "./cmd/sialki-mcp")
	goBuild.Dir = filepath.Join(repo, "go")
	goBuild.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := goBuild.CombinedOutput(); err != nil {
		t.Fatalf("build pure Go gateway: %v\n%s", err, output)
	}
	return gateway, kernel, repo
}

func seatControl(t *testing.T, ctx context.Context, gateway, endpoint, proof, action string, in, out proto.Message) {
	t.Helper()
	request, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, gateway, action, "--control-endpoint-file", endpoint, "--controller-proof-file", proof)
	command.Stdin = bytes.NewReader(request)
	command.Stderr = os.Stderr
	result, err := command.Output()
	if err != nil {
		t.Fatalf("%s: %v", action, err)
	}
	if err := protojson.Unmarshal(result, out); err != nil {
		t.Fatalf("decode %s result: %v", action, err)
	}
}

func blindTestProjection(t *testing.T, source []byte, contentDigest, manifestDigest string) json.RawMessage {
	t.Helper()
	redacted, err := json.Marshal(string(source))
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Appendf(nil, `{
		"format": "feature",
		"locked_parent_contract": {
			"revision": {
				"project_id": %q, "artifact_id": "ART-PARENT", "revision_id": "REV-PARENT",
				"content_sha256": %q, "dependency_manifest_sha256": %q
			},
			"lock_approval_id": "APR-01", "lock_type": "story_contract_lock"
		},
		"rubric": {
			"rubric_id": "CRT-01", "version": "1.1.0", "format": "feature",
			"criteria": [{"criterion_id": "QCH-01", "test_question": "Does the scene sustain attention?",
				"failure_threshold": "No visible change"}]
		},
		"redacted_source": %s
	}`, processProject, contentDigest, manifestDigest, redacted)
}

func checkPacketEvidence(t *testing.T, owner processTools, mint *pb.PacketMintRequest) *pb.PacketMintRequest {
	t.Helper()
	var projection struct {
		Parent struct {
			Revision map[string]string `json:"revision"`
		} `json:"locked_parent_contract"`
	}
	if err := json.Unmarshal(mint.GetProjectionJson(), &projection); err != nil {
		t.Fatal(err)
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(mint.GetProjectionJson(), &body); err != nil {
		t.Fatal(err)
	}
	withEvidence := func(secondRevision map[string]string, secondPath string) *pb.PacketMintRequest {
		t.Helper()
		span := func(id string, revision map[string]string, path string, line int) map[string]any {
			return map[string]any{
				"evidence_id": id, "revision": revision, "reason_for_inclusion": "Relevant contract excerpt",
				"span": map[string]any{"path": path, "scene_id": nil, "start_line": line, "end_line": line, "start_page": nil, "end_page": nil},
			}
		}
		evidence, err := json.Marshal([]map[string]any{
			span("EVD-FIRST", projection.Parent.Revision, "parent.json", 1),
			span("EVD-SECOND", secondRevision, secondPath, 1),
		})
		if err != nil {
			t.Fatal(err)
		}
		body["evidence"] = evidence
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request := proto.CloneOf(mint)
		request.ProjectionJson = raw
		return request
	}
	valid := withEvidence(projection.Parent.Revision, "parent.json")
	owner.call("cinema_packet_mint", valid, &pb.PacketMintResult{})
	owner.reject("cinema_packet_mint", withEvidence(projection.Parent.Revision, "wrong.json"), "I10_BLOCKED")
	wrongRevision := make(map[string]string, len(projection.Parent.Revision))
	for key, value := range projection.Parent.Revision {
		wrongRevision[key] = value
	}
	wrongRevision["dependency_manifest_sha256"] = strings.Repeat("a", 64)
	owner.reject("cinema_packet_mint", withEvidence(wrongRevision, "parent.json"), "I10_BLOCKED")
	return valid
}

func blindTestFinding(t *testing.T, projection []byte) json.RawMessage {
	t.Helper()
	var delivered struct {
		Packet map[string]json.RawMessage `json:"packet"`
	}
	if err := json.Unmarshal(projection, &delivered); err != nil {
		t.Fatal(err)
	}
	finding := map[string]json.RawMessage{
		"record_type": json.RawMessage(`"blind_review"`), "schema_version": json.RawMessage(`"1.1.0"`),
		"project_id": delivered.Packet["project_id"], "review_id": json.RawMessage(`"REVW-001"`),
		"packet_id": delivered.Packet["packet_id"], "packet_sha256": delivered.Packet["packet_sha256"],
		"candidate": delivered.Packet["candidate"], "reviewer": json.RawMessage(`{"seat":3,"model":"Qwen4-Max"}`),
		"verdict": json.RawMessage(`"APPROVE"`), "p0_blockers": json.RawMessage(`[]`),
		"p1_must_fix": json.RawMessage(`[]`), "p2_advisory": json.RawMessage(`[]`),
		"adjudication_question": json.RawMessage(`null`),
		"created_at":            fmt.Appendf(nil, "%q", time.Now().UTC().Format(time.RFC3339)),
	}
	raw, err := json.Marshal(finding)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func attestTestDelivery(t *testing.T, key ed25519.PrivateKey, policy string, delivery *pb.PacketDeliveryReceipt) *pb.HostConfinementAttestation {
	t.Helper()
	claims := &pb.HostConfinementClaims{Version: 1, KeyId: processKeyID, PolicySha256: policy,
		HostInstanceId: processHost, Delivery: delivery, ObservedAtUnix: time.Now().Unix()}
	// Keys are in RFC 8785 order. Generated identifiers use simple ASCII.
	body := fmt.Appendf(nil,
		`{"delivery":{"byte_count":%d,"delivered_at_unix":%d,"delivery_id":%q,"draft_sha256":%q,"packet_id":%q,"packet_sha256":%q,"project_id":%q,"session_id":%q},"host_instance_id":%q,"key_id":%q,"observed_at_unix":%d,"policy_sha256":%q,"version":%d}`,
		delivery.GetByteCount(), delivery.GetDeliveredAtUnix(), delivery.GetDeliveryId(), delivery.GetDraftSha256(),
		delivery.GetPacketId(), delivery.GetPacketSha256(), delivery.GetProjectId(), delivery.GetSessionId(),
		claims.GetHostInstanceId(), claims.GetKeyId(), claims.GetObservedAtUnix(), claims.GetPolicySha256(), claims.GetVersion())
	if !json.Valid(body) {
		t.Fatal("test attestation body is invalid JSON")
	}
	signature := ed25519.Sign(key, append([]byte("sialki-host-confinement-v1\x00"), body...))
	return &pb.HostConfinementAttestation{Claims: claims, SignatureEd25519: signature}
}

func testProcessOrigin(t *testing.T, parent context.Context, gateway, endpoint string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 12*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, gateway, "--attach-endpoint-file", endpoint, "--http", "127.0.0.1:0")
	stderr, err := command.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = command.Wait()
	}()
	const prefix = "Streamable HTTP listening on "
	var address string
	scanner := bufio.NewScanner(stderr)
	for scanner.Scan() {
		if _, url, found := strings.Cut(scanner.Text(), prefix); found {
			address = url
			break
		}
	}
	if address == "" {
		t.Fatal("HTTP gateway failed to start")
	}
	body := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}`)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, address, body)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://foreign.example")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign Origin returned %d, want 403", response.StatusCode)
	}
}
