package main

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	pb "github.com/sialki-labs/sialki-cinema-core/go/gen/sialki/cinema/v1"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/ipc"
)

func TestTask8BProcesses(t *testing.T) {
	gateway, kernel, repo := buildTestProcesses(t)
	root, state := t.TempDir(), provisionProcessState(t, kernel)
	endpoint := filepath.Join(state, "control", "endpoint")
	proofPath := filepath.Join(state, "control", "controller")
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, gateway, "--kernel", kernel, "--root", root, "--state-dir", state, "--controller-proof-file", proofPath, "--control-endpoint-file", endpoint)
	cmd.Stderr = os.Stderr
	client := mcp.NewClient(&mcp.Implementation{Name: "planning-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, &mcp.ClientSessionOptions{ProtocolVersion: "2026-07-28"})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	proof, err := ipc.ReadControllerProof(proofPath)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(proof[:])
	owner := processTools{t: t, ctx: ctx, session: session, proof: proof[:]}
	var project pb.ProjectInitResult
	mode := pb.PrivacyMode_PRIVACY_MODE_SOVEREIGN
	owner.call("cinema_project_init", &pb.ProjectInitRequest{ProjectId: processProject, PrivacyMode: mode}, &project)
	raw, err := os.ReadFile(filepath.Join(repo, "crates", "sialki-kernel", "tests", "common", "task_8b.json"))
	if err != nil {
		t.Fatal(err)
	}
	var base struct{ Source string }
	if err := json.Unmarshal(raw, &base); err != nil {
		t.Fatal(err)
	}
	source := []byte(base.Source)
	var draft pb.SubmitDraftResponse
	owner.call("cinema_draft_submit", &pb.SubmitDraftRequest{ProjectId: processProject, Format: pb.DraftFormat_DRAFT_FORMAT_FOUNTAIN, PrivacyMode: mode, Source: source}, &draft)
	folder := filepath.Join(root, "projects", processProject)
	raw = bytes.ReplaceAll(raw, []byte("PRJ-TEST"), []byte(processProject))
	raw = bytes.ReplaceAll(raw, []byte("ART-SCRIPT"), []byte(draft.GetDraftId()))
	issue := func(role pb.SeatRole, packet string) processTools {
		var out pb.IssueSeatTokenResponse
		seatControl(t, ctx, gateway, endpoint, proofPath, "seat-issue", &pb.SeatIssueRequest{ProjectId: processProject, SessionId: project.GetSessionId(), SeatRole: role, DraftSha256: draft.GetDraftSha256(), PacketId: packet, TtlSeconds: 300}, &out)
		if out.GetClaims() == nil {
			t.Fatal("missing seat")
		}
		return processTools{t: t, ctx: ctx, session: session, token: out.GetClaims()}
	}
	aliases := []string{"production_plan", "production plan", "production_plan_gate", "closure", "closure_gate"}
	request := func(alias string) *pb.GateValidateRequest {
		return &pb.GateValidateRequest{ProjectId: processProject, DraftId: draft.GetDraftId(), Gate: alias}
	}
	verify := func(actor processTools, alias string, exit uint32) {
		t.Helper()
		var response pb.RunGatesResponse
		actor.call("cinema_gate_validate", request(alias), &response)
		report := response.GetGateReport()
		rules := []string{"PROD-01", "PROD-02", "PROD-03", "PROD-04", "COST-01"}
		defect := "COST-01"
		if strings.HasPrefix(alias, "closure") {
			rules = []string{"I-16"}
			defect = "I-16"
		}
		if exit == 0 {
			defect = rules[0]
		}
		assertGate(t, report, exit, defect, "")
		if len(report.GetChecks()) != len(rules) {
			t.Fatalf("%s: %v", alias, report)
		}
		for i, check := range report.GetChecks() {
			if check.GetRuleId() != rules[i] || (rules[i] != defect && check.GetStatus() != pb.CheckStatus_CHECK_STATUS_PASS) {
				t.Fatalf("%s: %v", alias, report)
			}
			for _, private := range []string{"12345", "private.", "APR-", "EVD-", "HUM-", "150.00", "Private authority"} {
				if strings.Contains(check.GetMessage(), private) {
					t.Fatal("private evidence disclosed")
				}
			}
		}
	}
	for _, exit := range []uint32{0, 2, 3} {
		writePlanningContext(t, folder, state, raw, exit)
		for _, alias := range aliases {
			verify(owner, alias, exit)
		}
		if exit == 0 {
			for _, role := range []pb.SeatRole{pb.SeatRole_SEAT_ROLE_CHAIR, pb.SeatRole_SEAT_ROLE_STORY_ARCHITECT, pb.SeatRole_SEAT_ROLE_WRITER, pb.SeatRole_SEAT_ROLE_PREPROD} {
				delegated := issue(role, "")
				for _, alias := range aliases {
					verify(delegated, alias, 0)
				}
			}
		}
	}
	for _, alias := range []string{"dispatch", "dispatch_gate"} {
		var response pb.RunGatesResponse
		owner.call("cinema_gate_validate", request(alias), &response)
		assertGate(t, response.GetGateReport(), 3, alias, "The requested gate has no admitted evaluator")
	}
	parent := []byte(`{"intent":"A closed parent contract"}`)
	writeMintContext(t, filepath.Join(folder, ".cinema-council"), state, parent, true, true)
	var packet pb.PacketMintResult
	owner.call("cinema_packet_mint", &pb.PacketMintRequest{ProjectId: processProject, DraftId: draft.GetDraftId(), ProjectionJson: blindTestProjection(t, source, digestHex(parent), digestHex([]byte("[]")))}, &packet)
	critic := issue(pb.SeatRole_SEAT_ROLE_CRITIC, packet.GetPacketId())
	for _, alias := range aliases {
		critic.reject("cinema_gate_validate", request(alias), "BLIND_ENVELOPE_VIOLATION")
	}
	owner.call("cinema_session_close", &pb.SessionCloseRequest{ProjectId: processProject, SessionId: project.GetSessionId()}, &pb.SessionCloseResult{})
	for _, alias := range aliases {
		owner.reject("cinema_gate_validate", request(alias), "CAPABILITY_DENIED")
	}
}

func writePlanningContext(t *testing.T, folder, state string, raw []byte, exit uint32) {
	t.Helper()
	type object = map[string]any
	encode := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write := func(path string, b []byte) {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	var records, evidence []object
	store := func(name string, row object) {
		path := name + ".json"
		b := encode(row)
		write(filepath.Join(folder, path), b)
		records = append(records, object{"path": path, "content_sha256": digestHex(b)})
		if id, ok := row["evidence_id"]; ok && !(exit == 3 && (name == "coverage" || name == "profile")) {
			evidence = append(evidence, object{"project_id": processProject, "issuer_id": row["issuer_id"], "evidence_id": id, "content_sha256": digestHex(b)})
		}
	}
	var data object
	for i, key := range []string{"script", "bible", "card", "plan"} {
		data = nil
		if err := json.Unmarshal(raw, &data); err != nil {
			t.Fatal(err)
		}
		env := maps.Clone(data["envelope"].(object))
		env["kind"] = []string{"script", "production_bible", "budget", "schedule"}[i]
		env["dependency_manifest_sha256"] = digestHex([]byte("[]"))
		var body []byte
		if key == "script" {
			body = []byte(data["source"].(string))
			env["media_type"] = "text/plain"
		} else {
			env["artifact_id"] = "ART-" + strings.ToUpper(key)
			env["revision_id"] = "REV-" + strings.ToUpper(key)
			env["content_path"] = key + "-body.json"
			if exit == 2 && key == "bible" {
				data[key].(object)["storyboards"].([]any)[0].(object)["sequence_index"] = 2
			}
			if exit == 2 && key == "plan" {
				data[key].(object)["costs"].([]any)[0].(object)["total_minor"] = 12344
			}
			body = encode(data[key])
		}
		write(filepath.Join(folder, env["content_path"].(string)), body)
		env["content_sha256"] = digestHex(body)
		candidate := object{}
		for _, k := range []string{"artifact_id", "revision_id", "content_sha256", "dependency_manifest_sha256"} {
			candidate[k] = env[k]
		}
		if key == "card" || key == "script" {
			env["lifecycle_state"] = "LOCKED"
			env["approval_refs"] = []string{"APR-LOCK"}
			rules := []string{"SCHEMA", "I-01", "I-02", "I-03", "I-04", "I-06"}
			if key == "card" {
				env["lifecycle_state"] = "APPROVED"
				env["approval_refs"] = []string{"APR-COST"}
				rules = append(rules, "COST-01")
			}
			checks := []object{}
			for _, rule := range rules {
				checks = append(checks, object{"rule": rule, "status": "PASS", "message": "Verified", "evidence": []any{env["content_sha256"]}})
			}
			report := object{"report_type": "validation_report", "schema_version": "1.1.0", "engine_version": "3.0.0", "project_id": processProject, "subcommand": "envelope", "candidate": candidate, "result": "PASS", "exit_code": 0, "checks": checks, "failures": 0, "blocked": 0}
			report["report_sha256"] = digestHex(encode(report))
			report["started_at"] = env["created_at"]
			report["finished_at"] = env["created_at"]
			b := encode(report)
			path := key + "-proof.json"
			write(filepath.Join(folder, path), b)
			proof := object{"project_id": processProject, "artifact_id": "ART-PROOF-" + strings.ToUpper(key), "revision_id": "REV-PROOF-" + strings.ToUpper(key), "content_sha256": digestHex(b), "dependency_manifest_sha256": env["dependency_manifest_sha256"]}
			r := maps.Clone(data["envelope"].(object))
			maps.Copy(r, proof)
			r["kind"] = "validation_report"
			r["content_path"] = path
			store(key+"-report", r)
			env["validation_report_ref"] = proof
		}
		candidate["project_id"] = processProject
		raw = bytes.ReplaceAll(raw, encode("$"+key), encode(candidate))
		store(key, env)
	}
	for name, item := range data["records"].(object) {
		row := item.(object)
		if row["record_type"] == "runtime_evidence" {
			row["content_sha256"] = digestHex(encode(row))
		}
		store(name, row)
	}
	snapshot := data["context"].(object)
	snapshot["records"] = records
	b := encode(snapshot)
	write(filepath.Join(folder, ".cinema-council", "context.json"), b)
	write(filepath.Join(state, ".cinema-council", "trusted-evidence.json"), encode(object{"schema_version": "1.1.0", "evidence": evidence, "contexts": []object{{"project_id": processProject, "content_sha256": digestHex(b)}}}))
}
