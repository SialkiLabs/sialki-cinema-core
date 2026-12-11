package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeMintContext(t *testing.T, contextDir, state string, parentContent []byte, complete, approve bool) {
	t.Helper()
	at := time.Now().UTC().Truncate(time.Second)
	writeMintContextAt(t, contextDir, state, parentContent, complete, approve, at, at.Add(time.Hour))
}

func writeMintContextAt(t *testing.T, contextDir, state string, parentContent []byte, complete, approve bool, at, approvalExpiry time.Time) {
	t.Helper()
	write := func(path string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	encode := func(data any) []byte {
		t.Helper()
		body, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	instant := at.Format(time.RFC3339)
	subject := map[string]any{
		"project_id": processProject, "artifact_id": "ART-PARENT", "revision_id": "REV-PARENT",
		"content_sha256": digestHex(parentContent), "dependency_manifest_sha256": digestHex([]byte("[]")),
	}
	parent := map[string]any{
		"schema_version": "1.1.0", "format": "feature", "kind": "story_contract",
		"content_path": "parent.json", "media_type": "application/json", "lifecycle_state": "DRAFT",
		"dependencies": []string{}, "created_at": instant,
		"creator": map[string]any{"seat": 0, "model": "Kimi-K3.1-Pro", "provider": "qoder_hosted",
			"correlation_group": "moonshot-kimi", "run_id": "RUN-01", "host": "qoder_desktop", "skills": []string{}},
		"provenance": []string{}, "rights_refs": []string{}, "approval_refs": []string{"APR-01"},
		"data_classification": "INTERNAL", "permitted_providers": []string{"local_only"},
		"retention": map[string]any{"policy_id": "POL-01", "delete_after": nil}, "validation_report_ref": nil,
	}
	for name, value := range subject {
		parent[name] = value
	}
	approval := map[string]any{
		"record_type": "approval", "schema_version": "1.1.0", "project_id": processProject,
		"approval_id": "APR-01", "approval_type": "story_contract_lock", "subject": subject,
		"approver": map[string]string{"approver_type": "human", "human_id": "HUM-01", "authority": "founder"},
		"status":   "ACTIVE", "issued_at": instant, "expires_at": approvalExpiry.Format(time.RFC3339),
		"scope":          map[string]any{"format": "feature", "operations": []string{"lock"}, "artifact_ids": []string{"ART-PARENT"}},
		"policy_version": "1.1.0", "evidence_refs": []string{"EVD-AUTH"}, "decision_reason": "Test parent lock",
		"revocation": nil, "cost_terms": nil,
	}
	evidence := map[string]any{
		"record_type": "runtime_evidence", "schema_version": "1.1.0", "project_id": processProject,
		"evidence_id": "EVD-AUTH", "kind": "human_authentication", "subject": subject,
		"checked_at": instant, "expires_at": at.Add(time.Hour).Format(time.RFC3339), "issuer_id": "ISS-01", "verified": true,
		"details": map[string]string{"human_id": "HUM-01", "authority": "founder", "authentication_method": "in_person"},
	}
	evidence["content_sha256"] = digestHex(encode(evidence))
	root := filepath.Dir(contextDir)
	write(filepath.Join(root, "parent.json"), parentContent)
	var records []map[string]string
	var evidenceHash string
	for _, entry := range []struct {
		path string
		body map[string]any
	}{{"parent-envelope.json", parent}, {"parent-approval.json", approval}, {"human-evidence.json", evidence}} {
		if entry.path == "parent-approval.json" && !approve {
			continue
		}
		raw := encode(entry.body)
		write(filepath.Join(root, entry.path), raw)
		hash := digestHex(raw)
		records = append(records, map[string]string{"path": entry.path, "content_sha256": hash})
		if entry.path == "human-evidence.json" {
			evidenceHash = hash
		}
	}
	context := encode(map[string]any{
		"schema_version": "1.1.0", "project_id": processProject, "decision_at": instant, "check_stage": "ADMISSION",
		"operation": "validate", "holder_run_id": nil, "current_fencing_token": nil,
		"records": records, "graph_complete": complete, "requested_purpose": "local_authoring",
		"requested_medium": "text", "requested_provider": "local_only", "requested_territory": "WORLDWIDE",
		"retention_until": nil, "model_id": nil, "region": nil, "meter": nil,
	})
	private := filepath.Join(state, ".cinema-council")
	if err := os.MkdirAll(private, 0700); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(private, "trusted-evidence.json"), encode(map[string]any{
		"schema_version": "1.1.0",
		"contexts":       []map[string]string{{"project_id": processProject, "content_sha256": digestHex(context)}},
		"evidence": []map[string]string{{"project_id": processProject, "content_sha256": evidenceHash,
			"evidence_id": "EVD-AUTH", "issuer_id": "ISS-01"}},
	}))
	write(filepath.Join(contextDir, "context.json"), context)
}
