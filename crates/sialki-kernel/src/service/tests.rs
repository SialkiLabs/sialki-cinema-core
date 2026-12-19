use super::*;
use crate::state::tests::StateFixture;
use std::fs;

const PROJECT: &str = "PRJ-REMEDIATION";
const PROOF: [u8; 32] = [21; 32];

#[test]
fn service_hash_vectors_preserve_mcp_and_version_studio() {
    let check = |span: &str| Finding {
        rule: "I-16".into(),
        status: Status::Pass,
        evidence: vec![span.into()],
        message: "OK".into(),
    };
    let digest = "0".repeat(64);
    let raw = b"A\nBC";
    let located = "L1-L2@0:4";
    for (source, evidence, expected) in [
        (
            None,
            located,
            "c64c89ed5e57dc3c9c22d1907d555f0a38f13dce859d1e948bc657908f6b0c96",
        ),
        (
            Some(raw.as_slice()),
            "unknown",
            "0dbb0d340d795e1db2c4fc969644de081c5c1c818780a7af2fb0b4976741e1a2",
        ),
        (
            Some(raw.as_slice()),
            located,
            "6e7570d3cb93e3311193130a8e52c8a464821b41a075b676bd205f8f9f369b20",
        ),
    ] {
        let report = report_at(vec![check(evidence)], &digest, 1_700_000_000, source).unwrap();
        assert_eq!(report.report_sha256, expected);
        let located = source.is_some() && evidence == located;
        assert_eq!(report.checks[0].line, u32::from(located));
        assert_eq!(report.checks[0].line_end, located.then_some(2));
    }
}

#[test]
fn evidence_spans_must_match_complete_source_lines() {
    for bad in [
        "L0-L2@0:4",
        "L2-L1@0:4",
        "L1-L2@4:0",
        "L1-L2@0:5",
        "L1-L2@0:4x",
        "L1-L2@0:3",
        "L2-L2@1:4",
        "L1-L3@0:4",
        "L+1-L2@0:4",
        "L01-L2@0:4",
        "L1-L2@x",
        "L1-L2@0:4:5",
    ] {
        assert_eq!(EvidenceSpan::parse(bad, b"A\nBC"), None, "{bad}");
    }
    assert_eq!(
        EvidenceSpan::parse("L2-L2@2:4", b"A\nBC"),
        Some(EvidenceSpan { first: 2, last: 2 })
    );
}

fn call(
    service: &mut Service,
    operation: Operation,
    seat: Option<SeatTokenClaims>,
) -> Outcome<Reply> {
    result(service.handle(request(operation, seat)))
}

fn request(operation: Operation, seat: Option<SeatTokenClaims>) -> KernelRequest {
    KernelRequest {
        controller_proof: if seat.is_none() {
            PROOF.to_vec()
        } else {
            Vec::new()
        },
        seat_token: seat,
        operation: Some(operation),
        ..Default::default()
    }
}

fn result(response: KernelResponse) -> Outcome<Reply> {
    match (response.result, response.error) {
        (Some(reply), None) => Ok(reply),
        (None, Some(error)) => Err(error),
        _ => panic!("invalid kernel response"),
    }
}

fn init(service: &mut Service) -> Outcome<String> {
    match call(
        service,
        Operation::ProjectInit(ProjectInitRequest {
            project_id: PROJECT.into(),
            privacy_mode: 0,
        }),
        None,
    )? {
        Reply::ProjectInit(result) => Ok(result.session_id),
        _ => panic!("expected project result"),
    }
}

fn setup() -> (StateFixture, Service, String) {
    let fixture = StateFixture::new();
    let mut service = Service::open(&fixture.workspace, &fixture.private, [37; 32], PROOF).unwrap();
    let session = init(&mut service).unwrap();
    (fixture, service, session)
}

fn issue(session: &str, ttl_seconds: u32, role: SeatRole) -> SeatIssueRequest {
    SeatIssueRequest {
        session_id: session.into(),
        project_id: PROJECT.into(),
        draft_sha256: "a".repeat(64),
        seat_role: role as i32,
        ttl_seconds,
        ..Default::default()
    }
}

fn issued(service: &mut Service, session: &str) -> SeatTokenClaims {
    let reply = call(
        service,
        Operation::SeatIssue(issue(session, 300, SeatRole::Writer)),
        None,
    )
    .unwrap();
    match reply {
        Reply::SeatIssue(result) => result.claims.unwrap(),
        _ => panic!("expected seat result"),
    }
}

fn revoke(session: &str, token: &SeatTokenClaims) -> Operation {
    Operation::SeatRevoke(SeatRevokeRequest {
        project_id: PROJECT.into(),
        session_id: session.into(),
        token_id: token.token_id.clone(),
    })
}

fn close_request(session: &str) -> Operation {
    Operation::SessionClose(SessionCloseRequest {
        project_id: PROJECT.into(),
        session_id: session.into(),
    })
}

fn provenance(service: &mut Service) -> Outcome<Reply> {
    call(
        service,
        Operation::ProvenanceExport(ProvenanceExportRequest {
            project_id: PROJECT.into(),
        }),
        None,
    )
}

#[test]
fn workspace_attester_file_cannot_supply_launch_trust() {
    let fixture = StateFixture::new();
    fs::write(
        fixture.workspace.join(crate::state::HOST_ATTESTERS_FILE),
        b"invalid workspace trust",
    )
    .unwrap();
    Service::open(&fixture.workspace, &fixture.private, [37; 32], PROOF).unwrap();
    fs::write(
        fixture.private.join(crate::state::HOST_ATTESTERS_FILE),
        b"invalid private trust",
    )
    .unwrap();
    assert!(Service::open(&fixture.workspace, &fixture.private, [37; 32], PROOF).is_err());
}

#[test]
fn seat_ttl_boundaries_are_exact() {
    let (_fixture, mut service, session) = setup();
    for ttl in [0, 1, 300, 301] {
        let result = call(
            &mut service,
            Operation::SeatIssue(issue(&session, ttl, SeatRole::Writer)),
            None,
        );
        if matches!(ttl, 1 | 300) {
            let Reply::SeatIssue(result) = result.unwrap() else {
                panic!("expected seat result")
            };
            let claims = result.claims.unwrap();
            assert_eq!(
                claims.expires_at_unix - claims.issued_at_unix,
                i64::from(ttl)
            );
        } else {
            assert_eq!(result.unwrap_err().code, "INVALID_ARGUMENT");
        }
    }
}

#[test]
fn no_delegated_role_can_issue_or_revoke() {
    let (_fixture, mut service, session) = setup();
    let target = issued(&mut service, &session);
    for role in [
        SeatRole::Chair,
        SeatRole::StoryArchitect,
        SeatRole::Writer,
        SeatRole::Critic,
        SeatRole::Preprod,
    ] {
        let mut seat = target.clone();
        seat.token_id = format!("TOK-ROLE-{}", role as i32);
        seat.seat_role = role as i32;
        sign_claims(&service.key, &mut seat);
        service.issued.insert(seat.token_id.clone(), seat.clone());
        let expected = if role == SeatRole::Critic {
            "BLIND_ENVELOPE_VIOLATION"
        } else {
            "CAPABILITY_DENIED"
        };
        for operation in [
            Operation::SeatIssue(issue(&session, 300, role)),
            revoke(&session, &target),
        ] {
            assert_eq!(
                call(&mut service, operation, Some(seat.clone()))
                    .unwrap_err()
                    .code,
                expected
            );
        }
    }
    assert!(service.active_claims(&target).is_ok());
}

#[test]
fn complete_public_journal_rollback_blocks_provenance_and_resume() {
    let (fixture, mut service, _session) = setup();
    let journal = fixture
        .workspace
        .join("projects")
        .join(PROJECT)
        .join("journal");
    let old = journal.with_extension("original");
    fs::rename(&journal, &old).unwrap();
    assert_eq!(
        provenance(&mut service).unwrap_err().code,
        "JOURNAL_BLOCKED"
    );
    assert_eq!(init(&mut service).unwrap_err().code, "JOURNAL_BLOCKED");
    drop(service);
    let mut reopened =
        Service::open(&fixture.workspace, &fixture.private, [42; 32], PROOF).unwrap();
    assert_eq!(init(&mut reopened).unwrap_err().code, "JOURNAL_BLOCKED");
    fs::rename(old, journal).unwrap();
    assert!(provenance(&mut reopened).is_ok());
}

#[test]
fn ledger_check_reports_only_the_snapshot_matched_to_the_protected_head() {
    let fixture = StateFixture::new();
    let mut service = Service::open(&fixture.workspace, &fixture.private, [37; 32], PROOF).unwrap();
    service
        .installation
        .child_create(PROJECT, &Path::new("projects").join(PROJECT))
        .unwrap();
    let journal = service.journal(PROJECT).unwrap();
    let snapshot = service.replay(PROJECT, &journal).unwrap();
    assert!(snapshot.records.is_empty());

    journal
        .commit_cas(1, None, 0, &json!({"action": "test"}), "LOCAL", None)
        .unwrap();
    let Reply::LedgerCheck(result) = ledger_check_result(Ok(snapshot)).unwrap() else {
        panic!("expected ledger check");
    };
    let report = result.gate_report.unwrap();
    assert_eq!(report.process_exit_code, 3);
    assert_eq!(report.checks[0].message, "Journal empty or absent");
    let Reply::LedgerCheck(result) = call(
        &mut service,
        Operation::LedgerCheck(LedgerCheckRequest {
            project_id: PROJECT.into(),
        }),
        None,
    )
    .unwrap() else {
        panic!("expected ledger check");
    };
    assert_eq!(result.gate_report.unwrap().process_exit_code, 3);
}

#[test]
fn protected_intent_recovers_torn_event_and_receipt_or_adopts_exact_complete_append() {
    for part in ["event", "receipt", "complete"] {
        let (_fixture, service, _session) = setup();
        let journal = service.journal(PROJECT).unwrap();
        let prior = service.ledger.journal_head(PROJECT).unwrap();
        let pending = journal
            .commit_prepared(
                2,
                prior.digest.as_deref(),
                0,
                &json!({"action": "test"}),
                ("LOCAL", None),
                |hash| {
                    service.ledger.begin_journal(PROJECT, hash).unwrap();
                    Ok(())
                },
            )
            .unwrap();
        match part {
            "event" => fs::write(journal.event_path(2).unwrap(), b"{").unwrap(),
            "receipt" => fs::write(journal.receipt_path(2).unwrap(), b"{").unwrap(),
            _ => {}
        }
        let expected = if part == "complete" { 2 } else { 1 };
        let replay = service.replay(PROJECT, &journal).unwrap_or_else(|failure| {
            let raw = journal.replay().err();
            let discard = journal.discard_tail(2, prior.digest.as_deref(), &pending.event_sha256);
            panic!("{part}: {failure:?}, raw {raw:?}, discard {discard:?}");
        });
        assert_eq!(replay.records.len(), expected, "{part}");
        assert_eq!(
            service.replay(PROJECT, &journal).unwrap().records.len(),
            expected
        );
        assert!(service
            .ledger
            .journal_head(PROJECT)
            .unwrap()
            .pending
            .is_none());
        if expected == 2 {
            assert_eq!(replay.records[1].event_sha256, pending.event_sha256);
        } else {
            assert!(!journal.event_path(2).unwrap().exists());
            assert!(!journal.receipt_path(2).unwrap().exists());
        }
    }
}

#[test]
fn revoke_and_close_disable_live_claims_when_audit_fails() {
    for close in [false, true] {
        let (fixture, mut service, session) = setup();
        let token = issued(&mut service, &session);
        let blocker = fixture
            .workspace
            .join("projects")
            .join(PROJECT)
            .join("journal")
            .join("invalid-entry");
        fs::write(&blocker, b"unreadable journal").unwrap();
        let operation = if close {
            close_request(&session)
        } else {
            revoke(&session, &token)
        };
        assert_eq!(
            call(&mut service, operation, None).unwrap_err().code,
            "AUDIT_WRITE_FAILED"
        );
        assert!(service.active_claims(&token).is_err());
        assert!(init(&mut service).is_err());
        drop(service);
        let mut reopened =
            Service::open(&fixture.workspace, &fixture.private, [38; 32], PROOF).unwrap();
        assert!(init(&mut reopened).is_err());
        fs::remove_file(blocker).unwrap();
        if !close {
            assert_eq!(init(&mut reopened).unwrap_err().code, "SESSION_UNSETTLED");
            call(&mut reopened, close_request(&session), None).unwrap();
        }
        assert!(init(&mut reopened).is_ok());
        let journal = reopened.journal(PROJECT).unwrap();
        let action = if close {
            "session_close"
        } else {
            "seat_revoked"
        };
        assert_eq!(
            reopened
                .replay(PROJECT, &journal)
                .unwrap()
                .records
                .iter()
                .filter(|record| record.payload()["action"] == action)
                .count(),
            1
        );
        assert!(reopened.active_claims(&token).is_err());
    }
}

#[test]
fn lost_queue_insert_keeps_prior_session_blocked_across_launches() {
    for close_first in [false, true] {
        let (fixture, mut service, session) = setup();
        let token = issued(&mut service, &session);
        let db_path = fixture.private.join(crate::state::LEDGER_FILE);
        let fault = rusqlite::Connection::open(&db_path).unwrap();
        fault
            .execute_batch(
                "CREATE TRIGGER fail_audit_insert BEFORE INSERT ON protected_pending_audit
             BEGIN SELECT RAISE(ABORT, 'test storage fault'); END;",
            )
            .unwrap();
        let operation = if close_first {
            close_request(&session)
        } else {
            revoke(&session, &token)
        };
        assert_eq!(
            call(&mut service, operation, None).unwrap_err().code,
            "AUDIT_WRITE_FAILED"
        );
        assert!(service.active_claims(&token).is_err());
        assert!(service.ledger.pending_audit(PROJECT).unwrap().is_empty());
        drop(service);
        fault
            .execute_batch("DROP TRIGGER fail_audit_insert")
            .unwrap();
        drop(fault);

        let mut restarted =
            Service::open(&fixture.workspace, &fixture.private, [38; 32], PROOF).unwrap();
        assert!(restarted.ledger.pending_audit(PROJECT).unwrap().is_empty());
        let failure = init(&mut restarted).unwrap_err();
        assert_eq!(failure.code, "SESSION_UNSETTLED");
        assert!(failure.message.contains(&session));
        assert_eq!(
            call(&mut restarted, close_request("SES-OTHER"), None)
                .unwrap_err()
                .code,
            "CAPABILITY_DENIED"
        );
        call(&mut restarted, close_request(&session), None).unwrap();
        assert!(restarted
            .ledger
            .unsettled_session(PROJECT)
            .unwrap()
            .is_none());
        assert!(restarted.ledger.pending_audit(PROJECT).unwrap().is_empty());
        let journal = restarted.journal(PROJECT).unwrap();
        let replay = restarted.replay(PROJECT, &journal).unwrap();
        let payloads: Vec<_> = replay
            .records
            .iter()
            .map(|record| record.payload())
            .collect();
        assert_eq!(
            payloads[2],
            json!({
                "action": "session_close", "session_id": session, "revoked_tokens": [token.token_id]
            })
        );
        assert_eq!(payloads.len(), 3);
        assert_ne!(init(&mut restarted).unwrap(), session);
        assert!(restarted.active_claims(&token).is_err());
    }
}

#[test]
fn recovery_drains_pending_revocations_at_the_ordinary_limit() {
    let (fixture, mut service, session) = setup();
    let revoked = [
        issued(&mut service, &session),
        issued(&mut service, &session),
    ];
    let live = issued(&mut service, &session);
    let expired = "TOK-00000000000000000000000000000000";
    service.record(PROJECT, &json!({
        "action": "seat_issued", "session_id": session, "token_id": expired, "expires_at_unix": 1
    })).unwrap();
    let journal = service.journal(PROJECT).unwrap();
    let ordinary_limit = service.replay(PROJECT, &journal).unwrap().records.len();
    service.journal_event_limit = ordinary_limit;
    assert_eq!(
        service
            .record(PROJECT, &json!({"action": "ordinary"}))
            .unwrap_err()
            .code,
        "JOURNAL_LIMIT"
    );
    for token in &revoked {
        queue_revocation(&mut service, &session, token);
    }
    let mut expected = [expired, live.token_id.as_str()];
    expected.sort_unstable();
    drop(service);

    let mut restarted =
        Service::open(&fixture.workspace, &fixture.private, [38; 32], PROOF).unwrap();
    restarted.journal_event_limit = ordinary_limit;
    let journal = restarted.journal(PROJECT).unwrap();
    assert_eq!(
        restarted.replay(PROJECT, &journal).unwrap().records.len(),
        ordinary_limit
    );
    assert_eq!(
        restarted.ledger.pending_audit(PROJECT).unwrap().len(),
        revoked.len()
    );
    let fault =
        rusqlite::Connection::open(fixture.private.join(crate::state::LEDGER_FILE)).unwrap();
    fault
        .execute_batch(
            "CREATE TRIGGER fail_audit_clear BEFORE DELETE ON protected_pending_audit
         BEGIN SELECT RAISE(ABORT, 'test storage fault'); END;",
        )
        .unwrap();
    assert_eq!(
        call(&mut restarted, close_request(&session), None)
            .unwrap_err()
            .code,
        "AUDIT_WRITE_FAILED"
    );
    assert_eq!(
        restarted.replay(PROJECT, &journal).unwrap().records.len(),
        ordinary_limit + 1
    );
    assert_eq!(
        restarted
            .ledger
            .unsettled_session(PROJECT)
            .unwrap()
            .as_deref(),
        Some(session.as_str())
    );
    fault
        .execute_batch("DROP TRIGGER fail_audit_clear")
        .unwrap();
    call(&mut restarted, close_request(&session), None).unwrap();
    assert_eq!(restarted.ledger.unsettled_session(PROJECT).unwrap(), None);
    assert!(restarted.ledger.pending_audit(PROJECT).unwrap().is_empty());
    let closed = restarted.replay(PROJECT, &journal).unwrap();
    assert_eq!(closed.records.len(), ordinary_limit + revoked.len() + 1);
    for (record, token) in closed.records[ordinary_limit..].iter().zip(&revoked) {
        assert_eq!(
            record.payload(),
            json!({"action": "seat_revoked", "session_id": session, "token_id": token.token_id})
        );
    }
    assert_eq!(
        closed.records.last().unwrap().payload(),
        json!({"action": "session_close", "session_id": session, "revoked_tokens": expected})
    );

    let reopened = init(&mut restarted).unwrap();
    assert_ne!(reopened, session);
    assert!(provenance(&mut restarted).is_ok());
    call(&mut restarted, close_request(&reopened), None).unwrap();
    assert_eq!(init(&mut restarted).unwrap_err().code, "JOURNAL_LIMIT");
    assert_eq!(restarted.ledger.unsettled_session(PROJECT).unwrap(), None);
    assert!(provenance(&mut restarted).is_ok());

    let settled = restarted.replay(PROJECT, &journal).unwrap();
    assert_eq!(settled.records.len(), ordinary_limit + revoked.len() + 3);
    let hard_ceiling = 2 * ordinary_limit + 3;
    for sequence in (settled.records.len() + 1)..=hard_ceiling {
        fs::write(journal.event_path(sequence as i64).unwrap(), []).unwrap();
        fs::write(journal.receipt_path(sequence as i64).unwrap(), []).unwrap();
    }
    fs::write(journal.event_path(hard_ceiling as i64 + 1).unwrap(), []).unwrap();
    assert_eq!(journal.replay().unwrap_err().reason, "JOURNAL_LIMIT");
    assert_eq!(
        provenance(&mut restarted).unwrap_err().code,
        "JOURNAL_BLOCKED"
    );
}

fn queue_revocation(service: &mut Service, session: &str, token: &SeatTokenClaims) {
    service.issued.remove(&token.token_id).unwrap();
    let payload =
        json!({"action": "seat_revoked", "session_id": session, "token_id": token.token_id});
    service
        .ledger
        .queue_audit(PROJECT, &canonicalize(&payload).unwrap())
        .unwrap();
}

fn write_packet_context(fixture: &StateFixture) -> Value {
    let project = fixture.workspace.join("projects").join(PROJECT);
    let parent = br#"{"intent":"A closed parent contract"}"#;
    let revision = json!({
        "project_id": PROJECT, "artifact_id": "ART-PARENT", "revision_id": "REV-PARENT",
        "content_sha256": sha256_bytes(parent), "dependency_manifest_sha256": sha256_bytes(b"[]"),
    });
    let at = "2026-11-22T00:00:00Z";
    let mut envelope = json!({
        "schema_version": "1.1.0", "format": "feature", "kind": "story_contract",
        "content_path": "parent.json", "media_type": "application/json", "lifecycle_state": "DRAFT",
        "dependencies": [], "created_at": at,
        "creator": {"seat": 0.0, "model": "Kimi-K3.1-Pro", "provider": "qoder_hosted",
            "correlation_group": "moonshot-kimi", "run_id": "RUN-01", "host": "qoder_desktop", "skills": []},
        "provenance": [], "rights_refs": [], "approval_refs": ["APR-01"],
        "data_classification": "INTERNAL", "permitted_providers": ["local_only"],
        "retention": {"policy_id": "POL-01", "delete_after": null}, "validation_report_ref": null,
    });
    envelope
        .as_object_mut()
        .unwrap()
        .extend(revision.as_object().unwrap().clone());
    let approval = json!({
        "record_type": "approval", "schema_version": "1.1.0", "project_id": PROJECT,
        "approval_id": "APR-01", "approval_type": "story_contract_lock", "subject": revision,
        "approver": {"approver_type": "human", "human_id": "HUM-01", "authority": "founder"},
        "status": "ACTIVE", "issued_at": at, "expires_at": null,
        "scope": {"format": "feature", "operations": ["lock"], "artifact_ids": ["ART-PARENT"]},
        "policy_version": "1.1.0", "evidence_refs": ["EVD-AUTH"], "decision_reason": "Test parent lock",
        "revocation": null, "cost_terms": null,
    });
    let mut evidence = json!({
        "record_type": "runtime_evidence", "schema_version": "1.1.0", "project_id": PROJECT,
        "evidence_id": "EVD-AUTH", "kind": "human_authentication", "subject": revision,
        "checked_at": at, "expires_at": "2026-11-23T00:00:00Z", "issuer_id": "ISS-01", "verified": true,
        "details": {"human_id": "HUM-01", "authority": "founder", "authentication_method": "in_person"},
    });
    evidence["content_sha256"] = json!(sha256_canonical(&evidence).unwrap());
    let write = |path: &Path, value: Value| {
        let raw = canonicalize(&value).unwrap();
        fs::write(path, raw.as_bytes()).unwrap();
        sha256_bytes(raw.as_bytes())
    };
    let write_indexed = |name: &str, value: Value| {
        let raw = serde_json::to_vec_pretty(&value).unwrap();
        assert_ne!(raw, canonicalize(&value).unwrap().into_bytes());
        fs::write(project.join(name), &raw).unwrap();
        sha256_bytes(&raw)
    };
    fs::write(project.join("parent.json"), parent).unwrap();
    let evidence_sha = write_indexed("proof.json", evidence);
    fs::create_dir(project.join(".cinema-council")).unwrap();
    let context_sha = write(
        &project.join(".cinema-council/context.json"),
        json!({
            "schema_version": "1.1.0", "project_id": PROJECT, "decision_at": at, "check_stage": "ADMISSION",
            "operation": "validate", "holder_run_id": null, "current_fencing_token": null, "graph_complete": true,
            "records": [
                {"path": "parent-envelope.json", "content_sha256": write_indexed("parent-envelope.json", envelope)},
                {"path": "approval.json", "content_sha256": write_indexed("approval.json", approval)},
                {"path": "proof.json", "content_sha256": evidence_sha},
            ],
            "requested_purpose": "local_authoring", "requested_medium": "text", "requested_provider": "local_only",
            "requested_territory": "WORLDWIDE", "retention_until": null, "model_id": null, "region": null, "meter": null,
        }),
    );
    let trust_path = fixture.private.join(crate::state::TRUST_INDEX_FILE);
    fs::create_dir(trust_path.parent().unwrap()).unwrap();
    write(
        &trust_path,
        json!({
            "schema_version": "1.1.0", "contexts": [{"project_id": PROJECT, "content_sha256": context_sha}],
            "evidence": [{"project_id": PROJECT, "content_sha256": evidence_sha, "evidence_id": "EVD-AUTH", "issuer_id": "ISS-01"}],
        }),
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            trust_path.parent().unwrap(),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::set_permissions(trust_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    revision
}

fn packet_mint_request(service: &mut Service, revision: &Value) -> (PacketMintRequest, String) {
    let source = include_bytes!(
        "../../../../testdata/golden-083c784/03_DETERMINISTIC_HOOKS/tests/fixtures/fountain/preflight_clean.fountain"
    );
    let Reply::DraftSubmit(draft) = call(
        service,
        Operation::DraftSubmit(SubmitDraftRequest {
            project_id: PROJECT.into(),
            format: DraftFormat::Fountain as i32,
            source: source.to_vec(),
            ..Default::default()
        }),
        None,
    )
    .unwrap() else {
        panic!("expected draft");
    };
    let evidence = ["EVD-FIRST", "EVD-SECOND"].map(|evidence_id| {
        json!({
            "evidence_id": evidence_id, "revision": revision,
            "span": {"path": "parent.json", "start_line": 1, "end_line": 1,
                "scene_id": null, "start_page": null, "end_page": null},
            "reason_for_inclusion": "Parent contract reference",
        })
    });
    let projection = json!({
        "format": "feature",
        "locked_parent_contract": {"revision": revision, "lock_approval_id": "APR-01", "lock_type": "story_contract_lock"},
        "rubric": {"rubric_id": "CRT-01", "version": "1.1.0", "format": "feature", "criteria": [{
            "criterion_id": "QCH-01", "test_question": "Does the scene hold its promise?", "failure_threshold": "Any broken promise",
        }]},
        "redacted_source": std::str::from_utf8(source).unwrap(),
        "evidence": evidence,
    });
    (
        PacketMintRequest {
            project_id: PROJECT.into(),
            draft_id: draft.draft_id,
            projection_json: serde_json::to_vec(&projection).unwrap(),
        },
        draft.draft_sha256,
    )
}

fn mint_test_packet(service: &mut Service, mint: PacketMintRequest) -> PacketMintResult {
    let Reply::PacketMint(packet) = call(service, Operation::PacketMint(mint), None).unwrap()
    else {
        panic!("expected minted packet");
    };
    packet
}

fn authorize_packet_read(
    service: &mut Service,
    session: &str,
    packet: PacketMintResult,
    draft_sha256: String,
) -> (Operation, SeatTokenClaims) {
    let Reply::SeatIssue(critic) = call(
        service,
        Operation::SeatIssue(SeatIssueRequest {
            packet_id: packet.packet_id.clone(),
            draft_sha256,
            ..issue(session, 300, SeatRole::Critic)
        }),
        None,
    )
    .unwrap() else {
        panic!("expected critic token");
    };
    let critic = critic.claims.unwrap();
    let read = Operation::PacketRead(PacketReadRequest {
        project_id: PROJECT.into(),
        packet_id: packet.packet_id,
    });
    (read, critic)
}

#[test]
fn packet_evidence_reuses_the_single_decode_of_each_indexed_record() {
    use crate::gates::{blind::mint_findings, context::RECORD_DECODES};

    for approval_first in [true, false] {
        let (fixture, mut service, _) = setup();
        let revision = write_packet_context(&fixture);
        let project = fixture.workspace.join("projects").join(PROJECT);
        let approval_sha = sha256_bytes(&fs::read(project.join("approval.json")).unwrap());
        let approval_revision = json!({
            "project_id": PROJECT, "artifact_id": "ART-APPROVAL", "revision_id": "REV-APPROVAL",
            "content_sha256": approval_sha, "dependency_manifest_sha256": sha256_bytes(b"[]"),
        });
        let mut envelope =
            decode_json(&fs::read(project.join("parent-envelope.json")).unwrap()).unwrap();
        envelope
            .as_object_mut()
            .unwrap()
            .extend(approval_revision.as_object().unwrap().clone());
        envelope["content_path"] = json!("approval.json");
        let envelope_bytes = serde_json::to_vec_pretty(&envelope).unwrap();
        fs::write(project.join("approval-envelope.json"), &envelope_bytes).unwrap();

        let context_path = project.join(".cinema-council/context.json");
        let mut index = decode_json(&fs::read(&context_path).unwrap()).unwrap();
        let records = index["records"].as_array_mut().unwrap();
        let approval_index = records
            .iter()
            .position(|entry| entry["path"] == "approval.json")
            .unwrap();
        records.insert(
            approval_index + usize::from(approval_first),
            json!({
                "path": "approval-envelope.json", "content_sha256": sha256_bytes(&envelope_bytes),
            }),
        );
        let index_bytes = canonicalize(&index).unwrap().into_bytes();
        fs::write(context_path, &index_bytes).unwrap();
        let trust_path = fixture.private.join(crate::state::TRUST_INDEX_FILE);
        let mut trust = decode_json(&fs::read(&trust_path).unwrap()).unwrap();
        trust["contexts"][0]["content_sha256"] = json!(sha256_bytes(&index_bytes));
        fs::write(&trust_path, canonicalize(&trust).unwrap()).unwrap();

        let (mut mint, _) = packet_mint_request(&mut service, &revision);
        let mut projection = decode_json(&mint.projection_json).unwrap();
        projection["evidence"][1]["revision"] = approval_revision.clone();
        projection["evidence"][1]["span"]["path"] = json!("approval.json");
        mint.projection_json = serde_json::to_vec(&projection).unwrap();
        let minted = mint_test_packet(&mut service, mint);
        let (_, raw) = service.packet(PROJECT, &minted.packet_id).unwrap();
        let packet = decode_json(&raw).unwrap();
        assert_eq!(packet["packet"]["evidence"].as_array().unwrap().len(), 2);

        let mut expected: Vec<_> = [
            trust_path,
            project.join(".cinema-council/context.json"),
            project.join("parent-envelope.json"),
            project.join("parent.json"),
            project.join("approval-envelope.json"),
            project.join("approval.json"),
            project.join("proof.json"),
        ]
        .map(|path| sha256_bytes(&fs::read(path).unwrap()))
        .into();
        expected.sort_unstable();

        RECORD_DECODES.set(Some(Vec::new()));
        let context = service.admitted_context(PROJECT).unwrap().unwrap();
        let mut actual = RECORD_DECODES.replace(Some(Vec::new())).unwrap();
        assert_eq!(
            actual
                .iter()
                .filter(|digest| **digest == approval_sha)
                .count(),
            1,
            "approval first: {approval_first}"
        );
        actual.sort_unstable();
        assert_eq!(actual, expected, "approval first: {approval_first}");
        assert_eq!(
            context.revision(&revision).unwrap()["creator"]["seat"].as_u64(),
            Some(0)
        );

        assert!(mint_findings(&packet["packet"], Some(&context))
            .0
            .is_empty());
        assert_eq!(
            context.content_record(&approval_revision).unwrap()["approval_id"],
            "APR-01"
        );
        assert!(
            RECORD_DECODES.take().unwrap().is_empty(),
            "approval first: {approval_first}"
        );
    }
}

#[test]
fn mint_denies_capability_that_expires_during_audit_reconciliation() {
    use time::OffsetDateTime;

    let (fixture, mut service, session) = setup();
    let revision = write_packet_context(&fixture);
    let (mint, draft_sha256) = packet_mint_request(&mut service, &revision);
    let Reply::SeatIssue(chair) = call(
        &mut service,
        Operation::SeatIssue(SeatIssueRequest {
            draft_sha256,
            ..issue(&session, 300, SeatRole::Chair)
        }),
        None,
    )
    .unwrap() else {
        panic!("expected chair token");
    };
    let chair = chair.claims.unwrap();
    let revoked = issued(&mut service, &session);
    let Dispatch::Packet(work) = service
        .dispatch(request(Operation::PacketMint(mint), Some(chair.clone())))
        .unwrap()
    else {
        panic!("expected packet work");
    };
    let checked = work.validate().unwrap();
    queue_revocation(&mut service, &session, &revoked);
    assert_eq!(service.ledger.pending_audit(PROJECT).unwrap().len(), 1);

    let error = service
        .finish_packet_with(checked, |service| {
            let drained = service.ledger.pending_audit(PROJECT).unwrap().is_empty();
            let seconds = chair.expires_at_unix - i64::from(!drained);
            OffsetDateTime::from_unix_timestamp(seconds).unwrap()
        })
        .unwrap_err();
    assert_eq!(error.code, "CAPABILITY_DENIED");
    assert!(service.ledger.pending_audit(PROJECT).unwrap().is_empty());
    let journal = service.journal(PROJECT).unwrap();
    let replay = service.replay(PROJECT, &journal).unwrap();
    assert_eq!(
        replay.records.last().unwrap().payload()["token_id"],
        revoked.token_id
    );

    let db = rusqlite::Connection::open(fixture.private.join(crate::state::LEDGER_FILE)).unwrap();
    let packets: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM artifacts WHERE project_id = ?1 AND kind = 'blind_packet'",
            [PROJECT],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(packets, 0);
}

#[test]
fn read_denies_capability_expired_at_the_delivery_timestamp() {
    use time::{Duration, OffsetDateTime};

    let (fixture, mut service, session) = setup();
    let revision = write_packet_context(&fixture);
    let (mint, draft_sha256) = packet_mint_request(&mut service, &revision);
    let packet = mint_test_packet(&mut service, mint);
    let (read, critic) = authorize_packet_read(&mut service, &session, packet, draft_sha256);
    let checked = |service: &mut Service| {
        let Dispatch::Packet(work) = service
            .dispatch(request(read.clone(), Some(critic.clone())))
            .unwrap()
        else {
            panic!("expected packet work");
        };
        work.validate().unwrap()
    };
    let expiry = OffsetDateTime::from_unix_timestamp(critic.expires_at_unix).unwrap();
    let work = checked(&mut service);
    assert_eq!(
        service
            .finish_packet_with(work, |_| expiry)
            .unwrap_err()
            .code,
        "CAPABILITY_DENIED"
    );
    assert!(service.deliveries.is_empty());

    let work = checked(&mut service);
    let Reply::PacketRead(result) = service
        .finish_packet_with(work, |_| expiry - Duration::NANOSECOND)
        .unwrap()
    else {
        panic!("expected delivery before expiry");
    };
    assert_eq!(
        result.delivery.unwrap().delivered_at_unix,
        critic.expires_at_unix - 1
    );

    let work = checked(&mut service);
    assert_eq!(
        service
            .finish_packet_with(work, |_| expiry)
            .unwrap_err()
            .code,
        "CAPABILITY_DENIED"
    );
    assert_eq!(service.deliveries.len(), 1);
}

#[test]
fn packet_read_validation_allows_revocation_and_rechecks_before_delivery() {
    use std::sync::mpsc::channel;
    use std::time::Duration;

    let (fixture, mut service, session) = setup();
    let revision = write_packet_context(&fixture);
    let (mint, draft_sha256) = packet_mint_request(&mut service, &revision);
    let packet = mint_test_packet(&mut service, mint);
    let (read, critic) = authorize_packet_read(&mut service, &session, packet, draft_sha256);

    let other = "PRJ-UNRELATED";
    let Reply::ProjectInit(other_project) = call(
        &mut service,
        Operation::ProjectInit(ProjectInitRequest {
            project_id: other.into(),
            privacy_mode: 0,
        }),
        None,
    )
    .unwrap() else {
        panic!("expected unrelated project");
    };
    let Reply::SeatIssue(other_seat) = call(
        &mut service,
        Operation::SeatIssue(SeatIssueRequest {
            project_id: other.into(),
            ..issue(&other_project.session_id, 300, SeatRole::Writer)
        }),
        None,
    )
    .unwrap() else {
        panic!("expected unrelated token");
    };
    let other_revoke = Operation::SeatRevoke(SeatRevokeRequest {
        project_id: other.into(),
        session_id: other_project.session_id,
        token_id: other_seat.claims.unwrap().token_id,
    });

    let service = Mutex::new(service);
    std::thread::scope(|scope| {
        let (stage, reached) = channel();
        let (resume, paused) = channel();
        let timeout = Duration::from_secs(20);
        let locked_service = &service;
        let read_request = request(read, Some(critic.clone()));
        let reading = scope.spawn(move || {
            Service::handle_shared_with(locked_service, read_request, |work| {
                stage.send(()).unwrap();
                paused.recv_timeout(timeout).unwrap();
                let checked = work.validate()?;
                stage.send(()).unwrap();
                paused.recv_timeout(timeout).unwrap();
                Ok(checked)
            })
            .unwrap()
        });
        reached.recv_timeout(timeout).unwrap();
        drop(
            service
                .try_lock()
                .expect("context validation owns no service lock"),
        );
        assert!(matches!(
            result(Service::handle_shared(&service, request(other_revoke, None)).unwrap()),
            Ok(Reply::SeatRevoke(_))
        ));
        resume.send(()).unwrap();

        reached.recv_timeout(timeout).unwrap();
        assert!(matches!(
            result(
                Service::handle_shared(&service, request(revoke(&session, &critic), None)).unwrap()
            ),
            Ok(Reply::SeatRevoke(_))
        ));
        resume.send(()).unwrap();
        assert_eq!(
            result(reading.join().unwrap()).unwrap_err().code,
            "CAPABILITY_DENIED"
        );
    });
    assert!(service.into_inner().unwrap().deliveries.is_empty());
}

#[test]
fn recovered_close_can_fit_more_token_ids_than_an_ordinary_record() {
    let (_fixture, service, session) = setup();
    let count = crate::journal::MAX_RECORD_BYTES / 39 + 1;
    let tokens: Vec<_> = (0..count).map(|id| format!("TOK-{id:032x}")).collect();
    let mut payload = json!({"action": "other", "session_id": session, "revoked_tokens": tokens});
    assert!(service.record(PROJECT, &payload).is_err());
    assert!(service
        .ledger
        .journal_head(PROJECT)
        .unwrap()
        .pending
        .is_none());

    payload["action"] = json!("session_close");
    let closed = service.record(PROJECT, &payload).unwrap();
    assert!(closed.canonical_bytes.len() > crate::journal::MAX_RECORD_BYTES);
    let journal = service.journal(PROJECT).unwrap();
    let replay = service.replay(PROJECT, &journal).unwrap();
    assert_eq!(replay.records.last().unwrap().payload(), payload);
}

#[test]
fn session_open_fails_closed_when_obligation_cannot_be_written() {
    let fixture = StateFixture::new();
    let mut service = Service::open(&fixture.workspace, &fixture.private, [37; 32], PROOF).unwrap();
    let fault =
        rusqlite::Connection::open(fixture.private.join(crate::state::LEDGER_FILE)).unwrap();
    fault
        .execute_batch(
            "CREATE TRIGGER fail_session_insert BEFORE INSERT ON protected_unsettled_sessions
         BEGIN SELECT RAISE(ABORT, 'test storage fault'); END;",
        )
        .unwrap();
    assert_eq!(init(&mut service).unwrap_err().code, "STORAGE_ERROR");
    assert!(service.sessions.is_empty());
    assert!(service
        .journal(PROJECT)
        .unwrap()
        .replay()
        .unwrap()
        .records
        .is_empty());
    fault
        .execute_batch("DROP TRIGGER fail_session_insert")
        .unwrap();
    let session = init(&mut service).unwrap();
    assert_eq!(
        service.ledger.unsettled_session(PROJECT).unwrap(),
        Some(session)
    );
}

fn submit_for_export(
    service: &mut Service,
    format: DraftFormat,
    source: Vec<u8>,
) -> (String, String) {
    let Reply::DraftSubmit(draft) = call(
        service,
        Operation::DraftSubmit(SubmitDraftRequest {
            project_id: PROJECT.into(),
            format: format as i32,
            source,
            privacy_mode: 0,
        }),
        None,
    )
    .unwrap() else {
        panic!("expected draft")
    };
    assert_eq!(draft.gate_report.unwrap().process_exit_code, 0);
    (draft.draft_id, draft.draft_sha256)
}

fn export_request(draft_id: &str, format: ExportFormat) -> Operation {
    Operation::ExportInterchange(ExportRequest {
        project_id: PROJECT.into(),
        draft_id: draft_id.into(),
        format: format as i32,
        privacy_mode: 0,
    })
}

fn validate_gate(
    service: &mut Service,
    draft_id: &str,
    gate: &str,
    seat: Option<SeatTokenClaims>,
) -> Outcome<GateReport> {
    match call(
        service,
        Operation::GateValidate(GateValidateRequest {
            project_id: PROJECT.into(),
            draft_id: draft_id.into(),
            gate: gate.into(),
        }),
        seat,
    )? {
        Reply::GateValidate(result) => Ok(result.gate_report.unwrap()),
        _ => panic!("expected gate report"),
    }
}

fn write_live_gate_context(fixture: &StateFixture, draft_id: &str, source: &[u8], mutation: &str) {
    let project = fixture.workspace.join("projects").join(PROJECT);
    let at = "2026-11-22T00:00:00Z";
    let dependencies = if mutation == "dangling" {
        json!([{
            "edge": "REFERENCES",
            "target": {
                "project_id": PROJECT, "artifact_id": "ART-MISSING", "revision_id": "REV-MISSING",
                "content_sha256": "a".repeat(64),
                "dependency_manifest_sha256": sha256_canonical(&json!([])).unwrap(),
            },
            "invalidation_policy": "REVALIDATE_REFERENCE",
        }])
    } else {
        json!([])
    };
    let script = json!({
        "schema_version": "1.1.0", "project_id": PROJECT, "format": "feature", "kind": "script",
        "artifact_id": draft_id, "revision_id": "REV-LIVE-SCRIPT",
        "content_sha256": sha256_bytes(source),
        "dependency_manifest_sha256": sha256_canonical(&dependencies).unwrap(),
        "content_path": "live-draft.fountain", "media_type": "text/plain",
        "lifecycle_state": "DRAFT", "dependencies": dependencies,
        "creator": {"seat": 0, "model": "Kimi-K3.1-Pro", "provider": "qoder_hosted",
            "correlation_group": "moonshot-kimi", "run_id": "RUN-LIVE", "host": "qoder_desktop", "skills": []},
        "created_at": at, "provenance": [], "rights_refs": [], "approval_refs": [],
        "data_classification": "INTERNAL", "permitted_providers": ["local_only"],
        "retention": {"policy_id": "POL-LIVE", "delete_after": null}, "validation_report_ref": null,
    });
    let schema_errors =
        crate::gates::schemas::KernelSchemas::shared().validate(&script, "artifact-envelope", None);
    assert!(schema_errors.is_empty(), "{schema_errors:?}");
    fs::write(project.join("live-draft.fountain"), source).unwrap();
    let write = |path: &Path, value: &Value| {
        let raw = canonicalize(value).unwrap().into_bytes();
        fs::write(path, &raw).unwrap();
        sha256_bytes(&raw)
    };
    let mut records = vec![json!({
        "path": "live-script.json", "content_sha256": write(&project.join("live-script.json"), &script),
    })];
    if mutation == "ambiguous" {
        let mut second = script.clone();
        second["revision_id"] = json!("REV-LIVE-OTHER");
        records.push(json!({
            "path": "live-script-other.json",
            "content_sha256": write(&project.join("live-script-other.json"), &second),
        }));
    }
    fs::create_dir(project.join(".cinema-council")).unwrap();
    let context_path = project.join(".cinema-council/context.json");
    let context = json!({
        "schema_version": "1.1.0", "project_id": PROJECT, "decision_at": at,
        "check_stage": "ADMISSION", "operation": "validate", "holder_run_id": null,
        "current_fencing_token": null, "graph_complete": true, "records": records,
        "requested_purpose": "local_authoring", "requested_medium": "text",
        "requested_provider": "local_only", "requested_territory": "WORLDWIDE",
        "retention_until": null, "model_id": null, "region": null, "meter": null,
    });
    let schema_errors = crate::gates::schemas::KernelSchemas::shared().validate(
        &context,
        "work-journal",
        Some("decision_context"),
    );
    assert!(schema_errors.is_empty(), "{schema_errors:?}");
    let context_sha = write(&context_path, &context);
    let trust_path = fixture.private.join(crate::state::TRUST_INDEX_FILE);
    fs::create_dir_all(trust_path.parent().unwrap()).unwrap();
    write(
        &trust_path,
        &json!({"schema_version": "1.1.0", "contexts": [
            {"project_id": PROJECT, "content_sha256": context_sha},
        ], "evidence": []}),
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            trust_path.parent().unwrap(),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::set_permissions(&trust_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn live_identity_and_graph_require_one_exact_script_envelope() {
    for (mutation, expected) in [("clean", 0), ("dangling", 2), ("ambiguous", 3)] {
        let (fixture, mut service, _session) = setup();
        let source = b"INT. ROOM - DAY\n\nSam opens the door.\n";
        let (draft, _) = submit_for_export(&mut service, DraftFormat::Fountain, source.to_vec());
        write_live_gate_context(&fixture, &draft, source, mutation);
        for gate in ["i-01", "i-03"] {
            let report = validate_gate(&mut service, &draft, gate, None).unwrap();
            assert_eq!(
                report.process_exit_code, expected,
                "{mutation} {gate}: {report:?}"
            );
            assert!(report
                .checks
                .iter()
                .any(|check| check.rule_id == gate.to_uppercase()));
        }
    }
}

#[test]
fn voice_gate_requires_a_ledger_for_the_exact_script_revision() {
    let (fixture, mut service, _session) = setup();
    let source = b"INT. ROOM - DAY\n\nSam opens the door.\n";
    let (draft, _) = submit_for_export(&mut service, DraftFormat::Fountain, source.to_vec());
    write_live_gate_context(&fixture, &draft, source, "clean");
    let report = validate_gate(&mut service, &draft, "voice-01", None).unwrap();
    assert_eq!(report.process_exit_code, 3);
    assert!(report.checks.iter().any(|check| {
        check.rule_id == "VOICE-01" && check.message.contains("narrative ledger")
    }));
}

#[test]
fn live_identity_accepts_every_existing_validation_seat() {
    let (fixture, mut service, session) = setup();
    let source = b"INT. ROOM - DAY\n\nSam opens the door.\n";
    let (draft, digest) = submit_for_export(&mut service, DraftFormat::Fountain, source.to_vec());
    write_live_gate_context(&fixture, &draft, source, "clean");
    for role in [
        SeatRole::Chair,
        SeatRole::StoryArchitect,
        SeatRole::Writer,
        SeatRole::Preprod,
    ] {
        let mut request = issue(&session, 300, role);
        request.draft_sha256 = digest.clone();
        let Reply::SeatIssue(result) =
            call(&mut service, Operation::SeatIssue(request), None).unwrap()
        else {
            panic!("expected validation seat");
        };
        let report = validate_gate(&mut service, &draft, "i-01", result.claims).unwrap();
        assert_eq!(report.process_exit_code, 0, "{role:?}: {report:?}");
    }
}

#[test]
fn live_gates_require_an_active_project_session_and_reject_critics() {
    let (fixture, mut service, session) = setup();
    let source = b"INT. ROOM - DAY\n\nSam opens the door.\n";
    let (draft, digest) = submit_for_export(&mut service, DraftFormat::Fountain, source.to_vec());
    write_live_gate_context(&fixture, &draft, source, "clean");

    let mut critic = issued(&mut service, &session);
    critic.seat_role = SeatRole::Critic as i32;
    critic.draft_sha256 = digest;
    sign_claims(&service.key, &mut critic);
    service
        .issued
        .insert(critic.token_id.clone(), critic.clone());
    for gate in ["i-01", "i-03", "voice-01"] {
        assert_eq!(
            validate_gate(&mut service, &draft, gate, Some(critic.clone()))
                .unwrap_err()
                .code,
            "BLIND_ENVELOPE_VIOLATION"
        );
    }
    call(&mut service, close_request(&session), None).unwrap();
    for gate in ["i-01", "i-03", "voice-01"] {
        assert_eq!(
            validate_gate(&mut service, &draft, gate, None)
                .unwrap_err()
                .code,
            "CAPABILITY_DENIED"
        );
        assert_eq!(
            validate_gate(&mut service, &draft, gate, Some(critic.clone()))
                .unwrap_err()
                .code,
            "CAPABILITY_DENIED"
        );
    }
    assert_eq!(
        validate_gate(&mut service, &draft, "preflight", None)
            .unwrap()
            .process_exit_code,
        0
    );
}

#[test]
fn otio_line_endings_preserve_the_export_identity() {
    let (_fixture, mut service, _) = setup();
    let mut expected = None;
    for (format, eol) in [
        (DraftFormat::Fountain, "\n"),
        (DraftFormat::Fountain, "\r\n"),
        (DraftFormat::Fdx, "\n"),
        (DraftFormat::Fdx, "\r\n"),
        (DraftFormat::Fdx, "\r"),
    ] {
        let action = format!("{}The door opens.", format!("Rain falls.{eol}").repeat(55));
        let source = if format == DraftFormat::Fdx {
            format!(
                r#"<FinalDraft Type="Screenplay"><Content><Paragraph Type="Action"><Text>{action}</Text></Paragraph></Content></FinalDraft>"#
            )
        } else {
            action
        };
        let (draft, _) = submit_for_export(&mut service, format, source.into_bytes());
        let Reply::ExportInterchange(result) = call(
            &mut service,
            export_request(&draft, ExportFormat::Otio),
            None,
        )
        .unwrap() else {
            panic!("expected timeline")
        };
        let tree: Value = serde_json::from_slice(&result.artifact).unwrap();
        assert_eq!(tree["metadata"]["sialki"]["total_frames"], 2880);
        assert_eq!(result.artifact_sha256, sha256_bytes(&result.artifact));
        assert_eq!(result.export_id, format!("EXP-{}", result.artifact_sha256));
        assert_eq!(&result, expected.get_or_insert_with(|| result.clone()));
    }
}

#[test]
fn exports_require_reopening_after_recovery_and_reject_old_seats() {
    let (fixture, mut service, session) = setup();
    let (draft, digest) = submit_for_export(
        &mut service,
        DraftFormat::Fountain,
        b"INT. ROOM - DAY\n\nSam opens the door.\n".to_vec(),
    );
    let mut chair = issue(&session, 300, SeatRole::Chair);
    chair.draft_sha256 = digest;
    let Reply::SeatIssue(seat) = call(&mut service, Operation::SeatIssue(chair), None).unwrap()
    else {
        panic!("expected chair")
    };
    let claims = seat.claims.expect("chair claims");
    let formats = [
        ExportFormat::Fountain,
        ExportFormat::Fdx,
        ExportFormat::Pdf,
        ExportFormat::Otio,
    ];
    let denied = |service: &mut Service, seat: Option<SeatTokenClaims>| {
        for format in formats {
            assert_eq!(
                call(service, export_request(&draft, format), seat.clone())
                    .unwrap_err()
                    .code,
                "CAPABILITY_DENIED",
                "{format:?}"
            );
        }
    };
    for format in formats {
        call(
            &mut service,
            export_request(&draft, format),
            Some(claims.clone()),
        )
        .unwrap();
    }
    drop(service);
    let mut restarted =
        Service::open(&fixture.workspace, &fixture.private, [38; 32], PROOF).unwrap();
    assert_eq!(init(&mut restarted).unwrap_err().code, "SESSION_UNSETTLED");
    denied(&mut restarted, None);
    denied(&mut restarted, Some(claims.clone()));
    call(&mut restarted, close_request(&session), None).unwrap();
    denied(&mut restarted, None);
    denied(&mut restarted, Some(claims.clone()));
    assert_ne!(init(&mut restarted).unwrap(), session);
    for format in formats {
        call(&mut restarted, export_request(&draft, format), None).unwrap();
    }
    denied(&mut restarted, Some(claims));
}

#[test]
fn pdf_and_otio_export_bind_capability_and_a_live_session() {
    let (_fixture, mut service, session) = setup();
    let source = b"Title: Lake House\n\nINT. ROOM - DAY\n\nSam opens the door.\n".to_vec();
    let Reply::DraftSubmit(submitted) = call(
        &mut service,
        Operation::DraftSubmit(SubmitDraftRequest {
            project_id: PROJECT.into(),
            format: DraftFormat::Fountain as i32,
            source,
            privacy_mode: 0,
        }),
        None,
    )
    .unwrap() else {
        panic!("expected draft result")
    };
    assert_eq!(submitted.gate_report.unwrap().process_exit_code, 0);
    let export = || {
        Operation::ExportInterchange(ExportRequest {
            project_id: PROJECT.into(),
            draft_id: submitted.draft_id.clone(),
            format: ExportFormat::Pdf as i32,
            privacy_mode: 0,
        })
    };
    let Reply::ExportInterchange(first) = call(&mut service, export(), None).unwrap() else {
        panic!("expected export result")
    };
    assert!(first.artifact.starts_with(b"%PDF-"));
    let Reply::ExportInterchange(second) = call(&mut service, export(), None).unwrap() else {
        panic!("expected export result")
    };
    assert_eq!(first.artifact, second.artifact);

    let anonymous = service.handle(KernelRequest {
        controller_proof: Vec::new(),
        operation: Some(export()),
        ..Default::default()
    });
    assert_eq!(anonymous.error.unwrap().code, "CAPABILITY_DENIED");

    let mut chair = issue(&session, 300, SeatRole::Chair);
    chair.draft_sha256 = submitted.draft_sha256;
    let Reply::SeatIssue(issued_chair) =
        call(&mut service, Operation::SeatIssue(chair), None).unwrap()
    else {
        panic!("expected seat result")
    };
    let claims = issued_chair.claims.expect("chair claims");
    let otio = Operation::ExportInterchange(ExportRequest {
        project_id: PROJECT.into(),
        draft_id: submitted.draft_id.clone(),
        format: ExportFormat::Otio as i32,
        privacy_mode: 0,
    });
    let Reply::ExportInterchange(timeline) = call(&mut service, otio.clone(), None).unwrap() else {
        panic!("expected timeline")
    };
    assert_eq!(timeline.artifact_sha256, sha256_bytes(&timeline.artifact));
    assert_eq!(
        timeline.export_id,
        format!("EXP-{}", timeline.artifact_sha256)
    );
    let seat = call(&mut service, otio.clone(), Some(claims.clone())).unwrap();
    assert_eq!(seat, Reply::ExportInterchange(timeline));
    call(&mut service, close_request(&session), None).unwrap();
    for format in [
        ExportFormat::Fountain,
        ExportFormat::Fdx,
        ExportFormat::Pdf,
        ExportFormat::Otio,
    ] {
        let request = Operation::ExportInterchange(ExportRequest {
            project_id: PROJECT.into(),
            draft_id: submitted.draft_id.clone(),
            format: format as i32,
            privacy_mode: 0,
        });
        assert_eq!(
            call(&mut service, request, None).unwrap_err().code,
            "CAPABILITY_DENIED"
        );
    }
    assert_eq!(
        call(&mut service, otio, Some(claims.clone()))
            .unwrap_err()
            .code,
        "CAPABILITY_DENIED"
    );
    assert_eq!(
        call(&mut service, export(), Some(claims)).unwrap_err().code,
        "CAPABILITY_DENIED"
    );
}
