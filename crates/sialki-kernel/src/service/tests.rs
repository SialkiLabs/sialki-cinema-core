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

fn service_voice_script() -> Vec<u8> {
    let headings = [
        "INT. LOCKER ROOM - NIGHT",
        "INT. FOYER - DAY",
        "INT. OFFICE - DAY",
    ];
    let actions = [
        ("Isha opens the locker.", "She takes the photograph."),
        ("Isha tests the keypad.", "The display goes black."),
        ("Isha reads the code.", "She buries the paper."),
    ];
    let mut source = String::new();
    for scene in 0..3 {
        source.push_str(headings[scene]);
        source.push_str("\n\n");
        source.push_str(actions[scene].0);
        source.push_str("\n\n");
        let start = scene * 6 + 1;
        let end = if scene == 2 { 8 } else { 6 };
        for index in start..start + end {
            let line = if index % 2 == 1 {
                format!("ISHA\nIsha offers clue {index:02} to Ravi.")
            } else {
                format!("RAVI\nRavi answers clue {index:02} to Isha.")
            };
            source.push_str(&line);
            source.push_str("\n\n");
        }
        source.push_str(actions[scene].1);
        source.push_str("\n\n");
    }
    source.into_bytes()
}

fn live_pointer(record: &Value) -> Value {
    crate::gates::identity::revision_pointer(record).expect("revision pointer")
}

fn live_creator() -> Value {
    json!({
        "seat": 0, "model": "Kimi-K3.1-Pro", "provider": "qoder_hosted",
        "correlation_group": "moonshot-kimi", "run_id": "RUN-LIVE",
        "host": "qoder_desktop", "skills": [],
    })
}

fn live_envelope(
    artifact_id: &str,
    revision_id: &str,
    kind: &str,
    content_path: &str,
    media_type: &str,
    raw: &[u8],
    dependencies: Value,
) -> Value {
    let at = "2026-11-22T00:00:00Z";
    json!({
        "schema_version": "1.1.0", "project_id": PROJECT, "format": "feature",
        "artifact_id": artifact_id, "revision_id": revision_id, "kind": kind,
        "content_path": content_path, "media_type": media_type,
        "content_sha256": sha256_bytes(raw),
        "dependency_manifest_sha256": sha256_canonical(&dependencies).unwrap(),
        "lifecycle_state": "DRAFT", "dependencies": dependencies,
        "creator": live_creator(), "created_at": at, "provenance": [],
        "rights_refs": [], "approval_refs": [], "data_classification": "INTERNAL",
        "permitted_providers": ["local_only"],
        "retention": {"policy_id": "POL-LIVE", "delete_after": null},
        "validation_report_ref": null,
    })
}

fn live_evidence(evidence_id: &str, kind: &str, subject: Value, details: Value) -> Value {
    let at = "2026-11-22T00:00:00Z";
    let later = "2026-11-23T00:00:00Z";
    let mut record = json!({
        "record_type": "runtime_evidence", "schema_version": "1.1.0", "project_id": PROJECT,
        "evidence_id": evidence_id, "kind": kind, "subject": subject,
        "checked_at": at, "expires_at": later, "issuer_id": "ISS-01",
        "verified": true, "details": details,
    });
    record["content_sha256"] = json!(sha256_canonical(&record).unwrap());
    record
}

fn live_approval(
    approval_id: &str,
    approval_type: &str,
    subject: &Value,
    operations: &[&str],
    evidence_id: &str,
) -> Value {
    let at = "2026-11-22T00:00:00Z";
    let later = "2026-11-23T00:00:00Z";
    json!({
        "record_type": "approval", "schema_version": "1.1.0", "project_id": PROJECT,
        "approval_id": approval_id, "approval_type": approval_type, "subject": subject,
        "approver": {"approver_type": "human", "human_id": "HUM-01", "authority": "founder"},
        "status": "ACTIVE", "issued_at": at, "expires_at": later,
        "scope": {"format": "feature", "operations": operations, "artifact_ids": [subject["artifact_id"]]},
        "policy_version": "1.1.0", "evidence_refs": [evidence_id],
        "decision_reason": "Service test lock", "revocation": null, "cost_terms": null,
    })
}

fn live_pass_report(
    target: &Value,
    report_artifact_id: &str,
    report_revision_id: &str,
) -> (Value, Vec<u8>) {
    use crate::gates::report::{
        build_report, CandidatePin, Finding as GateFinding, ReportRequest, Status as GateStatus,
    };

    let at = "2026-11-22T00:00:00Z";
    let checks = ["SCHEMA", "I-01", "I-02", "I-03", "I-06", "I-04"]
        .into_iter()
        .map(|rule| GateFinding {
            rule: rule.to_string(),
            status: GateStatus::Pass,
            evidence: vec![target["content_sha256"].as_str().unwrap().to_string()],
            message: "Verified service fixture check".to_string(),
        })
        .collect();
    let report = build_report(&ReportRequest {
        project_id: PROJECT.to_string(),
        subcommand: "envelope".to_string(),
        started_at: at.to_string(),
        finished_at: at.to_string(),
        candidate: Some(CandidatePin {
            artifact_id: target["artifact_id"].as_str().unwrap().to_string(),
            revision_id: target["revision_id"].as_str().unwrap().to_string(),
            content_sha256: target["content_sha256"].as_str().unwrap().to_string(),
            dependency_manifest_sha256: target["dependency_manifest_sha256"]
                .as_str()
                .unwrap()
                .to_string(),
        }),
        checks,
        strict: false,
    })
    .unwrap();
    let raw = canonicalize(&report).unwrap().into_bytes();
    let env = live_envelope(
        report_artifact_id,
        report_revision_id,
        "validation_report",
        &format!("{report_artifact_id}-content.json"),
        "application/json",
        &raw,
        json!([]),
    );
    (env, raw)
}

#[derive(Default)]
struct VoiceContextOptions {
    decimal_dimensions: bool,
    wrong_script_id: bool,
    wrong_format_extension: Option<&'static str>,
    altered_script_bytes: bool,
    graph_complete: Option<bool>,
    authenticated: Option<bool>,
    wrong_ledger_revision: bool,
    duplicate_ledger: bool,
    review_wrongs: Option<(usize, usize)>,
}

fn write_voice_context(
    fixture: &StateFixture,
    draft_id: &str,
    draft_format: &str,
    source: &[u8],
    options: VoiceContextOptions,
) {
    use crate::gates::fountain::{parse_fountain, Kind};

    let project = fixture.workspace.join("projects").join(PROJECT);
    let _ = fs::remove_dir_all(project.join(".cinema-council"));
    fs::create_dir_all(project.join(".cinema-council")).unwrap();
    let mut records = Vec::new();
    let mut trusted = Vec::new();

    let write_bytes = |name: &str, raw: &[u8]| {
        fs::write(project.join(name), raw).unwrap();
        sha256_bytes(raw)
    };
    let add_json = |records: &mut Vec<Value>, name: &str, value: &Value| {
        let raw = canonicalize(value).unwrap().into_bytes();
        let sha = write_bytes(name, &raw);
        records.push(json!({"path": name, "content_sha256": sha}));
        sha
    };
    let add_trusted =
        |records: &mut Vec<Value>, trusted: &mut Vec<Value>, name: &str, value: &Value| {
            let sha = add_json(records, name, value);
            trusted.push(json!({
                "project_id": PROJECT,
                "evidence_id": value["evidence_id"],
                "issuer_id": value["issuer_id"],
                "content_sha256": sha,
            }));
        };

    let script_ext = options.wrong_format_extension.unwrap_or(draft_format);
    let script_content_name = format!("voice-script.{script_ext}");
    let script_file_bytes = if options.altered_script_bytes {
        b"INT. OTHER - DAY\n\nDifferent bytes.\n".to_vec()
    } else {
        source.to_vec()
    };
    write_bytes(&script_content_name, &script_file_bytes);
    let script_artifact_id = if options.wrong_script_id {
        "ART-WRONG-DRAFT".to_string()
    } else {
        draft_id.to_string()
    };
    let mut script_env = live_envelope(
        &script_artifact_id,
        "REV-SCRIPT",
        "script",
        &script_content_name,
        "text/plain",
        &script_file_bytes,
        json!([]),
    );
    script_env["lifecycle_state"] = json!("LOCKED");
    script_env["approval_refs"] = json!(["APR-SCRIPT"]);
    let (script_report_env, script_report_raw) =
        live_pass_report(&script_env, "ART-RPT-SCRIPT", "REV-RPT-SCRIPT");
    write_bytes("ART-RPT-SCRIPT-content.json", &script_report_raw);
    add_json(&mut records, "ART-RPT-SCRIPT.json", &script_report_env);
    script_env["validation_report_ref"] = live_pointer(&script_report_env);
    add_json(&mut records, "script-env.json", &script_env);
    let script_ref = live_pointer(&script_env);
    add_json(
        &mut records,
        "APR-SCRIPT.json",
        &live_approval(
            "APR-SCRIPT",
            "script_lock",
            &script_ref,
            &["lock"],
            "EVD-APR-SCRIPT",
        ),
    );
    add_trusted(
        &mut records,
        &mut trusted,
        "EVD-APR-SCRIPT.json",
        &live_evidence(
            "EVD-APR-SCRIPT",
            "human_authentication",
            script_ref.clone(),
            json!({"human_id": "HUM-01", "authority": "founder", "signer_key_id": "KEY-APR-SCRIPT",
                   "authentication_method": "Service fixture pin"}),
        ),
    );

    let parsed = parse_fountain(source).unwrap();
    let headings: Vec<_> = parsed
        .elements
        .iter()
        .filter(|e| e.kind == Kind::SceneHeading)
        .collect();
    let acts: Vec<_> = parsed
        .elements
        .iter()
        .filter(|e| e.kind == Kind::Action)
        .collect();
    let span_of = |e: &crate::gates::fountain::SpannedElement| {
        json!({
            "script": script_ref,
            "first_line": e.line_start,
            "last_line": e.line_end,
            "element_id": e.span_id(),
        })
    };

    let bible_scenes: Vec<Value> = (1..=3usize)
        .map(|index| {
            let sid = format!("SCN-0{index}");
            json!({
                "scene_id": sid, "scene_number": index.to_string(),
                "presentation_order": 3 - index, "timeline_id": "TL-01",
                "story_day_id": "DAY-01", "location_id": "LOC-01",
                "character_ids": ["CHR-01"], "shot_ids": [],
                "script_span": {
                    "path": script_content_name, "scene_id": sid,
                    "start_line": headings[index - 1].line_start,
                    "end_line": acts[2 * (index - 1) + 1].line_end,
                    "start_page": null, "end_page": null,
                },
                "facts": [], "information_states": [],
            })
        })
        .collect();
    let bible_events: Vec<Value> = (1..=3usize)
        .map(|index| {
            json!({
                "event_id": format!("EVT-0{index}"), "scene_id": format!("SCN-0{index}"),
                "story_day_id": "DAY-01", "chronological_order": index,
                "description": "A recorded event",
            })
        })
        .collect();
    let bible_body = json!({
        "schema_version": "1.1.0", "project_id": PROJECT, "format": "feature",
        "bible_id": "BIB-01", "revision_id": "REV-BIBLE", "status": "LOCKED",
        "script_revision": script_ref,
        "track_policy": {"physical": "IN_SCOPE", "ai": "OUT_OF_SCOPE", "generation_authorized": false},
        "world_rules": [],
        "timelines": [{"timeline_id": "TL-01", "label": "Main", "time_basis": "relative_story",
                       "story_days": [{"day_id": "DAY-01", "label": "First", "ordinal": 1}],
                       "events": bible_events}],
        "causality_edges": [], "scenes": bible_scenes,
        "characters": [{
            "character_id": "CHR-01", "canonical_name": "CHR-01", "subject_type": "FICTIONAL",
            "drama": {"want": "Find truth", "need": "Trust", "stakes": "Friendship",
                      "opposition_ids": [], "arc": "Growth", "relationship_ids": []},
            "psychology": {"values": [], "belief": "Trust", "pressure_choices": [],
                           "evidence_ids": [], "invented_diagnosis": false},
            "voice": {"register": "Quiet", "cadence": "Even", "lexicon": [],
                      "subtext_tactics": [], "pronunciation": [], "voice_rights_ids": []},
            "visual": {"silhouette": "Upright", "physical_details": [], "palette": [],
                       "hair_makeup": "Natural", "immutable_traits": [], "permitted_variations": []},
            "casting": {"age_range": {"minimum": 18, "maximum": 35}, "performance_requirements": [],
                        "language_dialect": [], "physical_vocal_requirements": [], "accessibility": [],
                        "intimacy_stunt_boundaries": [], "availability_ids": []},
            "likeness_consent_status": "NOT_REQUIRED", "rights_record_ids": [], "ai_turnaround_anchors": [],
        }],
        "wardrobe": [], "props": [],
        "locations": [{
            "location_id": "LOC-01", "name": "Room",
            "physical": {"interior_exterior": "INT", "dimensions_m": [3, 3, 3],
                         "power_spec": "Test only", "acoustic_constraints": [], "accessibility": [],
                         "permits_rights_ids": [], "hazards": [], "capacity": 2, "timezone": "UTC"},
            "ai": {"environment_anchors": [], "lighting_anchors": [], "geography": "Room",
                   "immutable_features": [], "lighting_states": [], "lock_prompt": "Keep room"},
        }],
        "storyboards": [], "animatic_keyframes": [], "rights_record_ids": [],
        "approval_ids": ["APR-SCRIPT", "APR-VISUAL", "APR-SAFETY"],
        "documentary": null, "stage": null, "commercial": null,
        "continuity_exports": [], "drift_audits": [], "audio_certifications": [],
        "generation_requests": [],
    });
    let visual_raw = b"{}";
    write_bytes("ART-VISUAL-content.json", visual_raw);
    let mut visual_env = live_envelope(
        "ART-VISUAL",
        "REV-VISUAL",
        "canon_asset",
        "ART-VISUAL-content.json",
        "application/json",
        visual_raw,
        json!([]),
    );
    visual_env["lifecycle_state"] = json!("LOCKED");
    visual_env["approval_refs"] = json!(["APR-VISUAL"]);
    let (visual_report_env, visual_report_raw) =
        live_pass_report(&visual_env, "ART-RPT-VISUAL", "REV-RPT-VISUAL");
    write_bytes("ART-RPT-VISUAL-content.json", &visual_report_raw);
    add_json(&mut records, "ART-RPT-VISUAL.json", &visual_report_env);
    visual_env["validation_report_ref"] = live_pointer(&visual_report_env);
    add_json(&mut records, "ART-VISUAL.json", &visual_env);
    let visual_ref = live_pointer(&visual_env);
    add_json(
        &mut records,
        "APR-VISUAL.json",
        &live_approval(
            "APR-VISUAL",
            "visual_canon_lock",
            &visual_ref,
            &["lock"],
            "EVD-APR-VISUAL",
        ),
    );
    add_trusted(
        &mut records,
        &mut trusted,
        "EVD-APR-VISUAL.json",
        &live_evidence(
            "EVD-APR-VISUAL",
            "human_authentication",
            visual_ref.clone(),
            json!({"human_id": "HUM-01", "authority": "founder", "signer_key_id": "KEY-APR-VISUAL",
                   "authentication_method": "Service fixture pin"}),
        ),
    );

    let mut bible_raw = canonicalize(&bible_body).unwrap();
    if options.decimal_dimensions {
        let field = r#""dimensions_m":[3,3,3]"#;
        assert!(bible_raw.contains(field));
        bible_raw = bible_raw.replace(field, r#""dimensions_m":[3.0,1.5,3]"#);
    }
    let bible_raw = bible_raw.into_bytes();
    write_bytes("ART-BIBLE.json", &bible_raw);
    let bible_deps = json!([{"edge": "REFERENCES", "target": visual_ref, "invalidation_policy": "REVALIDATE_REFERENCE"}]);
    let mut bible_env = live_envelope(
        "ART-BIBLE",
        "REV-BIBLE",
        "production_bible",
        "ART-BIBLE.json",
        "application/json",
        &bible_raw,
        bible_deps,
    );
    bible_env["approval_refs"] = json!(["APR-SAFETY"]);
    add_json(&mut records, "ART-BIBLE-env.json", &bible_env);
    let bible_ref = live_pointer(&bible_env);
    add_json(
        &mut records,
        "APR-SAFETY.json",
        &live_approval(
            "APR-SAFETY",
            "physical_safety_legal_clearance",
            &bible_ref,
            &["physical_production"],
            "EVD-APR-SAFETY",
        ),
    );
    add_trusted(
        &mut records,
        &mut trusted,
        "EVD-APR-SAFETY.json",
        &live_evidence(
            "EVD-APR-SAFETY",
            "human_authentication",
            bible_ref.clone(),
            json!({"human_id": "HUM-01", "authority": "founder", "authentication_method": "Service fixture pin"}),
        ),
    );
    for department in [
        "production",
        "script",
        "camera",
        "lighting",
        "sound",
        "art",
        "costume",
        "safety",
        "legal",
    ] {
        let evd_id = format!("EVD-{department}");
        add_trusted(
            &mut records,
            &mut trusted,
            &format!("{evd_id}.json"),
            &live_evidence(
                &evd_id,
                "department_review",
                bible_ref.clone(),
                json!({"department": department, "status": "APPROVED"}),
            ),
        );
    }

    let contract_body = json!({
        "narrative": {
            "required_beats": [{"id": "Payoff", "prerequisites": [], "outcome_event": "Open", "scene_id": "S1"}],
            "optional_beats": [{"id": "Seed", "prerequisites": [], "outcome_event": "Learn", "scene_id": "S3"}],
            "initial_states": [],
            "voice": {
                "seed": 42,
                "principals": [
                    {"speaker": "Isha", "profile": "Isha measures each promise before acting."},
                    {"speaker": "Ravi", "profile": "Ravi answers with a precise challenge."},
                ],
                "answer_key_custodian": {"human_id": "HUM-CUSTODIAN", "signer_key_id": "KEY-CUSTODIAN"},
            },
            "motivated_goal_changes": [],
        }
    });
    let contract_raw = canonicalize(&contract_body).unwrap().into_bytes();
    write_bytes("ART-CONTRACT-content.json", &contract_raw);
    let mut contract_env = live_envelope(
        "ART-CONTRACT",
        "REV-CONTRACT",
        "story_contract",
        "ART-CONTRACT-content.json",
        "application/json",
        &contract_raw,
        json!([]),
    );
    contract_env["lifecycle_state"] = json!("LOCKED");
    contract_env["approval_refs"] = json!(["APR-CONTRACT"]);
    let (contract_report_env, contract_report_raw) =
        live_pass_report(&contract_env, "ART-RPT-CONTRACT", "REV-RPT-CONTRACT");
    write_bytes("ART-RPT-CONTRACT-content.json", &contract_report_raw);
    add_json(&mut records, "ART-RPT-CONTRACT.json", &contract_report_env);
    contract_env["validation_report_ref"] = live_pointer(&contract_report_env);
    add_json(&mut records, "ART-CONTRACT.json", &contract_env);
    let contract_ref = live_pointer(&contract_env);
    add_json(
        &mut records,
        "APR-CONTRACT.json",
        &live_approval(
            "APR-CONTRACT",
            "story_contract_lock",
            &contract_ref,
            &["lock"],
            "EVD-APR-CONTRACT",
        ),
    );
    add_trusted(
        &mut records,
        &mut trusted,
        "EVD-APR-CONTRACT.json",
        &live_evidence(
            "EVD-APR-CONTRACT",
            "human_authentication",
            contract_ref.clone(),
            json!({"human_id": "HUM-01", "authority": "founder", "signer_key_id": "KEY-APR-CONTRACT",
                   "authentication_method": "Service fixture pin"}),
        ),
    );
    add_trusted(
        &mut records,
        &mut trusted,
        "EVD-CUSTODY.json",
        &live_evidence(
            "EVD-CUSTODY",
            "human_authentication",
            contract_ref.clone(),
            json!({"human_id": "HUM-CUSTODIAN", "authority": "founder", "signer_key_id": "KEY-CUSTODIAN",
                   "authentication_method": "Service custody fixture pin"}),
        ),
    );

    let scenes: Vec<Value> = headings
        .iter()
        .enumerate()
        .map(|(index, element)| {
            json!({"id": format!("S{}", index + 1), "presentation": index + 1,
                   "timeline": "Main", "span": span_of(element)})
        })
        .collect();
    let event = |id: &str, scene: &str, tick: i64, act: usize| {
        json!({"id": id, "scene_id": scene, "timeline": "Main", "story_tick": tick,
               "within_tick": 0, "world": "objective", "span": span_of(acts[act])})
    };
    let open = event("Open", "S1", 30, 0);
    let reveal = event("Reveal", "S2", 10, 2);
    let learn = event("Learn", "S3", 20, 4);
    let mut lines = Vec::new();
    let mut scene = 0usize;
    for element in &parsed.elements {
        if element.kind == Kind::SceneHeading {
            scene += 1;
        } else if element.kind == Kind::Dialogue {
            let index = lines.len() + 1;
            let (speaker, recipient) = if index % 2 == 1 {
                ("Isha", "Ravi")
            } else {
                ("Ravi", "Isha")
            };
            lines.push(json!({
                "id": format!("D{index:02}"), "speaker": speaker, "recipient": recipient,
                "scene_id": format!("S{scene}"), "span": span_of(element),
                "tactic": "Press", "stated_goal": "Goal", "hidden_goal": null,
            }));
        }
    }
    let ledger_script_ref = if options.wrong_ledger_revision {
        let mut wrong = script_ref.clone();
        wrong["revision_id"] = json!("REV-OTHER-SCRIPT");
        wrong
    } else {
        script_ref.clone()
    };
    let ledger = json!({
        "v": 1, "project_id": PROJECT, "script": ledger_script_ref,
        "contract": contract_ref, "bible": bible_ref,
        "scenes": scenes, "events": [open.clone(), reveal, learn.clone()],
        "edges": [{"from_event": "Open", "to_event": "Reveal", "kind": "reveals_to_audience"}],
        "states": [
            {"event_id": open["id"], "actor": "Isha", "fact": "LockerCode", "op": "use", "goal_id": null, "span": open["span"]},
            {"event_id": learn["id"], "actor": "Isha", "fact": "LockerCode", "op": "learn", "goal_id": null, "span": learn["span"]},
        ],
        "beats": [{"id": "Payoff", "prerequisites": [], "outcome_event": "Open", "scene_id": "S1",
                   "contract_ref": contract_ref, "required": true, "span": open["span"]}],
        "lines": lines, "exceptions": [],
    });
    assert!(crate::gates::schemas::KernelSchemas::shared()
        .validate(&ledger, "narrative-ledger", None)
        .is_empty());
    let ledger_raw = canonicalize(&ledger).unwrap().into_bytes();
    write_bytes("ART-LEDGER-content.json", &ledger_raw);
    let ledger_env = live_envelope(
        "ART-LEDGER",
        "REV-LEDGER",
        "research",
        "ART-LEDGER-content.json",
        "application/json",
        &ledger_raw,
        json!([]),
    );
    add_json(&mut records, "ART-LEDGER.json", &ledger_env);
    if options.duplicate_ledger {
        let second_env = live_envelope(
            "ART-LEDGER-DUP",
            "REV-LEDGER-DUP",
            "research",
            "ART-LEDGER-content.json",
            "application/json",
            &ledger_raw,
            json!([]),
        );
        add_json(&mut records, "ART-LEDGER-DUP.json", &second_env);
    }

    if let Some((mut wrong_a, mut wrong_b)) = options.review_wrongs {
        let dialogue: std::collections::BTreeMap<String, String> = (1..=20)
            .map(|index| {
                let text = if index % 2 == 1 {
                    format!("Isha offers clue {index:02} to Ravi.")
                } else {
                    format!("Ravi answers clue {index:02} to Isha.")
                };
                (format!("D{index:02}"), text)
            })
            .collect();
        let sample = crate::gates::narrative::sample_voice(
            ledger["lines"].as_array().unwrap(),
            &dialogue,
            &contract_body["narrative"]["voice"],
            &std::collections::BTreeSet::from(["Isha".to_string(), "Ravi".to_string()]),
        )
        .expect("voice sample");
        let sample_sha = sha256_canonical(&sample.packet).unwrap();
        let guesses: Vec<Value> = sample
            .scoring_key()
            .iter()
            .map(|(actual, _, _)| {
                let wrong = if actual == "A" && wrong_a > 0 {
                    wrong_a -= 1;
                    true
                } else if actual == "B" && wrong_b > 0 {
                    wrong_b -= 1;
                    true
                } else {
                    false
                };
                if wrong {
                    json!(if actual == "A" { "B" } else { "A" })
                } else {
                    json!(actual)
                }
            })
            .collect();
        let review = json!({
            "v": 1, "script": script_ref, "contract": contract_ref,
            "sample_sha256": sample_sha, "guesses": guesses,
            "reader": {"approver_type": "human", "human_id": "HUM-READER", "authority": "founder"},
            "reader_key_id": "KEY-READER", "authentication_evidence_id": "EVD-READER",
        });
        let review_raw = canonicalize(&review).unwrap().into_bytes();
        write_bytes("ART-REVIEW-content.json", &review_raw);
        let review_env = live_envelope(
            "ART-REVIEW",
            "REV-REVIEW",
            "review",
            "ART-REVIEW-content.json",
            "application/json",
            &review_raw,
            json!([]),
        );
        add_json(&mut records, "ART-REVIEW.json", &review_env);
        add_trusted(
            &mut records,
            &mut trusted,
            "EVD-READER.json",
            &live_evidence(
                "EVD-READER",
                "human_authentication",
                live_pointer(&review_env),
                json!({"human_id": "HUM-READER", "authority": "founder", "signer_key_id": "KEY-READER",
                       "authentication_method": "Service reader fixture pin"}),
            ),
        );
    }

    let at = "2026-11-22T00:00:00Z";
    let context = json!({
        "schema_version": "1.1.0", "project_id": PROJECT, "decision_at": at,
        "check_stage": "ADMISSION", "operation": "validate", "holder_run_id": null,
        "current_fencing_token": null,
        "graph_complete": options.graph_complete.unwrap_or(true),
        "records": records, "requested_purpose": "local_authoring",
        "requested_medium": "text", "requested_provider": "local_only",
        "requested_territory": "WORLDWIDE", "retention_until": null,
        "model_id": null, "region": null, "meter": null,
    });
    let context_raw = canonicalize(&context).unwrap().into_bytes();
    let context_sha = write_bytes(".cinema-council/context.json", &context_raw);
    let trust_path = fixture.private.join(crate::state::TRUST_INDEX_FILE);
    fs::create_dir_all(trust_path.parent().unwrap()).unwrap();
    let contexts = if options.authenticated.unwrap_or(true) {
        json!([{"project_id": PROJECT, "content_sha256": context_sha}])
    } else {
        json!([])
    };
    let trust_raw = canonicalize(&json!({
        "schema_version": "1.1.0", "contexts": contexts, "evidence": trusted,
    }))
    .unwrap()
    .into_bytes();
    fs::write(&trust_path, trust_raw).unwrap();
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

fn assert_no_voice_report_leakage(report: &GateReport) {
    let serialized = format!("{:?}", report.checks).to_lowercase();
    for forbidden in [
        "isha",
        "ravi",
        "answer_key",
        "scoring_key",
        "isha offers clue",
        "ravi answers clue",
        "hum-custodian",
        "key-custodian",
        "key-apr-contract",
        "d01",
        "d15",
        "l60-l60",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "unexpected leakage of {forbidden:?} in {serialized}"
        );
    }
}

#[test]
fn live_gate_binding_rejects_wrong_id_wrong_format_and_wrong_bytes() {
    let source = service_voice_script();
    let expected_message = "A unique admitted script envelope bound to the stored draft, format, digest and bytes is required";
    for (label, opts, expected_matches) in [
        (
            "wrong_draft_id",
            VoiceContextOptions {
                wrong_script_id: true,
                review_wrongs: Some((0, 0)),
                ..Default::default()
            },
            (false, true, true, true),
        ),
        (
            "wrong_format",
            VoiceContextOptions {
                wrong_format_extension: Some("fdx"),
                review_wrongs: Some((0, 0)),
                ..Default::default()
            },
            (true, false, true, true),
        ),
        (
            "altered_bytes",
            VoiceContextOptions {
                altered_script_bytes: true,
                review_wrongs: Some((0, 0)),
                ..Default::default()
            },
            (true, true, false, false),
        ),
    ] {
        let (fixture, mut service, _session) = setup();
        let (draft, _) = submit_for_export(&mut service, DraftFormat::Fountain, source.clone());
        write_voice_context(&fixture, &draft, "fountain", &source, opts);
        let admitted = service
            .admitted_context(PROJECT)
            .expect("mutated context must remain admitted")
            .expect("mutated context must exist");
        assert!(
            admitted.graph_complete(),
            "{label}: mutated context must stay complete and authenticated"
        );
        let scripts: Vec<_> = admitted
            .records()
            .into_iter()
            .map(|(_, record)| record)
            .filter(|record| record["kind"] == json!("script"))
            .collect();
        assert_eq!(scripts.len(), 1, "{label}: expected one script envelope");
        let script = &scripts[0];
        let reference = live_pointer(script);
        let id_matches = script["artifact_id"] == json!(draft);
        let format_matches = Path::new(script["content_path"].as_str().unwrap_or(""))
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("fountain"));
        let digest_matches = script["content_sha256"] == json!(sha256_bytes(&source));
        let bytes_match = admitted.content_bytes(&reference) == Some(source.as_slice());
        assert_eq!(
            (id_matches, format_matches, digest_matches, bytes_match),
            expected_matches,
            "{label}: only the intended draft binding condition should differ"
        );
        for gate in ["i-01", "i-03", "voice-01"] {
            let report = validate_gate(&mut service, &draft, gate, None).unwrap();
            assert_eq!(report.process_exit_code, 3, "{label} {gate}: {report:?}");
            assert_eq!(
                report.exit_code,
                GateExitCode::Blocked as i32,
                "{label} {gate}: {report:?}"
            );
            assert_eq!(report.blocked_count, 1, "{label} {gate}: {report:?}");
            assert_eq!(report.failure_count, 0, "{label} {gate}: {report:?}");
            assert!(
                report
                    .checks
                    .iter()
                    .all(|check| check.rule_id != "CONTEXT_INVALID"),
                "{label} {gate} unexpectedly reported CONTEXT_INVALID: {report:?}"
            );
            assert_eq!(report.checks.len(), 1, "{label} {gate}: {report:?}");
            let check = &report.checks[0];
            assert_eq!(
                check.rule_id,
                gate.to_uppercase(),
                "{label} {gate}: {report:?}"
            );
            assert_eq!(
                check.status,
                CheckStatus::Blocked as i32,
                "{label} {gate}: {report:?}"
            );
            assert_eq!(
                check.message, expected_message,
                "{label} {gate}: {report:?}"
            );
        }
    }
}

#[test]
fn live_gate_distinguishes_missing_malformed_unauthenticated_and_incomplete_contexts() {
    let source = service_voice_script();

    // Missing context (Ok(None)): no CONTEXT_INVALID check.
    let (_fixture, mut service, _session) = setup();
    let (draft, _) = submit_for_export(&mut service, DraftFormat::Fountain, source.clone());
    assert!(service.admitted_context(PROJECT).unwrap().is_none());
    for gate in ["i-01", "i-03", "voice-01"] {
        let report = validate_gate(&mut service, &draft, gate, None).unwrap();
        assert_eq!(report.process_exit_code, 3, "missing {gate}: {report:?}");
        assert_eq!(
            report.exit_code,
            GateExitCode::Blocked as i32,
            "missing {gate}: {report:?}"
        );
        assert_eq!(report.blocked_count, 1, "missing {gate}: {report:?}");
        assert_eq!(report.failure_count, 0, "missing {gate}: {report:?}");
        assert!(
            report
                .checks
                .iter()
                .all(|check| check.rule_id != "CONTEXT_INVALID"),
            "missing {gate} unexpectedly reported CONTEXT_INVALID: {report:?}"
        );
        assert_eq!(report.checks.len(), 1, "missing {gate}: {report:?}");
        let check = &report.checks[0];
        assert_eq!(
            check.rule_id,
            gate.to_uppercase(),
            "missing {gate}: {report:?}"
        );
        assert_eq!(
            check.status,
            CheckStatus::Blocked as i32,
            "missing {gate}: {report:?}"
        );
        assert_eq!(
            check.message, "A complete admitted decision context is required for this live gate",
            "missing {gate}: {report:?}"
        );
    }

    // Malformed context: reports CONTEXT_INVALID distinctly.
    let (fixture, mut service, _session) = setup();
    let (draft, _) = submit_for_export(&mut service, DraftFormat::Fountain, source.clone());
    let ctx_dir = fixture
        .workspace
        .join("projects")
        .join(PROJECT)
        .join(".cinema-council");
    fs::create_dir_all(&ctx_dir).unwrap();
    fs::write(ctx_dir.join("context.json"), b"{\"malformed\":true}").unwrap();
    assert_eq!(
        service.admitted_context(PROJECT).unwrap_err().code,
        "CONTEXT_INVALID"
    );
    for gate in ["i-01", "i-03", "voice-01"] {
        let report = validate_gate(&mut service, &draft, gate, None).unwrap();
        assert_eq!(report.process_exit_code, 3, "malformed {gate}: {report:?}");
        assert_eq!(
            report.exit_code,
            GateExitCode::Blocked as i32,
            "malformed {gate}: {report:?}"
        );
        assert_eq!(report.blocked_count, 2, "malformed {gate}: {report:?}");
        assert_eq!(report.failure_count, 0, "malformed {gate}: {report:?}");
        assert_eq!(report.checks.len(), 2, "malformed {gate}: {report:?}");
        assert_eq!(report.checks[0].rule_id, "CONTEXT_INVALID");
        assert_eq!(report.checks[0].status, CheckStatus::Blocked as i32);
        assert_eq!(
            report.checks[0].message,
            "Runtime context or evidence admission failed"
        );
        assert_eq!(report.checks[1].rule_id, gate.to_uppercase());
        assert_eq!(report.checks[1].status, CheckStatus::Blocked as i32);
        assert_eq!(
            report.checks[1].message,
            "The live gate cannot run without an admitted decision context"
        );
    }

    // Unauthenticated and incomplete contexts are admitted with graph_complete() false.
    for (label, opts, flag_value) in [
        (
            "unauthenticated",
            VoiceContextOptions {
                authenticated: Some(false),
                review_wrongs: Some((0, 0)),
                ..Default::default()
            },
            true,
        ),
        (
            "incomplete",
            VoiceContextOptions {
                graph_complete: Some(false),
                review_wrongs: Some((0, 0)),
                ..Default::default()
            },
            false,
        ),
    ] {
        let (fixture, mut service, _session) = setup();
        let (draft, _) = submit_for_export(&mut service, DraftFormat::Fountain, source.clone());
        write_voice_context(&fixture, &draft, "fountain", &source, opts);
        let admitted = service
            .admitted_context(PROJECT)
            .expect("context must be admitted")
            .expect("context must exist");
        assert!(
            !admitted.graph_complete(),
            "{label}: graph_complete() must be false"
        );
        assert_eq!(
            admitted.data_ref()["graph_complete"],
            json!(flag_value),
            "{label}: unexpected graph_complete field"
        );
        for (gate, expected_rule, expected_reason) in [
            (
                "i-01",
                "I-01",
                "Missing independently pinned complete project index",
            ),
            (
                "i-03",
                "I-03",
                "Whole graph is not independently pinned complete",
            ),
            (
                "voice-01",
                "VOICE-01",
                "A verified PASS or FAIL independent reader review is required",
            ),
        ] {
            let report = validate_gate(&mut service, &draft, gate, None).unwrap();
            assert_eq!(report.process_exit_code, 3, "{label} {gate}: {report:?}");
            assert_eq!(
                report.exit_code,
                GateExitCode::Blocked as i32,
                "{label} {gate}: {report:?}"
            );
            assert!(
                report.blocked_count >= 1,
                "{label} {gate}: expected BLOCKED check: {report:?}"
            );
            assert!(
                report
                    .checks
                    .iter()
                    .all(|check| check.rule_id == expected_rule),
                "{label} {gate}: unexpected rule IDs: {report:?}"
            );
            assert!(
                report.checks.iter().any(|check| {
                    check.rule_id == expected_rule
                        && check.status == CheckStatus::Blocked as i32
                        && check.message == expected_reason
                }),
                "{label} {gate}: missing expected {expected_rule} BLOCKED reason: {report:?}"
            );
        }
    }
}

#[test]
fn voice_gate_rejects_wrong_ledger_duplicate_ledgers_and_missing_review() {
    let source = service_voice_script();
    for (label, opts, expected_message) in [
        (
            "wrong_ledger_revision",
            VoiceContextOptions {
                wrong_ledger_revision: true,
                review_wrongs: Some((0, 0)),
                ..Default::default()
            },
            "A unique schema valid narrative ledger for the exact script revision is required",
        ),
        (
            "duplicate_ledger",
            VoiceContextOptions {
                duplicate_ledger: true,
                review_wrongs: Some((0, 0)),
                ..Default::default()
            },
            "A unique schema valid narrative ledger for the exact script revision is required",
        ),
        (
            "missing_review",
            VoiceContextOptions {
                review_wrongs: None,
                ..Default::default()
            },
            "A verified PASS or FAIL independent reader review is required",
        ),
    ] {
        let (fixture, mut service, _session) = setup();
        let (draft, _) = submit_for_export(&mut service, DraftFormat::Fountain, source.clone());
        write_voice_context(&fixture, &draft, "fountain", &source, opts);
        let report = validate_gate(&mut service, &draft, "voice-01", None).unwrap();
        assert_eq!(report.process_exit_code, 3, "{label}: {report:?}");
        assert_eq!(
            report.exit_code,
            GateExitCode::Blocked as i32,
            "{label}: {report:?}"
        );
        assert_eq!(report.blocked_count, 1, "{label}: {report:?}");
        assert_eq!(report.failure_count, 0, "{label}: {report:?}");
        assert_eq!(report.checks.len(), 1, "{label}: {report:?}");
        let check = &report.checks[0];
        assert_eq!(check.rule_id, "VOICE-01", "{label}: {report:?}");
        assert_eq!(
            check.status,
            CheckStatus::Blocked as i32,
            "{label}: {report:?}"
        );
        assert_eq!(check.message, expected_message, "{label}: {report:?}");
        assert_no_voice_report_leakage(&report);
    }
}

#[test]
fn voice_gate_resolves_locked_bible_with_decimal_dimensions() {
    let source = service_voice_script();
    let (fixture, mut service, _session) = setup();
    let (draft, _) = submit_for_export(&mut service, DraftFormat::Fountain, source.clone());
    write_voice_context(&fixture, &draft, "fountain", &source, VoiceContextOptions {
        decimal_dimensions:true, review_wrongs:Some((0,0)), ..Default::default()
    });
    let report = validate_gate(&mut service, &draft, "voice-01", None).unwrap();
    assert_eq!(report.process_exit_code, 0, "{report:?}");
    assert_eq!(report.checks.len(), 1);
    assert_eq!(report.checks[0].rule_id, "VOICE-01");
    assert_eq!(report.checks[0].status, CheckStatus::Pass as i32);
    assert_no_voice_report_leakage(&report);
}

#[test]
fn voice_gate_scores_passing_and_failing_reviews_without_leakage() {
    let source = service_voice_script();
    for (
        label,
        wrongs,
        expected_exit,
        expected_code,
        expected_status,
        expected_failures,
        expected_message,
    ) in [
        (
            "passing_review",
            (0, 0),
            0,
            GateExitCode::Pass as i32,
            CheckStatus::Pass as i32,
            0,
            "Verified independent reader review satisfies VOICE-01 thresholds",
        ),
        (
            "failing_review",
            (0, 5),
            2,
            GateExitCode::ValidationFail as i32,
            CheckStatus::Fail as i32,
            1,
            "Verified independent reader review does not satisfy VOICE-01 thresholds",
        ),
    ] {
        let (fixture, mut service, _session) = setup();
        let (draft, _) = submit_for_export(&mut service, DraftFormat::Fountain, source.clone());
        write_voice_context(
            &fixture,
            &draft,
            "fountain",
            &source,
            VoiceContextOptions {
                review_wrongs: Some(wrongs),
                ..Default::default()
            },
        );
        let report = validate_gate(&mut service, &draft, "voice-01", None).unwrap();
        assert_eq!(
            report.process_exit_code, expected_exit,
            "{label}: {report:?}"
        );
        assert_eq!(report.exit_code, expected_code, "{label}: {report:?}");
        assert_eq!(report.blocked_count, 0, "{label}: {report:?}");
        assert_eq!(
            report.failure_count, expected_failures,
            "{label}: {report:?}"
        );
        assert_eq!(report.checks.len(), 1, "{label}: {report:?}");
        let check = &report.checks[0];
        assert_eq!(check.rule_id, "VOICE-01", "{label}: {report:?}");
        assert_eq!(check.status, expected_status, "{label}: {report:?}");
        assert_eq!(check.message, expected_message, "{label}: {report:?}");
        assert_no_voice_report_leakage(&report);
    }
}

#[test]
fn combined_m01_and_m05_context_passes_all_three_live_gates() {
    let source = service_voice_script();
    let (fixture, mut service, _session) = setup();
    let (draft, _) = submit_for_export(&mut service, DraftFormat::Fountain, source.clone());
    write_voice_context(
        &fixture,
        &draft,
        "fountain",
        &source,
        VoiceContextOptions {
            review_wrongs: Some((0, 0)),
            ..Default::default()
        },
    );
    for gate in ["i-01", "i-03", "voice-01"] {
        let report = validate_gate(&mut service, &draft, gate, None).unwrap();
        assert_eq!(report.process_exit_code, 0, "{gate}: {report:?}");
        assert_eq!(
            report.exit_code,
            GateExitCode::Pass as i32,
            "{gate}: {report:?}"
        );
        assert_eq!(report.blocked_count, 0, "{gate}: {report:?}");
        assert_eq!(report.failure_count, 0, "{gate}: {report:?}");
        assert_eq!(report.checks.len(), 1, "{gate}: {report:?}");
        let check = &report.checks[0];
        assert_eq!(check.rule_id, gate.to_uppercase(), "{gate}: {report:?}");
        assert_eq!(check.status, CheckStatus::Pass as i32, "{gate}: {report:?}");
        if gate == "voice-01" {
            assert_eq!(
                check.message, "Verified independent reader review satisfies VOICE-01 thresholds",
                "{gate}: {report:?}"
            );
        }
        assert_no_voice_report_leakage(&report);
    }
}

#[test]
fn fdx_script_binding_works_across_live_gates() {
    let source = br#"<FinalDraft Type="Screenplay"><Content><Paragraph Type="Scene Heading"><Text>INT. ROOM - DAY</Text></Paragraph><Paragraph Type="Action"><Text>Sam opens the door.</Text></Paragraph></Content></FinalDraft>"#.to_vec();
    let (fixture, mut service, _session) = setup();
    let (draft, _) = submit_for_export(&mut service, DraftFormat::Fdx, source.clone());
    let project = fixture.workspace.join("projects").join(PROJECT);
    let at = "2026-11-22T00:00:00Z";
    fs::write(project.join("live-draft.fdx"), &source).unwrap();
    let script = json!({
        "schema_version": "1.1.0", "project_id": PROJECT, "format": "feature", "kind": "script",
        "artifact_id": draft, "revision_id": "REV-FDX-SCRIPT",
        "content_sha256": sha256_bytes(&source),
        "dependency_manifest_sha256": sha256_canonical(&json!([])).unwrap(),
        "content_path": "live-draft.fdx", "media_type": "application/xml",
        "lifecycle_state": "DRAFT", "dependencies": [],
        "creator": live_creator(), "created_at": at, "provenance": [],
        "rights_refs": [], "approval_refs": [], "data_classification": "INTERNAL",
        "permitted_providers": ["local_only"],
        "retention": {"policy_id": "POL-LIVE", "delete_after": null},
        "validation_report_ref": null,
    });
    let write = |path: &Path, value: &Value| {
        let raw = canonicalize(value).unwrap().into_bytes();
        fs::write(path, &raw).unwrap();
        sha256_bytes(&raw)
    };
    let records = vec![json!({
        "path": "live-fdx.json",
        "content_sha256": write(&project.join("live-fdx.json"), &script),
    })];
    fs::create_dir(project.join(".cinema-council")).unwrap();
    let context = json!({
        "schema_version": "1.1.0", "project_id": PROJECT, "decision_at": at,
        "check_stage": "ADMISSION", "operation": "validate", "holder_run_id": null,
        "current_fencing_token": null, "graph_complete": true, "records": records,
        "requested_purpose": "local_authoring", "requested_medium": "text",
        "requested_provider": "local_only", "requested_territory": "WORLDWIDE",
        "retention_until": null, "model_id": null, "region": null, "meter": null,
    });
    let context_sha = write(&project.join(".cinema-council/context.json"), &context);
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
    for gate in ["i-01", "i-03"] {
        let report = validate_gate(&mut service, &draft, gate, None).unwrap();
        assert_eq!(report.process_exit_code, 0, "fdx {gate}: {report:?}");
        assert_eq!(
            report.exit_code,
            GateExitCode::Pass as i32,
            "fdx {gate}: {report:?}"
        );
        assert_eq!(report.blocked_count, 0, "fdx {gate}: {report:?}");
        assert_eq!(report.failure_count, 0, "fdx {gate}: {report:?}");
        assert_eq!(report.checks.len(), 1, "fdx {gate}: {report:?}");
        assert_eq!(
            report.checks[0].rule_id,
            gate.to_uppercase(),
            "fdx {gate}: {report:?}"
        );
        assert_eq!(
            report.checks[0].status,
            CheckStatus::Pass as i32,
            "fdx {gate}: {report:?}"
        );
    }
    let voice = validate_gate(&mut service, &draft, "voice-01", None).unwrap();
    assert_eq!(voice.process_exit_code, 3, "fdx voice-01: {voice:?}");
    assert_eq!(
        voice.exit_code,
        GateExitCode::Blocked as i32,
        "fdx voice-01: {voice:?}"
    );
    assert_eq!(voice.blocked_count, 1, "fdx voice-01: {voice:?}");
    assert_eq!(voice.failure_count, 0, "fdx voice-01: {voice:?}");
    assert_eq!(voice.checks.len(), 1, "fdx voice-01: {voice:?}");
    assert_eq!(
        voice.checks[0].rule_id, "VOICE-01",
        "fdx voice-01: {voice:?}"
    );
    assert_eq!(
        voice.checks[0].status,
        CheckStatus::Blocked as i32,
        "fdx voice-01: {voice:?}"
    );
    assert_eq!(
        voice.checks[0].message,
        "A unique schema valid narrative ledger for the exact script revision is required",
        "fdx voice-01: {voice:?}"
    );
}

#[test]
fn all_four_delegated_seats_authorized_across_all_three_live_gates() {
    let source = service_voice_script();
    let (fixture, mut service, session) = setup();
    let (draft, digest) = submit_for_export(&mut service, DraftFormat::Fountain, source.clone());
    write_voice_context(
        &fixture,
        &draft,
        "fountain",
        &source,
        VoiceContextOptions {
            review_wrongs: Some((0, 0)),
            ..Default::default()
        },
    );
    let mut seats = Vec::new();
    for role in [
        SeatRole::Chair,
        SeatRole::StoryArchitect,
        SeatRole::Writer,
        SeatRole::Preprod,
    ] {
        let mut req = issue(&session, 300, role);
        req.draft_sha256 = digest.clone();
        let Reply::SeatIssue(result) = call(&mut service, Operation::SeatIssue(req), None).unwrap()
        else {
            panic!("expected delegated seat");
        };
        let claims = result.claims.unwrap();
        for gate in ["i-01", "i-03", "voice-01"] {
            let report = validate_gate(&mut service, &draft, gate, Some(claims.clone())).unwrap();
            assert_eq!(report.process_exit_code, 0, "{role:?} {gate}: {report:?}");
            assert_eq!(
                report.exit_code,
                GateExitCode::Pass as i32,
                "{role:?} {gate}: {report:?}"
            );
            assert_eq!(report.blocked_count, 0, "{role:?} {gate}: {report:?}");
            assert_eq!(report.failure_count, 0, "{role:?} {gate}: {report:?}");
            assert_eq!(report.checks.len(), 1, "{role:?} {gate}: {report:?}");
            assert_eq!(
                report.checks[0].rule_id,
                gate.to_uppercase(),
                "{role:?} {gate}: {report:?}"
            );
            assert_eq!(
                report.checks[0].status,
                CheckStatus::Pass as i32,
                "{role:?} {gate}: {report:?}"
            );
        }
        seats.push((role, claims));
    }
    call(&mut service, close_request(&session), None).unwrap();
    for (role, claims) in seats {
        for gate in ["i-01", "i-03", "voice-01"] {
            assert_eq!(
                validate_gate(&mut service, &draft, gate, Some(claims.clone()))
                    .unwrap_err()
                    .code,
                "CAPABILITY_DENIED",
                "{role:?} {gate} after close"
            );
        }
    }
}

#[test]
fn deferred_task_8b_gates_remain_blocked() {
    let (_fixture, mut service, _session) = setup();
    let source = b"INT. ROOM - DAY\n\nSam opens the door.\n".to_vec();
    let (draft, _) = submit_for_export(&mut service, DraftFormat::Fountain, source);
    for deferred in ["dispatch_gate", "dispatch"] {
        let report = validate_gate(&mut service, &draft, deferred, None).unwrap();
        assert_eq!(report.process_exit_code, 3, "{deferred}: {report:?}");
        assert_eq!(
            report.exit_code,
            GateExitCode::Blocked as i32,
            "{deferred}: {report:?}"
        );
        assert_eq!(report.blocked_count, 1, "{deferred}: {report:?}");
        assert_eq!(report.failure_count, 0, "{deferred}: {report:?}");
        assert_eq!(report.checks.len(), 1, "{deferred}: {report:?}");
        assert_eq!(report.checks[0].rule_id, deferred, "{deferred}: {report:?}");
        assert_eq!(
            report.checks[0].status,
            CheckStatus::Blocked as i32,
            "{deferred}: {report:?}"
        );
        assert_eq!(
            report.checks[0].message, "The requested gate has no admitted evaluator",
            "{deferred}: {report:?}"
        );
    }
}

mod task_8b {
    use super::*;
    use crate::canonical::sha256_bytes as hash_bytes;
    use crate::gates::report as reports;
    mod scenario {
        include!("../../tests/common/scenario.rs");
    }
    const ALIASES: [&str; 5] = [
        "production_plan",
        "production plan",
        "production_plan_gate",
        "closure",
        "closure_gate",
    ];
    fn install(fixture: &StateFixture, draft: &str, data: Value) {
        scenario::write(
            &fixture.workspace.join("projects").join(PROJECT),
            &fixture.private.join(crate::state::TRUST_INDEX_FILE),
            PROJECT,
            draft,
            data,
        );
    }
    fn start() -> (StateFixture, Service, String, String, String) {
        let (fixture, mut service, session) = setup();
        let data = scenario::template();
        let (draft, digest) = submit_for_export(
            &mut service,
            DraftFormat::Fountain,
            data["source"].as_str().unwrap().as_bytes().to_vec(),
        );
        (fixture, service, session, draft, digest)
    }

    #[test]
    fn canonical_gate_aliases_are_exact() {
        for alias in ALIASES {
            assert_eq!(
                operations::normalize_gate(&format!(" {} ", alias.to_uppercase())),
                if alias.starts_with("closure") {
                    "closure"
                } else {
                    "production_plan"
                }
            );
        }
        assert_eq!(
            operations::normalize_gate("production  plan"),
            "production  plan"
        );
    }
    #[test]
    fn live_voice_selection_blocks_before_oversized_ledger_validation() {
        let (f, mut service, _, draft, _) = start();
        let mut d = scenario::template();
        d["plan"]["extra"] = json!(vec![false; 50_001]);
        install(&f, &draft, d);
        let r = validate_gate(&mut service, &draft, "voice-01", None).unwrap();
        assert_eq!(r.process_exit_code, 3);
        assert_eq!(r.checks.len(), 1);
        assert_eq!(r.checks[0].rule_id, "VOICE-01");
        assert!(r.checks[0].message.contains("work budget"));
    }

    #[test]
    fn live_aliases_pass_for_controller_and_four_seats() {
        let (f, mut service, session, draft, digest) = start();
        install(&f, &draft, scenario::template());
        let mut seats = vec![None];
        for role in [
            SeatRole::Chair,
            SeatRole::StoryArchitect,
            SeatRole::Writer,
            SeatRole::Preprod,
        ] {
            let mut req = issue(&session, 300, role);
            req.draft_sha256 = digest.clone();
            let Reply::SeatIssue(result) =
                call(&mut service, Operation::SeatIssue(req), None).unwrap()
            else {
                panic!()
            };
            seats.push(Some(result.claims.unwrap()));
        }
        for seat in seats {
            for alias in ALIASES {
                let report = validate_gate(&mut service, &draft, alias, seat.clone()).unwrap();
                assert_eq!(report.process_exit_code, 0, "{alias} {report:?}");
                let rules: Vec<_> = report.checks.iter().map(|r| r.rule_id.as_str()).collect();
                let expected: &[&str] = if alias.starts_with("closure") {
                    &["I-16"]
                } else {
                    &["PROD-01", "PROD-02", "PROD-03", "PROD-04", "COST-01"]
                };
                assert_eq!(rules, expected);
                assert!(report
                    .checks
                    .iter()
                    .all(|r| r.status == CheckStatus::Pass as i32 && r.message == "Verified"));
            }
        }
    }
    #[test]
    fn live_aliases_reject_critic_expiry_revocation_and_close() {
        let (f, mut service, session, draft, digest) = start();
        install(&f, &draft, scenario::template());
        let mut issued_seat = || {
            let mut req = issue(&session, 300, SeatRole::Writer);
            req.draft_sha256 = digest.clone();
            let Reply::SeatIssue(reply) =
                call(&mut service, Operation::SeatIssue(req), None).unwrap()
            else {
                panic!()
            };
            reply.claims.unwrap()
        };
        let mut critic = issued_seat();
        let mut expired = issued_seat();
        let revoked = issued_seat();
        critic.seat_role = SeatRole::Critic as i32;
        expired.issued_at_unix -= 400;
        expired.expires_at_unix -= 400;
        for token in [&mut critic, &mut expired] {
            sign_claims(&service.key, token);
            service.issued.insert(token.token_id.clone(), token.clone());
        }
        call(&mut service, revoke(&session, &revoked), None).unwrap();
        for gate in ALIASES {
            for (token, error) in [
                (&critic, "BLIND_ENVELOPE_VIOLATION"),
                (&expired, "CAPABILITY_DENIED"),
                (&revoked, "CAPABILITY_DENIED"),
            ] {
                assert_eq!(
                    validate_gate(&mut service, &draft, gate, Some(token.clone()))
                        .unwrap_err()
                        .code,
                    error
                );
            }
        }
        call(&mut service, close_request(&session), None).unwrap();
        for gate in ALIASES {
            assert_eq!(
                validate_gate(&mut service, &draft, gate, None)
                    .unwrap_err()
                    .code,
                "CAPABILITY_DENIED"
            );
        }
    }
    #[test]
    fn live_aliases_block_missing_invalid_and_mismatched_snapshots() {
        let (f, mut service, _, draft, _) = start();
        for gate in ALIASES {
            let r = validate_gate(&mut service, &draft, gate, None).unwrap();
            assert_eq!(r.process_exit_code, 3);
            assert!(r.checks[0].message.contains("decision context"));
        }
        for mutation in ["id", "format", "bytes", "invalid", "incomplete"] {
            let mut data = scenario::template();
            let mut id = draft.as_str();
            match mutation {
                "id" => id = "ART-OTHER",
                "format" => {
                    data["envelope"]["content_path"] = json!("script.fdx");
                    data["bible"]["scenes"][0]["script_span"]["path"] = json!("script.fdx");
                }
                "bytes" => data["source"] = json!("INT. ROOM - DAY\n\nSam closes the door.\n"),
                "incomplete" => data["context"]["graph_complete"] = json!(false),
                _ => data["context"]["operation"] = json!(false),
            }
            install(&f, id, data);
            for gate in ALIASES {
                let r = validate_gate(&mut service, &draft, gate, None).unwrap();
                assert_eq!(r.process_exit_code, 3, "{mutation} {r:?}");
                match mutation {
                    "invalid" => assert_eq!(r.checks[0].rule_id, "CONTEXT_INVALID"),
                    "incomplete" => assert_eq!(r.checks[0].status, CheckStatus::Blocked as i32),
                    _ => assert!(
                        r.checks[0].message.contains("unique admitted script"),
                        "{mutation} {r:?}"
                    ),
                }
            }
        }
    }
}
