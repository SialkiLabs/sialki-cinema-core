use super::*;
use crate::state::tests::StateFixture;
use std::fs;

const PROJECT: &str = "PRJ-REMEDIATION";
const PROOF: [u8; 32] = [21; 32];

fn call(
    service: &mut Service,
    operation: Operation,
    seat: Option<SeatTokenClaims>,
) -> Outcome<Reply> {
    service.dispatch(KernelRequest {
        controller_proof: if seat.is_none() {
            PROOF.to_vec()
        } else {
            Vec::new()
        },
        seat_token: seat,
        operation: Some(operation),
        ..Default::default()
    })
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
                "action": "seat_revoked", "session_id": session, "token_id": token.token_id
            })
        );
        assert_eq!(
            payloads[3],
            json!({
                "action": "session_close", "session_id": session, "revoked_tokens": [token.token_id]
            })
        );
        assert_ne!(init(&mut restarted).unwrap(), session);
        assert!(restarted.active_claims(&token).is_err());
    }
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
