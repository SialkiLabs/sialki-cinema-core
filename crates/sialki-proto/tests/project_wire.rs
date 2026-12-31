use prost::Message;
use sialki_proto::v1::*;

fn round_trip<T: Message + Default>(value: &T) -> T {
    T::decode(value.encode_to_vec().as_slice()).unwrap()
}

#[test]
fn expected_revision_zero_survives_and_differs_from_none() {
    let zero = ProjectRequest {
        expected_revision: Some(0),
        ..Default::default()
    };
    let none = ProjectRequest::default();
    assert_ne!(zero.encode_to_vec(), none.encode_to_vec());
    assert_eq!(round_trip(&zero).expected_revision, Some(0));
    assert_eq!(round_trip(&none).expected_revision, None);
}

#[test]
fn move_keeps_operation_and_studio_ids_separate() {
    let request = ProjectRequest {
        operation_id: "op-move".into(),
        operation_kind: ProjectOperationKind::New as i32,
        lifecycle: Some(project_request::Lifecycle::Commit(ProjectCommitRequest {
            mutation_kind: ProjectMutationKind::MoveBlock as i32,
            studio: Some(StudioRequest {
                id: "studio-move".into(),
                index: 3,
                ..Default::default()
            }),
        })),
        ..Default::default()
    };
    let decoded = round_trip(&request);
    assert_eq!(decoded.operation_id, "op-move");
    let Some(project_request::Lifecycle::Commit(commit)) = decoded.lifecycle else {
        panic!("missing commit");
    };
    assert_eq!(commit.mutation_kind, ProjectMutationKind::MoveBlock as i32);
    let studio = commit.studio.expect("missing studio request");
    assert_eq!(studio.id, "studio-move");
    assert_eq!(studio.index, 3);
    assert_ne!(decoded.operation_id, studio.id);
}

#[test]
fn retry_and_digest_round_trip() {
    let request = ProjectRequest {
        operation_id: "op-retry".into(),
        operation_kind: ProjectOperationKind::Retry as i32,
        operation_digest: vec![7; 32],
        ..Default::default()
    };
    let decoded = round_trip(&request);
    assert_eq!(decoded.operation_id, "op-retry");
    assert_eq!(decoded.operation_kind, ProjectOperationKind::Retry as i32);
    assert_eq!(decoded.operation_digest, vec![7; 32]);
}

#[test]
fn uncertain_failure_round_trip() {
    let response = ProjectResponse {
        status: ProjectStatus::Uncertain as i32,
        operation_id: "op-uncertain".into(),
        failure: Some(ProjectFailure {
            kind: ProjectFailureKind::UncertainCommit as i32,
            message: "commit outcome unknown".into(),
            writes_stopped: true,
        }),
        ..Default::default()
    };
    let decoded = round_trip(&response);
    assert_eq!(decoded.status, ProjectStatus::Uncertain as i32);
    let failure = decoded.failure.expect("missing failure");
    assert_eq!(failure.kind, ProjectFailureKind::UncertainCommit as i32);
    assert!(failure.writes_stopped);
    assert_eq!(failure.message, "commit outcome unknown");
}

#[test]
fn fallback_preserves_draft_text_and_receipt() {
    let response = ProjectResponse {
        status: ProjectStatus::UnappliedDraft as i32,
        recovery: Some(ProjectRecovery {
            kind: ProjectRecoveryKind::Fallback as i32,
            preserved_evidence: vec!["journal".into()],
        }),
        recovered_drafts: vec![ProjectDraftSaveRequest {
            block_id: "block-1".into(),
            base_revision: Some(0),
            draft_version: 4,
            text: "INT. ROOM - DAY".into(),
        }],
        draft_receipt: Some(ProjectDraftReceipt {
            block_id: "block-1".into(),
            base_revision: Some(0),
            draft_version: 4,
            journal_generation_id: "journal-1".into(),
            operation_id: "op-fallback".into(),
            operation_digest: vec![9; 32],
        }),
        ..Default::default()
    };
    let decoded = round_trip(&response);
    assert_eq!(
        decoded.recovery.unwrap().kind,
        ProjectRecoveryKind::Fallback as i32
    );
    assert_eq!(decoded.recovered_drafts[0].text, "INT. ROOM - DAY");
    let receipt = decoded.draft_receipt.expect("missing receipt");
    assert_eq!(receipt.base_revision, Some(0));
    assert_eq!(receipt.draft_version, 4);
    assert_eq!(receipt.operation_digest, vec![9; 32]);
}
