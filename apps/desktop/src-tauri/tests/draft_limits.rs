use prost::Message;
use sialki_crdt::MAX_FIELD;
use sialki_desktop::draft_limits::{validate, Limit};
use sialki_proto::v1::*;

#[test]
fn draft_save_roundtrip_validates_exact_and_over_utf8_sizes() {
    let exact = ProjectDraftSaveRequest {
        block_id: "é".repeat(128),
        base_revision: Some(7),
        draft_version: 11,
        text: "🦀".repeat(MAX_FIELD / 4),
    };
    assert_eq!(exact.block_id.len(), 256);
    assert_eq!(exact.text.len(), MAX_FIELD);

    let request = ProjectRequest {
        lifecycle: Some(project_request::Lifecycle::DraftSave(exact)),
        ..Default::default()
    };
    let decoded = ProjectRequest::decode(request.encode_to_vec().as_slice()).unwrap();
    let draft = match decoded.lifecycle {
        Some(project_request::Lifecycle::DraftSave(draft)) => draft,
        _ => panic!("draft save lifecycle did not roundtrip"),
    };

    assert_eq!(draft.block_id.len(), 256);
    assert_eq!(draft.text.len(), MAX_FIELD);
    assert_eq!(draft.base_revision, Some(7));
    assert_eq!(draft.draft_version, 11);
    assert!(validate(std::slice::from_ref(&draft)).is_ok());

    let mut over_id = draft.clone();
    over_id.block_id.push('x');
    assert_eq!(over_id.block_id.len(), 257);
    assert!(matches!(
        validate(std::slice::from_ref(&over_id)),
        Err(Limit::BlockId)
    ));

    let mut over_text = draft;
    over_text.text.push('x');
    assert_eq!(over_text.text.len(), MAX_FIELD + 1);
    assert!(matches!(
        validate(std::slice::from_ref(&over_text)),
        Err(Limit::Text)
    ));
}

#[test]
fn recovered_drafts_roundtrip_count_and_aggregate_limits() {
    let draft = |id: usize, text_len: usize| sialki_proto::v1::ProjectDraftSaveRequest {
        block_id: format!("{id:02}"),
        base_revision: None,
        draft_version: 1,
        text: "x".repeat(text_len),
    };
    let roundtrip = |drafts: Vec<sialki_proto::v1::ProjectDraftSaveRequest>| {
        let response = sialki_proto::v1::ProjectResponse {
            recovered_drafts: drafts,
            ..Default::default()
        };
        let bytes = <sialki_proto::v1::ProjectResponse as prost::Message>::encode_to_vec(&response);
        <sialki_proto::v1::ProjectResponse as prost::Message>::decode(bytes.as_slice())
            .unwrap()
            .recovered_drafts
    };

    assert_eq!(validate(&roundtrip(Vec::new())), Ok(()));
    let count_exact = roundtrip((0..64).map(|id| draft(id, 0)).collect());
    assert_eq!(count_exact.len(), 64);
    assert!(validate(&count_exact).is_ok());

    let count_over = roundtrip((0..65).map(|id| draft(id, 0)).collect());
    assert!(matches!(validate(&count_over), Err(Limit::Count)));

    let max_field = MAX_FIELD;
    let total_limit = 1_048_576_usize;
    let id_bytes = (0..16).map(|id| draft(id, 0).block_id.len()).sum::<usize>();
    let last_text_len = total_limit - 15 * max_field - id_bytes;
    let mut aggregate_exact = (0..15).map(|id| draft(id, max_field)).collect::<Vec<_>>();
    aggregate_exact.push(draft(15, last_text_len));

    let aggregate_exact = roundtrip(aggregate_exact);
    let exact_size = aggregate_exact
        .iter()
        .map(|draft| draft.block_id.len() + draft.text.len())
        .sum::<usize>();
    assert_eq!(exact_size, total_limit);
    assert!(validate(&aggregate_exact).is_ok());

    let mut aggregate_over = aggregate_exact.clone();
    aggregate_over.last_mut().unwrap().text.push('x');
    let aggregate_over = roundtrip(aggregate_over);
    let over_size = aggregate_over
        .iter()
        .map(|draft| draft.block_id.len() + draft.text.len())
        .sum::<usize>();
    assert_eq!(over_size, total_limit + 1);
    assert!(matches!(validate(&aggregate_over), Err(Limit::Total)));
}

use sialki_desktop::draft_limits::VolatileDrafts;

fn volatile_draft(id: &str, text: String) -> ProjectDraftSaveRequest {
    ProjectDraftSaveRequest {
        block_id: id.to_owned(),
        base_revision: Some(1),
        draft_version: 1,
        text,
    }
}

fn full_volatile_drafts() -> VolatileDrafts {
    let mut drafts = VolatileDrafts::default();
    let text_len = 1_048_576 / 64 - 2;
    assert!(text_len <= MAX_FIELD);

    for id in 0..64 {
        assert_eq!(
            drafts.replace(1, volatile_draft(&format!("{id:02}"), "x".repeat(text_len))),
            Ok(())
        );
    }

    assert_eq!(drafts.drafts().len(), 64);
    assert_eq!(
        drafts
            .drafts()
            .iter()
            .map(|draft| draft.block_id.len() + draft.text.len())
            .sum::<usize>(),
        1_048_576
    );
    drafts
}

#[test]
fn volatile_drafts_upsert_exact_block_id_and_preserve_order() {
    let mut drafts = VolatileDrafts::default();
    assert!(drafts.drafts().is_empty());

    assert_eq!(
        drafts.replace(1, volatile_draft("a", "old".to_owned())),
        Ok(())
    );
    let snapshot = drafts.drafts().to_vec();
    assert_eq!(
        drafts.replace(1, volatile_draft(&"x".repeat(257), String::new())),
        Err(Limit::BlockId)
    );
    assert_eq!(drafts.drafts(), snapshot);
    let second = volatile_draft("ab", "second".to_owned());
    assert_eq!(drafts.replace(1, second.clone()), Ok(()));

    let mut replacement = volatile_draft("a", "new".to_owned());
    replacement.base_revision = Some(9);
    replacement.draft_version = 12;
    assert_eq!(drafts.replace(9, replacement.clone()), Ok(()));
    assert_eq!(drafts.drafts(), &[replacement, second]);
}

#[test]
fn volatile_drafts_capacity_replacement_and_failed_replacements_are_atomic() {
    let mut drafts = full_volatile_drafts();
    let mut expected = drafts.drafts().to_vec();

    let mut replacement = drafts.drafts()[17].clone();
    replacement.base_revision = Some(99);
    replacement.draft_version = 100;
    replacement.text = "y".repeat(replacement.text.len());
    assert_eq!(drafts.replace(99, replacement.clone()), Ok(()));
    expected[17] = replacement;
    assert_eq!(drafts.drafts(), expected);
    let snapshot = drafts.drafts().to_vec();

    assert_eq!(
        drafts.replace(1, volatile_draft("64", String::new())),
        Err(Limit::Count)
    );
    assert_eq!(drafts.drafts(), snapshot);

    let mut over_total = snapshot[0].clone();
    over_total.text.push('x');
    assert_eq!(drafts.replace(1, over_total), Err(Limit::Total));
    assert_eq!(drafts.drafts(), snapshot);

    let mut oversized_text = snapshot[0].clone();
    oversized_text.text = "x".repeat(MAX_FIELD + 1);
    assert_eq!(drafts.replace(1, oversized_text), Err(Limit::Text));
    assert_eq!(drafts.drafts(), snapshot);
}

#[test]
fn volatile_drafts_simultaneous_insert_violations_prefer_count_and_preserve_full_state() {
    let mut drafts = full_volatile_drafts();
    let snapshot = drafts.drafts().to_vec();
    let draft = volatile_draft(&"b".repeat(257), "x".repeat(MAX_FIELD + 1));

    assert!(draft.block_id.len() > 256);
    assert!(draft.text.len() > MAX_FIELD);
    assert_eq!(drafts.replace(1, draft), Err(Limit::Count));
    assert_eq!(drafts.drafts(), snapshot);
}

#[test]
fn volatile_drafts_simultaneous_insert_violations_prefer_block_id_and_preserve_state() {
    let mut drafts = VolatileDrafts::default();
    let text_len = 1_048_576 / 64 - 2;

    for id in 0..63 {
        assert_eq!(
            drafts.replace(1, volatile_draft(&format!("{id:02}"), "x".repeat(text_len))),
            Ok(())
        );
    }

    let snapshot = drafts.drafts().to_vec();
    let draft = volatile_draft(&"b".repeat(257), "x".repeat(MAX_FIELD + 1));
    let candidate_total = snapshot
        .iter()
        .map(|draft| draft.block_id.len() + draft.text.len())
        .sum::<usize>()
        + draft.block_id.len()
        + draft.text.len();

    assert!(candidate_total > 1_048_576);
    assert_eq!(drafts.replace(1, draft), Err(Limit::BlockId));
    assert_eq!(drafts.drafts(), snapshot);
}

#[test]
fn volatile_drafts_simultaneous_replacement_violations_prefer_text_and_preserve_full_state() {
    let mut drafts = full_volatile_drafts();
    let snapshot = drafts.drafts().to_vec();
    let mut replacement = snapshot[23].clone();
    let old_len = replacement.block_id.len() + replacement.text.len();
    replacement.text = "x".repeat(MAX_FIELD + 1);
    let candidate_total = 1_048_576 - old_len + replacement.block_id.len() + replacement.text.len();

    assert!(replacement.text.len() > MAX_FIELD);
    assert!(candidate_total > 1_048_576);
    assert_eq!(drafts.replace(1, replacement), Err(Limit::Text));
    assert_eq!(drafts.drafts(), snapshot);
}

#[test]
fn replay_and_conflicts() {
    let mut s = VolatileDrafts::default();
    let a = volatile_draft("a", "x".into());
    assert_eq!(s.replace(1, a.clone()), Ok(()));
    assert_eq!(s.replace(9, a.clone()), Ok(()));
    let mut b = a.clone();
    b.base_revision = Some(0);
    b.draft_version = 2;
    assert_eq!(s.replace(1, b), Err(Limit::RevisionConflict));
    assert_eq!(s.drafts(), std::slice::from_ref(&a));
    let mut older = a.clone();
    older.base_revision = Some(0);
    older.draft_version = 2;
    assert_eq!(s.replace(0, older), Err(Limit::DraftConflict));
    let mut b = a.clone();
    b.draft_version = u64::MAX;
    assert_eq!(s.replace(1, b.clone()), Ok(()));
    assert_eq!(s.replace(1, a), Err(Limit::DraftConflict));
    let mut c = b.clone();
    c.text.push('y');
    assert_eq!(s.replace(1, c), Err(Limit::DraftConflict));
    assert_eq!(s.drafts(), &[b]);
}

#[test]
fn metadata_base_zero_and_stale_insert() {
    let mut drafts = VolatileDrafts::default();
    let mut bad = volatile_draft("", String::new());
    assert_eq!(drafts.replace(0, bad.clone()), Err(Limit::InvalidRequest));
    bad.block_id = "a".into();
    bad.base_revision = None;
    assert_eq!(drafts.replace(0, bad.clone()), Err(Limit::InvalidRequest));
    bad.base_revision = Some(0);
    bad.draft_version = 0;
    assert_eq!(drafts.replace(0, bad), Err(Limit::InvalidRequest));
    assert!(drafts.drafts().is_empty());

    let mut zero = volatile_draft("a", "x".into());
    zero.base_revision = Some(0);
    assert_eq!(drafts.replace(0, zero.clone()), Ok(()));
    let state = drafts.drafts().to_vec();
    let mut stale = volatile_draft("b", String::new());
    stale.base_revision = Some(0);
    assert_eq!(drafts.replace(1, stale), Err(Limit::RevisionConflict));
    assert_eq!(drafts.replace(1, zero), Ok(()));
    assert_eq!(drafts.drafts(), state);
}

use sialki_desktop::draft_limits::{classify_recovered, RecoveryBase};

fn recovered_draft(
    id: &str,
    base_revision: Option<u64>,
    draft_version: u64,
) -> ProjectDraftSaveRequest {
    ProjectDraftSaveRequest {
        block_id: id.to_owned(),
        base_revision,
        draft_version,
        text: format!("text:{id}"),
    }
}

#[test]
fn classify_recovered_roundtrip_preserves_parallel_mixed_bases_without_mutation() {
    let drafts = vec![
        recovered_draft("fallback", Some(9), 1),
        recovered_draft("stale", Some(6), 2),
        recovered_draft("current", Some(7), 3),
        recovered_draft("quarantine", Some(8), 4),
    ];
    let response = ProjectResponse {
        recovered_drafts: drafts,
        ..Default::default()
    };
    let decoded = ProjectResponse::decode(response.encode_to_vec().as_slice()).unwrap();
    let recovered = decoded.recovered_drafts;
    let snapshot = recovered.clone();

    assert_eq!(
        classify_recovered(7, &recovered),
        Ok(vec![
            RecoveryBase::Future,
            RecoveryBase::Stale,
            RecoveryBase::Current,
            RecoveryBase::Future,
        ])
    );
    assert_eq!(recovered, snapshot);
}

#[test]
fn classify_recovered_rejects_invalid_metadata_then_duplicate_ids() {
    for invalid in [
        recovered_draft("", Some(2), 1),
        recovered_draft("absent-base", None, 1),
        recovered_draft("zero-version", Some(2), 0),
    ] {
        assert!(matches!(
            classify_recovered(2, std::slice::from_ref(&invalid)),
            Err(Limit::InvalidRequest)
        ));
    }

    let duplicate = recovered_draft("same-id", Some(2), 1);
    assert!(matches!(
        classify_recovered(2, &[duplicate.clone(), duplicate]),
        Err(Limit::DraftConflict)
    ));

    let mut different = recovered_draft("same-id", Some(1), 9);
    different.text = "different".into();
    assert!(matches!(
        classify_recovered(2, &[recovered_draft("same-id", Some(2), 1), different]),
        Err(Limit::DraftConflict)
    ));
}

#[test]
fn classify_recovered_checks_sizes_then_metadata_before_each_duplicate_check() {
    let oversized = recovered_draft(&"x".repeat(257), None, 0);
    assert!(matches!(
        classify_recovered(
            2,
            &[
                recovered_draft("duplicate", Some(2), 1),
                recovered_draft("duplicate", Some(2), 1),
                oversized,
            ]
        ),
        Err(Limit::BlockId)
    ));

    let duplicate = recovered_draft("invalid-duplicate", Some(2), 1);
    let mut invalid_duplicate = duplicate.clone();
    invalid_duplicate.draft_version = 0;
    assert!(matches!(
        classify_recovered(2, &[duplicate, invalid_duplicate]),
        Err(Limit::InvalidRequest)
    ));
}

#[test]
fn classify_recovered_empty_and_zero_max_boundaries() {
    let empty: [ProjectDraftSaveRequest; 0] = [];
    assert_eq!(classify_recovered(0, &empty), Ok(Vec::new()));
    assert_eq!(classify_recovered(u64::MAX, &empty), Ok(Vec::new()));

    let zero_revision = vec![
        recovered_draft("zero", Some(0), 1),
        recovered_draft("max", Some(u64::MAX), u64::MAX),
    ];
    let snapshot = zero_revision.clone();
    assert_eq!(
        classify_recovered(0, &zero_revision),
        Ok(vec![RecoveryBase::Current, RecoveryBase::Future])
    );
    assert_eq!(zero_revision, snapshot);

    let max_revision = vec![
        recovered_draft("zero", Some(0), u64::MAX),
        recovered_draft("max", Some(u64::MAX), 1),
    ];
    assert_eq!(
        classify_recovered(u64::MAX, &max_revision),
        Ok(vec![RecoveryBase::Stale, RecoveryBase::Current])
    );

    let zero_version = recovered_draft("zero-version", Some(u64::MAX), 0);
    assert_eq!(
        classify_recovered(u64::MAX, std::slice::from_ref(&zero_version)),
        Err(Limit::InvalidRequest)
    );
}

#[test]
fn reopened_project_rejects_delayed_operations() {
    use sialki_desktop::draft_limits::DraftSessions;
    assert!(matches!(
        DraftSessions::new(String::new()),
        Err(Limit::InvalidRequest)
    ));
    let mut owner = DraftSessions::new("p".into()).unwrap();
    let live = ProjectDraftSaveRequest {
        block_id: "a".into(),
        base_revision: Some(7),
        draft_version: 1,
        text: "saved".into(),
    };
    let old = owner.open().unwrap();
    owner.replace("p", &old, 7, live.clone()).unwrap();
    assert_eq!(owner.open(), Err(Limit::SessionConflict));
    owner.close("p", &old).unwrap();
    assert_eq!(owner.drafts("p", &old), Err(Limit::SessionConflict));
    assert_eq!(
        owner.replace("p", &old, 7, live.clone()),
        Err(Limit::SessionConflict)
    );
    assert_eq!(owner.close("p", &old), Err(Limit::SessionConflict));
    let new = owner.open().unwrap();
    assert_ne!(old, new);
    let mut changed = live.clone();
    changed.draft_version += 1;
    for (p, s) in [
        ("p", old.as_str()),
        ("p", ""),
        ("P", new.as_str()),
        ("", new.as_str()),
    ] {
        assert_eq!(owner.drafts(p, s), Err(Limit::SessionConflict));
        assert_eq!(
            owner.replace(p, s, 7, live.clone()),
            Err(Limit::SessionConflict)
        );
        assert_eq!(
            owner.replace(p, s, 7, changed.clone()),
            Err(Limit::SessionConflict)
        );
        assert_eq!(owner.close(p, s), Err(Limit::SessionConflict));
    }
    assert_eq!(owner.drafts("p", &new).unwrap(), &[live]);
    owner.replace("p", &new, 7, changed).unwrap();
    owner.close("p", &new).unwrap();
}
