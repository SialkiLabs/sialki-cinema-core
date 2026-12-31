use super::{field, CrdtError, Result, MAX_BLOB, MAX_FIELD, MAX_REQUEST};
use prost::{
    encoding::{decode_key, decode_varint, WireType::*},
    Message,
};
use sialki_proto::v1::ProjectRequest;

#[derive(Clone, Copy)]
enum Scope {
    Root,
    Create,
    Open,
    Close,
    Reconcile,
    Commit,
    Save,
    Clear,
    Recover,
    Receipt,
    Studio,
    Point,
}

/// Check resource limits only. This grants no authority to apply a request.
pub fn decode(raw: &[u8]) -> Result<ProjectRequest> {
    if raw.len() > MAX_REQUEST {
        return Err(CrdtError::FieldLimit);
    }
    scan(Scope::Root, raw)?;
    ProjectRequest::decode(raw).map_err(|_| CrdtError::Envelope)
}

/// Validate only draft operation identity. Retry still requires matching evidence.
pub fn decode_draft(raw: &[u8]) -> Result<ProjectRequest> {
    use sialki_proto::v1::{project_request::Lifecycle::*, ProjectOperationKind};
    let req = decode(raw)?;
    if !matches!(req.lifecycle, Some(DraftSave(_) | DraftClear(_)))
        || req.operation_id.is_empty()
        || !req
            .operation_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(CrdtError::Envelope);
    }
    match ProjectOperationKind::try_from(req.operation_kind) {
        Ok(ProjectOperationKind::New) if req.operation_digest.is_empty() => Ok(req),
        Ok(ProjectOperationKind::Retry) if req.operation_digest.len() == 32 => Ok(req),
        _ => Err(CrdtError::Envelope),
    }
}

/// Bind decoded content only. A matching retry still needs a stored receipt.
pub fn bind_draft(raw: &[u8]) -> Result<(ProjectRequest, [u8; 32])> {
    use sha2::{Digest, Sha256};
    use sialki_proto::v1::project_request::Lifecycle::*;
    fn bytes(h: &mut Sha256, value: &[u8]) {
        h.update((value.len() as u64).to_be_bytes());
        h.update(value);
    }
    fn revision(h: &mut Sha256, value: Option<u64>) {
        h.update([u8::from(value.is_some())]);
        if let Some(n) = value {
            h.update(n.to_be_bytes());
        }
    }
    let req = decode_draft(raw)?;
    let mut h = Sha256::new();
    h.update(b"sialki.draft.v1\0");
    bytes(&mut h, req.project_id.as_bytes());
    revision(&mut h, req.expected_revision);
    match &req.lifecycle {
        Some(DraftSave(d)) => {
            h.update([1]);
            bytes(&mut h, d.block_id.as_bytes());
            revision(&mut h, d.base_revision);
            h.update(d.draft_version.to_be_bytes());
            bytes(&mut h, d.text.as_bytes());
        }
        Some(DraftClear(d)) => {
            h.update([2]);
            bytes(&mut h, d.block_id.as_bytes());
            h.update(d.draft_version.to_be_bytes());
            h.update([u8::from(d.covered_by.is_some())]);
            if let Some(r) = &d.covered_by {
                bytes(&mut h, r.project_id.as_bytes());
                revision(&mut h, r.revision);
                for id in [&r.generation_id, &r.commit_record_id, &r.operation_id] {
                    bytes(&mut h, id.as_bytes());
                }
                bytes(&mut h, &r.operation_digest);
            }
        }
        _ => return Err(CrdtError::Envelope),
    }
    let digest: [u8; 32] = h.finalize().into();
    if !req.operation_digest.is_empty() && req.operation_digest != digest {
        return Err(CrdtError::Envelope);
    }
    Ok((req, digest))
}

fn scan(scope: Scope, mut bytes: &[u8]) -> Result<()> {
    use CrdtError::Envelope;
    use Scope::*;
    let mut seen = 0u32;
    let mut points = 0;
    while !bytes.is_empty() {
        let (tag, wire) = decode_key(&mut bytes).map_err(|_| Envelope)?;
        if matches!((scope, tag), (Studio, 7)) {
            points += 1;
            if points > 256 {
                return Err(CrdtError::FieldLimit);
            }
        } else {
            // All lifecycle variants share one slot.
            let slot = if matches!(scope, Root) && tag >= 10 {
                10
            } else {
                tag
            };
            let bit = 1u32.checked_shl(slot).ok_or(Envelope)?;
            if seen & bit != 0 {
                return Err(Envelope);
            }
            seen |= bit;
        }
        if wire == Varint {
            let maximum = match (scope, tag) {
                (Open, 2) | (Recover, 1) => 1,
                (Root, 2) | (Commit, 1) | (Point, 2) => i32::MAX as u64,
                (Studio, 5) => u32::MAX as u64,
                (Root, 4) | (Save, 2 | 3) | (Clear, 2) | (Receipt, 2) => u64::MAX,
                _ => return Err(Envelope),
            };
            if decode_varint(&mut bytes).map_err(|_| Envelope)? > maximum {
                return Err(Envelope);
            }
            continue;
        }
        if wire != LengthDelimited {
            return Err(Envelope);
        }
        let limit = match (scope, tag) {
            (Root, 10..=17) => {
                let child = [Create, Open, Close, Reconcile, Commit, Save, Clear, Recover]
                    [tag as usize - 10];
                scan(child, field(&mut bytes, MAX_REQUEST)?)?;
                continue;
            }
            (Commit, 2) => {
                scan(Studio, field(&mut bytes, MAX_REQUEST)?)?;
                continue;
            }
            (Clear, 3) => {
                scan(Receipt, field(&mut bytes, MAX_REQUEST)?)?;
                continue;
            }
            (Studio, 7) => {
                scan(Point, field(&mut bytes, 33)?)?;
                continue;
            }
            (Root, 1 | 5 | 6)
            | (Create | Open | Reconcile | Save | Clear, 1)
            | (Receipt, 1 | 3..=5) => 256,
            (Root, 3) | (Reconcile, 2) | (Receipt, 6) => 32,
            (Save, 4) => MAX_FIELD,
            (Studio, 1) => 96,
            (Studio, 2 | 9) => MAX_BLOB,
            (Studio, 3) => 64,
            (Studio, 4) => 128,
            (Studio, 8) => 16,
            (Point, 1) => 20,
            _ => return Err(Envelope),
        };
        field(&mut bytes, limit)?;
    }
    if matches!(scope, Root) && seen & (1 << 10) == 0 {
        return Err(Envelope);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sialki_proto::v1::{
        project_request::Lifecycle::*, ProjectCommitRequest, ProjectDraftSaveRequest, StudioPoint,
        StudioRequest,
    };
    #[test]
    fn draft_binding() {
        use sialki_proto::v1::ProjectOperationKind::{New, Retry};
        let mut req = ProjectRequest {
            operation_id: "a".into(),
            operation_kind: New as i32,
            lifecycle: Some(DraftSave(Default::default())),
            ..Default::default()
        };
        let digest = |r: &ProjectRequest| bind_draft(&r.encode_to_vec()).unwrap().1;
        let first = digest(&req);
        req.expected_revision = Some(0);
        assert_ne!(first, digest(&req));
        req.expected_revision = None;
        req.operation_id = "b".into();
        req.session_id = "s".into();
        req.operation_kind = Retry as i32;
        req.operation_digest = first.to_vec();
        assert_eq!(first, digest(&req));
        req.project_id = "p".into();
        assert!(bind_draft(&req.encode_to_vec()).is_err());
        req.project_id.clear();
        if let Some(DraftSave(d)) = &mut req.lifecycle {
            d.base_revision = Some(0);
        }
        assert!(bind_draft(&req.encode_to_vec()).is_err());
        req.operation_kind = New as i32;
        req.operation_digest.clear();
        req.lifecycle = Some(DraftClear(Default::default()));
        let absent = digest(&req);
        assert_ne!(first, absent);
        let mut previous = absent;
        for (a, b) in [("", ""), ("ab", "c"), ("a", "bc")] {
            if let Some(DraftClear(d)) = &mut req.lifecycle {
                let r = d.covered_by.get_or_insert_default();
                r.generation_id = a.into();
                r.commit_record_id = b.into();
            }
            let current = digest(&req);
            assert_ne!(previous, current);
            previous = current;
        }
    }

    #[test]
    fn draft_identity() {
        use sialki_proto::v1::ProjectOperationKind::{New, Retry};
        for lifecycle in [
            DraftSave(Default::default()),
            DraftClear(Default::default()),
        ] {
            let mut req = ProjectRequest {
                operation_id: "Az9_".repeat(64),
                lifecycle: Some(lifecycle),
                ..Default::default()
            };
            for kind in [-1, 0, New as i32, Retry as i32, 3, i32::MAX] {
                req.operation_kind = kind;
                for len in [0, 1, 31, 32, 33] {
                    req.operation_digest = vec![7; len];
                    let result = decode_draft(&req.encode_to_vec());
                    if (kind == New as i32 && len == 0) || (kind == Retry as i32 && len == 32) {
                        assert_eq!(result.unwrap(), req);
                    } else {
                        assert!(result.is_err());
                    }
                }
            }
            req.operation_kind = New as i32;
            req.operation_digest.clear();
            for id in ["", "a b", "a\0", "é", ".", &"a".repeat(257)] {
                req.operation_id = id.into();
                assert!(decode_draft(&req.encode_to_vec()).is_err());
            }
            req.operation_id = "-".into();
            assert!(decode_draft(&req.encode_to_vec()).is_ok());
            req.lifecycle = Some(Close(Default::default()));
            assert!(decode_draft(&req.encode_to_vec()).is_err());
        }
    }

    #[test]
    fn draft_boundaries() {
        let mut req = ProjectRequest {
            expected_revision: Some(0),
            operation_digest: vec![0; 32],
            lifecycle: Some(DraftSave(ProjectDraftSaveRequest {
                block_id: "a".repeat(256),
                text: "é".repeat(MAX_FIELD / 2),
                ..Default::default()
            })),
            ..Default::default()
        };
        assert_eq!(decode(&req.encode_to_vec()).unwrap(), req);
        req.operation_digest.push(0);
        assert!(decode(&req.encode_to_vec()).is_err());
        req.operation_digest.pop();
        if let Some(DraftSave(d)) = &mut req.lifecycle {
            d.text.push('x');
        }
        assert!(decode(&req.encode_to_vec()).is_err());
    }
    #[test]
    fn repeated_children() {
        for count in [256, 257] {
            let req = ProjectRequest {
                lifecycle: Some(Commit(ProjectCommitRequest {
                    studio: Some(StudioRequest {
                        points: vec![StudioPoint::default(); count],
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            };
            assert_eq!(decode(&req.encode_to_vec()).is_ok(), count == 256);
        }
    }
    #[test]
    fn strict_frames() {
        for tag in 10u8..=17 {
            let mut raw = vec![];
            prost::encoding::encode_key(tag.into(), LengthDelimited, &mut raw);
            raw.push(0);
            assert!(decode(&raw).is_ok());
            assert!(decode(&raw.repeat(2)).is_err());
        }
        for raw in [
            &[][..],
            &[98, 0, 82, 0],
            &[98, 0, 8, 1],
            &[98, 0, 58, 0],
            &[82, 1],
            &[82, 4, 10, 0, 10, 0],
            &[98, 0, 32, 128],
            &[130, 1, 4, 26, 2, 50, 33],
            &[98, 0, 10, 1, 255],
        ] {
            assert!(decode(raw).is_err(), "{raw:?}");
        }
        assert!(matches!(
            decode(&vec![0; MAX_REQUEST + 1]),
            Err(CrdtError::FieldLimit)
        ));
    }
}
