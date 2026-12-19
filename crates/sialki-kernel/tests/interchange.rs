//! Clean room tests for round trip loss classification (I-16) and the
//! declared pagination ESTIMATE discipline.

use sialki_kernel::gates::fdx::ingest_fdx;
use sialki_kernel::gates::fountain::parse_fountain;
use sialki_kernel::gates::paginator::{check_pagination, estimate_pages, pagination_profile};
use sialki_kernel::gates::report::Status;
use sialki_kernel::gates::roundtrip::{check_roundtrip, classify_roundtrip, Classification};

const MINIMAL_FDX: &[u8] = concat!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
    "<FinalDraft Type=\"Screenplay\" Version=\"5\">\n<Content>\n",
    "<Paragraph Type=\"Scene Heading\"><Text>INT. ROOM - DAY</Text></Paragraph>\n",
    "<Paragraph Type=\"Action\"><Text>A enters.</Text></Paragraph>\n",
    "<Paragraph Type=\"Transition\"><Text>CUT TO:</Text></Paragraph>\n",
    "</Content>\n</FinalDraft>\n",
)
.as_bytes();

const MATCHED_FOUNTAIN: &[u8] = b"INT. ROOM - DAY\n\nA enters.\n\n> CUT TO:\n";

#[test]
fn roundtrip_identical_streams_preserved() {
    let source = parse_fountain(MATCHED_FOUNTAIN).unwrap();
    let target = ingest_fdx(MINIMAL_FDX).unwrap();
    let pairs = classify_roundtrip(&source, &target);
    assert_eq!(pairs.len(), 3);
    assert!(pairs
        .iter()
        .all(|(c, _)| *c == Classification::Preserved));
    let findings = check_roundtrip(&source, &target);
    assert_eq!(findings[0].rule, "I-16");
    assert_eq!(findings[0].status, Status::Pass);
    assert!(findings[0].message.contains("LOST=0"));
    assert!(findings[0]
        .message
        .contains("round-trip counts PRESERVED=3 TRANSFORMED_WITH_MAP=0 LOST=0"));
}

#[test]
fn roundtrip_documented_map_transforms_not_losses() {
    let source = parse_fountain(b"INT. ROOM - DAY\n\nA  enters.\n\nALICE\nHello.\n").unwrap();
    let target = parse_fountain(b"int. room - day\n\nA enters.\n\n@alice\nHello.\n").unwrap();
    let pairs = classify_roundtrip(&source, &target);
    let transformed = pairs
        .iter()
        .filter(|(c, _)| *c == Classification::TransformedWithMap)
        .count();
    let preserved = pairs
        .iter()
        .filter(|(c, _)| *c == Classification::Preserved)
        .count();
    assert_eq!(transformed, 3);
    assert_eq!(preserved, 1);
    assert!(!pairs.iter().any(|(c, _)| *c == Classification::Lost));
    assert_eq!(check_roundtrip(&source, &target)[0].status, Status::Pass);
}

#[test]
fn roundtrip_action_casefold_is_not_admitted() {
    let source = parse_fountain(b"INT. ROOM - DAY\n\nA ENTERS.\n").unwrap();
    let target = parse_fountain(b"INT. ROOM - DAY\n\na enters.\n").unwrap();
    assert_eq!(check_roundtrip(&source, &target)[0].status, Status::Fail);
}

#[test]
fn roundtrip_deletion_and_insertion_are_losses() {
    let source = parse_fountain(MATCHED_FOUNTAIN).unwrap();
    let shorter = parse_fountain(b"INT. ROOM - DAY\n\nA enters.\n").unwrap();
    assert_eq!(check_roundtrip(&source, &shorter)[0].status, Status::Fail);
    let longer_src = [MATCHED_FOUNTAIN, b"\nExtra action line.\n"].concat();
    let longer = parse_fountain(&longer_src).unwrap();
    assert_eq!(check_roundtrip(&source, &longer)[0].status, Status::Fail);
}

#[test]
fn roundtrip_dual_side_is_never_folded() {
    let source = parse_fountain(b"ALICE\nYou came back.\n\nBOB^\nI never left.\n").unwrap();
    let target = parse_fountain(b"ALICE\nYou came back.\n\nBOB\nI never left.\n").unwrap();
    assert_eq!(check_roundtrip(&source, &target)[0].status, Status::Fail);
}

#[test]
fn roundtrip_unequal_replace_widths_pair_by_offset() {
    let source = parse_fountain(b"INT. ROOM - DAY\n\nA enters.\n").unwrap();
    let target = parse_fountain(b"int. room - day\n").unwrap();
    let pairs = classify_roundtrip(&source, &target);
    assert_eq!(pairs[0].0, Classification::TransformedWithMap);
    assert_eq!(pairs[1].0, Classification::Lost);
    let findings = check_roundtrip(&source, &target);
    assert_eq!(findings[0].status, Status::Fail);
    assert!(findings[0].message.contains("LOST=1"));
    assert!(findings[0].evidence[0].starts_with("action:L"));
}

#[test]
fn paginator_explicit_breaks_and_estimate_discipline() {
    let parsed =
        parse_fountain(b"INT. A - DAY\n\nA enters.\n\n===\n\nINT. B - NIGHT\n\nB leaves.\n")
            .unwrap();
    let (pages, basis) = estimate_pages(&parsed);
    assert_eq!(pages, 2);
    assert!(basis.contains("Explicit"));
    let findings = check_pagination(&parsed);
    assert!(findings.iter().all(|f| f.status == Status::Pass));
    assert!(findings.iter().any(|f| f.message.contains("ESTIMATE pages=2")));
    assert!(findings
        .iter()
        .any(|f| f.message.contains("not measured table-read or media timing")));
    let profile = pagination_profile();
    let profile_id = format!(
        "{}@{}",
        profile["profile_id"].as_str().unwrap(),
        profile["profile_version"].as_str().unwrap()
    );
    assert!(findings
        .iter()
        .any(|f| f.evidence.contains(&profile_id)));
}

#[test]
fn paginator_long_source_and_empty_source() {
    let long_action = [
        b"INT. ROOM - DAY\n\n".to_vec(),
        vec![b"Line of action.".to_vec(); 120].join(b"\n".as_slice()),
        b"\n".to_vec(),
    ]
    .concat();
    let (pages, _) = estimate_pages(&parse_fountain(&long_action).unwrap());
    assert_eq!(pages, 3);
    let (empty_pages, _) = estimate_pages(&parse_fountain(b"").unwrap());
    assert_eq!(empty_pages, 1);
}