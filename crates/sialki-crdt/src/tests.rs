use super::*;
use Edit::*;

fn seed() -> Document {
    let mut d = Document::new(1).unwrap();
    d.commit(&[
        Title {
            key: "Title",
            value: "Lake House",
        },
        Insert {
            index: 0,
            source: "INT. ROOM - DAY\n\nSam opens the door.\n",
        },
        Insert {
            index: 1,
            source: "ALICE",
        },
        Insert {
            index: 2,
            source: "Stay.",
        },
    ])
    .unwrap();
    d
}

#[test]
fn isolated_candidate_round_trip_preserves_base_and_history() {
    let original = seed();
    let before = original.fountain().to_owned();
    let past = original.frontiers();
    let vector = original.vector();
    let mut candidate = Document::restore(1, &original.snapshot().unwrap()).unwrap();
    candidate
        .commit(&[Insert {
            index: 3,
            source: "New.",
        }])
        .unwrap();
    assert_eq!(original.fountain(), before);
    assert_eq!(original.vector(), vector);
    let changed = candidate.fountain().to_owned();
    assert_ne!(changed, before);
    let mut reopened = Document::restore(1, &candidate.snapshot().unwrap()).unwrap();
    assert_eq!(reopened.fountain(), changed);
    assert_eq!(reopened.checkout(&past).unwrap(), before);
    reopened
        .commit(&[Insert {
            index: 4,
            source: "Again.",
        }])
        .unwrap();
    let restored = Document::restore(1, &reopened.snapshot().unwrap()).unwrap();
    assert_eq!(restored.fountain(), reopened.fountain());
    assert_eq!(restored.checkout(&past).unwrap(), before);
}

#[test]
fn round_trip_and_checkout() {
    let mut d = seed();
    let past = d.frontiers();
    let before = d.fountain().to_owned();
    let mut b = Document::restore(2, &d.snapshot().unwrap()).unwrap();
    assert_eq!(b.fountain(), before);
    let v = decode_vector(&encode_vector(&b.vector()).unwrap()).unwrap();
    d.commit(&[Splice {
        id: d.block_id(2).unwrap(),
        at: 4,
        delete: 1,
        insert: " 🌊!",
    }])
    .unwrap();
    b.sync(&d.updates(&v).unwrap()).unwrap();
    assert_eq!(b.checkout(&past).unwrap(), before);
    assert_eq!(b.fountain(), d.fountain());
    assert!(b.fountain().ends_with("Stay 🌊!\n"));
    assert_eq!(b.vector(), d.vector());
    assert!(d.fork(1).is_err());
}

#[test]
fn concurrent_delta_permutations() {
    let d = seed();
    let mut a = d.fork(2).unwrap();
    let mut b = d.fork(3).unwrap();
    let mut c = d.fork(4).unwrap();
    let line = d.block_id(2).unwrap();
    a.commit(&[
        Title {
            key: "Author",
            value: "Ann",
        },
        Insert {
            index: 3,
            source: "EXT. LAKE - DAY",
        },
        Splice {
            id: line.clone(),
            at: 0,
            delete: 0,
            insert: "Please ",
        },
        Move {
            id: d.block_id(0).unwrap(),
            to: 3,
        },
    ])
    .unwrap();
    b.commit(&[
        Title {
            key: "Title",
            value: "Lake House II",
        },
        Insert {
            index: 0,
            source: "INT. CAR - DAY",
        },
        Splice {
            id: line,
            at: 4,
            delete: 0,
            insert: " here",
        },
    ])
    .unwrap();
    c.commit(&[Splice {
        id: d.block_id(1).unwrap(),
        at: 0,
        delete: 5,
        insert: "TOM",
    }])
    .unwrap();
    let delta_a = a.updates(&d.vector()).unwrap();
    let delta_b = b.updates(&d.vector()).unwrap();
    a.sync(&delta_b).unwrap();
    b.sync(&delta_a).unwrap();
    assert_eq!(a.fountain().as_bytes(), b.fountain().as_bytes());
    let expected = a.fountain().to_owned();
    a.sync(&delta_b).unwrap();
    assert_eq!(a.fountain(), expected);
    for part in [
        "Please Stay here.",
        "Author: Ann",
        "Title: Lake House II",
        "INT. CAR",
        "EXT. LAKE",
        "INT. ROOM",
    ] {
        assert!(expected.contains(part), "{expected}");
    }
    let mut other = d.fork(5).unwrap();
    other.merge(&c).unwrap();
    other.sync(&delta_b).unwrap();
    other.sync(&delta_a).unwrap();
    c.merge(&a).unwrap();
    assert_eq!(other.fountain(), c.fountain());
    assert_eq!(other.vector(), c.vector());
    assert!(c.fountain().contains("TOM"));
}

fn unchanged(d: &mut Document, bytes: &[u8], expected: CrdtError) {
    let old = (
        d.fountain().to_owned(),
        d.vector(),
        d.frontiers(),
        d.snapshot().unwrap(),
    );
    assert_eq!(d.sync(bytes), Err(expected));
    assert_eq!(
        old,
        (
            d.fountain().to_owned(),
            d.vector(),
            d.frontiers(),
            d.snapshot().unwrap()
        )
    );
}

fn reject_both_forms(raw: &LoroDoc, live: &mut Document) {
    raw.commit();
    let update = raw.export(ExportMode::updates(&live.vector())).unwrap();
    unchanged(
        live,
        &wire::seal(wire::UPDATE, &update).unwrap(),
        InvalidDocument,
    );
    let snapshot = raw.export(ExportMode::Snapshot).unwrap();
    assert!(matches!(
        Document::restore(9, &wire::seal(wire::SNAPSHOT, &snapshot).unwrap()),
        Err(InvalidDocument)
    ));
}

#[test]
fn body_cannot_become_metadata() {
    let mut d = Document::new(1).unwrap();
    let before = d.snapshot().unwrap();
    for source in [
        "Title: Example\n\nAction.",
        "\u{feff}\n \t\nAuthor: Someone",
        &format!("{}: Long key", "A".repeat(65)),
    ] {
        assert_eq!(
            d.commit(&[Insert { index: 0, source }]),
            Err(InvalidDocument)
        );
        assert_eq!(d.snapshot().unwrap(), before);
    }
    assert_eq!(
        d.commit(&[Title {
            key: "Title",
            value: " Lost whitespace "
        }]),
        Err(InvalidDocument)
    );
    d.commit(&[Insert {
        index: 0,
        source: "!Title: Example\n\nAction.",
    }])
    .unwrap();
    let before = d.snapshot().unwrap();
    let id = d.block_id(0).unwrap();
    assert_eq!(
        d.commit(&[Splice {
            id,
            at: 0,
            delete: 1,
            insert: ""
        }]),
        Err(InvalidDocument)
    );
    assert_eq!(d.snapshot().unwrap(), before);
    // The explicit separator makes the same text safe inside the body.
    d.commit(&[
        Title {
            key: "Title",
            value: "Lake 🌊",
        },
        Insert {
            index: 0,
            source: "Title: Example",
        },
    ])
    .unwrap();
    assert!(d
        .fountain()
        .starts_with("Title: Lake 🌊\n\nTitle: Example\n"));
}

#[test]
fn remote_body_cannot_become_metadata() {
    let mut live = Document::new(1).unwrap();
    live.commit(&[Insert {
        index: 0,
        source: "Action.",
    }])
    .unwrap();
    let raw = live.doc.fork();
    raw.set_peer_id(2).unwrap();
    raw.get_movable_list("blocks")
        .insert_container(0, LoroText::new())
        .unwrap()
        .insert(0, "Title: Example\n")
        .unwrap();
    reject_both_forms(&raw, &mut live);
}

#[test]
fn imported_titles_must_be_mergeable_text() {
    let mut live = seed();
    for kind in 0..3 {
        let raw = live.doc.fork();
        raw.set_peer_id(2).unwrap();
        let titles = raw.get_map("title");
        match kind {
            0 => titles.insert("Author", "Sam").unwrap(),
            1 => {
                titles
                    .insert_container("Author", LoroText::new())
                    .unwrap()
                    .insert(0, "Sam")
                    .unwrap();
            }
            _ => {
                titles.ensure_mergeable_list("Author").unwrap();
            }
        }
        reject_both_forms(&raw, &mut live);
    }
}

#[test]
fn checkout_requires_distinct_causally_minimal_ids() {
    let base = seed();
    let ancestor = base.frontiers().iter().next().unwrap();
    let mut left = base.fork(2).unwrap();
    left.commit(&[Insert {
        index: 0,
        source: "Rain.",
    }])
    .unwrap();
    let descendant = left.frontiers().iter().next().unwrap();
    let before = left.snapshot().unwrap();
    assert_eq!(
        left.checkout_ids(&[ancestor, ancestor]),
        Err(InvalidFrontiers)
    );
    let mut redundant = left.frontiers();
    redundant.push(ancestor);
    assert_eq!(left.checkout(&redundant), Err(InvalidFrontiers));
    assert_eq!(
        left.checkout_ids(&[descendant, ancestor]),
        Err(InvalidFrontiers)
    );
    assert_eq!(left.checkout_ids(&[ancestor]).unwrap(), base.fountain());
    assert_eq!(left.snapshot().unwrap(), before);
    let mut right = base.fork(3).unwrap();
    right
        .commit(&[Insert {
            index: 0,
            source: "Sun.",
        }])
        .unwrap();
    left.merge(&right).unwrap();
    let heads: Vec<_> = left.frontiers().iter().collect();
    assert_eq!(heads.len(), 2);
    assert_eq!(left.checkout_ids(&heads).unwrap(), left.fountain());
}

#[test]
fn rejects_wire_damage_without_mutation() {
    let mut d = seed();
    let good = d.updates(&VersionVector::default()).unwrap();
    for (index, error) in [
        (0, Envelope),
        (4, Version),
        (5, Envelope),
        (6, Integrity),
        (good.len() - 1, Integrity),
    ] {
        let mut bad = good.clone();
        bad[index] ^= 1;
        unchanged(&mut d, &bad, error);
    }
    unchanged(&mut d, &good[..12], Envelope);
    unchanged(&mut d, &vec![0; MAX_BLOB + 1], BlobLimit);
    for bytes in [b"junk".as_slice(), &good[38..good.len() - 1], &[]] {
        unchanged(&mut d, &wire::seal(wire::UPDATE, bytes).unwrap(), Codec);
    }
    assert!(Document::restore(9, &good).is_err());
    assert!(Document::restore(9, &vec![0; MAX_BLOB + 1]).is_err());
    let snapshot = d.snapshot().unwrap();
    let body = wire::open(wire::SNAPSHOT, &snapshot).unwrap();
    assert!(matches!(
        Document::restore(
            9,
            &wire::seal(wire::SNAPSHOT, &body[..body.len() - 1]).unwrap()
        ),
        Err(Codec)
    ));
    unchanged(&mut d, &wire::seal(wire::UPDATE, body).unwrap(), Envelope);
}

#[test]
fn combined_edits_cannot_exceed_field_budget() {
    let mut a = Document::new(1).unwrap();
    a.commit(&[Insert {
        index: 0,
        source: &"x".repeat(MAX_FIELD - 1),
    }])
    .unwrap();
    let mut b = a.fork(2).unwrap();
    let base = a.vector();
    let id = a.block_id(0).unwrap();
    a.commit(&[Splice {
        id: id.clone(),
        at: 0,
        delete: 0,
        insert: "a",
    }])
    .unwrap();
    b.commit(&[Splice {
        id,
        at: 1,
        delete: 0,
        insert: "b",
    }])
    .unwrap();
    unchanged(&mut a, &b.updates(&base).unwrap(), FieldLimit);
    unchanged(&mut b, &a.updates(&base).unwrap(), FieldLimit);
}

#[test]
fn rejects_noncanonical_clocks() {
    let valid = encode_vector(&seed().vector()).unwrap();
    let entry = &valid[38..50];
    for bytes in [
        vec![0; 12],
        vec![1; 13],
        vec![255; 12],
        entry.repeat(2),
        entry.repeat(257),
    ] {
        assert_eq!(
            decode_vector(&wire::seal(3, &bytes).unwrap()),
            Err(InvalidVector)
        );
    }
    assert_eq!(decode_vector(&valid[..40]), Err(Integrity));
}

#[test]
fn rejects_remote_schema_and_resource_excess() {
    let mut d = seed();
    for error in [FieldLimit, ElementLimit, InvalidDocument] {
        let raw = LoroDoc::new();
        raw.set_peer_id(8).unwrap();
        match error {
            FieldLimit => raw
                .get_movable_list("blocks")
                .insert_container(0, LoroText::new())
                .unwrap()
                .insert(0, &"a".repeat(MAX_FIELD + 1))
                .unwrap(),
            ElementLimit => {
                for n in 0..=MAX_TITLES {
                    raw.get_map("title").insert(&format!("K{n}"), "x").unwrap();
                }
            }
            _ => raw.get_text("unrecognized").insert(0, "x").unwrap(),
        }
        raw.commit();
        let payload = raw.export(ExportMode::all_updates()).unwrap();
        unchanged(&mut d, &wire::seal(wire::UPDATE, &payload).unwrap(), error);
        assert!(Document::restore(
            2,
            &wire::seal(wire::SNAPSHOT, &raw.export(ExportMode::Snapshot).unwrap()).unwrap()
        )
        .is_err());
    }
}

#[test]
fn local_batch_rolls_back() {
    let mut d = seed();
    let before = d.snapshot().unwrap();
    assert_eq!(
        d.commit(&[
            Title {
                key: "Title",
                value: "Changed"
            },
            Insert {
                index: 0,
                source: &"x".repeat(MAX_FIELD + 1)
            }
        ]),
        Err(FieldLimit)
    );
    assert_eq!(
        d.commit(&[Splice {
            id: d.block_id(0).unwrap(),
            at: usize::MAX,
            delete: 1,
            insert: ""
        }]),
        Err(InvalidPosition)
    );
    assert_eq!(d.snapshot().unwrap(), before);
}

#[cfg(feature = "studio")]
#[test]
fn studio_print_and_validation() {
    let studio = studio::Studio::new(seed());
    assert_eq!(studio.ast().unwrap().elements.last().unwrap().text, "Stay.");
    assert!(!studio.validate().unwrap().checks.is_empty());
    let pdf = studio.pdf().unwrap();
    assert!(pdf.starts_with(b"%PDF-"));
    assert_eq!(pdf, studio.pdf().unwrap());
    let xml=br#"<FinalDraft Type="Screenplay"><Content><Paragraph Type="Action"><Text>Rain falls.</Text></Paragraph></Content></FinalDraft>"#;
    assert!(studio::Studio::validate_fdx(xml).is_ok());
    assert!(studio::Studio::validate_fdx(b"<").is_err());
}

#[cfg(feature = "studio")]
#[test]
fn concurrent_studio_writers() {
    let studio = studio::Studio::new(seed());
    std::thread::scope(|scope| {
        for i in 0..8 {
            let s = &studio;
            scope.spawn(move || {
                s.commit(&[Insert {
                    index: 0,
                    source: &format!("Line {i}."),
                }])
                .unwrap();
                let restored = Document::restore(20, &s.snapshot().unwrap()).unwrap();
                assert!(restored.fountain().contains(&format!("Line {i}.")));
            });
        }
    });
    assert_eq!(studio.fountain().unwrap().matches("Line ").count(), 8);
}

#[test]
fn concurrent_title_creation_and_repeated_sync() {
    let mut a = Document::new(1).unwrap();
    let mut b = Document::new(2).unwrap();
    a.commit(&[Title {
        key: "Title",
        value: "Moon",
    }])
    .unwrap();
    b.commit(&[Title {
        key: "Title",
        value: "Light",
    }])
    .unwrap();
    let v = a.vector();
    a.merge(&b).unwrap();
    b.sync(&a.updates(&b.vector()).unwrap()).unwrap();
    assert_eq!(a.fountain(), b.fountain());
    assert!(a.fountain().contains("Moon") && a.fountain().contains("Light"));
    assert_ne!(v, a.vector());
    a.merge(&b).unwrap();
    assert_eq!(a.vector(), b.vector());
}

#[test]
fn missing_history_and_bad_frontiers() {
    let mut d = seed();
    let base = d.vector();
    d.commit(&[Insert {
        index: 0,
        source: "Action.",
    }])
    .unwrap();
    let mut fresh = Document::new(7).unwrap();
    unchanged(&mut fresh, &d.updates(&base).unwrap(), MissingDependencies);
    assert_eq!(fresh.checkout(&d.frontiers()), Err(InvalidFrontiers));
    assert_eq!(fresh.sync(&d.snapshot().unwrap()), Err(Envelope));
}

#[test]
fn excessive_remote_blocks() {
    let raw = LoroDoc::new();
    raw.set_peer_id(5).unwrap();
    let list = raw.get_movable_list("blocks");
    for n in 0..=MAX_ELEMENTS {
        list.insert(n, 0).unwrap();
    }
    raw.commit();
    let payload = raw.export(ExportMode::all_updates()).unwrap();
    unchanged(
        &mut seed(),
        &wire::seal(wire::UPDATE, &payload).unwrap(),
        ElementLimit,
    );
}

#[cfg(feature = "studio")]
#[test]
fn canonical_source_round_trip_and_studio_sync() {
    let source = seed().fountain().to_owned();
    let a = studio::Studio::from_fountain(8, &source).unwrap();
    let b = studio::Studio::new(Document::restore(9, &a.snapshot().unwrap()).unwrap());
    assert_eq!(source, b.fountain().unwrap());
    a.commit(&[Splice {
        id: a.block_id(0).unwrap(),
        at: 0,
        delete: 0,
        insert: "!",
    }])
    .unwrap();
    b.sync(&a.updates(&b.vector().unwrap()).unwrap()).unwrap();
    assert_eq!(a.fountain().unwrap(), b.fountain().unwrap());
    assert!(studio::Studio::from_fountain(8, "Title: A\nTitle: B\n\nAction.").is_err());
}
