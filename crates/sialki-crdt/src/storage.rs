//! Volatile project prototype with scoped edit receipts.
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, TryLockError};

const MAX_PUBLICATIONS: usize = 4096;

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Capacity,
    Busy,
    Invalid,
    Conflict,
    Unknown,
    Frozen,
    Failed,
    Uncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    Before,
    UnknownBefore,
    LostReply,
}

pub trait Lease {
    fn project(&self) -> &str;
    fn head(&self) -> (u64, &[u8]);
    fn lookup(&self, id: u128) -> Option<([u8; 32], u64, u64)>;
    fn publish(
        &mut self,
        id: u128,
        digest: [u8; 32],
        expected: u64,
        snapshot: Vec<u8>,
    ) -> Result<u64, Error>;
}

#[derive(Default)]
struct State {
    project: String,
    previous: Vec<u8>,
    revision: u64,
    snapshot: Vec<u8>,
    publications: HashMap<u128, ([u8; 32], u64, u64)>,
    fault: Option<Fault>,
}

pub struct Memory {
    state: Mutex<State>,
}

impl Memory {
    pub fn new(project: String, snapshot: Vec<u8>) -> Self {
        Self {
            state: Mutex::new(State {
                project,
                previous: Vec::new(),
                revision: 0,
                snapshot,
                publications: HashMap::new(),
                fault: None,
            }),
        }
    }

    pub fn acquire(&self) -> Result<impl Lease + '_, Error> {
        let guard = self.state.try_lock().map_err(lock_error)?;
        Ok(MemoryLease { guard })
    }

    pub fn inject(&self, fault: Fault) -> Result<(), Error> {
        let mut state = self.state.try_lock().map_err(lock_error)?;
        state.fault = Some(fault);
        Ok(())
    }
}

struct MemoryLease<'a> {
    guard: MutexGuard<'a, State>,
}

impl Lease for MemoryLease<'_> {
    fn project(&self) -> &str {
        &self.guard.project
    }
    fn head(&self) -> (u64, &[u8]) {
        (self.guard.revision, self.guard.snapshot.as_slice())
    }

    fn lookup(&self, id: u128) -> Option<([u8; 32], u64, u64)> {
        self.guard.publications.get(&id).copied()
    }

    fn publish(
        &mut self,
        id: u128,
        digest: [u8; 32],
        expected: u64,
        snapshot: Vec<u8>,
    ) -> Result<u64, Error> {
        if self.guard.publications.contains_key(&id) {
            return Err(Error::Conflict);
        }
        if expected != self.guard.revision {
            return Err(Error::Conflict);
        }

        if self.guard.publications.len() >= MAX_PUBLICATIONS {
            return Err(Error::Capacity);
        }
        let revision = self.guard.revision.checked_add(1).ok_or(Error::Failed)?;

        let lost_reply = match self.guard.fault.take() {
            Some(Fault::Before) => return Err(Error::Failed),
            Some(Fault::UnknownBefore) => return Err(Error::Uncertain),
            Some(Fault::LostReply) => true,
            None => false,
        };

        let previous = std::mem::replace(&mut self.guard.snapshot, snapshot);
        self.guard.previous = previous;
        self.guard.revision = revision;
        self.guard
            .publications
            .insert(id, (digest, expected, revision));

        if lost_reply {
            Err(Error::Uncertain)
        } else {
            Ok(revision)
        }
    }
}
fn lock_error<T>(error: TryLockError<T>) -> Error {
    match error {
        TryLockError::WouldBlock => Error::Busy,
        TryLockError::Poisoned(_) => Error::Failed,
    }
}

use super::{Document, Edit};

use sha2::{Digest, Sha256};

fn request_digest(project: &str, expected: u64, edits: &[Edit]) -> Result<[u8; 32], Error> {
    fn put_u64(h: &mut Sha256, value: u64) {
        h.update(value.to_be_bytes());
    }

    fn put_str(h: &mut Sha256, value: &str) {
        put_u64(h, value.len() as u64);
        h.update(value.as_bytes());
    }

    let mut h = Sha256::new();
    h.update(b"sialki.project.edits.v1\0");

    put_str(&mut h, project);
    put_u64(&mut h, expected);
    put_u64(&mut h, edits.len() as u64);

    for edit in edits {
        match edit {
            Edit::Title { key, value } => {
                h.update([0]);
                put_str(&mut h, key);
                put_str(&mut h, value);
            }
            Edit::Insert { index, source } => {
                h.update([1]);
                put_u64(&mut h, *index as u64);
                put_str(&mut h, source);
            }
            Edit::Delete { id } => {
                h.update([2]);
                hash_id(&mut h, id)?;
            }
            Edit::Move { id, to } => {
                h.update([3]);
                hash_id(&mut h, id)?;
                put_u64(&mut h, *to as u64);
            }
            Edit::Splice {
                id,
                at,
                delete,
                insert,
            } => {
                h.update([4]);
                hash_id(&mut h, id)?;
                put_u64(&mut h, *at as u64);
                put_u64(&mut h, *delete as u64);
                put_str(&mut h, insert);
            }
        }
    }

    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn hash_id(h: &mut sha2::Sha256, id: &loro::ContainerID) -> Result<(), Error> {
    match id {
        loro::ContainerID::Normal {
            peer,
            counter,
            container_type: loro::ContainerType::Text,
        } => {
            h.update(peer.to_be_bytes());
            h.update(counter.to_be_bytes());
            Ok(())
        }
        _ => Err(Error::Invalid),
    }
}

#[cfg(test)]
mod id_tests {
    use super::*;
    use sha2::Digest;

    #[test]
    fn different_peers_produce_different_hashes() {
        let a = loro::ContainerID::Normal {
            peer: 1,
            counter: 7,
            container_type: loro::ContainerType::Text,
        };
        let b = loro::ContainerID::Normal {
            peer: 2,
            counter: 7,
            container_type: loro::ContainerType::Text,
        };

        let mut a_hasher = sha2::Sha256::new();
        let mut b_hasher = sha2::Sha256::new();
        assert!(hash_id(&mut a_hasher, &a).is_ok());
        assert!(hash_id(&mut b_hasher, &b).is_ok());

        assert_ne!(a_hasher.finalize(), b_hasher.finalize());
    }
}

pub struct Session<L: Lease> {
    lease: L,
    peer: u64,
    document: Document,
    revision: u64,
    frozen: bool,
}

impl<L: Lease> Session<L> {
    pub fn open(lease: L, peer: u64) -> Result<Self, Error> {
        let (revision, snapshot) = lease.head();
        let document = Document::restore(peer, snapshot).map_err(|_| Error::Invalid)?;

        Ok(Self {
            lease,
            peer,
            document,
            revision,
            frozen: false,
        })
    }

    pub fn fountain(&self) -> &str {
        self.document.fountain()
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn reconcile(&mut self) -> Result<(), Error> {
        if !self.frozen {
            return Ok(());
        }

        let (revision, snapshot) = self.lease.head();
        let document = Document::restore(self.peer, snapshot).map_err(|_| Error::Invalid)?;

        self.document = document;
        self.revision = revision;
        self.frozen = false;

        Ok(())
    }

    pub fn commit(
        &mut self,
        id: u128,
        expected: u64,
        retry: bool,
        edits: &[Edit<'_>],
    ) -> Result<u64, Error> {
        if self.frozen {
            return Err(Error::Frozen);
        }

        if !retry && expected != self.revision {
            return Err(Error::Conflict);
        }

        let digest = request_digest(self.lease.project(), expected, edits)?;
        let lookup = self.lease.lookup(id);

        if retry {
            let Some((stored_digest, stored_expected, revision)) = lookup else {
                return Err(Error::Unknown);
            };

            if stored_digest != digest || stored_expected != expected {
                return Err(Error::Conflict);
            }

            return Ok(revision);
        }

        if lookup.is_some() {
            return Err(Error::Conflict);
        }

        let current = self.document.snapshot().map_err(|_| Error::Invalid)?;
        let mut isolated = Document::restore(self.peer, &current).map_err(|_| Error::Invalid)?;
        isolated.commit(edits).map_err(|_| Error::Invalid)?;

        let snapshot = isolated.snapshot().map_err(|_| Error::Invalid)?;
        let document = Document::restore(self.peer, &snapshot).map_err(|_| Error::Invalid)?;

        match self.lease.publish(id, digest, expected, snapshot) {
            Ok(revision) => {
                self.document = document;
                self.revision = revision;
                Ok(revision)
            }
            Err(Error::Uncertain) => {
                self.frozen = true;
                Err(Error::Uncertain)
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn full_receipt_store_replays_oldest_and_rejects_new_writes() {
        let mem = Memory::new("p".into(), Document::new(1).unwrap().snapshot().unwrap());
        let oldest = [Edit::Insert {
            index: 0,
            source: "old",
        }];
        let changed = [Edit::Insert {
            index: 0,
            source: "changed",
        }];
        let cap = MAX_PUBLICATIONS as u64;
        {
            let mut session = Session::open(mem.acquire().unwrap(), 2).unwrap();
            assert_eq!(session.commit(0, 0, false, &oldest), Ok(1));
        }
        {
            let mut state = mem.state.lock().unwrap();
            state.revision = cap - 1;
            state
                .publications
                .extend((1..cap - 1).map(|i| (u128::from(i), ([0; 32], i, i + 1))));
        }
        {
            mem.inject(Fault::LostReply).unwrap();
            let mut session = Session::open(mem.acquire().unwrap(), 2).unwrap();
            let old = session.fountain().to_owned();
            assert_eq!(
                session.commit(4095, cap - 1, false, &changed),
                Err(Error::Uncertain)
            );
            assert_eq!(
                session.commit(4095, cap - 1, true, &changed),
                Err(Error::Frozen)
            );
            assert_eq!(session.revision(), cap - 1);
            assert_eq!(session.fountain(), old);
            session.reconcile().unwrap();
            assert_eq!(session.revision(), cap);
            assert_eq!(session.fountain().matches("changed").count(), 1);
        }
        mem.inject(Fault::Before).unwrap();
        let before = {
            let state = mem.state.lock().unwrap();
            (
                state.snapshot.clone(),
                state.previous.clone(),
                state.publications.clone(),
            )
        };
        {
            let mut session = Session::open(mem.acquire().unwrap(), 3).unwrap();
            let text = session.fountain().to_owned();
            assert_eq!(session.commit(4095, cap - 1, true, &changed), Ok(cap));
            assert_eq!(
                session.commit(4096, cap, false, &changed),
                Err(Error::Capacity)
            );
            assert_eq!(
                session.commit(4096, cap, true, &changed),
                Err(Error::Unknown)
            );
            assert_eq!(session.commit(0, cap, false, &oldest), Err(Error::Conflict));
            assert_eq!(session.commit(0, 0, true, &changed), Err(Error::Conflict));
            assert_eq!(session.commit(0, 0, true, &oldest), Ok(1));
            assert_eq!(session.revision(), cap);
            assert_eq!(session.fountain(), text);
        }
        let state = mem.state.lock().unwrap();
        assert_eq!(state.snapshot, before.0);
        assert_eq!(state.previous, before.1);
        assert_eq!(state.revision, cap);
        assert_eq!(state.publications, before.2);
        assert_eq!(state.publications.len(), MAX_PUBLICATIONS);
        assert_eq!(state.fault, Some(Fault::Before));
    }
    #[test]
    fn request_digest_separates_inputs() {
        let edits = [Edit::Title {
            key: "Title",
            value: "v",
        }];
        let digest = request_digest("p", 1, &edits).unwrap();

        assert_ne!(digest, request_digest("q", 1, &edits).unwrap());
        assert_ne!(digest, request_digest("p", 2, &edits).unwrap());
        assert_ne!(digest, request_digest("p", 1, &[]).unwrap());
    }

    #[test]
    fn commit_changed_replay_conflicts() {
        let mem = Memory::new("p".into(), Document::new(1).unwrap().snapshot().unwrap());
        let mut session = Session::open(mem.acquire().unwrap(), 2).unwrap();
        let edits = [Edit::Title {
            key: "Title",
            value: "v",
        }];

        session.commit(7, 0, false, &edits).unwrap();

        let changed = [Edit::Title {
            key: "Title",
            value: "changed",
        }];
        assert!(matches!(
            session.commit(7, 0, true, &changed),
            Err(Error::Conflict)
        ));
    }

    #[test]
    fn exclusive_lease_and_before_failure_are_isolated() {
        let snapshot = Document::new(1).unwrap().snapshot().unwrap();
        let mem = Memory::new("p".into(), snapshot);
        mem.inject(Fault::Before).unwrap();
        let lease = mem.acquire().unwrap();
        assert!(matches!(mem.acquire(), Err(Error::Busy)));
        let mut session = Session::open(lease, 2).unwrap();
        let edit = [Edit::Insert {
            index: 0,
            source: "ok",
        }];
        assert_eq!(session.commit(7, 0, false, &edit), Err(Error::Failed));
        assert_eq!(session.fountain(), "");
        assert_eq!(session.revision(), 0);
        assert_eq!(session.commit(7, 0, false, &edit), Ok(1));
        assert_eq!(session.fountain(), "ok\n");
    }

    #[test]
    fn unknown_before_freezes_until_reconcile() {
        let snapshot = Document::new(1).unwrap().snapshot().unwrap();
        let mem = Memory::new("p".into(), snapshot);
        mem.inject(Fault::UnknownBefore).unwrap();
        let mut session = Session::open(mem.acquire().unwrap(), 2).unwrap();
        let edit = [Edit::Insert {
            index: 0,
            source: "no",
        }];
        assert_eq!(session.commit(9, 0, false, &edit), Err(Error::Uncertain));
        assert_eq!(session.commit(10, 0, false, &edit), Err(Error::Frozen));
        assert_eq!(session.fountain(), "");
        session.reconcile().unwrap();
        assert_eq!(session.revision(), 0);
        assert_eq!(session.fountain(), "");
        assert_eq!(session.commit(9, 0, true, &edit), Err(Error::Unknown));
        assert_eq!(session.commit(11, 0, false, &edit), Ok(1));
        assert_eq!(session.fountain(), "no\n");
    }

    #[test]
    fn lost_reply_freezes_until_reconcile() {
        let doc = Document::new(1).unwrap();
        let mem = Memory::new("p".into(), doc.snapshot().unwrap());
        mem.inject(Fault::LostReply).unwrap();
        let mut s = Session::open(mem.acquire().unwrap(), 2).unwrap();
        let edits = [Edit::Insert {
            index: 0,
            source: "a",
        }];
        assert_eq!(s.commit(1, 0, false, &edits), Err(Error::Uncertain));
        assert_eq!(s.commit(2, 1, false, &edits), Err(Error::Frozen));
        s.reconcile().unwrap();
        assert_eq!((s.revision(), s.fountain()), (1, "a\n"));
        assert_eq!(s.commit(1, 0, true, &edits), Ok(1));
        assert_eq!(s.fountain(), "a\n");
    }

    #[test]
    fn reopen_replays_original_result_and_rejects_bad_retries() {
        let doc = Document::new(1).unwrap();
        let mem = Memory::new("p".into(), doc.snapshot().unwrap());
        mem.inject(Fault::LostReply).unwrap();
        let a = [Edit::Insert {
            index: 0,
            source: "a",
        }];
        {
            let mut s = Session::open(mem.acquire().unwrap(), 2).unwrap();
            assert_eq!(s.commit(11, 0, false, &a), Err(Error::Uncertain));
        }
        {
            let mut s = Session::open(mem.acquire().unwrap(), 3).unwrap();
            let b = [Edit::Insert {
                index: 1,
                source: "b",
            }];
            assert_eq!(s.commit(12, 1, false, &b), Ok(2));
        }
        let mut s = Session::open(mem.acquire().unwrap(), 4).unwrap();
        let before = s.fountain().to_owned();
        assert_eq!(s.revision(), 2);
        assert_eq!(s.commit(11, 0, true, &a), Ok(1));
        assert_eq!(
            s.commit(
                11,
                0,
                true,
                &[Edit::Insert {
                    index: 0,
                    source: "changed"
                }]
            ),
            Err(Error::Conflict)
        );
        assert_eq!(s.commit(99, 2, true, &a), Err(Error::Unknown));
        assert_eq!(s.commit(13, 1, false, &a), Err(Error::Conflict));
        assert_eq!((s.revision(), s.fountain()), (2, before.as_str()));
    }
}
