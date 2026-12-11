//! SIALKI cinema kernel: deterministic ledger, journal secured by a hash
//! chain, Ed25519 seat token primitives and clean room validation gates.

pub mod canonical;
pub mod gates;
pub mod journal;
pub mod ledger;
pub mod seats;
pub mod service;
pub mod state;
