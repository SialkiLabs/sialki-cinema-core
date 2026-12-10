//! Minimal kernel daemon entrypoint. Authenticated local IPC lands in a
//! later Phase 1 step; today it opens and migrates the ledger, then exits.

use std::path::PathBuf;

fn main() {
    let mut db = PathBuf::from("sialki-ledger.db");
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--db" => match args.next() {
                Some(p) => db = PathBuf::from(p),
                None => {
                    eprintln!("sialki-kerneld: --db requires a path");
                    std::process::exit(2);
                }
            },
            "--version" => {
                println!("sialki-kerneld 0.1.0");
                return;
            }
            other => {
                eprintln!("sialki-kerneld: unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    match sialki_kernel::ledger::Ledger::open(&db) {
        Ok(ledger) => {
            let mode = ledger
                .journal_mode()
                .unwrap_or_else(|_| "unknown".to_string());
            println!(
                "sialki-kerneld: ledger ready at {} (journal_mode={mode})",
                db.display()
            );
        }
        Err(e) => {
            eprintln!("sialki-kerneld: failed to open ledger: {e}");
            std::process::exit(1);
        }
    }
}