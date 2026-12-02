#![forbid(unsafe_code)]
//! Runnable demonstration of the recovered `CrashpadHandlerMain`
//! command-line behaviour (see `crashlytics::handler`).
//!
//! This binary's own `argv` already has the shape the handler
//! receives after a caller's `argc - 1` shift — `argv[0]` is the
//! program name, the rest are handler options — so `main` forwards
//! it unchanged. On a successfully parsed invocation it opens the
//! requested Crashpad database and reports its state; it does NOT
//! run the exception-handler server (client socket + `ptrace`
//! snapshot machinery), which cannot be implemented in safe Rust —
//! see the crate README, "Platform boundary".

use std::path::Path;

use crashlytics::db::{CrashpadDb, ReportState};
use crashlytics::handler::{crashpad_handler_main, HandlerMainOutcome, HANDLER_HELP};
use crashlytics::NATIVE_VERSION;

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let outcome = crashpad_handler_main(&argv);
    let exit_code = outcome.exit_code();
    match outcome {
        HandlerMainOutcome::Help => {
            print!("{}", HANDLER_HELP);
        }
        HandlerMainOutcome::Version => {
            println!("{}", NATIVE_VERSION);
        }
        HandlerMainOutcome::Error(message) => {
            eprintln!("{}", message);
        }
        HandlerMainOutcome::Run(args) => {
            let database = args.database.clone().unwrap_or_default();
            match CrashpadDb::create(Path::new(&database)) {
                Ok(db) => {
                    let pending = db.list_reports(ReportState::Pending);
                    let completed = db.list_reports(ReportState::Completed);
                    println!("database: {}", database);
                    println!(
                        "pending reports: {}",
                        pending.map(|v| v.len()).unwrap_or(0)
                    );
                    println!(
                        "completed reports: {}",
                        completed.map(|v| v.len()).unwrap_or(0)
                    );
                    println!(
                        "exception-handler server not implemented in safe Rust; \
                         exiting after argument/database handling (see crate README, \
                         \"Platform boundary\")"
                    );
                }
                Err(e) => {
                    eprintln!("could not open database {}: {}", database, e);
                    std::process::exit(1);
                }
            }
        }
    }
    std::process::exit(exit_code);
}
