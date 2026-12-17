#![forbid(unsafe_code)]

use clap::Parser;
use std::io::{self, Write};
use std::process::ExitCode;

#[path = "../../../../tests/conformance/bd_21fo_governor_conformance.rs"]
mod governor;

/// Run every bd-21fo governor case and fail if any result is missing or unsuccessful.
#[derive(Parser)]
struct Args {
    /// Emit one machine-readable report. The default is Markdown.
    #[arg(long)]
    json: bool,
}

fn main() -> anyhow::Result<ExitCode> {
    let args = Args::parse();
    let report = governor::run_bd21fo_conformance_tests();
    let mut out = io::stdout().lock();
    if args.json {
        serde_json::to_writer(&mut out, &report)?;
        writeln!(out)?;
    } else {
        out.write_all(report.to_markdown().as_bytes())?;
    }
    out.flush()?;
    Ok(if report.passed() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
