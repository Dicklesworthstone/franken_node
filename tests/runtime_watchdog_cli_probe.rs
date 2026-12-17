//! Exercise the workspace's actual CLI grammar and path validation in isolation.
//! Successful parsing provides no evidence of guest execution.
#![forbid(unsafe_code)]

use clap::Parser;
use frankenengine_node::cli;

fn main() -> anyhow::Result<()> {
    match cli::Cli::parse().command {
        cli::Command::Run(args) => {
            args.validate_paths()?;
            println!(
                "{}",
                serde_json::json!({
                    "probe_kind": "product_cli_parser_only",
                    "command": "run",
                    "app_path": args.app_path,
                    "app_args": args.app_args,
                    "policy": args.policy,
                    "config": args.config,
                    "console_only": args.console_only,
                    "json": args.json,
                    "runtime": args.runtime,
                    "engine_bin": args.engine_bin,
                    "trace_id": args.trace_id,
                })
            );
            Ok(())
        }
        _ => anyhow::bail!("watchdog must invoke the policy-governed run command"),
    }
}
