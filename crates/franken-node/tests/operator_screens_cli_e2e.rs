//! `--screen` operator views drawn with frankentui widgets (bd-tenx3.1):
//! `fleet status --screen` and `doctor --screen` render the same state the
//! text and JSON reports read into bordered frankentui panels, and leave the
//! existing text/JSON contracts untouched.

use std::path::Path;
use std::process::{Command, Output};

use frankenengine_node::tools::operator_screens::{
    FleetScreenConvergence, FleetScreenModel, FleetScreenNode, render_fleet_screen,
};

#[path = "../../../tests/tui/frankentui_snapshots.rs"]
mod frankentui_snapshots;

fn cli(workspace: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_franken-node"))
        .current_dir(workspace)
        .env_remove("FRANKEN_NODE_PROFILE")
        .env_remove("FRANKEN_NODE_FLEET_CONTROL_PLANE_URL")
        .env("COLUMNS", "110")
        .env("NO_COLOR", "1")
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("`{}`: {error}", args.join(" ")))
}

fn workspace() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let init = cli(
        dir.path(),
        &["init", "--profile", "balanced", "--out-dir", "."],
    );
    assert!(
        init.status.success(),
        "init: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    dir
}

#[test]
fn fleet_screen_draws_nodes_and_pending_quarantine_from_the_fleet_store() {
    let workspace = workspace();
    let agent = cli(
        workspace.path(),
        &[
            "fleet",
            "agent",
            "--node-id",
            "edge-1",
            "--zone",
            "us-east",
            "--once",
            "--json",
        ],
    );
    assert!(
        agent.status.success(),
        "fleet agent: {}\n{}",
        String::from_utf8_lossy(&agent.stdout),
        String::from_utf8_lossy(&agent.stderr)
    );
    let screen = cli(workspace.path(), &["fleet", "status", "--screen"]);
    assert!(
        screen.status.success(),
        "fleet status --screen: {}",
        String::from_utf8_lossy(&screen.stderr)
    );
    let screen = String::from_utf8_lossy(&screen.stdout);
    assert!(screen.contains("fleet: zone all"), "{screen}");
    assert!(screen.contains("edge-1"), "{screen}");
    assert!(screen.contains("us-east"), "{screen}");
    assert!(screen.contains("pending convergence"), "{screen}");
    // Drawn by the Block widget, not pre-formatted text.
    assert!(
        screen
            .lines()
            .next()
            .is_some_and(|line| line.starts_with('┌')),
        "{screen}"
    );
    assert!(
        screen.lines().all(|line| line.chars().count() <= 110),
        "{screen}"
    );

    // The text and JSON contracts are unchanged.
    let text = cli(workspace.path(), &["fleet", "status"]);
    assert!(String::from_utf8_lossy(&text.stdout).starts_with("fleet status: zone=all"));
    let json = cli(workspace.path(), &["fleet", "status", "--json"]);
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).expect("status json");
    assert_eq!(json["schema_version"], "franken-node/fleet-status-cli/v1");

    // --screen and --json are exclusive views of one report.
    let both = cli(workspace.path(), &["fleet", "status", "--screen", "--json"]);
    assert!(!both.status.success());
}

#[test]
fn doctor_screen_lists_every_check() {
    let workspace = workspace();
    let json = cli(workspace.path(), &["doctor", "--json"]);
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).expect("doctor json");
    let checks = report["checks"].as_array().expect("checks");
    assert!(!checks.is_empty());
    let screen = cli(workspace.path(), &["doctor", "--screen"]);
    let screen = String::from_utf8_lossy(&screen.stdout);
    assert!(screen.contains("franken-node doctor"), "{screen}");
    assert!(
        screen.contains(&format!("checks {}", checks.len())),
        "{screen}"
    );
    for check in checks.iter().take(5) {
        let code = check["code"].as_str().expect("code");
        assert!(screen.contains(code), "{code} missing:\n{screen}");
    }
}

#[test]
fn fleet_screen_bounds_large_fleets() {
    let nodes = (0..250)
        .map(|index| FleetScreenNode {
            node_id: format!("node-{index:03}"),
            zone_id: "eu".to_string(),
            health: "healthy".to_string(),
            quarantine_version: 1,
            last_seen: "2026-11-06T00:00:00Z".to_string(),
        })
        .collect();
    let screen = render_fleet_screen(
        &FleetScreenModel {
            zone_id: "eu".to_string(),
            transport: "file".to_string(),
            live_control_plane: false,
            control_plane_url: None,
            activated: false,
            healthy_nodes: 250,
            total_nodes: 250,
            active_quarantines: 0,
            active_revocations: 0,
            nodes,
            convergences: vec![FleetScreenConvergence {
                incident_id: "inc-1".to_string(),
                target_kind: "artifact".to_string(),
                target: "npm:x".to_string(),
                progress_pct: 100,
            }],
        },
        100,
    );
    assert!(
        screen.contains("node-199"),
        "bounded table keeps the first 200 rows"
    );
    assert!(
        !screen.contains("node-200"),
        "rows past the bound are omitted"
    );
    assert!(screen.contains("50 more not shown"), "{screen}");
}

#[test]
fn operator_console_interactive_event_loop_updates_tabs_filters_reprobes_and_quits() {
    use std::io::Write as _;
    use std::process::Stdio;

    let workspace = workspace();
    let agent = cli(
        workspace.path(),
        &[
            "fleet",
            "agent",
            "--node-id",
            "edge-console-1",
            "--zone",
            "us-west",
            "--once",
            "--json",
        ],
    );
    assert!(
        agent.status.success(),
        "fleet agent: {}\n{}",
        String::from_utf8_lossy(&agent.stdout),
        String::from_utf8_lossy(&agent.stderr)
    );

    // 1. Scripted `--keys` simulation through `ProgramSimulator<OperatorConsoleModel>`.
    let scripted = cli(
        workspace.path(),
        &[
            "ops",
            "operator-console",
            "--keys",
            "j,f,tab,tick,q",
            "--json",
        ],
    );
    assert!(
        scripted.status.success(),
        "ops operator-console --keys: {}\n{}",
        String::from_utf8_lossy(&scripted.stdout),
        String::from_utf8_lossy(&scripted.stderr)
    );
    let rep: serde_json::Value = serde_json::from_slice(&scripted.stdout).expect("console json");
    assert_eq!(
        rep["schema_version"],
        "franken-node/ops-operator-console-cli/v1"
    );
    assert_eq!(rep["ok"], true);
    assert_eq!(rep["fleet_node_count"], 1);
    assert_eq!(rep["simulation"]["active_tab"], "fleet");
    assert_eq!(rep["simulation"]["filter"], "warn_or_degraded");
    assert_eq!(rep["simulation"]["quit_requested"], true);
    assert_eq!(rep["simulation"]["running_at_end"], false);
    assert!(
        rep["simulation"]["total_changed_cells"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    // 2. Live `--interactive-stdin` loop with `r` re-probing live SQLite stores + JSONL frame logs.
    let mut child = Command::new(env!("CARGO_BIN_EXE_franken-node"))
        .current_dir(workspace.path())
        .env_remove("FRANKEN_NODE_PROFILE")
        .env_remove("FRANKEN_NODE_FLEET_CONTROL_PLANE_URL")
        .env("NO_COLOR", "1")
        .args([
            "ops",
            "operator-console",
            "--interactive-stdin",
            "--structured-logs-jsonl",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn interactive operator-console");
    {
        let stdin = child.stdin.as_mut().expect("child stdin");
        writeln!(stdin, "tab\nr\nresize:110x28\nq,never-read").expect("write stdin events");
    }
    let interactive = child.wait_with_output().expect("wait interactive console");
    assert!(
        interactive.status.success(),
        "interactive console failed: {}\n{}",
        String::from_utf8_lossy(&interactive.stdout),
        String::from_utf8_lossy(&interactive.stderr)
    );
    let irep: serde_json::Value =
        serde_json::from_slice(&interactive.stdout).expect("interactive json");
    assert_eq!(irep["live_reprobes"], 1);
    assert_eq!(irep["simulation"]["refreshes_requested"], 1);
    assert_eq!(irep["simulation"]["active_tab"], "fleet");
    assert_eq!(irep["simulation"]["quit_requested"], true);
    let final_screen = irep["simulation"]["final_screen"]
        .as_str()
        .expect("final_screen");
    assert!(final_screen.contains("edge-console-1"), "{final_screen}");
    let stderr = String::from_utf8_lossy(&interactive.stderr);
    assert!(stderr.contains("FTUI_OPERATOR_CONSOLE_FRAME"), "{stderr}");
    assert!(stderr.contains("FTUI_OPERATOR_CONSOLE_QUIT"), "{stderr}");
    let frames: Vec<_> = stderr
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("frame JSONL"))
        .collect();
    let steps = irep["simulation"]["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 4);
    assert_eq!(frames.len(), steps.len());
    assert_eq!(irep["simulation"]["frame_count"], 5);
    let mut total = 0;
    for (i, token) in ["tab", "r", "resize:110x28", "q"].iter().enumerate() {
        let log = &frames[i];
        let step = &steps[i];
        assert_eq!(log["token"], *token);
        assert_eq!(log["step_index"], i);
        assert_eq!(log["running"], *token != "q");
        assert_eq!(
            log["event_code"],
            if *token == "q" {
                "FTUI_OPERATOR_CONSOLE_QUIT"
            } else {
                "FTUI_OPERATOR_CONSOLE_FRAME"
            }
        );
        for key in [
            "step_index",
            "active_tab",
            "filter",
            "scroll_offset",
            "visible_rows",
            "changed_cells",
            "diff_runs",
            "running",
        ] {
            assert_eq!(log[key], step[key], "frame {i} field {key}");
        }
        total += step["changed_cells"].as_u64().unwrap();
    }
    assert_eq!(steps[2]["changed_cells"], 110 * 28);
    assert_eq!(steps[2]["diff_runs"], 28);
    assert_eq!(irep["simulation"]["total_changed_cells"], total);
}
