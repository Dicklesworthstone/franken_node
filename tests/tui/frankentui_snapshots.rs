//! bd-1719: deterministic snapshot and interaction replay tests for frankentui-backed surfaces.
//!
//! Compare actual CLI output with a complete 80x24 screen. The historical
//! fixtures separately describe component assignments and interaction
//! examples. Their eight-digit identifiers are not rendered frame hashes.

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

const SNAPSHOT_DIR: &str = "fixtures/tui/snapshots";
const DIMENSIONS: &str = "80x24";
const SEED: &str = "bd-1719";
const INVENTORY: &str = include_str!("../../artifacts/10.16/frankentui_surface_inventory.csv");
const REPORT: &str = include_str!("../../artifacts/10.16/frankentui_snapshot_report.json");

const INVENTORY_SURFACES: &[&str] = &[
    "cli_command_output",
    "main_panel_render",
    "main_table_render",
    "main_status_bar",
    "correctness_alert",
    "boundary_alert",
    "boundary_table",
    "evidence_status_bar",
    "evidence_table",
    "ledger_log_stream",
    "replay_diff_panel",
    "replay_alert",
];

#[derive(Debug, Clone, Copy)]
enum InteractionEvent {
    Up,
    Down,
    Enter,
    Escape,
    PageDown,
    PageUp,
    Tab,
    CtrlC,
}

impl InteractionEvent {
    fn label(self) -> &'static str {
        match self {
            Self::Up => "Up",
            Self::Down => "Down",
            Self::Enter => "Enter",
            Self::Escape => "Escape",
            Self::PageDown => "PageDown",
            Self::PageUp => "PageUp",
            Self::Tab => "Tab",
            Self::CtrlC => "CtrlC",
        }
    }
}

#[derive(Debug, Default, Clone)]
struct ReplayState {
    selected_index: usize,
    scroll_offset: usize,
    tab_focus: usize,
    confirmed: bool,
    canceled: bool,
}

#[derive(Debug)]
struct ReplayScript {
    replay_name: &'static str,
    surface_name: &'static str,
    pattern: &'static str,
    events: &'static [InteractionEvent],
    expected_snapshot: &'static str,
}

const NAVIGATION_EVENTS: &[InteractionEvent] = &[
    InteractionEvent::Down,
    InteractionEvent::Down,
    InteractionEvent::Up,
    InteractionEvent::Tab,
];
const CONFIRMATION_EVENTS: &[InteractionEvent] = &[InteractionEvent::Down, InteractionEvent::Enter];
const CANCELLATION_EVENTS: &[InteractionEvent] =
    &[InteractionEvent::Escape, InteractionEvent::CtrlC];
const SCROLLING_EVENTS: &[InteractionEvent] = &[
    InteractionEvent::PageDown,
    InteractionEvent::PageDown,
    InteractionEvent::PageUp,
];

const REPLAY_SCRIPTS: &[ReplayScript] = &[
    ReplayScript {
        replay_name: "navigation_cycle",
        surface_name: "main_table_render",
        pattern: "navigation",
        events: NAVIGATION_EVENTS,
        expected_snapshot: "replay_navigation_cycle",
    },
    ReplayScript {
        replay_name: "confirmation_flow",
        surface_name: "cli_command_output",
        pattern: "confirmation",
        events: CONFIRMATION_EVENTS,
        expected_snapshot: "replay_confirmation_flow",
    },
    ReplayScript {
        replay_name: "cancellation_flow",
        surface_name: "replay_alert",
        pattern: "cancellation",
        events: CANCELLATION_EVENTS,
        expected_snapshot: "replay_cancellation_flow",
    },
    ReplayScript {
        replay_name: "scrolling_cycle",
        surface_name: "ledger_log_stream",
        pattern: "scrolling",
        events: SCROLLING_EVENTS,
        expected_snapshot: "replay_scrolling_cycle",
    },
];

fn fixture_path(snapshot_name: &str) -> PathBuf {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(SNAPSHOT_DIR);
    path.push(format!("{snapshot_name}.snap"));
    path
}

fn read_fixture(snapshot_name: &str) -> String {
    let path = fixture_path(snapshot_name);
    fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed reading snapshot fixture {}: {e}", path.display()))
}

fn apply_event(state: &mut ReplayState, event: InteractionEvent) {
    match event {
        InteractionEvent::Up => {
            state.selected_index = state.selected_index.saturating_sub(1);
        }
        InteractionEvent::Down => {
            state.selected_index = state.selected_index.saturating_add(1);
        }
        InteractionEvent::Enter => {
            state.confirmed = true;
        }
        InteractionEvent::Escape | InteractionEvent::CtrlC => {
            state.canceled = true;
        }
        InteractionEvent::PageDown => {
            state.scroll_offset = state.scroll_offset.saturating_add(5);
        }
        InteractionEvent::PageUp => {
            state.scroll_offset = state.scroll_offset.saturating_sub(5);
        }
        InteractionEvent::Tab => {
            state.tab_focus = (state.tab_focus + 1) % 3;
        }
    }
}

fn render_replay_snapshot(script: &ReplayScript) -> String {
    let mut state = ReplayState::default();
    for event in script.events {
        apply_event(&mut state, *event);
    }
    let events = script
        .events
        .iter()
        .map(|e| e.label())
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "REPLAY: {}\nSURFACE: {}\nDIMENSIONS: {}\nSELECTED_INDEX: {}\nSCROLL_OFFSET: {}\nTAB_FOCUS: {}\nCONFIRMED: {}\nCANCELED: {}\nEVENTS: {}\n",
        script.replay_name,
        script.surface_name,
        DIMENSIONS,
        state.selected_index,
        state.scroll_offset,
        state.tab_focus,
        state.confirmed,
        state.canceled,
        events
    )
}

fn assert_surface_snapshot(surface_name: &str, test_name: &str) {
    let columns = INVENTORY
        .lines()
        .skip(1)
        .map(|line| line.splitn(6, ',').collect::<Vec<_>>())
        .find(|fields| fields.get(1) == Some(&surface_name))
        .expect("surface listed in the migration inventory");
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(columns[0]);
    assert!(source.is_file(), "missing source for {surface_name}");
    assert_eq!(columns[2], "complete");
    let fixture = read_fixture(surface_name);
    let (descriptor, identifier) = fixture.split_once("CHECKSUM: ").unwrap();
    assert_eq!(
        descriptor,
        format!(
            "SURFACE: {surface_name}\nCOMPONENT: {}\nDIMENSIONS: {DIMENSIONS}\nSEED: {SEED}\nSTATE: stable\n",
            columns[3]
        )
    );
    assert_eq!(identifier.trim_end().len(), 8);
    assert!(identifier.trim_end().bytes().all(|b| b.is_ascii_hexdigit()));
    let report: serde_json::Value = serde_json::from_str(REPORT).unwrap();
    let row = report["snapshots"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["surface_name"] == surface_name)
        .expect("surface has an entry in the published snapshot report");
    assert_eq!(row["test_name"], test_name);
    assert_eq!(
        row["baseline_path"],
        format!("{SNAPSHOT_DIR}/{surface_name}.snap")
    );
    assert_eq!(row["status"], "pass");
    assert!(row["diff_path"].is_null());
}

fn assert_replay_snapshot(script: &ReplayScript) {
    let report: serde_json::Value = serde_json::from_str(REPORT).unwrap();
    let row = report["interaction_replays"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["replay_name"] == script.replay_name)
        .expect("interaction listed in the published report");
    assert_eq!(row["pattern"], script.pattern);
    assert_eq!(row["steps_count"], script.events.len());
    assert_eq!(row["status"], "pass");
    assert_eq!(row["final_snapshot_match"], true);
    let expected = read_fixture(script.expected_snapshot);
    let actual = render_replay_snapshot(script);
    assert_eq!(
        actual, expected,
        "replay snapshot mismatch for `{}`",
        script.replay_name
    );
}

macro_rules! snapshot_test {
    ($test_name:ident, $surface_name:literal) => {
        #[test]
        fn $test_name() {
            assert_surface_snapshot($surface_name, stringify!($test_name));
        }
    };
}

snapshot_test!(snapshot_cli_command_output, "cli_command_output");
snapshot_test!(snapshot_main_panel_render, "main_panel_render");
snapshot_test!(snapshot_main_table_render, "main_table_render");
snapshot_test!(snapshot_main_status_bar, "main_status_bar");
snapshot_test!(snapshot_correctness_alert, "correctness_alert");
snapshot_test!(snapshot_boundary_alert, "boundary_alert");
snapshot_test!(snapshot_boundary_table, "boundary_table");
snapshot_test!(snapshot_evidence_status_bar, "evidence_status_bar");
snapshot_test!(snapshot_evidence_table, "evidence_table");
snapshot_test!(snapshot_ledger_log_stream, "ledger_log_stream");
snapshot_test!(snapshot_replay_diff_panel, "replay_diff_panel");
snapshot_test!(snapshot_replay_alert, "replay_alert");

#[test]
fn replay_navigation_cycle_matches_snapshot() {
    assert_replay_snapshot(&REPLAY_SCRIPTS[0]);
}

#[test]
fn replay_confirmation_flow_matches_snapshot() {
    assert_replay_snapshot(&REPLAY_SCRIPTS[1]);
}

#[test]
fn replay_cancellation_flow_matches_snapshot() {
    assert_replay_snapshot(&REPLAY_SCRIPTS[2]);
}

#[test]
fn replay_scrolling_cycle_matches_snapshot() {
    assert_replay_snapshot(&REPLAY_SCRIPTS[3]);
}

#[test]
fn all_inventory_surfaces_have_snapshot_tests() {
    let listed = INVENTORY
        .lines()
        .skip(1)
        .map(|line| line.split(',').nth(1).unwrap())
        .collect::<BTreeSet<_>>();
    let actual = INVENTORY_SURFACES.iter().copied().collect::<BTreeSet<_>>();
    assert_eq!(listed, actual);
    assert_eq!(listed.len(), INVENTORY.lines().skip(1).count());
    let report: serde_json::Value = serde_json::from_str(REPORT).unwrap();
    assert_eq!(report["snapshots"].as_array().unwrap().len(), listed.len());
    assert_eq!(report["terminal"]["seed"], SEED);
    assert_eq!(report["terminal"]["width"], 80);
    assert_eq!(report["terminal"]["height"], 24);
    let mut digest = Sha256::new();
    let mut files = listed;
    files.extend(REPLAY_SCRIPTS.iter().map(|script| script.expected_snapshot));
    for name in files {
        digest.update(name.as_bytes());
        digest.update([0]);
        digest.update(fs::read(fixture_path(name)).unwrap());
    }
    // Pin the original sixteen fixtures verbatim, including the opaque
    // component identifiers. The live render assertion below is separate.
    assert_eq!(
        hex::encode(digest.finalize()),
        "7aa6ab60485c7eb332d4153a7a568474d94725d8104a2ca607e421d4bc80b5ac"
    );
}

#[test]
fn mandatory_interaction_patterns_are_covered() {
    let patterns = REPLAY_SCRIPTS
        .iter()
        .map(|s| s.pattern)
        .collect::<BTreeSet<_>>();
    let required = ["navigation", "confirmation", "cancellation", "scrolling"]
        .into_iter()
        .collect::<BTreeSet<_>>();
    assert_eq!(patterns, required);
}

#[test]
fn operator_console_fleet_screen_matches_in_json_and_plain_text() {
    // The empty initialized fleet has no timestamps or machine-specific
    // diagnostics. Keep the whole final frame, including every blank row.
    const SCREEN: &str =
        "┌ franken-node operator console (frankentui::Model) ───────────────────────────┐
│ 1:doctor   [2:FLEET*]  |  filter=all  scroll=0  events=3  refreshes=0        │
│keys: Tab/1/2 switch  f filter  j/k scroll  g top  r refresh  q quit          │
└──────────────────────────────────────────────────────────────────────────────┘
┌ fleet: zone all ─────────────────────────────────────────────────────────────┐
│transport file  live_cp=no  activated=no  nodes 0/0  quarantines 0  revocation│
└──────────────────────────────────────────────────────────────────────────────┘
┌ fleet nodes (filter=all, offset=0) ──────────────────────────────────────────┐
│node  zone  health  quarantine v  last seen                                   │
│(no matching fleet nodes)                                                     │
│                                                                              │
│                                                                              │
│                                                                              │
│                                                                              │
│                                                                              │
│                                                                              │
│                                                                              │
│                                                                              │
│                                                                              │
└──────────────────────────────────────────────────────────────────────────────┘
┌ pending convergence ─────────────────────────────────────────────────────────┐
│incident               │kind        │target                         │progress │
│(none)                 │            │                               │         │
└──────────────────────────────────────────────────────────────────────────────┘";

    let workspace = super::workspace();
    let mut args = vec![
        "ops",
        "operator-console",
        "--width",
        "80",
        "--height",
        "24",
        "--keys",
        "fleet,tick,q,never-read",
    ];
    let human = super::cli(workspace.path(), &args);
    assert!(human.status.success(), "{human:?}");
    assert_eq!(
        String::from_utf8(human.stdout).unwrap(),
        format!("{SCREEN}\n")
    );
    args.push("--json");
    let machine = super::cli(workspace.path(), &args);
    assert!(machine.status.success(), "{machine:?}");
    let payload: serde_json::Value = serde_json::from_slice(&machine.stdout).unwrap();
    assert_eq!(payload["fleet_node_count"], 0);
    let sim = &payload["simulation"];
    assert_eq!(sim["final_screen"], SCREEN);
    assert_eq!(sim["frame_count"], 4);
    assert_eq!(sim["events_processed"], 3);
    assert_eq!(sim["ticks_observed"], 1);
    assert_eq!(sim["running_at_end"], false);
    assert_eq!(sim["steps"][2]["event_label"], "key:q");
    assert_eq!(sim["steps"][2]["changed_cells"], 1);
}
