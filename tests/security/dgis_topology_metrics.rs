//! bd-t89w / bd-19k2: DGIS topological risk metrics (fan-out, betweenness,
//! articulation points / chokepoints) and cascade economics ranking tests.
//!
//! Plan reference: Section 10.20 — Dependency Graph Immune System (DGIS).

use frankenengine_node::dgis::contagion_graph::{ContagionEdge, ContagionGraph, EdgeKind};
use frankenengine_node::security::dgis::cascade_economics::{
    MitigationCandidate, rank_mitigations, select_budgeted_portfolio,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;

fn compute_fan_out(graph: &ContagionGraph) -> BTreeMap<String, usize> {
    graph
        .nodes()
        .iter()
        .map(|n| (n.clone(), graph.neighbors(n).len()))
        .collect()
}

fn compute_articulation_points(graph: &ContagionGraph) -> BTreeSet<String> {
    // Build undirected projection for structural chokepoint / articulation detection.
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for node in graph.nodes() {
        adj.entry(node.clone()).or_default();
        for edge in graph.neighbors(node) {
            adj.entry(node.clone())
                .or_default()
                .insert(edge.target.clone());
            adj.entry(edge.target.clone())
                .or_default()
                .insert(node.clone());
        }
    }
    let count_components = |skip: Option<&str>| -> usize {
        let mut visited = BTreeSet::new();
        let mut comps = 0usize;
        for start in adj.keys() {
            if skip == Some(start.as_str()) || visited.contains(start) {
                continue;
            }
            comps += 1;
            let mut q = VecDeque::new();
            visited.insert(start.clone());
            q.push_back(start.clone());
            while let Some(u) = q.pop_front() {
                if let Some(nbrs) = adj.get(&u) {
                    for v in nbrs {
                        if skip != Some(v.as_str()) && visited.insert(v.clone()) {
                            q.push_back(v.clone());
                        }
                    }
                }
            }
        }
        comps
    };

    let base = count_components(None);
    let mut articulations = BTreeSet::new();
    for node in adj.keys() {
        if count_components(Some(node.as_str())) > base {
            articulations.insert(node.clone());
        }
    }
    articulations
}

fn compute_unweighted_betweenness(graph: &ContagionGraph) -> BTreeMap<String, f64> {
    let nodes = graph.nodes();
    let mut cb: BTreeMap<String, f64> = nodes.iter().map(|n| (n.clone(), 0.0)).collect();
    for s in nodes {
        let mut stack = Vec::new();
        let mut pred: BTreeMap<String, Vec<String>> =
            nodes.iter().map(|n| (n.clone(), Vec::new())).collect();
        let mut sigma: BTreeMap<String, f64> = nodes.iter().map(|n| (n.clone(), 0.0)).collect();
        let mut dist: BTreeMap<String, i64> = nodes.iter().map(|n| (n.clone(), -1)).collect();
        sigma.insert(s.clone(), 1.0);
        dist.insert(s.clone(), 0);
        let mut q = VecDeque::new();
        q.push_back(s.clone());
        while let Some(v) = q.pop_front() {
            stack.push(v.clone());
            let dv = dist[&v];
            for e in graph.neighbors(&v) {
                let w = &e.target;
                if dist[w] < 0 {
                    q.push_back(w.clone());
                    dist.insert(w.clone(), dv + 1);
                }
                if dist[w] == dv + 1 {
                    let sv = sigma[&v];
                    *sigma.get_mut(w).expect("w in sigma") += sv;
                    pred.get_mut(w).expect("w in pred").push(v.clone());
                }
            }
        }
        let mut delta: BTreeMap<String, f64> = nodes.iter().map(|n| (n.clone(), 0.0)).collect();
        while let Some(w) = stack.pop() {
            let sw = sigma[&w];
            if sw > 0.0 {
                for v in &pred[&w] {
                    let contrib = (sigma[v] / sw) * (1.0 + delta[&w]);
                    *delta.get_mut(v).expect("v in delta") += contrib;
                }
            }
            if w != *s {
                *cb.get_mut(&w).expect("w in cb") += delta[&w];
            }
        }
    }
    cb
}

#[test]
fn bowtie_dependency_graph_identifies_bridge_chokepoint_betweenness_and_fan_out() {
    let mut g = ContagionGraph::new(42);
    for id in [
        "app-a",
        "app-b",
        "bridge-core",
        "leaf-1",
        "leaf-2",
        "leaf-3",
    ] {
        g.add_node(id.to_string());
    }
    for src in ["app-a", "app-b"] {
        g.add_edge(
            &src.to_string(),
            ContagionEdge::new("bridge-core".to_string(), 0.85, EdgeKind::DependencyImport)
                .unwrap(),
        )
        .unwrap();
    }
    for dst in ["leaf-1", "leaf-2", "leaf-3"] {
        g.add_edge(
            &"bridge-core".to_string(),
            ContagionEdge::new(dst.to_string(), 0.90, EdgeKind::DependencyImport).unwrap(),
        )
        .unwrap();
    }
    g.validate().expect("valid contagion graph");

    let fan_out = compute_fan_out(&g);
    assert_eq!(fan_out["bridge-core"], 3);
    assert_eq!(fan_out["leaf-1"], 0);

    let articulations = compute_articulation_points(&g);
    assert!(articulations.contains("bridge-core"));
    assert!(!articulations.contains("leaf-1"));

    let betweenness = compute_unweighted_betweenness(&g);
    assert!(
        betweenness["bridge-core"] >= 6.0,
        "bridge-core should carry all 6 shortest paths"
    );
    assert_eq!(betweenness["leaf-1"], 0.0);
}

#[test]
fn cascade_economics_ranks_chokepoints_and_enforces_budget_cap() {
    let candidates = vec![
        MitigationCandidate {
            node_id: "bridge-core".to_string(),
            mitigation_id: "mit-bridge-pin".to_string(),
            barrier_kind: "VerifiedForkPin".to_string(),
            compromise_probability: 0.22,
            direct_asset_value: 25_000.0,
            blast_radius_nodes: 35,
            downstream_unit_loss: 2_500.0,
            reduction_fraction: 0.85,
            mitigation_cost: 2_500.0,
        },
        MitigationCandidate {
            node_id: "auth-router".to_string(),
            mitigation_id: "mit-auth-firewall".to_string(),
            barrier_kind: "CompositionFirewall".to_string(),
            compromise_probability: 0.15,
            direct_asset_value: 15_000.0,
            blast_radius_nodes: 18,
            downstream_unit_loss: 1_800.0,
            reduction_fraction: 0.75,
            mitigation_cost: 2_000.0,
        },
        MitigationCandidate {
            node_id: "leaf-util".to_string(),
            mitigation_id: "mit-leaf-sandbox".to_string(),
            barrier_kind: "SandboxEscalation".to_string(),
            compromise_probability: 0.03,
            direct_asset_value: 500.0,
            blast_radius_nodes: 1,
            downstream_unit_loss: 200.0,
            reduction_fraction: 0.50,
            mitigation_cost: 1_200.0,
        },
    ];

    let ranked = rank_mitigations(&candidates).expect("ranking valid");
    assert_eq!(ranked[0].node_id, "bridge-core");
    assert_eq!(ranked[1].node_id, "auth-router");
    assert_eq!(ranked[2].node_id, "leaf-util");
    assert!(ranked[0].roi_ratio > ranked[1].roi_ratio);

    let portfolio = select_budgeted_portfolio(&candidates, 4_500.0).expect("portfolio valid");
    assert_eq!(portfolio.selected.len(), 2);
    assert!(portfolio.total_cost <= 4_500.0);
    assert!(portfolio.total_net_benefit > 0.0);
}

#[test]
fn committed_topology_and_economic_csv_artifacts_are_well_formed() {
    let topo_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../artifacts/10.20/dgis_topology_risk_snapshot.csv");
    let topo = std::fs::read_to_string(&topo_path).expect("topology risk snapshot exists");
    let topo_lines: Vec<&str> = topo.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(topo_lines.len() >= 5);
    assert_eq!(
        topo_lines[0],
        "node_id,fan_out,betweenness,is_articulation_point,blast_radius_nodes,topological_risk_score"
    );

    let econ_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../artifacts/10.20/dgis_economic_rankings.csv");
    let econ = std::fs::read_to_string(&econ_path).expect("economic rankings csv exists");
    let econ_lines: Vec<&str> = econ.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(econ_lines.len() >= 4);
    assert_eq!(
        econ_lines[0],
        "rank,node_id,mitigation_id,barrier_kind,expected_loss_baseline,expected_loss_avoided,mitigation_cost,net_expected_benefit,roi_ratio"
    );
}
