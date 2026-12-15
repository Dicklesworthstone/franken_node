use frankenengine_node::supply_chain::project_scanner::{
    MigrationReadiness, PROJECT_SCANNER_GATE, PROJECT_SCANNER_SCHEMA_ID, ProjectScanError,
    RiskLevel, load_default_registry, scan_project_at, scan_project_with_registry_at,
    verification_report_at,
};
use std::collections::BTreeSet;
use tempfile::tempdir;

#[cfg(unix)]
#[test]
fn python_inventory_uses_the_captured_text_and_native_call_spans() {
    let project = tempdir().unwrap();
    let source = "// é http.createServer()\r\nimport {writeFileSync as save} from 'node:fs';\r\nsave('unexpected','a'); save('unexpected','b');";
    std::fs::write(project.path().join("app.ts"), source).unwrap();
    std::fs::write(
        project.path().join("local.js"),
        "function local(fs) { fs.writeFileSync('ignored'); }",
    )
    .unwrap();
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/project_scanner.py");
    let run = std::process::Command::new("python3")
        .arg(script)
        .arg(project.path())
        .args([
            "--json",
            "--franken-node",
            env!("CARGO_BIN_EXE_franken-node"),
        ])
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .unwrap();
    assert!(run.status.success(), "{run:?}");
    let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(report["scanner"], "franken-node/migrate-scan-sources/v1");
    assert_eq!(report["summary"]["total_apis_detected"], 2);
    for (index, call) in ["save('unexpected','a')", "save('unexpected','b')"]
        .iter()
        .enumerate()
    {
        let op = &report["api_usage"][index];
        let start = source.find(*call).unwrap();
        assert_eq!(op["api_name"], "writeFileSync");
        assert_eq!(op["line_number"], 3);
        assert_eq!(op["byte_range"]["start"], start);
        assert_eq!(op["byte_range"]["end"], start + call.len());
    }
    assert!(!project.path().join("unexpected").exists());
}

#[cfg(all(feature = "engine", target_os = "linux"))]
#[test]
fn kit_plan_distinguishes_configured_scopes_from_grants() {
    let project = tempdir().unwrap();
    let path = project.path();
    std::fs::create_dir(path.join("out")).unwrap();
    std::fs::write(
        path.join("franken_node.toml"),
        "[runtime]\nfilesystem_write_roots = [\"out\"]\n",
    )
    .unwrap();
    let scan = |source: &str| {
        std::fs::write(path.join("app.cjs"), source).unwrap();
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_franken-node"))
            .args(["migrate", "kit-plan", "--project-path", ".", "--json"])
            .env("FRANKEN_NODE_PROFILE", "balanced")
            .current_dir(path)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        value["project_scanner"].clone()
    };
    let scoped = scan("require('fs').writeFileSync('out/x', 'data')");
    assert_eq!(scoped["readiness"], "partial");
    let policy = &scoped["policy"];
    assert_eq!(policy["status"], "requires_scope_check");
    assert_eq!(
        policy["scoped_capabilities"],
        serde_json::json!(["fs_write"])
    );
    assert_eq!(policy["missing_capabilities"], serde_json::json!([]));
    assert!(!path.join("out/x").exists());
    std::fs::write(
        path.join("franken_node.toml"),
        "[profiles.balanced.runtime]\nfilesystem_write_files = [\"result.json\"]\n",
    )
    .unwrap();
    for name in ["result.json", "other.json"] {
        let report = scan(&format!("require('fs').writeFileSync('{name}', 'data')"));
        assert_eq!(report["policy"], *policy, "{name}");
        assert_eq!(report["policy"]["executed"], false);
        assert_eq!(report["readiness"], "partial");
        assert!(!path.join(name).exists());
    }
    let missing = scan("const {spawn}=require('node:child_process'); spawn(process.env.TOOL)");
    assert_eq!(missing["policy"]["status"], "missing_grants");
    assert_eq!(
        missing["policy"]["missing_capabilities"],
        serde_json::json!(["env_read", "process_spawn"])
    );
}

#[cfg(all(feature = "engine", target_os = "linux"))]
#[test]
fn kit_plan_never_certifies_an_indirect_write_as_a_read() {
    let project = tempdir().unwrap();
    for source in [
        "let save=fs.readFileSync; save=fs.writeFileSync; save('marker','ok')",
        "let save; if (true) save=fs.writeFileSync; save('marker','ok')",
        "function invoke(save){save('marker','ok')} invoke(fs.writeFileSync)",
    ] {
        std::fs::write(
            project.path().join("app.cjs"),
            format!("const fs=require('node:fs'); {source}"),
        )
        .unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_franken-node"))
            .args(["migrate", "kit-plan", "--project-path", ".", "--json"])
            .env("FRANKEN_NODE_PROFILE", "balanced")
            .current_dir(project.path())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let scan = &result["project_scanner"];
        assert_eq!(scan["readiness"], "partial", "{scan}");
        assert_eq!(scan["apis_detected"], 0);
        assert_eq!(scan["policy"]["status"], "unresolved");
        assert_eq!(scan["policy"]["unresolved_sites"], 1);
        assert_eq!(scan["policy"]["executed"], false);
        assert!(!project.path().join("marker").exists());
    }
}

#[cfg(all(feature = "engine", target_os = "linux"))]
#[test]
fn kit_plan_distinguishes_static_risk_from_native_file_authority() {
    use sha2::{Digest, Sha256};
    use std::process::Command;
    let binary = env!("CARGO_BIN_EXE_franken-node");
    for profile in ["strict", "balanced", "legacy-risky"] {
        let project = tempdir().unwrap();
        let run = |args: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_franken-node"))
                .args(args)
                .current_dir(project.path())
                .env("FRANKEN_NODE_PROFILE", profile)
                .env_remove("FRANKEN_NODE_ALLOW_DEGRADED_RUNTIME_FALLBACK")
                .output()
                .unwrap()
        };
        assert!(
            run(&["init", "--out-dir", ".", "--profile", profile])
                .status
                .success()
        );
        std::fs::write(project.path().join("input.txt"), "known").unwrap();
        let entry = project.path().join("app.cjs");
        for (case, source, op) in [
            ("empty", "console.log(42)", None),
            ("literal", "console.log('http.createServer()')", None),
            ("comment", "// http.createServer()\nconsole.log(42)", None),
            (
                "read",
                "const fs=require('node:fs'); console.log(fs.readFileSync('input.txt','utf8'))",
                Some("readFileSync"),
            ),
            (
                "direct",
                "const fs=require('fs'); fs.writeFileSync('direct.txt','ok')",
                Some("writeFileSync"),
            ),
            (
                "alias",
                "const {writeFileSync:save}=require('node:fs'); save('alias.txt','ok')",
                Some("writeFileSync"),
            ),
        ] {
            std::fs::write(&entry, source).unwrap();
            let path = project.path().join(format!("{case}.txt"));
            let command = ["migrate", "kit-plan", "--project-path", "."];
            let query = run(&[&command[..], &["--json"]].concat());
            assert!(query.status.success(), "{query:?}");
            let report: serde_json::Value = serde_json::from_slice(&query.stdout).unwrap();
            let scan = &report["project_scanner"];
            let human = run(&command);
            assert!(human.status.success());
            assert!(!path.exists(), "scanning must not execute a write");
            let write = op == Some("writeFileSync");
            let denied = write && profile != "legacy-risky";
            let guest = run(&[
                "run",
                "./app.cjs",
                "--runtime",
                "franken-engine",
                "--engine-bin",
                binary,
                "--json",
            ]);
            let result: serde_json::Value = serde_json::from_slice(&guest.stdout).unwrap();
            eprintln!(
                "{}",
                serde_json::json!({
                    "profile": profile, "case": case, "source_sha256": hex::encode(Sha256::digest(source)),
                    "operations": scan["operations"], "policy": scan["policy"], "exit": guest.status.code(),
                    "written": path.exists(), "expected_denial": denied
                })
            );
            assert_eq!(scan["apis_detected"], usize::from(op.is_some()), "{scan}");
            if let Some(expected) = op {
                assert_eq!(scan["operations"][0]["api_name"], expected);
            }
            assert_eq!(scan["policy"]["executed"], false);
            assert_eq!(scan["policy"]["profile"], profile);
            assert_eq!(
                scan["policy"]["status"],
                if denied {
                    "missing_grants"
                } else {
                    "no_known_denial"
                }
            );
            assert_eq!(scan["readiness"], if denied { "partial" } else { "ready" });
            assert_eq!(
                String::from_utf8_lossy(&human.stdout).contains("Missing capability: fs_write"),
                denied
            );
            assert_eq!(result["dispatch"]["runtime"], "franken_engine");
            assert_eq!(result["dispatch"]["used_fallback_runtime"], false);
            assert_eq!(guest.status.code(), Some(i32::from(denied)));
            assert_eq!(path.exists(), write && !denied);
            if write && !denied {
                assert_eq!(std::fs::read(path).unwrap(), b"ok");
            }
            if case == "read" {
                assert_eq!(result["dispatch"]["captured_output"]["stdout"], "known\n");
            }
        }
    }
}

#[test]
fn scans_js_project_into_schema_compatible_report() {
    let tmp = tempdir().expect("tempdir");
    let project = tmp.path();
    std::fs::write(
        project.join("app.js"),
        "const fs = require('fs');\n\
         const path = require('path');\n\
         fs.readFile('async.json', () => {});\n\
         const data = fs.readFileSync('config.json', 'utf8');\n\
         const full = path.join(__dirname, 'data');\n\
         console.log(process.env.NODE_ENV);\n",
    )
    .expect("write app");
    std::fs::write(
        project.join("server.js"),
        "const http = require('http');\n\
         http.createServer((req, res) => res.end('ok')).listen(3000);\n",
    )
    .expect("write server");
    std::fs::write(
        project.join("package.json"),
        r#"{"dependencies":{"express":"^4.18.0"},"devDependencies":{"jest":"^29.0.0"}}"#,
    )
    .expect("write package");

    let report = scan_project_at(project, "2026-05-13T00:00:00Z").expect("scan");
    let api_names: BTreeSet<_> = report
        .api_usage
        .iter()
        .map(|usage| (usage.api_family.as_str(), usage.api_name.as_str()))
        .collect();

    assert_eq!(report.scan_timestamp, "2026-05-13T00:00:00Z");
    assert!(api_names.contains(&("fs", "readFile")));
    assert!(api_names.contains(&("fs", "readFileSync")));
    assert!(api_names.contains(&("path", "join")));
    assert!(api_names.contains(&("process", "env")));
    assert!(api_names.contains(&("http", "createServer")));
    assert_eq!(report.summary.total_apis_detected, 5);
    assert_eq!(report.dependencies.len(), 2);
    assert_eq!(
        report.summary.migration_readiness,
        MigrationReadiness::Partial
    );

    let json = serde_json::to_value(&report).expect("serialize report");
    assert_eq!(
        json.get("summary")
            .and_then(|summary| summary.get("migration_readiness"))
            .and_then(|readiness| readiness.as_str()),
        Some("partial")
    );
}

#[test]
fn aliases_and_exact_calls_do_not_create_phantom_operations() {
    let tmp = tempdir().unwrap();
    let source = r#"
        // http.createServer()
        const label = "fs.readFile()";
        const { writeFileSync: save } = require('node:fs');
        function local(save) { save(); }
        save('output', 'data');
    "#;
    std::fs::write(tmp.path().join("app.cjs"), source).unwrap();
    let report = scan_project_at(tmp.path(), "2026-05-13T00:00:00Z").unwrap();
    assert_eq!(report.summary.total_apis_detected, 1);
    let write = &report.api_usage[0];
    assert_eq!(write.api_name, "writeFileSync");
    assert_eq!(
        &source[write.byte_range.clone().unwrap()],
        "save('output', 'data')"
    );
    assert!(!tmp.path().join("output").exists());
}

#[test]
fn native_addon_and_unsafe_api_make_project_not_ready() {
    let tmp = tempdir().expect("tempdir");
    let project = tmp.path();
    std::fs::write(project.join("index.js"), "eval('alert(1)');\n").expect("write index");
    std::fs::write(
        project.join("package.json"),
        r#"{"dependencies":{"sharp":"^0.32.0","express":"^4.18.0"}}"#,
    )
    .expect("write package");

    let report = scan_project_at(project, "2026-05-13T00:00:00Z").expect("scan");

    assert_eq!(
        report.summary.migration_readiness,
        MigrationReadiness::NotReady
    );
    assert_eq!(report.summary.risk_distribution.critical, 2);
    assert!(report.recommendations.iter().any(|recommendation| {
        recommendation.category == "blocking" && recommendation.severity == "error"
    }));
    assert!(
        report
            .api_usage
            .iter()
            .any(|usage| usage.api_family == "unsafe" && usage.risk_level == RiskLevel::Critical)
    );
}

#[test]
fn fixed_timestamp_scans_are_deterministic_and_skip_node_modules() {
    let tmp = tempdir().expect("tempdir");
    let project = tmp.path();
    let node_modules = project.join("node_modules");
    std::fs::create_dir(&node_modules).expect("create node_modules");
    std::fs::write(
        node_modules.join("ignored.js"),
        "const env = process.env.NODE_ENV;\n",
    )
    .expect("write ignored");
    std::fs::write(project.join("cli.ts"), "const argv = process.argv;\n").expect("write cli");

    let registry = load_default_registry().expect("registry");
    let first = scan_project_with_registry_at(project, &registry, "2026-05-13T00:00:00Z")
        .expect("first scan");
    let second = scan_project_with_registry_at(project, &registry, "2026-05-13T00:00:00Z")
        .expect("second scan");

    assert_eq!(first, second);
    assert_eq!(first.summary.total_apis_detected, 1);
    assert_eq!(first.api_usage[0].api_name, "argv");
}

#[test]
fn malformed_package_json_fails_closed() {
    let tmp = tempdir().expect("tempdir");
    let project = tmp.path();
    std::fs::write(project.join("package.json"), "{not-json").expect("write malformed package");

    let error = scan_project_at(project, "2026-05-13T00:00:00Z")
        .expect_err("malformed package should fail closed");

    assert!(matches!(error, ProjectScanError::Json { .. }));
}

#[test]
fn verification_report_exercises_rust_scanner_contract() {
    let tmp = tempdir().expect("tempdir");
    let project = tmp.path();
    std::fs::write(
        project.join("index.js"),
        "const env = process.env.NODE_ENV;\n",
    )
    .expect("write index");
    std::fs::write(
        project.join("package.json"),
        r#"{"dependencies":{"express":"^4.18.0"}}"#,
    )
    .expect("write package");

    let report = verification_report_at(project, "2026-05-13T00:00:00Z").expect("verification");
    let json = serde_json::to_value(&report.sample_report).expect("serialize sample report");

    assert_eq!(
        PROJECT_SCANNER_SCHEMA_ID,
        "franken_node/migration/scan_report/v1"
    );
    assert_eq!(report.gate, PROJECT_SCANNER_GATE);
    assert_eq!(report.verdict, "PASS");
    assert_eq!(report.summary.failing_checks, 0);
    assert!(
        json.get("api_usage")
            .and_then(|value| value.as_array())
            .is_some()
    );
}

#[test]
fn locked_transitive_native_addon_uses_its_actual_identity_and_selected_version() {
    let root = tempdir().unwrap();
    let project = root.path();
    std::fs::write(
        project.join("package.json"),
        r#"{"name":"service","dependencies":{"image-service":"1"}}"#,
    )
    .unwrap();
    std::fs::write(project.join("package-lock.json"), r#"{
        "lockfileVersion":3,
        "packages":{
            "node_modules/image-service":{"version":"1.0.0","dependencies":{"image-codec":"npm:sharp@^0.33"}},
            "node_modules/image-service/node_modules/image-codec":{"name":"sharp","version":"0.33.5"},
            "node_modules/bcrypt":{"version":"5.0.0"}
        }
    }"#).unwrap();
    let report = scan_project_at(project, "fixed").unwrap();
    assert_eq!(report.dependencies.len(), 2);
    assert!(report.dependencies.iter().any(|dep| dep.name == "sharp"
        && dep.version.as_deref() == Some("0.33.5")
        && dep.has_native_addon));
    assert_eq!(report.summary.risk_distribution.critical, 1);
    assert_eq!(
        report.summary.migration_readiness,
        MigrationReadiness::NotReady
    );
    std::fs::write(project.join("npm-shrinkwrap.json"), "{").unwrap();
    assert!(scan_project_at(project, "fixed").is_err());
}

#[test]
fn optional_native_dependency_blocks_manifest_only_projects() {
    let root = tempdir().unwrap();
    std::fs::write(
        root.path().join("package.json"),
        r#"{"optionalDependencies":{"codec":"npm:sharp@^0.33"},"peerDependencies":{"host":"^1"}}"#,
    )
    .unwrap();
    let report = scan_project_at(root.path(), "fixed").unwrap();
    assert_eq!(report.dependencies.len(), 2);
    assert_eq!(
        report.summary.migration_readiness,
        MigrationReadiness::NotReady
    );
    assert!(scan_project_at(root.path().join("absent"), "fixed").is_err());
}

#[test]
fn pending_and_below_fixture_floor_high_value_api_stays_high_risk() {
    let root = tempdir().unwrap();
    std::fs::write(
        root.path().join("server.js"),
        "const http = require('http');\nhttp.createServer((req, res) => res.end('ok'));\n",
    )
    .unwrap();
    let report = scan_project_at(root.path(), "2026-05-13T00:00:00Z").expect("scan");
    let create_server = report
        .api_usage
        .iter()
        .find(|u| u.api_family == "http" && u.api_name == "createServer")
        .expect("http.createServer usage");
    assert_eq!(create_server.risk_level, RiskLevel::High);
    assert_eq!(
        report.summary.migration_readiness,
        MigrationReadiness::Partial
    );
}

#[test]
fn nested_destructuring_retains_operations_without_executing_the_project() {
    let project = tempdir().unwrap();
    let source = "const {promises:{writeFile:save}}=require('node:fs');\n\
        save('marker', 'known');\n\
        const [indirect]=[require('node:fs').writeFileSync];\n\
        indirect('other', 'known');";
    std::fs::write(project.path().join("app.cjs"), source).unwrap();
    std::fs::write(
        project.path().join("local.ts"),
        "function local([fs]: any[], ...process: any[]) { fs.writeFileSync(); process.exit(); }",
    )
    .unwrap();
    let report = scan_project_at(project.path(), "2026-12-14T00:00:00Z").unwrap();
    assert_eq!(report.summary.total_apis_detected, 1);
    assert_eq!(
        report.summary.migration_readiness,
        MigrationReadiness::Partial
    );
    assert_eq!(report.api_usage.len(), 2, "{report:?}");
    let write = report
        .api_usage
        .iter()
        .find(|u| u.api_family == "fs")
        .unwrap();
    assert_eq!(write.api_name, "writeFile");
    assert_eq!(write.required_capability(), Some("fs_write"));
    assert_eq!(write.line_number, Some(2));
    assert_eq!(
        &source[write.byte_range.clone().unwrap()],
        "save('marker', 'known')"
    );
    let indirect = report
        .api_usage
        .iter()
        .find(|u| u.api_family == "unresolved")
        .unwrap();
    assert_eq!(indirect.api_name, "builtin_call");
    assert_eq!(indirect.risk_level, RiskLevel::High);
    assert_eq!(indirect.line_number, Some(4));
    assert_eq!(
        &source[indirect.byte_range.clone().unwrap()],
        "indirect('other', 'known')"
    );
    assert!(!project.path().join("marker").exists());
    assert!(!project.path().join("other").exists());
}
