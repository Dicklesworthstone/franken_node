//! Entrypoint graph behavior through the production executable.
#![cfg(unix)]

use serde_json::Value;
use std::path::Path;
use std::process::Command;

fn put(root: &Path, path: &str, source: &str) {
    let path = root.join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, source).unwrap();
}

fn run(root: &Path, entry: &str, flags: &[&str]) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_franken-module-graph"))
        .arg(root).args(["--capture-source-graph", entry]).args(flags).output().unwrap();
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|e|
        panic!("invalid JSON: {e}; stdout={}; stderr={}",
            String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr)));
    (output.status.code().unwrap(), report)
}

fn paths(report: &Value) -> Vec<&str> {
    report["source_graph"]["modules"].as_array().unwrap().iter()
        .map(|m| m["id"]["path"].as_str().unwrap()).collect()
}

// Only invoke public resolution APIs. Selected fixture sources deliberately
// throw, so neither this oracle nor the native scanner may load them.
fn assert_node_edges(root: &Path, report: &Value) {
    assert_node_edges_with_conditions(root, report, &[]);
}

fn assert_node_edges_with_conditions(root: &Path, report: &Value, conditions: &[&str]) {
    let script = r#"
import {createRequire} from 'node:module';
import {pathToFileURL,fileURLToPath} from 'node:url';
import path from 'node:path';
const [root,from,request,kind] = process.argv.slice(1);
const importer=pathToFileURL(path.join(root,from));
const selected=(kind==='require'||kind==='require_resolve') ? createRequire(importer).resolve(request)
    : fileURLToPath(import.meta.resolve(request,importer.href));
console.log(path.relative(root,selected));
"#;
    for edge in report["source_graph"]["edges"].as_array().unwrap() {
        if edge["state"] != "resolved" { continue; }
        let mut command = Command::new("node");
        command.env_remove("NODE_OPTIONS").env_remove("NODE_PATH");
        // Supplied by the test independently of the candidate's report.
        for condition in conditions {
            command.arg(format!("--conditions={condition}"));
        }
        let output = command
            .args(["--experimental-import-meta-resolve", "--input-type=module", "-e", script])
            .arg(root).args([edge["importer"]["path"].as_str().unwrap(),
                edge["specifier"].as_str().unwrap(), edge["kind"].as_str().unwrap()])
            .output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(String::from_utf8(output.stdout).unwrap().trim(),
            edge["target"]["path"].as_str().unwrap(), "{edge}");
    }
}

#[test]
fn rooted_private_imports_capture_conditional_sources_and_replay_offline() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    put(
        &project,
        "package.json",
        r##"{"imports":{"#/lib/*":{"import":"./esm/*.mjs","require":"./cjs/*.cjs"}}}"##,
    );
    put(&project, "app.mjs", "import '#/lib/math'; import './reader.cjs';");
    put(&project, "reader.cjs", "module.exports = require('#/lib/math');");
    put(&project, "esm/math.mjs", "export default 41;");
    put(&project, "cjs/math.cjs", "module.exports = 42;");

    let capsule = temp.path().join("private-imports.fnsc");
    let (code, captured) = export_capsule(&project, "app.mjs", &capsule, &[]);
    assert_eq!(code, 0, "{captured}");
    let edges = captured["source_graph"]["edges"].as_array().unwrap();
    for (importer, target) in [("app.mjs", "esm/math.mjs"), ("reader.cjs", "cjs/math.cjs")] {
        assert!(edges.iter().any(|edge| {
            edge["importer"]["path"] == importer && edge["specifier"] == "#/lib/math"
                && edge["state"] == "resolved" && edge["target"]["path"] == target
        }), "{edges:?}");
    }

    std::fs::rename(&project, temp.path().join("original")).unwrap();
    std::fs::create_dir(&project).unwrap();
    let (code, replayed) = replay_capsule(
        &capsule, captured["capsule_hash"].as_str().unwrap(), &project,
    );
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed["source_graph"], captured["source_graph"]);
}

#[test]
fn nested_require_resolve_matches_node_selection_and_preserves_offline_load_authority() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project with spaces");
    put(&project, "nested/app.cjs", r#"
const load=require;
const locate=load.resolve;
const packageValue=load(locate('dual'));
const jsonValue=require(require.resolve('./data.json'));
const selected=require(require.resolve('./choice.cjs',{paths:['first','second']}));
require.resolve('./metadata-only.cjs');
console.log(packageValue+':'+jsonValue.answer+':'+selected);
"#);
    put(&project, "node_modules/dual/package.json",
        r#"{"exports":{"import":"./entry.mjs","require":"./entry.cjs"}}"#);
    put(&project, "node_modules/dual/entry.cjs", "module.exports=require('./child.cjs');");
    put(&project, "node_modules/dual/child.cjs", "module.exports=40;");
    put(&project, "node_modules/dual/entry.mjs", "export default 99;");
    put(&project, "nested/data.json", r#"{"answer":41}"#);
    put(&project, "first/choice.cjs", "module.exports=42;");
    put(&project, "second/choice.cjs", "require('./not-selected.cjs');");
    put(&project, "nested/metadata-only.cjs", "require('./not-loaded.cjs');");

    let reference = Command::new("node")
        .env_remove("NODE_OPTIONS").env_remove("NODE_PATH")
        .current_dir(&project).arg("nested/app.cjs").output().unwrap();
    assert!(reference.status.success(), "{reference:?}");
    assert_eq!(reference.stdout, b"40:41:42\n");
    assert!(reference.stderr.is_empty(), "{reference:?}");

    let capsule = temp.path().join("resolved-filenames.fnsc");
    let (code, captured) = export_capsule(&project, "nested/app.cjs", &capsule, &[]);
    assert_eq!(code, 0, "{captured}");
    assert_eq!(paths(&captured), vec![
        "first/choice.cjs", "nested/app.cjs", "nested/data.json",
        "node_modules/dual/child.cjs", "node_modules/dual/entry.cjs",
    ]);
    let edges = captured["source_graph"]["edges"].as_array().unwrap();
    let derived = edges.iter().filter(|edge| !edge["resolved_filename_request"].is_null())
        .collect::<Vec<_>>();
    assert_eq!(derived.len(), 3);
    for outer in derived {
        assert_eq!(outer["kind"], "require");
        assert_eq!(outer["state"], "resolved");
        assert_eq!(outer["specifier"].as_str().unwrap(),
            format!("./{}", outer["target"]["path"].as_str().unwrap()));
        assert!(outer["commonjs_search"].is_null());
        assert_eq!(outer["mappings"], serde_json::json!([]));
        assert!(edges.iter().any(|inner| inner["kind"] == "require_resolve"
            && inner["importer"] == outer["importer"]
            && inner["site"] == outer["resolved_filename_request"]
            && inner["target"] == outer["target"]));
    }
    let metadata = captured["source_graph"]["resolution_targets"].as_array().unwrap();
    assert!(metadata.iter().any(|target| target["id"]["path"] == "second/choice.cjs"));
    assert!(metadata.iter().any(|target| target["id"]["path"] == "nested/metadata-only.cjs"));

    // Keep the original files intact elsewhere; replay has only the capsule
    // and an empty original location, so no live lookup can supply the graph.
    std::fs::rename(&project, temp.path().join("retired-project")).unwrap();
    std::fs::create_dir(&project).unwrap();
    let (code, replayed) = replay_capsule(
        &capsule, captured["capsule_hash"].as_str().unwrap(), &project,
    );
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed["source_graph"], captured["source_graph"]);
}

#[test]
fn nested_require_resolve_module_paths_match_node_and_replay_offline() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("nested filename project");
    put(&project, "nested/app.cjs", r#"
const path=require('node:path');
const {join:joinPath,resolve:resolvePath}=require('path');
const load=require;
const lookup=load.resolve;
const suffix='/lib/entry.cjs';
const flag=true;
const raw=require(require.resolve(__dirname + '/lib/entry.cjs'));
const templated=load(lookup(`${__dirname}${suffix}`));
const joined=require(require.resolve(path.join(__dirname,'lib','.','entry.cjs')));
const parent=require(require.resolve(resolvePath(__dirname,'..','root.cjs')));
const data=load(lookup(joinPath(__dirname,'data.json')));
const choice=require(require.resolve(path.join(__dirname,'lib',flag?'one.cjs':'two.cjs')));
require.resolve(path.join(__dirname,'metadata-only.cjs'));
console.log([raw,templated,joined,parent,data.answer,choice].join(':'));
"#);
    put(&project, "nested/lib/entry.cjs", "module.exports=require('./child.cjs');");
    put(&project, "nested/lib/child.cjs", "module.exports=42;");
    put(&project, "root.cjs", "module.exports=43;");
    put(&project, "nested/data.json", r#"{"answer":44}"#);
    put(&project, "nested/lib/one.cjs", "module.exports=45;");
    put(&project, "nested/lib/two.cjs", "module.exports=99;");
    put(&project, "nested/metadata-only.cjs", "require('./never-loaded.cjs');");

    let reference = Command::new("node")
        .env_remove("NODE_OPTIONS").env_remove("NODE_PATH")
        .current_dir(&project).arg("nested/app.cjs").output().unwrap();
    assert!(reference.status.success(), "{reference:?}");
    assert_eq!(reference.stdout, b"42:42:42:43:44:45\n");
    assert!(reference.stderr.is_empty(), "{reference:?}");

    let capsule = temp.path().join("nested-module-paths.fnsc");
    let (code, captured) = export_capsule(&project, "nested/app.cjs", &capsule, &[]);
    // Builtin path imports remain runtime terminals in this source-only tool.
    assert_eq!(code, 1, "{captured}");
    assert_eq!(captured["source_graph"]["diagnostics"], serde_json::json!([]));
    assert_eq!(paths(&captured), [
        "nested/app.cjs", "nested/data.json", "nested/lib/child.cjs",
        "nested/lib/entry.cjs", "nested/lib/one.cjs", "nested/lib/two.cjs", "root.cjs",
    ]);
    let edges = captured["source_graph"]["edges"].as_array().unwrap();
    let derived = edges.iter().filter(|edge| !edge["resolved_filename_request"].is_null())
        .collect::<Vec<_>>();
    assert_eq!(derived.len(), 7, "{captured}");
    let mut raw_origins = 0;
    let mut normalized_origins = 0;
    for outer in derived {
        assert_eq!(outer["state"], "resolved");
        assert_eq!(outer["kind"], "require");
        assert_eq!(outer["specifier"].as_str().unwrap(),
            format!("./{}", outer["target"]["path"].as_str().unwrap()));
        assert!(outer["dirname_request"].is_null());
        assert!(outer["normalized_dirname_request"].is_null());
        assert!(outer["commonjs_search"].is_null());
        assert_eq!(outer["mappings"], serde_json::json!([]));
        let inner = edges.iter().find(|inner|
            inner["kind"] == "require_resolve"
                && inner["importer"] == outer["importer"]
                && inner["site"] == outer["resolved_filename_request"]
                && inner["target"] == outer["target"]).unwrap();
        assert_eq!(inner["state"], "resolved");
        assert_eq!(inner["conditions"], outer["conditions"]);
        raw_origins += usize::from(inner["dirname_request"] == true);
        normalized_origins += usize::from(inner["normalized_dirname_request"] == true);
    }
    assert_eq!((raw_origins, normalized_origins), (2, 5));
    assert!(captured["source_graph"]["resolution_targets"].as_array().unwrap()
        .iter().any(|target| target["id"]["path"] == "nested/metadata-only.cjs"));
    assert!(!captured["source_graph"]["probes"].as_array().unwrap()
        .iter().any(|probe| probe["path"] == "nested/never-loaded.cjs"));

    std::fs::rename(&project, temp.path().join("original-project")).unwrap();
    std::fs::create_dir(&project).unwrap();
    let (code, replayed) = replay_capsule(
        &capsule, captured["capsule_hash"].as_str().unwrap(), &project,
    );
    assert_eq!(code, 1, "{replayed}");
    assert_eq!(replayed["source_graph"], captured["source_graph"]);
    assert_eq!(replayed["replay_verified"], true);
    assert_eq!(std::fs::read_dir(&project).unwrap().count(), 0);
}

#[test]
fn stored_require_resolve_filenames_match_node_and_replay_without_live_sources() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("stored filename project");
    put(&project, "nested/app.cjs", r#"
const load=require;
const locate=load.resolve;
const packageFile=locate('dual');
const jsonFile=require.resolve('./data.json');
const selected=require.resolve('./choice.cjs',{paths:['first','second']});
const suffix='/lib/local.cjs';
const local=require.resolve(__dirname+suffix);
const flag=true;
const variant=require.resolve(flag?'./lib/one.cjs':'./lib/two.cjs');
const ignored=require.resolve('./metadata-only.cjs');
function read(){return require(packageFile);}
console.log([read(),load(packageFile),require(jsonFile).answer,require(selected),require(local),require(variant)].join(':'));
"#);
    put(&project, "node_modules/dual/package.json",
        r#"{"exports":{"import":"./wrong.mjs","require":"./entry.cjs"}}"#);
    put(&project, "node_modules/dual/entry.cjs",
        "const child=require.resolve('./child.cjs'); module.exports=require(child);");
    put(&project, "node_modules/dual/child.cjs", "module.exports=40;");
    put(&project, "node_modules/dual/wrong.mjs", "export default 99;");
    put(&project, "nested/data.json", r#"{"answer":41}"#);
    put(&project, "first/choice.cjs", "module.exports=42;");
    put(&project, "second/choice.cjs", "require('./not-selected.cjs');");
    put(&project, "nested/lib/local.cjs", "module.exports=43;");
    put(&project, "nested/lib/one.cjs", "module.exports=44;");
    put(&project, "nested/lib/two.cjs", "module.exports=98;");
    put(&project, "nested/metadata-only.cjs", "require('./not-loaded.cjs');");

    let reference = Command::new("node")
        .env_remove("NODE_OPTIONS").env_remove("NODE_PATH")
        .current_dir(&project).arg("nested/app.cjs").output().unwrap();
    assert!(reference.status.success(), "{reference:?}");
    assert_eq!(reference.stdout, b"40:40:41:42:43:44\n");
    assert!(reference.stderr.is_empty(), "{reference:?}");

    let capsule = temp.path().join("stored-filenames.fnsc");
    let (code, captured) = export_capsule(&project, "nested/app.cjs", &capsule, &[]);
    assert_eq!(code, 0, "{captured}");
    assert_eq!(paths(&captured), [
        "first/choice.cjs", "nested/app.cjs", "nested/data.json",
        "nested/lib/local.cjs", "nested/lib/one.cjs", "nested/lib/two.cjs",
        "node_modules/dual/child.cjs", "node_modules/dual/entry.cjs",
    ]);
    let edges = captured["source_graph"]["edges"].as_array().unwrap();
    let stored = edges.iter().filter(|edge| !edge["resolved_filename_binding"].is_null())
        .collect::<Vec<_>>();
    assert_eq!(stored.len(), 8, "{captured}");
    for outer in stored {
        let declaration = &outer["resolved_filename_binding"];
        let lookup = &outer["resolved_filename_request"];
        assert!(declaration["start_byte"].as_u64().unwrap() < lookup["start_byte"].as_u64().unwrap());
        assert!(lookup["end_byte"].as_u64().unwrap() <= declaration["end_byte"].as_u64().unwrap());
        assert!(declaration["end_byte"].as_u64().unwrap() <= outer["site"]["start_byte"].as_u64().unwrap());
        assert_eq!(outer["kind"], "require");
        assert_eq!(outer["state"], "resolved");
        assert_eq!(outer["specifier"].as_str().unwrap(),
            format!("./{}", outer["target"]["path"].as_str().unwrap()));
        assert!(outer["dirname_request"].is_null());
        assert!(outer["normalized_dirname_request"].is_null());
        assert!(outer["commonjs_search"].is_null());
        assert_eq!(outer["mappings"], serde_json::json!([]));
        assert!(edges.iter().any(|inner|
            inner["kind"] == "require_resolve" && inner["site"] == *lookup
                && inner["importer"] == outer["importer"] && inner["target"] == outer["target"]
                && inner["conditions"] == outer["conditions"]
                && inner["resolved_filename_binding"].is_null()
                && inner["resolved_filename_request"].is_null()));
    }
    let metadata = captured["source_graph"]["resolution_targets"].as_array().unwrap();
    assert!(metadata.iter().any(|target| target["id"]["path"] == "second/choice.cjs"));
    assert!(metadata.iter().any(|target| target["id"]["path"] == "nested/metadata-only.cjs"));
    assert!(!captured["source_graph"]["probes"].as_array().unwrap().iter().any(|probe|
        probe["path"].as_str().is_some_and(|path|
            path.ends_with("not-selected.cjs") || path.ends_with("not-loaded.cjs"))));

    std::fs::rename(&project, temp.path().join("original-project")).unwrap();
    std::fs::create_dir(&project).unwrap();
    let (code, replayed) = replay_capsule(
        &capsule, captured["capsule_hash"].as_str().unwrap(), &project,
    );
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed["source_graph"], captured["source_graph"]);
    assert_eq!(replayed["replay_verified"], true);
    assert_eq!(std::fs::read_dir(&project).unwrap().count(), 0);
}

#[test]
fn static_json_import_attributes_match_node_routes_and_survive_capsule_replay() {
    for commonjs_first in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("typed JSON project");
        let loads = if commonjs_first {
            "import common from './consumer.cjs';\nimport data from 'data-kit' with {type:'json'};"
        } else {
            "import data from 'data-kit' with {type:'json'};\nimport common from './consumer.cjs';"
        };
        put(&project, "app.mjs", &format!(r#"
import './poison.cjs';
{loads}
import * as namespace from 'data-kit' with {{type:'json'}};
import {{default as forwarded}} from './bridge.mjs';
console.log(data === common, data === forwarded, data === namespace.default);
console.log(data.counter, data.answer, data.__proto__.safe, Object.keys(namespace).join(','));
"#));
        put(&project, "poison.cjs",
            "JSON.parse=function(){throw Error('guest JSON.parse must not run');};");
        put(&project, "consumer.cjs",
            "const value=require('data-kit'); value.counter=7; module.exports=value;");
        put(&project, "bridge.mjs",
            "export {default} from 'data-kit' with {'type':'json'};");
        put(&project, "node_modules/data-kit/package.json",
            r#"{"exports":{"import":"./payload.json","require":"./payload.json"}}"#);
        put(&project, "node_modules/data-kit/payload.json",
            "\u{feff}{\"answer\":1,\"answer\":42,\"__proto__\":{\"safe\":\"yes\"}}");
        let reference = Command::new("node")
            .env_remove("NODE_OPTIONS").env_remove("NODE_PATH")
            .current_dir(&project).arg("app.mjs").output().unwrap();
        assert!(reference.status.success(), "{reference:?}");
        assert!(reference.stderr.is_empty(), "{reference:?}");
        assert_eq!(reference.stdout, b"true true true\n7 42 yes default\n");
        let capsule = temp.path().join("typed-json.fnsc");
        let (code, captured) = export_capsule(&project, "app.mjs", &capsule, &[]);
        assert_eq!(code, 0, "{captured}");
        assert_eq!(captured["source_graph"]["schema_version"], "franken-node/module-source-graph/v3");
        assert_eq!(paths(&captured).len(), 5);
        let edges = captured["source_graph"]["edges"].as_array().unwrap();
        let data_edges = edges.iter().filter(|edge| edge["specifier"] == "data-kit")
            .collect::<Vec<_>>();
        assert_eq!(data_edges.len(), 4);
        for edge in data_edges {
            assert_eq!(edge["target"]["path"], "node_modules/data-kit/payload.json");
            if edge["kind"] == "require" {
                assert!(edge["import_attributes"].is_null());
                assert_eq!(edge["conditions"], serde_json::json!(["node", "require"]));
            } else {
                assert_eq!(edge["import_attributes"], serde_json::json!({"type":"json"}));
                assert_eq!(edge["conditions"], serde_json::json!(["node", "import"]));
            }
        }
        assert!(edges.iter().any(|edge| edge["kind"] == "reexport"
            && edge["import_attributes"] == serde_json::json!({"type":"json"})));
        assert_node_edges(&project, &captured);
        assert_eq!(captured["execution_performed"], false);

        std::fs::rename(&project, temp.path().join("captured-project")).unwrap();
        put(&project, "app.mjs", "throw Error('ambient replacement');");
        put(&project, "node_modules/data-kit/package.json", r#"{"exports":"./wrong.cjs"}"#);
        put(&project, "node_modules/data-kit/wrong.cjs", "throw Error('replacement package');");
        let unrelated = temp.path().join("unrelated");
        std::fs::create_dir(&unrelated).unwrap();
        let (code, replayed) = replay_capsule(&capsule,
            captured["capsule_hash"].as_str().unwrap(), &unrelated);
        assert_eq!(code, 0, "{replayed}");
        assert_eq!(replayed["source_graph"], captured["source_graph"]);
        assert_eq!(std::fs::read_dir(&unrelated).unwrap().count(), 0);
    }
}

#[test]
fn static_attributes_preserve_source_format_and_missing_attribute_evidence() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "package.json", r#"{"type":"module"}"#);
    put(root.path(), "data.json", r#"{"answer":42}"#);
    put(root.path(), "plain.js", "export default {answer:42};");
    put(root.path(), "extensionless", "export default {answer:42};");
    for (target, format, language, succeeds) in [
        ("data.json", "json", "json", true),
        ("plain.js", "module", "javascript", false),
        ("extensionless", "module", "javascript", false),
    ] {
        put(root.path(), "app.mjs", &format!(
            "import data from './{target}' with {{type:'json'}}; console.log(data.answer);"));
        let reference = Command::new("node")
            .env_remove("NODE_OPTIONS").env_remove("NODE_PATH")
            .current_dir(root.path()).arg("app.mjs").output().unwrap();
        assert_eq!(reference.status.success(), succeeds, "{target}: {reference:?}");
        if succeeds {
            assert_eq!(reference.stdout, b"42\n");
        } else {
            assert!(String::from_utf8_lossy(&reference.stderr)
                .contains("ERR_IMPORT_ATTRIBUTE_TYPE_INCOMPATIBLE"), "{reference:?}");
        }
        // Capture records syntax and resolution, not a runtime-format grant.
        let (code, captured) = run(root.path(), "app.mjs", &[]);
        assert_eq!(code, 0, "{target}: {captured}");
        assert_eq!(captured["source_graph"]["edges"][0]["import_attributes"],
            serde_json::json!({"type":"json"}));
        let selected = captured["source_graph"]["modules"].as_array().unwrap().iter()
            .find(|module| module["id"]["path"] == target).unwrap();
        assert_eq!(selected["format_hint"], format);
        assert_eq!(selected["source_language"], language);
    }
    put(root.path(), "app.mjs", r#"
import data from './data.json' with {type:'json'};
console.log(data.answer);
try { await import('./data.json'); } catch (error) { console.log(error.code); }
"#);
    let reference = Command::new("node")
        .env_remove("NODE_OPTIONS").env_remove("NODE_PATH")
        .current_dir(root.path()).arg("app.mjs").output().unwrap();
    assert!(reference.status.success(), "{reference:?}");
    assert_eq!(reference.stdout, b"42\nERR_IMPORT_ATTRIBUTE_MISSING\n");
    let (code, captured) = run(root.path(), "app.mjs", &[]);
    assert_eq!(code, 0, "{captured}");
    let edges = captured["source_graph"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 2);
    assert_eq!(edges[0]["import_attributes"], serde_json::json!({"type":"json"}));
    assert!(edges[1]["import_attributes"].is_null());
    assert_eq!(edges[1]["kind"], "dynamic_import");
    assert_eq!(edges[0]["target"], edges[1]["target"]);
}

#[test]
fn malformed_static_attributes_and_opaque_dynamic_options_never_capture_as_typed_routes() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "data.json", "{}");
    for source in [
        r#"import data from './data.json' with {type:'json', 't\u0079pe':'json'};"#,
        "export {default} from './data.json' with {[type]:'json'};",
        "export {default} from './data.json' with {type};",
        "export {default} from './data.json' with {type:42};",
        "export {default} from './data.json' with {type:'json', ...other};",
        "export {default} from './data.json' with {get type(){return 'json';}};",
        "const text='./data.json' with {type:'json'};",
        "import('./data.json', {with:attributes});",
        "import('./data.json', {with:{get type(){return 'json';}}});",
    ] {
        put(root.path(), "app.mjs", source);
        let (code, captured) = run(root.path(), "app.mjs", &[]);
        assert_eq!(code, 1, "{source}: {captured}");
        assert_eq!(captured["source_graph"]["fully_resolved"], false);
        if source.starts_with("import(") {
            assert!(captured.to_string().contains("DYNAMIC_IMPORT_ATTRIBUTES_UNSUPPORTED"));
            assert!(captured["source_graph"]["edges"][0]["import_attributes"].is_null());
        }
    }
}

#[test]
fn dynamic_json_attributes_match_node_and_replay_without_live_sources() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("dynamic JSON project");
    put(&project, "app.mjs", r#"
import data from 'data-kit' with {type:'json'};
const namespace = await import('data-kit', {with: {type:'json'}});
const again = await import('./node_modules/data-kit/payload.json', {'with': {'type':'json'}});
console.log(namespace.default.answer, namespace.default === data, again.default === data);
console.log(Object.keys(namespace).join(','));
"#);
    put(&project, "node_modules/data-kit/package.json",
        r#"{"exports":{"import":"./payload.json","require":"./wrong.json"}}"#);
    put(&project, "node_modules/data-kit/payload.json", r#"{"answer":42}"#);
    let reference = Command::new("node")
        .env_remove("NODE_OPTIONS").env_remove("NODE_PATH")
        .current_dir(&project).arg("app.mjs").output().unwrap();
    assert!(reference.status.success(), "{reference:?}");
    assert_eq!(reference.stdout, b"42 true true\ndefault\n");
    let capsule = temp.path().join("dynamic-json.fnsc");
    let (code, captured) = export_capsule(&project, "app.mjs", &capsule, &[]);
    assert_eq!(code, 0, "{captured}");
    assert_eq!(paths(&captured).len(), 2);
    let edges = captured["source_graph"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 3);
    assert_eq!(edges.iter().filter(|edge| edge["kind"] == "dynamic_import").count(), 2);
    for edge in edges {
        assert_eq!(edge["import_attributes"], serde_json::json!({"type":"json"}));
        assert_eq!(edge["target"]["path"], "node_modules/data-kit/payload.json");
        assert_eq!(edge["conditions"], serde_json::json!(["node","import"]));
    }
    assert_node_edges(&project, &captured);
    assert_eq!(captured["execution_performed"], false);

    std::fs::rename(&project, temp.path().join("original")).unwrap();
    put(&project, "app.mjs", "throw Error('live source must not run');");
    put(&project, "node_modules/data-kit/payload.json", r#"{"answer":0}"#);
    let unrelated = temp.path().join("unrelated");
    std::fs::create_dir(&unrelated).unwrap();
    let (code, replayed) = replay_capsule(&capsule,
        captured["capsule_hash"].as_str().unwrap(), &unrelated);
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed["source_graph"], captured["source_graph"]);
    assert_eq!(std::fs::read_dir(&unrelated).unwrap().count(), 0);
}

#[test]
fn import_meta_resolve_urls_match_node_and_replay_without_asset_contents() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project with spaces");
    put(&project, "package.json", r##"{"imports":{"#asset":"pkg/style"}}"##);
    put(&project, "node_modules/pkg/package.json",
        r#"{"exports":{"./style":{"import":"./style.css","require":"./wrong.css"},"./missing":"./missing.js"}}"#);
    put(&project, "node_modules/pkg/style.css", "opaque css: }");
    put(&project, "wrong.json", "{invalid JSON");
    put(&project, "literal?name#piece%.css", "opaque");
    std::fs::create_dir(project.join("assets")).unwrap();
    let large = std::fs::File::create(project.join("large.node")).unwrap();
    large.set_len(17 * 1024 * 1024).unwrap();
    let requests = [
        "./missing.json?version=1#view", "./assets/", "./assets//missing.js", "./assets//",
        "./large.node", "./wrong.json", "./literal%3Fname%23piece%25.css",
        "pkg/style", "pkg/missing", "#asset", "fs", "node:fs", "node:fake", "node:test",
        "https://EXAMPLE.com/a b?value=é#view", "data:application/json,{\"x\":1}", "./",
    ];
    let source = requests.iter().map(|request|
        format!("console.log(import.meta.resolve({}));\n", serde_json::to_string(request).unwrap())
    ).collect::<String>();
    put(&project, "app.mjs", &source);
    let reference = Command::new("node")
        .env_remove("NODE_OPTIONS").env_remove("NODE_PATH")
        .current_dir(&project).arg("app.mjs").output().unwrap();
    assert!(reference.status.success(), "{}", String::from_utf8_lossy(&reference.stderr));
    let (code, captured) = run(&project, "app.mjs", &[]);
    assert_eq!(code, 0, "{captured}");
    assert_eq!(paths(&captured), ["app.mjs"]);
    assert!(captured["source_graph"]["resolution_targets"].is_null());
    let edges = captured["source_graph"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), requests.len());
    let root_url = url::Url::from_directory_path(project.canonicalize().unwrap()).unwrap();
    let actual = edges.iter().map(|edge| {
        assert_eq!(edge["kind"], "import_meta_resolve");
        assert_eq!(edge["state"], "resolved");
        assert_eq!(edge["conditions"], serde_json::json!(["node", "import"]));
        assert!(edge["target"].is_null());
        let target = &edge["resolved_url"];
        match target["kind"].as_str().unwrap() {
            "absolute" => target["url"].as_str().unwrap().to_owned(),
            "file" => {
                let mut url = root_url.clone();
                url.path_segments_mut().unwrap().pop_if_empty()
                    .extend(target["id"]["path"].as_str().unwrap().split('/'));
                let mut serialized = url.to_string();
                serialized.push_str(target["id"]["url_suffix"].as_str().unwrap());
                serialized
            }
            other => panic!("unexpected URL descriptor {other}"),
        }
    }).collect::<Vec<_>>();
    assert_eq!(String::from_utf8(reference.stdout).unwrap(),
        format!("{}\n", actual.join("\n")));
    let alias = edges.iter().find(|edge| edge["specifier"] == "#asset").unwrap();
    assert_eq!(alias["mappings"][0]["kind"], "imports");
    assert_eq!(alias["mappings"][1]["kind"], "exports");
    let probes = captured["source_graph"]["probes"].as_array().unwrap();
    for name in ["large.node", "wrong.json", "literal?name#piece%.css", "node_modules/pkg/style.css"] {
        let probe = probes.iter().find(|probe| probe["path"] == name).unwrap();
        assert_eq!(probe["kind"], "file_metadata");
        assert!(probe["bytes"].is_null());
        assert!(probe["sha256"].is_null());
    }
    assert!(!probes.iter().any(|probe| probe["path"] == "node_modules/pkg/wrong.css"));
    let capsule = temp.path().join("urls.fnsc");
    let (export_code, exported) = export_capsule(&project, "app.mjs", &capsule, &[]);
    assert_eq!(export_code, 0, "{exported}");
    assert_eq!(exported["source_graph"], captured["source_graph"]);
    assert!(std::fs::metadata(&capsule).unwrap().len() < 32 * 1024);
    std::fs::rename(&project, temp.path().join("captured-project")).unwrap();
    put(&project, "app.mjs", "throw Error('ambient replacement');");
    let unrelated = temp.path().join("unrelated");
    std::fs::create_dir(&unrelated).unwrap();
    let (replay_code, replayed) = replay_capsule(&capsule,
        exported["capsule_hash"].as_str().unwrap(), &unrelated);
    assert_eq!(replay_code, 0, "{replayed}");
    assert_eq!(replayed["source_graph"], captured["source_graph"]);
    assert_eq!(std::fs::read_dir(&unrelated).unwrap().count(), 0);
}

#[test]
fn resolution_only_assets_match_node_for_aliases_and_created_require_and_replay() {
    for (entry, prelude, builtin) in [
        ("app.cjs", "const load=require; const lookup=load;", false),
        ("factory.cjs", "const mod=require('node:module'); const load=mod.createRequire(__filename); const lookup=load;", true),
        ("app.mjs", "import {createRequire} from 'node:module'; const load=createRequire(import.meta.url); const lookup=load;", true),
        ("filename.mjs", "import {createRequire} from 'node:module'; const load=createRequire(import.meta.filename); const lookup=load;", true),
        ("alias.mjs", "import {createRequire} from 'node:module'; const filename=import.meta.filename, origin=filename; const load=createRequire(origin); const lookup=load;", true),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project with spaces");
        put(&project, "package.json", r##"{"imports":{"#style":"assets/style.css"}}"##);
        put(&project, "node_modules/assets/package.json",
            r#"{"exports":{"./*":{"import":"./wrong/*.mjs","require":"./files/*"}}}"#);
        for name in ["native.node", "style.css"] {
            let path = format!("node_modules/assets/files/{name}");
            put(&project, &path, "");
            std::fs::write(project.join(path), b"\xff\0opaque asset, not source").unwrap();
        }
        put(&project, "broken.cjs", "function { invalid; require('not-captured');");
        put(&project, "never.json", "{invalid JSON");
        put(&project, entry, &format!(r#"{prelude}
console.log(lookup.resolve('assets/native.node'));
console.log(lookup['resolve']('assets/style.css'));
console.log(lookup.resolve('#style'));
console.log(lookup.resolve('./broken.cjs'));
if (false) {{ lookup.resolve('./never.json'); }}
"#));
        let reference = Command::new("node")
            .env_remove("NODE_OPTIONS").env_remove("NODE_PATH")
            .current_dir(&project).arg(entry).output().unwrap();
        assert!(reference.status.success(), "{}", String::from_utf8_lossy(&reference.stderr));
        let expected = [
            "node_modules/assets/files/native.node", "node_modules/assets/files/style.css",
            "node_modules/assets/files/style.css", "broken.cjs",
        ].iter().map(|path| format!("{}\n", project.join(path).display())).collect::<String>();
        assert_eq!(reference.stdout, expected.as_bytes());

        let (code, captured) = run(&project, entry, &[]);
        assert_eq!(code, i32::from(builtin), "{captured}");
        assert_eq!(paths(&captured), [entry]);
        assert!(captured["source_graph"]["diagnostics"].as_array().unwrap().is_empty());
        let targets = captured["source_graph"]["resolution_targets"].as_array().unwrap();
        assert_eq!(targets.len(), 4);
        let edges = captured["source_graph"]["edges"].as_array().unwrap();
        let lookups: Vec<_> = edges.iter().filter(|edge| edge["kind"] == "require_resolve").collect();
        assert_eq!(lookups.len(), 5);
        assert!(lookups.iter().all(|edge| edge["state"] == "resolved"
            && edge["deferred_or_conditional"] == true
            && edge["conditions"] == serde_json::json!(["node", "require"])));
        let alias = lookups.iter().find(|edge| edge["specifier"] == "#style").unwrap();
        assert_eq!(alias["mappings"][0]["kind"], "imports");
        assert_eq!(alias["mappings"][1]["kind"], "exports");
        assert!(!captured["source_graph"]["probes"].as_array().unwrap().iter().any(|probe|
            probe["path"].as_str().unwrap().contains("not-captured")
                || probe["path"].as_str().unwrap().contains("/wrong/")));
        assert_node_edges(&project, &captured);

        let capsule = temp.path().join("assets.fnsc");
        let (export_code, exported) = export_capsule(&project, entry, &capsule, &[]);
        assert_eq!(export_code, code);
        assert_eq!(exported["source_graph"], captured["source_graph"]);
        std::fs::rename(&project, temp.path().join("original-project")).unwrap();
        put(&project, entry, "throw Error('live source must not reopen');");
        let unrelated = temp.path().join("unrelated");
        std::fs::create_dir(&unrelated).unwrap();
        let (replay_code, replayed) = replay_capsule(&capsule,
            exported["capsule_hash"].as_str().unwrap(), &unrelated);
        assert_eq!(replay_code, code, "{replayed}");
        assert_eq!(replayed["source_graph"], captured["source_graph"]);
        assert_eq!(std::fs::read_dir(&unrelated).unwrap().count(), 0);
    }
}

#[test]
fn extracted_metadata_resolvers_match_node_conditions_and_replay_original_observations() {
    for (entry, source, esm) in [
        ("app.cjs", r#"
const lookup = require.resolve;
const next = lookup;
const {resolve: fromObject} = require;
console.log(next('dual/asset'));
console.log(fromObject('#asset'));
console.log(lookup('./poison.cjs'));
"#, false),
        ("app.mjs", r#"
import {createRequire} from 'node:module';
const load = createRequire(import.meta.url);
const locate = import.meta.resolve;
const next = locate;
const {resolve: fromMeta} = import.meta;
const lookup = load.resolve;
const nextLookup = lookup;
const {resolve: fromLoader} = load;
console.log(next('dual/asset'));
console.log(fromMeta('#asset'));
console.log(locate('./missing.json?rev=1#view'));
console.log(fromMeta('./assets/'));
console.log(nextLookup('dual/asset'));
console.log(fromLoader('#asset'));
console.log(lookup('./poison.cjs'));
"#, true),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project with spaces");
        put(&project, "package.json",
            r##"{"imports":{"#asset":{"import":"./private/import.css","require":"./private/require.css"}}}"##);
        put(&project, "node_modules/dual/package.json",
            r#"{"exports":{"./asset":{"import":"./import.css","require":"./require.css"}}}"#);
        for path in [
            "private/import.css", "private/require.css",
            "node_modules/dual/import.css", "node_modules/dual/require.css",
        ] {
            put(&project, path, "opaque CSS, not JavaScript: }");
        }
        put(&project, "poison.cjs",
            "throw Error('metadata target executed'); require('./not-a-real-dependency.cjs');");
        std::fs::create_dir(project.join("assets")).unwrap();
        put(&project, entry, source);
        let reference = Command::new("node")
            .env_remove("NODE_OPTIONS").env_remove("NODE_PATH")
            .current_dir(&project).arg(entry).output().unwrap();
        assert!(reference.status.success(), "{}", String::from_utf8_lossy(&reference.stderr));

        let capsule = temp.path().join("metadata-aliases.fnsc");
        let (code, captured) = export_capsule(&project, entry, &capsule, &[]);
        // The ESM program's createRequire import remains a runtime-required
        // builtin edge. Its metadata requests are independently resolved.
        assert_eq!(code, i32::from(esm), "{captured}");
        assert_eq!(paths(&captured), [entry]);
        assert_eq!(captured["execution_performed"], false);
        assert!(captured["source_graph"]["diagnostics"].as_array().unwrap().is_empty());
        let edges = captured["source_graph"]["edges"].as_array().unwrap();
        let lookups = edges.iter().filter(|edge|
            edge["kind"] == "require_resolve" || edge["kind"] == "import_meta_resolve"
        ).collect::<Vec<_>>();
        let mut expected = Vec::new();
        if esm {
            expected.extend([
                ("import_meta_resolve", "dual/asset"),
                ("import_meta_resolve", "#asset"),
                ("import_meta_resolve", "./missing.json?rev=1#view"),
                ("import_meta_resolve", "./assets/"),
            ]);
        }
        expected.extend([
            ("require_resolve", "dual/asset"),
            ("require_resolve", "#asset"),
            ("require_resolve", "./poison.cjs"),
        ]);
        assert_eq!(lookups.len(), expected.len());
        let canonical_root = project.canonicalize().unwrap();
        let root_url = url::Url::from_directory_path(&canonical_root).unwrap();
        let mut actual = Vec::new();
        for (edge, (kind, request)) in lookups.iter().zip(expected) {
            assert_eq!(edge["kind"], kind);
            assert_eq!(edge["specifier"], request);
            assert_eq!(edge["state"], "resolved");
            assert_eq!(edge["conditions"], serde_json::json!([
                "node", if kind == "require_resolve" { "require" } else { "import" }
            ]));
            if request == "#asset" {
                assert_eq!(edge["mappings"][0]["kind"], "imports");
            } else if request == "dual/asset" {
                assert_eq!(edge["mappings"][0]["kind"], "exports");
            }
            if kind == "require_resolve" {
                assert!(edge["resolved_url"].is_null());
                actual.push(canonical_root.join(edge["target"]["path"].as_str().unwrap())
                    .to_string_lossy().into_owned());
            } else {
                assert!(edge["target"].is_null());
                let target = &edge["resolved_url"];
                assert_eq!(target["kind"], "file");
                let mut url = root_url.clone();
                url.path_segments_mut().unwrap().pop_if_empty()
                    .extend(target["id"]["path"].as_str().unwrap().split('/'));
                let mut serialized = url.to_string();
                serialized.push_str(target["id"]["url_suffix"].as_str().unwrap());
                actual.push(serialized);
            }
        }
        assert_eq!(String::from_utf8(reference.stdout).unwrap(),
            format!("{}\n", actual.join("\n")));
        let targets = captured["source_graph"]["resolution_targets"].as_array().unwrap();
        assert_eq!(targets.len(), 3);
        let probes = captured["source_graph"]["probes"].as_array().unwrap();
        assert!(!probes.iter().any(|probe|
            probe["path"].as_str().unwrap().contains("not-a-real-dependency")));
        if esm {
            for path in ["private/import.css", "node_modules/dual/import.css"] {
                let probe = probes.iter().find(|probe| probe["path"] == path).unwrap();
                assert_eq!(probe["kind"], "file_metadata");
                assert!(probe["bytes"].is_null());
                assert!(probe["sha256"].is_null());
            }
        }

        std::fs::rename(&project, temp.path().join("original-project")).unwrap();
        put(&project, entry, "throw Error('replacement source must not reopen');");
        put(&project, "package.json", r##"{"imports":{"#asset":"./replacement.css"}}"##);
        put(&project, "node_modules/dual/package.json", r#"{"exports":"./replacement.cjs"}"#);
        put(&project, "poison.cjs", "throw Error('replacement target');");
        put(&project, "missing.json", "{}");
        let unrelated = temp.path().join("unrelated");
        std::fs::create_dir(&unrelated).unwrap();
        let (replay_code, replayed) = replay_capsule(&capsule,
            captured["capsule_hash"].as_str().unwrap(), &unrelated);
        assert_eq!(replay_code, code, "{replayed}");
        assert_eq!(replayed["source_graph"], captured["source_graph"]);
        assert_eq!(replayed["replay_verified"], true);
        assert_eq!(replayed["execution_performed"], false);
        assert_eq!(std::fs::read_dir(&unrelated).unwrap().count(), 0);
    }
}

#[test]
fn extracted_metadata_resolvers_keep_unproved_binding_and_search_paths_incomplete() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "asset.cjs", "throw Error('metadata target must not execute');");
    for (entry, source) in [
        ("app.mjs", "const locate=import.meta.resolve; function shadow(locate){locate('./asset.cjs');}"),
        ("app.mjs", "const locate=import.meta.resolve; locate=other; locate('./asset.cjs');"),
        ("app.mjs", "locate('./asset.cjs'); const locate=import.meta.resolve;"),
        ("app.mjs", "const next=locate; const locate=import.meta.resolve; next('./asset.cjs');"),
        ("app.cjs", "const lookup=load.resolve; const load=require; lookup('./asset.cjs');"),
        ("app.cjs", "const lookup=require.resolve; lookup('./asset.cjs',{paths:[chooseRoot()]});"),
        ("app.mjs", "const {resolve:locate,url}=import.meta; locate('./asset.cjs');"),
    ] {
        put(root.path(), entry, source);
        let (code, report) = run(root.path(), entry, &[]);
        assert_eq!(code, 1, "{source}: {report}");
        assert_eq!(report["source_graph"]["fully_resolved"], false, "{source}: {report}");
        assert_eq!(paths(&report), [entry]);
        assert!(!report["source_graph"]["diagnostics"].as_array().unwrap().is_empty(),
            "{source}: {report}");
        assert_eq!(report["execution_performed"], false);
    }
}

#[test]
fn extracted_resolver_pins_absence_under_a_literal_search_root() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    let entry = "app.cjs";
    put(&project, entry, "const lookup=require.resolve; lookup('./asset.cjs',{paths:['./elsewhere']});");
    put(&project, "asset.cjs", "throw Error('must not fall back to the entry directory');");
    let capsule = temp.path().join("lookup.fnsc");
    let (code, missing) = export_capsule(&project, entry, &capsule, &[]);
    assert_eq!(code, 1, "{missing}");
    let graph = &missing["source_graph"];
    assert_eq!(paths(&missing), [entry]);
    assert_eq!(graph["diagnostics"], serde_json::json!([]));
    assert_eq!(graph["edges"].as_array().unwrap().len(), 1);
    let edge = &graph["edges"][0];
    assert_eq!(edge["kind"], "require_resolve");
    assert_eq!(edge["commonjs_search"], serde_json::json!({"kind":"paths","paths":["elsewhere"]}));
    assert_eq!(edge["error"]["code"], "MODULE_NOT_FOUND");
    assert!(edge["target"].is_null());

    put(&project, "elsewhere/asset.cjs", "throw Error('metadata target must not execute');");
    let (code, present) = run(&project, entry, &[]);
    assert_eq!(code, 0, "{present}");
    assert_eq!(paths(&present), [entry]);
    assert_eq!(present["source_graph"]["edges"][0]["target"]["path"], "elsewhere/asset.cjs");
    assert_ne!(present["input_hash"], missing["input_hash"]);
    let (code, replayed) = replay_capsule(&capsule, missing["capsule_hash"].as_str().unwrap(), &project);
    assert_eq!(code, 1, "{replayed}");
    assert_eq!(replayed["source_graph"], *graph);
    assert_eq!(replayed["replay_verified"], true);
}

#[test]
fn required_custom_extension_package_graphs_match_live_node_without_esm_format_widening() {
    for package_type in ["commonjs", "module", ""] {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "package.json",
            &serde_json::json!({"type": package_type}).to_string(),
        );
        put(
            root.path(),
            "app.cjs",
            "console.log(require('./local.fixture'), require('legacy').value, require('mapped').answer);",
        );
        put(
            root.path(),
            "local.fixture",
            "module.exports = require('./nested.cjs');",
        );
        put(root.path(), "nested.cjs", "module.exports = 42;");
        put(
            root.path(),
            "node_modules/legacy/package.json",
            r#"{"type":"module","main":"entry.bundle"}"#,
        );
        put(
            root.path(),
            "node_modules/legacy/entry.bundle",
            "module.exports = {value: 7};",
        );
        put(
            root.path(),
            "node_modules/mapped/package.json",
            r#"{"exports":{"require":"./entry.fixture","import":"./wrong.mjs"}}"#,
        );
        put(
            root.path(),
            "node_modules/mapped/entry.fixture",
            "export const answer = 11;",
        );
        put(
            root.path(),
            "node_modules/mapped/wrong.mjs",
            "throw Error('wrong branch');",
        );
        let (code, report) = run(root.path(), "app.cjs", &[]);
        assert_eq!(code, 0, "{report}");
        assert_eq!(report["source_graph"]["fully_resolved"], true);
        assert_eq!(paths(&report).len(), 5);
        assert_eq!(report["execution_performed"], false);
        assert_node_edges(root.path(), &report);
        let output = Command::new("node")
            .env_remove("NODE_OPTIONS")
            .env_remove("NODE_PATH")
            .current_dir(root.path())
            .arg("app.cjs")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"42 7 11\n");

        // Use a fresh process: requiring an ESM instance first can populate
        // Node's evaluation cache. That is not a permit for a cold import.
        let cold_import = Command::new("node")
            .env_remove("NODE_OPTIONS")
            .env_remove("NODE_PATH")
            .current_dir(root.path())
            .args([
                "--input-type=module",
                "-e",
                "try { await import('./local.fixture'); process.exitCode = 1; } catch (error) { console.log(error.code); }",
            ])
            .output()
            .unwrap();
        assert!(cold_import.status.success());
        assert_eq!(cold_import.stdout, b"ERR_UNKNOWN_FILE_EXTENSION\n");
        for source in [
            "require('./local.fixture'); import('./local.fixture');",
            "require('./local.fixture'); import('./local.fixture?variant');",
            "import('./local.fixture?variant'); require('./local.fixture');",
        ] {
            put(root.path(), "app.cjs", source);
            let (code, report) = run(root.path(), "app.cjs", &[]);
            assert_eq!(code, 1, "{source}: {report}");
            assert_eq!(
                report["source_graph"]["fully_resolved"], false,
                "{source}: {report}"
            );
            assert!(
                report["source_graph"]["diagnostics"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|diagnostic| diagnostic["code"] == "UNSUPPORTED_MODULE_FORMAT"),
                "{source}: {report}"
            );
        }
    }
}

#[test]
fn complete_entrypoint_graph_follows_reexports_cycles_and_real_node_edges_without_execution() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "app.mjs", "import './lib/a.mjs'; export * from './lib/b.mjs'; throw Error('never execute');");
    put(root.path(), "lib/a.mjs", "import './shared.mjs';");
    put(root.path(), "lib/b.mjs", "export {value} from './shared.mjs';");
    put(root.path(), "lib/shared.mjs", "import '../app.mjs'; export const value=1;");
    let (code, report) = run(root.path(), "app.mjs", &[]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["verdict"], "CAPTURED");
    assert_eq!(paths(&report), ["app.mjs", "lib/a.mjs", "lib/b.mjs", "lib/shared.mjs"]);
    assert_eq!(report["source_graph"]["edges"].as_array().unwrap().len(), 5);
    assert_eq!(report["source_graph"]["fully_resolved"], true);
    assert_eq!(report["runtime_completeness"], false);
    assert_eq!(report["execution_performed"], false);
    assert_eq!(report["release_certification"], false);
    assert_node_edges(root.path(), &report);
}

#[test]
fn mixed_package_graph_preserves_nested_instances_and_import_require_conditions() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "app.mjs", "import 'dual'; import './bridge.cjs';");
    put(root.path(), "bridge.cjs", "require('dual');");
    put(root.path(), "node_modules/dual/package.json", r#"{"exports":{"import":"./esm.mjs","require":"./cjs.cjs"}}"#);
    put(root.path(), "node_modules/dual/esm.mjs", "import 'dep'; throw Error('never execute');");
    put(root.path(), "node_modules/dual/cjs.cjs", "require('dep'); throw Error('never execute');");
    put(root.path(), "node_modules/dual/node_modules/dep/index.js", "throw Error('never execute');");
    put(root.path(), "node_modules/dep/index.js", "throw Error('wrong version');");
    let (code, report) = run(root.path(), "app.mjs", &[]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(paths(&report).len(), 5);
    assert!(!paths(&report).contains(&"node_modules/dep/index.js"));
    assert_node_edges(root.path(), &report);
}

#[test]
fn repeated_deep_package_scopes_match_node_and_replay_exact_captured_evidence() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("project");
    put(
        &root,
        "package.json",
        r##"{"name":"application","type":"module","exports":{"./self":"./root.cjs"},"imports":{"#local":{"import":"./root.mjs","require":"./root.cjs"}}}"##,
    );
    let nested = "src/one/two/three/four/five";
    put(
        &root,
        "app.mjs",
        &format!(
            "import './{nested}/first.js'; import './{nested}/second.js'; import './{nested}/bridge.cjs'; import './{nested}/local/entry.js'; import 'unmarked';"
        ),
    );
    for name in ["first.js", "second.js"] {
        put(
            &root,
            &format!("{nested}/{name}"),
            "import '#local'; import 'application/self'; import 'dual'; throw Error('never execute');",
        );
    }
    put(
        &root,
        &format!("{nested}/bridge.cjs"),
        "require('#local'); require('application/self'); require('dual'); throw Error('never execute');",
    );
    put(
        &root,
        &format!("{nested}/local/package.json"),
        r##"{"name":"nested","type":"commonjs","exports":{"./self":"./local.js"},"imports":{"#local":"./local.js"}}"##,
    );
    put(
        &root,
        &format!("{nested}/local/entry.js"),
        "require('#local'); require('nested/self'); require('dual'); throw Error('never execute');",
    );
    put(
        &root,
        &format!("{nested}/local/local.js"),
        "module.exports = 42;",
    );
    put(&root, "root.mjs", "export const value = 1;");
    put(&root, "root.cjs", "module.exports = 2;");
    put(
        &root,
        "node_modules/dual/package.json",
        r##"{"type":"module","exports":{"import":"./lib/one/two/value.js","require":"./lib/one/two/value.cjs"},"imports":{"#local":{"import":"./leaf.js","require":"./leaf.cjs"}}}"##,
    );
    put(
        &root,
        "node_modules/dual/lib/one/two/value.js",
        "import '#local';",
    );
    put(
        &root,
        "node_modules/dual/lib/one/two/value.cjs",
        "require('#local');",
    );
    put(
        &root,
        "node_modules/dual/leaf.js",
        "export const value = 3;",
    );
    put(&root, "node_modules/dual/leaf.cjs", "module.exports = 4;");
    put(
        &root,
        "node_modules/unmarked/index.js",
        "require('./lib/deep');",
    );
    put(
        &root,
        "node_modules/unmarked/lib/deep.js",
        "module.exports = 5;",
    );
    // A dependency without its own package.json must stop at node_modules,
    // even after repeated application-scope lookups have warmed the cache.
    put(
        &root,
        "node_modules/package.json",
        "{invalid package boundary}",
    );

    let (code, captured) = run(&root, "app.mjs", &[]);
    assert_eq!(code, 0, "{captured}");
    assert_node_edges(&root, &captured);
    let graph = &captured["source_graph"];
    assert_eq!(graph["fully_resolved"], true);
    assert!(graph["modules"].as_array().unwrap().iter().any(|module| {
        module["id"]["path"] == "node_modules/unmarked/lib/deep.js"
            && module["format_hint"] == "javascript_unspecified"
    }));
    assert!(
        !graph["probes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|probe| { probe["path"] == "node_modules/package.json" })
    );
    let capsule = temp.path().join("deep-scopes.fnsc");
    let (code, exported) = export_capsule(&root, "app.mjs", &capsule, &[]);
    assert_eq!(code, 0, "{exported}");
    assert_eq!(exported["source_graph"], *graph);

    put(
        &root,
        "package.json",
        r#"{"name":"changed","type":"commonjs"}"#,
    );
    assert_ne!(
        run(&root, "app.mjs", &[]).1["input_hash"],
        captured["input_hash"]
    );
    std::fs::rename(&root, temp.path().join("moved-project")).unwrap();
    let (code, replayed) = replay_capsule(
        &capsule,
        exported["capsule_hash"].as_str().unwrap(),
        temp.path(),
    );
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed["source_graph"], *graph);
    assert_eq!(replayed["input_hash"], captured["input_hash"]);
}

#[test]
fn incomplete_graph_keeps_good_edges_missing_dependencies_runtime_modules_and_computed_sites() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "app.mjs", "import './ok.mjs'; import 'node:fs'; import './absent.mjs'; import(name);");
    put(root.path(), "ok.mjs", "export const ok=1;");
    let (code, report) = run(root.path(), "app.mjs", &[]);
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["verdict"], "INCOMPLETE");
    let states: Vec<_> = report["source_graph"]["edges"].as_array().unwrap().iter()
        .map(|e| e["state"].as_str().unwrap()).collect();
    assert_eq!(states, ["resolved", "runtime_required", "unresolved", "non_literal"]);
    assert_eq!(paths(&report), ["app.mjs", "ok.mjs"]);
    assert_eq!(report["source_graph"]["fully_resolved"], false);
}

#[test]
fn pin_checks_bind_transitive_source_and_suppress_graph_on_mismatch() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "app.mjs", "import './dependency.mjs';");
    put(root.path(), "dependency.mjs", "export const value=1;");
    let (code, report) = run(root.path(), "app.mjs", &[]);
    assert_eq!(code, 0);
    let hash = report["input_hash"].as_str().unwrap();
    let (code, pinned) = run(root.path(), "app.mjs", &["--expected-hash", hash]);
    assert_eq!(code, 0, "{pinned}");
    assert_eq!(pinned["expected_hash_matched"], true);
    put(root.path(), "dependency.mjs", "export const value=2;");
    let (code, changed) = run(root.path(), "app.mjs", &["--expected-hash", hash]);
    assert_eq!(code, 1, "{changed}");
    assert_eq!(changed["verdict"], "HASH_MISMATCH");
    assert!(changed["source_graph"].is_null());
}

#[test]
fn graph_capture_is_relocation_stable_and_custom_conditions_are_explicit() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    for root in [a.path(), b.path()] {
        put(root, "app.mjs", "import 'pkg';");
        put(root, "node_modules/pkg/package.json", r#"{"exports":{"custom":"./custom.mjs","default":"./default.mjs"}}"#);
        put(root, "node_modules/pkg/custom.mjs", "");
        put(root, "node_modules/pkg/default.mjs", "");
    }
    let (code, first) = run(a.path(), "app.mjs", &[]);
    assert_eq!(code, 0);
    assert_eq!(first, run(b.path(), "app.mjs", &[]).1);
    let (code, custom) = run(a.path(), "app.mjs", &["--condition", "custom"]);
    assert_eq!(code, 0, "{custom}");
    assert_ne!(first["input_hash"], custom["input_hash"]);
    assert!(paths(&custom).contains(&"node_modules/pkg/custom.mjs"));
}

#[test]
fn additive_conditions_match_live_node_imports_exports_and_offline_replay() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    put(&project, "app.mjs", "import 'dual'; import './bridge.cjs'; import '#local'; import 'priority';");
    put(&project, "bridge.cjs", "require('dual'); require('#local');");
    put(&project, "package.json", r##"{"imports":{"#local":{"development":{"import":"./local-dev.mjs","require":"./local-dev.cjs"},"import":"./local-prod.mjs","require":"./local-prod.cjs"}}}"##);
    put(&project, "node_modules/dual/package.json", r#"{"exports":{"development":{"import":"./dev.mjs","require":"./dev.cjs"},"import":"./prod.mjs","require":"./prod.cjs"}}"#);
    put(&project, "node_modules/priority/package.json", r#"{"exports":{"default":"./first.cjs","development":"./wrong.cjs"}}"#);
    for name in ["dev.mjs", "dev.cjs", "prod.mjs", "prod.cjs"] {
        put(&project, &format!("node_modules/dual/{name}"), "throw Error('source capture must not evaluate modules');");
        put(&project, &format!("local-{name}"), "throw Error('source capture must not evaluate modules');");
    }
    put(&project, "node_modules/priority/first.cjs", "throw Error('first matching condition');");
    put(&project, "node_modules/priority/wrong.cjs", "throw Error('wrong condition precedence');");
    let (default_code, defaults) = run(&project, "app.mjs", &[]);
    assert_eq!(default_code, 0, "{defaults}");
    assert_node_edges(&project, &defaults);
    assert!(defaults["source_graph"]["options"].get("additional_conditions").is_none());

    let flags = ["--additional-condition", "unused", "--additional-condition", "development", "--additional-condition", "development"];
    let (code, captured) = run(&project, "app.mjs", &flags);
    assert_eq!(code, 0, "{captured}");
    assert_ne!(captured["input_hash"], defaults["input_hash"]);
    assert_eq!(captured["source_graph"]["options"]["additional_conditions"], serde_json::json!(["development", "unused"]));
    assert!(paths(&captured).contains(&"node_modules/dual/dev.mjs"));
    assert!(paths(&captured).contains(&"node_modules/dual/dev.cjs"));
    assert!(paths(&captured).contains(&"local-dev.mjs"));
    assert!(paths(&captured).contains(&"local-dev.cjs"));
    assert!(paths(&captured).contains(&"node_modules/priority/first.cjs"));
    assert!(!paths(&captured).contains(&"node_modules/priority/wrong.cjs"));
    assert_node_edges_with_conditions(&project, &captured, &["development", "unused"]);

    let capsule = temp.path().join("conditioned.fnsc");
    let (_, exported) = export_capsule(&project, "app.mjs", &capsule, &flags);
    assert_eq!(exported["source_graph"], captured["source_graph"]);
    std::fs::rename(&project, temp.path().join("original-project")).unwrap();
    put(&project, "app.mjs", "throw Error('live replacement must not be observed');");
    let (code, replayed) = replay_capsule(&capsule, exported["capsule_hash"].as_str().unwrap(), temp.path());
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed["source_graph"], captured["source_graph"]);
}

#[test]
fn additive_condition_cli_refuses_invalid_names_without_a_partial_graph() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "app.mjs", "export const value=1;");
    for condition in [String::new(), "bad\ncondition".into(), "x".repeat(129)] {
        let (code, report) = run(root.path(), "app.mjs", &["--additional-condition", &condition]);
        assert_eq!(code, 2, "{report}");
        assert_eq!(report["error_code"], "ERR_INVALID_PACKAGE_CONDITIONS");
        assert!(report["source_graph"].is_null());
    }
}

#[test]
fn workspace_graph_uses_physical_context_only_after_explicit_link_admission() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "app.mjs", "import 'workspace';");
    put(root.path(), "packages/workspace/package.json", r#"{"exports":"./main.mjs"}"#);
    put(root.path(), "packages/workspace/main.mjs", "import './dep.mjs';");
    put(root.path(), "packages/workspace/dep.mjs", "export default 1;");
    std::fs::create_dir_all(root.path().join("node_modules")).unwrap();
    std::os::unix::fs::symlink("../packages/workspace", root.path().join("node_modules/workspace")).unwrap();
    let (code, rejected) = run(root.path(), "app.mjs", &[]);
    assert_eq!(code, 2, "{rejected}");
    assert!(rejected["source_graph"].is_null());
    let (code, captured) = run(root.path(), "app.mjs", &["--allow-contained-symlinks"]);
    assert_eq!(code, 0, "{captured}");
    assert!(paths(&captured).contains(&"packages/workspace/dep.mjs"));
    assert_node_edges(root.path(), &captured);
}

#[test]
fn bundled_single_assignment_loaders_match_node_and_replay_after_project_move() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    // Rolldown's fdir 6.5.0 output uses this var createRequire prelude and
    // resolve/require optional-dependency idiom. Fixture bytes never execute.
    put(
        &project,
        "app.mjs",
        "import {createRequire} from 'module'; var __require = /* @__PURE__ */ createRequire(import.meta.url); try{__require.resolve('matcher'); __require('matcher');}catch(error){} try{__require('optional')}catch(error){}",
    );
    put(
        &project,
        "node_modules/matcher/package.json",
        r#"{"exports":{"import":"./wrong.mjs","require":"./index.cjs"}}"#,
    );
    put(
        &project,
        "node_modules/matcher/index.cjs",
        "let load=require; var next=load; next('./leaf.cjs'); throw Error('never execute');",
    );
    put(
        &project,
        "node_modules/matcher/leaf.cjs",
        "throw Error('never execute');",
    );
    put(
        &project,
        "node_modules/matcher/wrong.mjs",
        "throw Error('wrong conditions');",
    );
    let (code, captured) = run(&project, "app.mjs", &[]);
    assert_eq!(code, 1, "{captured}");
    assert!(
        captured["source_graph"]["diagnostics"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        paths(&captured),
        [
            "app.mjs",
            "node_modules/matcher/index.cjs",
            "node_modules/matcher/leaf.cjs"
        ]
    );
    let edges = captured["source_graph"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 5);
    assert_eq!(
        edges
            .iter()
            .filter(|edge| edge["state"] == "resolved")
            .count(),
        3
    );
    assert_eq!(
        edges
            .iter()
            .filter(|edge| edge["error"]["code"] == "MODULE_NOT_FOUND")
            .count(),
        1
    );
    assert_node_edges(&project, &captured);
    let capsule = temp.path().join("bundled.fnsc");
    let (_, exported) = export_capsule(&project, "app.mjs", &capsule, &[]);
    assert_eq!(exported["source_graph"], captured["source_graph"]);
    std::fs::rename(&project, temp.path().join("original-project")).unwrap();
    put(&project, "app.mjs", "throw Error('replacement source');");
    put(
        &project,
        "node_modules/optional/index.js",
        "throw Error('installed after capture');",
    );
    let (code, replayed) = replay_capsule(
        &capsule,
        exported["capsule_hash"].as_str().unwrap(),
        temp.path(),
    );
    assert_eq!(code, 1, "{replayed}");
    assert_eq!(replayed["source_graph"], captured["source_graph"]);
    assert_eq!(replayed["replay_verified"], true);
    assert_eq!(replayed["execution_performed"], false);
    for source in [
        "import {createRequire} from 'module'; var load=createRequire(import.meta.url); load=other; load('matcher');",
        "import {createRequire} from 'module'; run(); var load=createRequire(import.meta.url); function run(){load('matcher');}",
        "import {createRequire} from 'module'; var load=createRequire(import.meta.url); function shadow(load){load('matcher');}",
        "var load=require; const escape={load}; load('matcher');",
    ] {
        put(&project, "app.mjs", source);
        let (code, refused) = run(&project, "app.mjs", &[]);
        assert_eq!(code, 1, "{refused}");
        assert!(
            !refused["source_graph"]["diagnostics"]
                .as_array()
                .unwrap()
                .is_empty(),
            "{source}"
        );
    }
}

#[test]
fn syntax_and_mutable_loader_alias_diagnostics_prevent_a_complete_result() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "app.mjs", "import './broken.mjs'; import './alias.cjs';");
    put(root.path(), "broken.mjs", "export const = ;");
    put(root.path(), "alias.cjs", "let load; load=require; load('concealed');");
    let (code, report) = run(root.path(), "app.mjs", &[]);
    assert_eq!(code, 1, "{report}");
    let codes: Vec<_> = report["source_graph"]["diagnostics"].as_array().unwrap().iter()
        .map(|d| d["code"].as_str().unwrap()).collect();
    assert!(codes.contains(&"JAVASCRIPT_PARSE_ERROR"));
    assert!(codes.contains(&"INDIRECT_REQUIRE"));
}

#[test]
fn malformed_pins_and_ambiguous_query_modes_fail_before_execution() {
    let root = tempfile::tempdir().unwrap();
    let absent = root.path().join("absent");
    let (code, report) = run(&absent, "entry.mjs", &["--expected-hash", "bad"]);
    assert_eq!(code, 2, "{report}");
    assert!(report["error"].as_str().unwrap().contains("expected hash"));
    for flags in [vec!["--resolve-export", "."], vec!["--transitive"],
        vec!["--resolve-module", "./x", "--from", "app.mjs"],
        vec!["--resolution-mode", "require"], vec!["--require-resolved"], vec!["--from", "app.mjs"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_franken-module-graph"))
            .arg(&absent).args(["--capture-source-graph", "entry.mjs"]).args(&flags).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{flags:?}: {}", String::from_utf8_lossy(&output.stderr));
    }
}

#[test]
fn source_graph_handles_empty_entry_without_claiming_runtime_execution_or_leaking_code() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "app.mjs", "");
    let (code, report) = run(root.path(), "app.mjs", &[]);
    assert_eq!(code, 0);
    assert_eq!(paths(&report), ["app.mjs"]);
    assert!(report["source_graph"]["edges"].as_array().unwrap().is_empty());
    assert_eq!(report["source_graph"]["runtime_completeness"], false);
    put(root.path(), "app.mjs", "const private_literal='not_report_data';");
    let (_, report) = run(root.path(), "app.mjs", &[]);
    assert!(!serde_json::to_string(&report).unwrap().contains("not_report_data"));
}

#[test]
fn errors_and_module_limits_never_expose_a_partial_successful_graph() {
    let root = tempfile::tempdir().unwrap();
    let (code, report) = run(root.path(), "absent.mjs", &[]);
    assert_eq!(code, 1, "{report}");
    assert!(report["source_graph"].is_null());
    put(root.path(), "app.mjs", "import '../outside.mjs';");
    let (code, report) = run(root.path(), "app.mjs", &[]);
    assert_eq!(code, 2, "{report}");
    assert!(report["source_graph"].is_null());
    let imports = (0..256).map(|i| format!("import './m{i}.mjs';")).collect::<String>();
    put(root.path(), "app.mjs", &imports);
    for i in 0..256 { put(root.path(), &format!("m{i}.mjs"), ""); }
    let (code, report) = run(root.path(), "app.mjs", &[]);
    assert_eq!(code, 2, "{report}");
    assert_eq!(report["error_code"], "ERR_MODULE_GRAPH_LIMIT");
    assert!(report["source_graph"].is_null());
}

// Independent erasure oracle: transform only fixture text through Node's public
// API, never evaluate the input or the resulting JavaScript.
fn node_strip(source: &str) -> Value {
    let script = r#"
const {stripTypeScriptTypes} = require('node:module');
try { console.log(JSON.stringify({source:stripTypeScriptTypes(process.argv[1])})); }
catch (e) { console.log(JSON.stringify({error:e.code})); }
"#;
    let output = Command::new("node").env_remove("NODE_OPTIONS").env_remove("NODE_PATH")
        .args(["--no-warnings", "-e", script, source]).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    serde_json::from_slice(&output.stdout).unwrap()
}

fn runtime_edges(report: &Value, entry: &str) -> Vec<Value> {
    report["source_graph"]["edges"].as_array().unwrap().iter()
        .filter(|e| e["importer"]["path"] == entry && e["state"] != "type_only")
        .map(|e| serde_json::json!([e["kind"], e["specifier"], e["state"], e["target"]])).collect()
}

#[test]
fn typescript_runtime_edges_agree_with_independent_node_type_erasure() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "dep.mts", "export type T = string; export default 1;");
    put(root.path(), "dep.cjs", "throw Error('selected code must not run');");
    for source in [
        "import type {T} from '../outside'; import {type T} from './dep.mts'; export {type T} from './dep.mts';",
        "let p: typeof import('types') = import('./dep.mts'); const x = p as typeof import('more-types');",
        "(require as Loader)('./dep.cjs'); require!('./dep.cjs'); (module.require satisfies Loader)('./dep.cjs');",
        "import type X = require('types'); const value: number = 1;",
        "function load(x = require('./dep.cjs')): typeof import('types') { return x; }",
        "import type from './dep.mts'; import {type require, type Function} from './dep.mts';",
        "declare module 'virtual' { import X from '../outside'; } import './dep.mts';",
    ] {
        let stripped = node_strip(source);
        assert!(stripped["error"].is_null(), "{stripped}");
        put(root.path(), "app.ts", source);
        put(root.path(), "stripped.mjs", stripped["source"].as_str().unwrap());
        let (code, native) = run(root.path(), "app.ts", &[]);
        let (stripped_code, reference) = run(root.path(), "stripped.mjs", &[]);
        assert_eq!(code, 0, "{source}: {native}");
        assert_eq!(stripped_code, 0, "{reference}");
        assert_eq!(runtime_edges(&native, "app.ts"), runtime_edges(&reference, "stripped.mjs"));
        assert_eq!(native["source_graph"]["type_resolution_performed"], false);
        assert_node_edges(root.path(), &native);
    }
}

#[test]
fn angle_assertion_routes_match_independent_node_transform() {
    let root = tempfile::tempdir().unwrap();
    let source = "const value=<import('types').Value>(<unknown>require('./dep.cjs')); (<Loader>require)(<string>'./dep.cjs');";
    let script = "const {stripTypeScriptTypes}=require('node:module'); process.stdout.write(stripTypeScriptTypes(process.argv[1], {mode:'transform'}));";
    let transformed = Command::new("node")
        .env_remove("NODE_OPTIONS")
        .env_remove("NODE_PATH")
        .args(["--no-warnings", "-e", script, source])
        .output()
        .unwrap();
    assert!(
        transformed.status.success(),
        "{}",
        String::from_utf8_lossy(&transformed.stderr)
    );
    put(root.path(), "app.cts", source);
    put(
        root.path(),
        "reference.cjs",
        std::str::from_utf8(&transformed.stdout).unwrap(),
    );
    put(
        root.path(),
        "dep.cjs",
        "throw Error('selected code must not run');",
    );
    let (code, captured) = run(root.path(), "app.cts", &[]);
    let (reference_code, reference) = run(root.path(), "reference.cjs", &[]);
    assert_eq!(code, 0, "{captured}");
    assert_eq!(reference_code, 0, "{reference}");
    assert_eq!(
        runtime_edges(&captured, "app.cts"),
        runtime_edges(&reference, "reference.cjs")
    );
    assert!(
        captured["source_graph"]["probes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|probe| !probe["path"].as_str().unwrap().contains("types"))
    );
    assert_node_edges(root.path(), &captured);
}

#[test]
fn type_only_files_are_not_opened_even_when_fifo_or_escaping_symlink() {
    let root = tempfile::tempdir().unwrap();
    rustix::fs::mkfifoat(rustix::fs::CWD, root.path().join("types.d.ts"),
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR).unwrap();
    std::os::unix::fs::symlink("../outside", root.path().join("escape.d.ts")).unwrap();
    put(root.path(), "app.ts", "import type {A} from './types.d.ts'; export type {B} from './escape.d.ts';");
    let (code, report) = run(root.path(), "app.ts", &[]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(paths(&report), ["app.ts"]);
    assert!(report["source_graph"]["probes"].as_array().unwrap().iter()
        .all(|p| !["types.d.ts", "escape.d.ts"].contains(&p["path"].as_str().unwrap())));
    put(root.path(), "app.ts", "import './types.d.ts';");
    let (code, rejected) = run(root.path(), "app.ts", &[]);
    assert_eq!(code, 2, "{rejected}");
    assert!(rejected["source_graph"].is_null());
}

#[test]
fn typed_import_equals_selects_require_target_without_claiming_strip_only_execution() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "app.cts", "import dep = require('dual'); export = dep;");
    put(root.path(), "node_modules/dual/package.json", r#"{"exports":{"import":"./esm.mts","require":"./cjs.cts"}}"#);
    put(root.path(), "node_modules/dual/esm.mts", "export default 1;");
    put(root.path(), "node_modules/dual/cjs.cts", "const value: number = 1; module.exports=value;");
    let (code, report) = run(root.path(), "app.cts", &[]);
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert!(paths(&report).contains(&"node_modules/dual/cjs.cts"));
    assert!(!paths(&report).contains(&"node_modules/dual/esm.mts"));
    assert_eq!(node_strip("import dep = require('dual');")["error"], "ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX");
    assert_node_edges(root.path(), &report);
}

#[test]
fn typescript_transforms_and_tsx_keep_explicit_edges_and_expose_missing_analysis() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "dependency.ts", "export default 1;");
    put(
        root.path(),
        "value.cjs",
        "throw Error('captured default must not execute');",
    );
    for source in [
        "enum E { A = require('./value.cjs') }; import './dependency.ts';",
        "const value = <number>require('./value.cjs'); import './dependency.ts';",
    ] {
        put(root.path(), "app.ts", source);
        let (code, report) = run(root.path(), "app.ts", &[]);
        assert_eq!(code, 0, "{report}");
        assert_eq!(report["verdict"], "CAPTURED");
        assert_eq!(paths(&report), ["app.ts", "dependency.ts", "value.cjs"]);
        assert_eq!(report["source_graph"]["edges"].as_array().unwrap().len(), 2);
        assert_eq!(report["runtime_completeness"], false);
        assert_eq!(report["execution_performed"], false);
        assert_node_edges(root.path(), &report);
    }
    for (entry, source, diagnostic) in [
        (
            "app.ts",
            "enum E { 'A' = 1 }; import './dependency.ts';",
            "TYPESCRIPT_TRANSFORM_REQUIRED",
        ),
        (
            "app.ts",
            "class C { constructor(public value: number) {} } import './dependency.ts';",
            "TYPESCRIPT_TRANSFORM_REQUIRED",
        ),
        (
            "app.ts",
            "namespace N { export const value = 1; } import './dependency.ts';",
            "TYPESCRIPT_TRANSFORM_REQUIRED",
        ),
        (
            "app.tsx",
            "import X from './dependency.ts'; const view = <X/>;",
            "UNSUPPORTED_JAVASCRIPT_SURFACE",
        ),
    ] {
        put(root.path(), entry, source);
        let (code, report) = run(root.path(), entry, &[]);
        assert_eq!(code, 1, "{report}");
        assert!(paths(&report).contains(&"dependency.ts"));
        assert!(
            report["source_graph"]["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["code"] == diagnostic)
        );
        assert_eq!(report["runtime_completeness"], false);
        assert_eq!(report["execution_performed"], false);
    }
}

#[test]
fn typescript_graph_pins_bind_runtime_sources_and_erased_spelling_but_not_unread_types() {
    let root = tempfile::tempdir().unwrap();
    let source = "import type {T} from './types.d.ts'; import './dep.mts';";
    put(root.path(), "app.ts", source);
    put(root.path(), "types.d.ts", "export interface T {}");
    put(root.path(), "dep.mts", "export const n: number = 1;");
    let (code, initial) = run(root.path(), "app.ts", &[]);
    assert_eq!(code, 0, "{initial}");
    let hash = initial["input_hash"].as_str().unwrap();
    put(root.path(), "types.d.ts", "export interface T { changed: true }");
    let (code, same) = run(root.path(), "app.ts", &["--expected-hash", hash]);
    assert_eq!(code, 0, "{same}");
    put(root.path(), "dep.mts", "export const n: number = 2;");
    let (code, changed) = run(root.path(), "app.ts", &["--expected-hash", hash]);
    assert_eq!(code, 1, "{changed}");
    assert_eq!(changed["verdict"], "HASH_MISMATCH");
    assert!(changed["source_graph"].is_null());
    put(root.path(), "dep.mts", "export const n: number = 1;");
    put(root.path(), "app.ts", "import type {T} from './different.d.ts'; import './dep.mts';");
    assert_ne!(run(root.path(), "app.ts", &[]).1["input_hash"], initial["input_hash"]);
}

#[test]
fn typescript_workspace_graph_remains_contained_physical_and_relocation_stable() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    for root in [a.path(), b.path()] {
        put(root, "app.mts", "import 'workspace';");
        put(root, "packages/workspace/package.json", r#"{"exports":"./main.ts"}"#);
        put(root, "packages/workspace/main.ts", "import type {T} from 'types'; import './dep.mts';");
        put(root, "packages/workspace/dep.mts", "export const n: number = 1;");
        std::fs::create_dir_all(root.join("node_modules")).unwrap();
        std::os::unix::fs::symlink("../packages/workspace", root.join("node_modules/workspace")).unwrap();
    }
    let flags = ["--allow-contained-symlinks"];
    let (code, report) = run(a.path(), "app.mts", &flags);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report, run(b.path(), "app.mts", &flags).1);
    assert_eq!(paths(&report), ["app.mts", "packages/workspace/dep.mts", "packages/workspace/main.ts"]);
    assert_eq!(run(a.path(), "app.mts", &[]).0, 2);
    assert_node_edges(a.path(), &report);
}

#[test]
fn runtime_declaration_import_is_incomplete_and_does_not_become_an_empty_implementation() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "app.ts", "import './types.d.ts';");
    put(root.path(), "types.d.ts", "export interface T {}");
    let (code, report) = run(root.path(), "app.ts", &[]);
    assert_eq!(code, 1, "{report}");
    assert!(paths(&report).contains(&"types.d.ts"));
    assert!(report["source_graph"]["diagnostics"].as_array().unwrap().iter()
        .any(|d| d["code"] == "DECLARATION_FILE_NOT_RUNTIME"));
    assert!(report["source_graph"]["modules"].as_array().unwrap().iter()
        .any(|m| m["source_language"] == "declaration" && m["analyzed"] == false));
}

#[test]
fn typed_graph_has_no_implicit_tsconfig_alias_or_emitted_extension_fallback() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "app.mts", "import './lib.js'; import './lib'; import '@src/lib';");
    put(root.path(), "lib.ts", "export default 1;");
    put(root.path(), "tsconfig.json", r#"{"compilerOptions":{"paths":{"@src/*":["./*"]}}}"#);
    let (code, report) = run(root.path(), "app.mts", &[]);
    assert_eq!(code, 1, "{report}");
    assert_eq!(paths(&report), ["app.mts"]);
    assert!(report["source_graph"]["edges"].as_array().unwrap().iter().all(|e| e["state"] == "unresolved"));
}

#[test]
fn typed_parse_failures_preserve_capture_without_asserting_dependency_completeness() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "app.ts", "const value: = 1;");
    let (code, report) = run(root.path(), "app.ts", &[]);
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["source_graph"]["diagnostics"][0]["code"], "TYPESCRIPT_PARSE_ERROR");
    assert_eq!(report["source_graph"]["modules"][0]["source_language"], "typescript");
    assert_eq!(report["source_graph"]["modules"][0]["analyzed"], false);
    assert!(!report.to_string().contains("const value"));
}

#[test]
fn typed_computed_loads_and_mutable_loader_aliases_remain_incomplete() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "app.ts", "let load; load = require as Loader; load('hidden'); import(name as string);");
    let (code, report) = run(root.path(), "app.ts", &[]);
    assert_eq!(code, 1, "{report}");
    assert!(report["source_graph"]["edges"].as_array().unwrap().iter().any(|e| e["state"] == "non_literal"));
    assert!(report["source_graph"]["diagnostics"].as_array().unwrap().iter().any(|d| d["code"] == "INDIRECT_REQUIRE"));
}

fn capsule_pin(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"franken-node/module-source-capsule/v1\0");
    hash.update((bytes.len() as u64).to_le_bytes());
    hash.update(bytes);
    format!("sha256:{}", hex::encode(hash.finalize()))
}

fn export_capsule(root: &Path, entry: &str, path: &Path, flags: &[&str]) -> (i32, Value) {
    let mut options = vec!["--write-source-capsule", path.to_str().unwrap()];
    options.extend_from_slice(flags);
    run(root, entry, &options)
}

fn replay_capsule(path: &Path, pin: &str, cwd: &Path) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_franken-module-graph"))
        .current_dir(cwd).args(["--replay-source-capsule", path.to_str().unwrap(), "--expected-hash", pin])
        .output().unwrap();
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|e|
        panic!("invalid replay JSON: {e}; stderr={}", String::from_utf8_lossy(&output.stderr)));
    (output.status.code().unwrap(), report)
}

#[test]
fn lexical_const_npm_graph_matches_node_and_replays_without_escaping_scopes() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    let unrelated = temp.path().join("unrelated");
    std::fs::create_dir_all(&unrelated).unwrap();
    put(&project, "app.cjs", "require('scoped-fixture'); throw Error('never execute');");
    put(&project, "node_modules/scoped-fixture/package.json", r#"{"main":"index.cjs"}"#);
    put(&project, "node_modules/scoped-fixture/index.cjs", r#"
const prefix='./';
function load(flag) {
    const leaf=flag?'one':'two';
    { const target=prefix+leaf+'.cjs'; return require(target); }
}
function lookup() { const selected='./one.cjs'; return require.resolve(selected); }
module.exports={load,lookup};
"#);
    put(&project, "node_modules/scoped-fixture/one.cjs", "throw Error('never execute one');");
    put(&project, "node_modules/scoped-fixture/two.cjs", "throw Error('never execute two');");
    let capsule = temp.path().join("scoped.fnsc");
    let (code, captured) = export_capsule(&project, "app.cjs", &capsule, &[]);
    assert_eq!(code, 0, "{captured}");
    assert_eq!(paths(&captured).len(), 4);
    assert_eq!(captured["source_graph"]["edges"].as_array().unwrap().len(), 4);
    assert_eq!(captured["source_graph"]["fully_resolved"], true);
    assert_eq!(captured["execution_performed"], false);
    assert_node_edges(&project, &captured);

    for source in [
        "{const target='./dep.cjs';} require(target);",
        "function first(){const target='./dep.cjs';} function second(){require(target);}",
        "function load(){require(target); const target='./dep.cjs';}",
        "function load(){const target='./dep.cjs'; target='./other.cjs'; require(target);}",
        "function load(){const target='./dep.cjs'; function shadow(target){} require(target);}",
        "function load(){const target=flag?'./dep.cjs':unknown; require(target);}",
    ] {
        put(&project, "unproved.cjs", source);
        let (code, report) = run(&project, "unproved.cjs", &[]);
        assert_eq!(code, 1, "{source}: {report}");
        assert_eq!(paths(&report), ["unproved.cjs"]);
        assert_eq!(report["source_graph"]["edges"][0]["state"], "non_literal");
        assert_eq!(report["source_graph"]["fully_resolved"], false);
    }
    std::fs::rename(&project, temp.path().join("original_project")).unwrap();
    put(&project, "app.cjs", "require('scoped-fixture');");
    put(&project, "node_modules/scoped-fixture/index.js", "throw Error('replacement source');");
    let (code, replayed) = replay_capsule(&capsule, captured["capsule_hash"].as_str().unwrap(), &unrelated);
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed["source_graph"], captured["source_graph"]);
    assert_eq!(replayed["input_hash"], captured["input_hash"]);
    assert_eq!(replayed["replay_verified"], true);
    assert_eq!(replayed["execution_performed"], false);
    assert_eq!(std::fs::read_dir(&unrelated).unwrap().count(), 0);
    let (code, changed) = run(&project, "app.cjs", &["--expected-hash", captured["input_hash"].as_str().unwrap()]);
    assert_eq!(code, 1, "{changed}");
    assert_eq!(changed["verdict"], "HASH_MISMATCH");
    assert!(changed["source_graph"].is_null());
}

#[test]
fn computed_module_require_matches_node_and_replays_transitive_package_sources() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    put(
        &project,
        "app.cjs",
        r#"
const value = module['require']('./value.cjs');
console.log(((module)['re' + 'quire'])('pkg'), value);
"#,
    );
    put(&project, "value.cjs", "module.exports=42;");
    put(
        &project,
        "node_modules/pkg/package.json",
        r#"{"main":"index.cjs"}"#,
    );
    put(
        &project,
        "node_modules/pkg/index.cjs",
        r#"module.exports=module["requ\u0069re"]('./value.cjs');"#,
    );
    put(&project, "node_modules/pkg/value.cjs", "module.exports=17;");
    let reference = Command::new("node")
        .env_remove("NODE_OPTIONS")
        .env_remove("NODE_PATH")
        .current_dir(&project)
        .arg("app.cjs")
        .output()
        .unwrap();
    assert!(
        reference.status.success(),
        "{}",
        String::from_utf8_lossy(&reference.stderr)
    );
    assert_eq!(reference.stdout, b"17 42\n");

    let capsule = temp.path().join("computed-loader.fnsc");
    let (code, captured) = export_capsule(&project, "app.cjs", &capsule, &[]);
    assert_eq!(code, 0, "{captured}");
    assert_eq!(captured["source_graph"]["fully_resolved"], true);
    assert_eq!(
        paths(&captured),
        [
            "app.cjs",
            "node_modules/pkg/index.cjs",
            "node_modules/pkg/value.cjs",
            "value.cjs"
        ]
    );
    let edges = captured["source_graph"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 3);
    assert!(
        edges
            .iter()
            .all(|edge| edge["kind"] == "require" && edge["state"] == "resolved")
    );
    assert_node_edges(&project, &captured);

    std::fs::rename(&project, temp.path().join("original-project")).unwrap();
    let unrelated = temp.path().join("unrelated");
    std::fs::create_dir(&unrelated).unwrap();
    let (code, replayed) = replay_capsule(
        &capsule,
        captured["capsule_hash"].as_str().unwrap(),
        &unrelated,
    );
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed["source_graph"], captured["source_graph"]);
    assert_eq!(replayed["replay_verified"], true);
    assert_eq!(replayed["execution_performed"], false);
    assert_eq!(std::fs::read_dir(&unrelated).unwrap().count(), 0);
}

#[test]
fn computed_module_members_keep_unknown_loader_names_incomplete() {
    let root = tempfile::tempdir().unwrap();
    for (entry, source) in [
        (
            "app.cjs",
            "const method='require'; module[method]('./hidden.cjs');",
        ),
        (
            "app.cjs",
            "module[flag ? 'require' : 'other']('./hidden.cjs');",
        ),
        (
            "app.cjs",
            "const load=module['require']; load('./hidden.cjs');",
        ),
        (
            "app.cjs",
            "module['require']=replacement; module['require']('./hidden.cjs');",
        ),
        ("app.cts", "(module as Module)[method]('./hidden.cjs');"),
    ] {
        put(root.path(), entry, source);
        let (code, report) = run(root.path(), entry, &[]);
        assert_eq!(code, 1, "{source}: {report}");
        assert_eq!(report["source_graph"]["fully_resolved"], false);
        assert!(
            report["source_graph"]["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|notice| notice["code"] == "INDIRECT_REQUIRE"),
            "{source}: {report}"
        );
        assert_eq!(report["execution_performed"], false);
    }
    put(
        root.path(),
        "app.cjs",
        r#"
const name='answer'; module['exports'][name]=42; console.log(module['id']);
module.exports[name] = module['ex' + 'ports'][name];
module[0]; module[1n]; module[(2)]; module[true]; module[false]; module[null];
typeof module['require'];
"#,
    );
    let (code, report) = run(root.path(), "app.cjs", &[]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["source_graph"]["fully_resolved"], true);
    assert!(
        report["source_graph"]["edges"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn immutable_path_requests_match_node_and_replay_without_live_sources() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project with spaces");
    put(
        &project,
        "src/app.cjs",
        r#"
const path = require('node:path');
const {join: joinPath, resolve: resolvePath} = require('path');
console.log(require(path.join(__dirname, 'lib', '.', 'joined.cjs')));
console.log(require(resolvePath(__dirname, '..', 'resolved.cjs')));
console.log(require(joinPath(__dirname, 'lib', flag ? 'one.cjs' : 'two.cjs')));
console.log(require.resolve(path.resolve(__dirname, '..', 'asset.txt')).endsWith('/asset.txt'));
"#,
    );
    // The branch value is supplied as a separate statement, not inferred by
    // capture. Both possible requests must be retained.
    let source = std::fs::read_to_string(project.join("src/app.cjs")).unwrap();
    put(&project, "src/app.cjs", &format!("const flag=true;\n{source}"));
    put(&project, "src/lib/joined.cjs", "module.exports=17;");
    put(&project, "src/lib/one.cjs", "module.exports=31;");
    put(&project, "src/lib/two.cjs", "module.exports=47;");
    put(&project, "resolved.cjs", "module.exports=23;");
    put(&project, "asset.txt", "metadata only; never execute this");
    let reference = Command::new("node")
        .env_remove("NODE_OPTIONS")
        .env_remove("NODE_PATH")
        .arg(project.join("src/app.cjs"))
        .output()
        .unwrap();
    assert!(reference.status.success(), "{reference:?}");
    assert_eq!(reference.stdout, b"17\n23\n31\ntrue\n");

    let capsule = temp.path().join("path-requests.fnsc");
    let (code, captured) = export_capsule(&project, "src/app.cjs", &capsule, &[]);
    // Native path builtins are still terminal runtime requirements in the
    // engine-independent scanner; the new file requests must be resolved.
    assert_eq!(code, 1, "{captured}");
    assert_eq!(captured["source_graph"]["diagnostics"], serde_json::json!([]));
    let edges = captured["source_graph"]["edges"].as_array().unwrap();
    let requests = edges.iter()
        .filter(|edge| edge["normalized_dirname_request"] == true)
        .collect::<Vec<_>>();
    assert_eq!(requests.len(), 5, "{captured}");
    assert!(requests.iter().all(|edge| edge["state"] == "resolved"));
    assert!(requests.iter().all(|edge| edge["dirname_request"].is_null()));
    assert_eq!(
        requests.iter().map(|edge| edge["specifier"].as_str().unwrap()).collect::<Vec<_>>(),
        [
            "./src/lib/joined.cjs",
            "./resolved.cjs",
            "./src/lib/one.cjs",
            "./src/lib/two.cjs",
            "./asset.txt",
        ]
    );
    assert!(!paths(&captured).contains(&"asset.txt"));
    std::fs::rename(&project, temp.path().join("original-project")).unwrap();
    let unrelated = temp.path().join("unrelated");
    std::fs::create_dir(&unrelated).unwrap();
    let (code, replayed) = replay_capsule(
        &capsule,
        captured["capsule_hash"].as_str().unwrap(),
        &unrelated,
    );
    assert_eq!(code, 1, "{replayed}");
    assert_eq!(replayed["source_graph"], captured["source_graph"]);
    assert_eq!(replayed["replay_verified"], true);
    assert_eq!(std::fs::read_dir(&unrelated).unwrap().count(), 0);
}

#[test]
fn path_request_capture_refuses_mutation_alias_escape_and_unknown_operands() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "dep.cjs", "module.exports=42;");
    for source in [
        "const path=require('path'); path.join=other; require(path.join(__dirname,'dep.cjs'));",
        "const path=require('path'); const alias=path; require(path.join(__dirname,'dep.cjs'));",
        "const path=require('path'); observe(path); require(path.join(__dirname,'dep.cjs'));",
        "const path=require('path'); function f(path){} require(path.join(__dirname,'dep.cjs'));",
        "const path=require('path'); require(path.join(__dirname,unknown));",
        "const path=require('path'); require(path.resolve(__dirname,'/tmp/dep.cjs'));",
        "const path=require('path'); __dirname='/tmp'; require(path.join(__dirname,'dep.cjs'));",
        "const {join}=require('path'); use(join); require(join(__dirname,'dep.cjs'));",
        "const path=require('path'); require(path.join(__dirname,...parts));",
        "const path=require('path'); require(path.join(__dirname,flag?'dep.cjs':unknown));",
        "const path=require('path'); const p\\u0061th=other; require(path.join(__dirname,'dep.cjs'));",
    ] {
        put(root.path(), "app.cjs", source);
        let (code, report) = run(root.path(), "app.cjs", &[]);
        assert_eq!(code, 1, "{source}: {report}");
        let edges = report["source_graph"]["edges"].as_array().unwrap();
        assert!(
            edges.iter().any(|edge| edge["state"] == "non_literal"),
            "{source}: {report}"
        );
        assert!(
            edges.iter().all(|edge| edge["normalized_dirname_request"].is_null()),
            "{source}: {report}"
        );
        assert!(!paths(&report).contains(&"dep.cjs"), "{source}: {report}");
    }
}

#[test]
fn normalized_path_requests_cannot_capture_outside_or_operator_state() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "project/dep.cjs", "module.exports=42;");
    put(root.path(), "outside.cjs", "throw new Error('outside source must stay unread');");
    for suffix in ["'..','outside.cjs'", "'.franken-node','keys','receipt-signing.key'"] {
        let project = root.path().join("project");
        put(
            &project,
            "app.cjs",
            &format!("const path=require('path'); require(path.resolve(__dirname,{suffix}));"),
        );
        let capsule = root.path().join(if suffix.starts_with("'..'") { "escape.fnsc" } else { "operator.fnsc" });
        let (code, report) = export_capsule(&project, "app.cjs", &capsule, &[]);
        assert_ne!(code, 0, "{report}");
        assert!(report["source_graph"].is_null(), "{report}");
        assert!(!capsule.exists(), "{report}");
    }
}

#[test]
fn immutable_commonjs_aliases_match_node_routes_and_replay_without_source_files() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    let unrelated = temp.path().join("unrelated");
    std::fs::create_dir(&unrelated).unwrap();
    put(
        &project,
        "app.cjs",
        "const load=require; const forward=(load); console.log(forward('pkg'), forward('./value.cjs')); console.log(forward.resolve('pkg')===require.resolve('pkg'));",
    );
    put(&project, "value.cjs", "module.exports=42;");
    put(
        &project,
        "node_modules/pkg/package.json",
        r#"{"main":"index.cjs"}"#,
    );
    put(
        &project,
        "node_modules/pkg/index.cjs",
        "const read=require; module.exports=read('./value.cjs');",
    );
    put(
        &project,
        "node_modules/pkg/value.cjs",
        "module.exports=17;",
    );
    let reference = Command::new("node")
        .env_remove("NODE_OPTIONS")
        .env_remove("NODE_PATH")
        .current_dir(&project)
        .arg("app.cjs")
        .output()
        .unwrap();
    assert!(
        reference.status.success(),
        "{}",
        String::from_utf8_lossy(&reference.stderr)
    );
    assert_eq!(reference.stdout, b"17 42\ntrue\n");

    let capsule = temp.path().join("aliases.fnsc");
    let (code, captured) = export_capsule(&project, "app.cjs", &capsule, &[]);
    assert_eq!(code, 0, "{captured}");
    assert_eq!(captured["source_graph"]["fully_resolved"], true);
    assert_eq!(
        paths(&captured),
        [
            "app.cjs",
            "node_modules/pkg/index.cjs",
            "node_modules/pkg/value.cjs",
            "value.cjs"
        ]
    );
    let edges = captured["source_graph"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 5);
    assert!(edges.iter().all(|edge| edge["state"] == "resolved"));
    assert_eq!(edges.iter().filter(|edge| edge["kind"] == "require").count(), 3);
    assert_eq!(edges.iter().filter(|edge| edge["kind"] == "require_resolve").count(), 2);
    assert_node_edges(&project, &captured);
    std::fs::rename(&project, temp.path().join("original-not-at-recorded-path")).unwrap();
    let (code, replayed) = replay_capsule(
        &capsule,
        captured["capsule_hash"].as_str().unwrap(),
        &unrelated,
    );
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed["source_graph"], captured["source_graph"]);
    assert_eq!(replayed["replay_verified"], true);
    assert_eq!(replayed["execution_performed"], false);
}

#[test]
fn commonjs_aliases_keep_unproved_bindings_and_requests_incomplete() {
    let root = tempfile::tempdir().unwrap();
    put(
        root.path(),
        "dep.cjs",
        "throw Error('capture never executes source');",
    );
    for source in [
        "const load=require; function shadow(load){load('./dep.cjs');}",
        "const load=require; load.resolve=other; load('./dep.cjs');",
        "const load=require; consume(load); load('./dep.cjs');",
        "const load=require; arguments[1]=other; load('./dep.cjs');",
        "const load=require; const next=load; next(request);",
    ] {
        put(root.path(), "app.cjs", source);
        let (code, report) = run(root.path(), "app.cjs", &[]);
        assert_eq!(code, 1, "{source}: {report}");
        assert_eq!(report["source_graph"]["fully_resolved"], false);
        assert_eq!(report["execution_performed"], false);
    }
}

#[test]
fn durable_capsule_replays_without_the_original_checkout_or_source_evaluation() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    let unrelated = temp.path().join("unrelated");
    std::fs::create_dir(&unrelated).unwrap();
    put(&project, "app.mjs", "import './dep.mjs'; throw Error('private_source_capsule_marker');");
    put(&project, "dep.mjs", "export const x=1;");
    let path = temp.path().join("capture.fnsc");
    let (code, captured) = export_capsule(&project, "app.mjs", &path, &[]);
    assert_eq!(code, 0, "{captured}");
    let bytes = std::fs::read(&path).unwrap();
    let pin = captured["capsule_hash"].as_str().unwrap();
    assert_eq!(pin, capsule_pin(&bytes));
    assert_eq!(captured["capsule_bytes"], bytes.len());
    assert!(bytes.windows(b"private_source_capsule_marker".len()).any(|w| w == b"private_source_capsule_marker"));
    assert!(!captured.to_string().contains("private_source_capsule_marker"));
    std::fs::rename(&project, temp.path().join("original-not-at-recorded-path")).unwrap();
    let (code, replayed) = replay_capsule(&path, pin, &unrelated);
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed["verdict"], "REPLAYED");
    assert_eq!(replayed["replay_verified"], true);
    assert_eq!(replayed["source_graph"], captured["source_graph"]);
    assert_eq!(replayed["input_hash"], captured["input_hash"]);
    for field in ["runtime_completeness", "execution_performed", "filesystem_verified", "release_certification"] {
        assert_eq!(replayed[field], false, "{field}");
    }
    assert!(!replayed.to_string().contains("private_source_capsule_marker"));
    assert_eq!(std::fs::read_dir(&unrelated).unwrap().count(), 0, "replay must not extract files");
}

#[test]
fn replayed_incomplete_analysis_cannot_be_upgraded_by_later_host_files() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    put(&project, "app.mjs", "import './missing.mjs'; import 'node:fs'; import(variable);");
    let path = temp.path().join("incomplete.fnsc");
    let (code, captured) = export_capsule(&project, "app.mjs", &path, &[]);
    assert_eq!(code, 1, "{captured}");
    assert!(path.is_file());
    put(&project, "missing.mjs", "export const nowExists=1;");
    let (code, replayed) = replay_capsule(&path, captured["capsule_hash"].as_str().unwrap(), &project);
    assert_eq!(code, 1, "{replayed}");
    assert_eq!(replayed["verdict"], "INCOMPLETE");
    assert_eq!(replayed["replay_verified"], true);
    assert_eq!(replayed["source_graph"], captured["source_graph"]);
    assert!(!paths(&replayed).contains(&"missing.mjs"));
}

#[test]
fn source_pin_mismatch_and_unsafe_capture_do_not_publish_capsules() {
    let temp = tempfile::tempdir().unwrap();
    put(temp.path(), "app.mjs", "export const x=1;");
    let path = temp.path().join("must-not-exist.fnsc");
    let pin = format!("sha256:{}", "0".repeat(64));
    let (code, report) = export_capsule(temp.path(), "app.mjs", &path, &["--expected-hash", &pin]);
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["verdict"], "HASH_MISMATCH");
    assert!(report["source_graph"].is_null());
    assert!(!path.exists());
    put(temp.path(), "app.mjs", "import '../outside.mjs';");
    let (code, report) = export_capsule(temp.path(), "app.mjs", &path, &[]);
    assert_eq!(code, 2, "{report}");
    assert!(!path.exists());
}

#[test]
fn publication_never_overwrites_existing_files_symlinks_or_directories() {
    let temp = tempfile::tempdir().unwrap();
    put(temp.path(), "app.mjs", "export const x=1;");
    let sentinel = temp.path().join("sentinel.fnsc");
    std::fs::write(&sentinel, b"preserve prior evidence").unwrap();
    let alias = temp.path().join("alias.fnsc");
    std::os::unix::fs::symlink("sentinel.fnsc", &alias).unwrap();
    let directory = temp.path().join("directory.fnsc");
    std::fs::create_dir(&directory).unwrap();
    for path in [&sentinel, &alias, &directory] {
        let (code, report) = export_capsule(temp.path(), "app.mjs", path, &[]);
        assert_eq!(code, 2, "{report}");
        assert_eq!(report["verdict"], "ERROR");
        assert!(report["source_graph"].is_null());
        assert!(report["capsule_hash"].is_null());
    }
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"preserve prior evidence");
    assert!(std::fs::symlink_metadata(&alias).unwrap().is_symlink());
    assert!(directory.is_dir());
}

#[test]
fn successful_publication_is_private_and_deterministic_across_relocation() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let a = temp.path().join("a"); let b = temp.path().join("b");
    let first = temp.path().join("first.fnsc"); let second = temp.path().join("second.fnsc");
    for root in [&a, &b] { put(root, "app.ts", "import type T from '../unread'; export const n:number=1;"); }
    let (a_code, a_report) = export_capsule(&a, "app.ts", &first, &[]);
    let (b_code, b_report) = export_capsule(&b, "app.ts", &second, &[]);
    assert_eq!((a_code, b_code), (0, 0), "{a_report} {b_report}");
    assert_eq!(std::fs::metadata(&first).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read(&first).unwrap(), std::fs::read(&second).unwrap());
    assert_eq!(a_report["capsule_hash"], b_report["capsule_hash"]);
}

#[test]
fn replay_requires_capsule_identity_not_graph_identity_and_rejects_corruption() {
    let temp = tempfile::tempdir().unwrap();
    put(temp.path(), "app.mjs", "export const value=1;");
    let path = temp.path().join("capture.fnsc");
    let (_, captured) = export_capsule(temp.path(), "app.mjs", &path, &[]);
    let (code, report) = replay_capsule(&path, captured["input_hash"].as_str().unwrap(), temp.path());
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["error_code"], "ERR_MODULE_CAPSULE_PIN_MISMATCH");
    assert!(report["source_graph"].is_null());
    let mut bytes = std::fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    let corrupted = temp.path().join("corrupted.fnsc");
    std::fs::write(&corrupted, &bytes).unwrap();
    let (code, report) = replay_capsule(&corrupted, captured["capsule_hash"].as_str().unwrap(), temp.path());
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["replay_verified"], false);
    let (code, report) = replay_capsule(&corrupted, &capsule_pin(&bytes), temp.path());
    assert_eq!(code, 2, "{report}");
    assert_eq!(report["error_code"], "ERR_MODULE_CAPSULE_INVALID");
    assert!(report["source_graph"].is_null());
}

#[test]
fn malformed_or_truncated_capsules_never_return_a_successful_graph() {
    let temp = tempfile::tempdir().unwrap();
    put(temp.path(), "app.mjs", "export const value=1;");
    let path = temp.path().join("capture.fnsc");
    export_capsule(temp.path(), "app.mjs", &path, &[]);
    let bytes = std::fs::read(&path).unwrap();
    for (index, invalid) in [b"not a capsule".as_slice(), &bytes[..10], &bytes[..bytes.len()-1]].iter().enumerate() {
        let path = temp.path().join(format!("malformed-{index}.fnsc"));
        std::fs::write(&path, invalid).unwrap();
        let (code, report) = replay_capsule(&path, &capsule_pin(invalid), temp.path());
        assert_eq!(code, 2, "{report}");
        assert_eq!(report["scope"], "captured-source-graph-replay");
        assert_eq!(report["replay_verified"], false);
        assert!(report["source_graph"].is_null());
    }
}

#[test]
fn replay_admission_refuses_fifo_symlink_directory_and_oversized_file_without_hanging() {
    use rustix::fs::{Mode, mkfifoat};
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let temp = tempfile::tempdir().unwrap();
    let directory = std::fs::File::open(temp.path()).unwrap();
    mkfifoat(&directory, "fifo.fnsc", Mode::RUSR | Mode::WUSR).unwrap();
    put(temp.path(), "regular.fnsc", "small");
    std::os::unix::fs::symlink("regular.fnsc", temp.path().join("link.fnsc")).unwrap();
    let oversized = temp.path().join("oversized.fnsc");
    std::fs::File::create(&oversized).unwrap().set_len(64 * 1024 * 1024).unwrap();
    let pin = format!("sha256:{}", "0".repeat(64));
    for path in [temp.path().join("fifo.fnsc"), temp.path().join("link.fnsc"), temp.path().to_owned(), oversized] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_franken-module-graph"))
            .arg("--replay-source-capsule").arg(&path).args(["--expected-hash", &pin])
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                child.kill().unwrap(); child.wait().unwrap();
                panic!("capsule admission blocked on {}", path.display());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(report["source_graph"].is_null());
        assert_eq!(report["replay_verified"], false);
    }
}

#[test]
fn replay_cannot_accept_live_project_context_or_override_captured_options() {
    let pin = format!("sha256:{}", "0".repeat(64));
    for extra in [vec!["project"], vec!["--capture-source-graph", "app.mjs"], vec!["--condition", "custom"],
        vec!["--allow-contained-symlinks"], vec!["--resolve-export", "."], vec!["--transitive"],
        vec!["--write-source-capsule", "output"], vec!["--require-resolved"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_franken-module-graph"))
            .args(["--replay-source-capsule", "absent", "--expected-hash", &pin])
            .args(&extra).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{extra:?}");
        assert!(output.stdout.is_empty(), "rejected options must not start inspection");
    }
    for args in [vec!["--replay-source-capsule", "absent"], vec!["--write-source-capsule", "output"], vec![]] {
        let output = Command::new(env!("CARGO_BIN_EXE_franken-module-graph")).args(&args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn pinned_export_and_replay_preserve_typed_workspace_links_after_metadata_changes() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    put(&project, "app.mts", "import type T from '../unread'; import 'workspace';");
    put(&project, "pkg/package.json", r#"{"exports":"./index.ts"}"#);
    put(&project, "pkg/index.ts", "import './value.mts'; export const n:number=1;");
    put(&project, "pkg/value.mts", "export const x=1;");
    std::fs::create_dir(project.join("node_modules")).unwrap();
    std::os::unix::fs::symlink("../pkg", project.join("node_modules/workspace")).unwrap();
    let (_, reviewed) = run(&project, "app.mts", &["--allow-contained-symlinks"]);
    let path = temp.path().join("workspace.fnsc");
    let (code, captured) = export_capsule(&project, "app.mts", &path,
        &["--allow-contained-symlinks", "--expected-hash", reviewed["input_hash"].as_str().unwrap()]);
    assert_eq!(code, 0, "{captured}");
    assert_eq!(captured["expected_hash_matched"], true);
    put(&project, "pkg/package.json", r#"{"exports":null}"#);
    put(&project, "pkg/value.mts", "import 'changed';");
    let (code, replayed) = replay_capsule(&path, captured["capsule_hash"].as_str().unwrap(), temp.path());
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed["source_graph"], reviewed["source_graph"]);
    assert_eq!(replayed["source_graph"]["type_resolution_performed"], false);
}

#[test]
fn failed_capsule_publication_never_returns_a_successful_capture_report() {
    let temp = tempfile::tempdir().unwrap();
    put(temp.path(), "app.mjs", "export const x=1;");
    let output = temp.path().join("nonexistent-parent/capture.fnsc");
    let (code, report) = export_capsule(temp.path(), "app.mjs", &output, &[]);
    assert_eq!(code, 2, "{report}");
    assert_eq!(report["verdict"], "ERROR");
    assert!(report["source_graph"].is_null());
    assert!(report["capsule_hash"].is_null());
    assert!(!output.exists());
}

#[test]
fn even_a_re_pinned_capsule_must_recompute_the_recorded_graph_hash() {
    let temp = tempfile::tempdir().unwrap();
    put(temp.path(), "app.mjs", "export const x=1;");
    let original = temp.path().join("original.fnsc");
    let (_, captured) = export_capsule(temp.path(), "app.mjs", &original, &[]);
    let mut bytes = std::fs::read(&original).unwrap();
    let graph_hash = captured["input_hash"].as_str().unwrap().as_bytes();
    let offset = bytes.windows(graph_hash.len()).position(|w| w == graph_hash).unwrap();
    let digit = &mut bytes[offset + graph_hash.len() - 1];
    *digit = if *digit == b'0' { b'1' } else { b'0' };
    let altered = temp.path().join("altered.fnsc");
    std::fs::write(&altered, &bytes).unwrap();
    let (code, report) = replay_capsule(&altered, &capsule_pin(&bytes), temp.path());
    assert_eq!(code, 2, "{report}");
    assert_eq!(report["error_code"], "ERR_MODULE_CAPSULE_REPLAY_MISMATCH");
    assert_eq!(report["replay_verified"], false);
    assert!(report["source_graph"].is_null());
}

#[test]
fn private_dependency_routers_match_node_and_replay_all_captured_choices() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("router project");
    put(
        &project,
        "app.mjs",
        r#"
import adapters from 'router-kit';
console.log(adapters[0]+':'+adapters[1]+':'+adapters[2]);
const importAdapter = async function(request) { return import(request); };
console.log((await importAdapter('./esm/adapter.mjs')).default);
const locateResource = function(resource) { return import.meta.resolve(resource); };
console.log(locateResource('./asset.txt').endsWith('/asset.txt'));
"#,
    );
    put(
        &project,
        "node_modules/router-kit/package.json",
        r#"{"main":"index.cjs"}"#,
    );
    put(
        &project,
        "node_modules/router-kit/index.cjs",
        r#"
'use strict';
const loadAdapter = function(specifier) { return require(specifier); };
const locateAdapter = function(assetName) { return require.resolve(assetName); };
const one=loadAdapter('./one.cjs'), two=loadAdapter('./two.cjs');
let optional;
try { optional=loadAdapter('optional-router-addon'); }
catch(error) { optional=error.code; }
module.exports=[one,two,optional,locateAdapter('./template.txt')];
"#,
    );
    put(
        &project,
        "node_modules/router-kit/one.cjs",
        "module.exports=17;",
    );
    put(
        &project,
        "node_modules/router-kit/two.cjs",
        "module.exports=25;",
    );
    put(
        &project,
        "node_modules/router-kit/template.txt",
        "retained filename target",
    );
    put(&project, "esm/adapter.mjs", "export default 42;");
    put(&project, "asset.txt", "metadata-only URL target");
    let reference = Command::new("node")
        .env_remove("NODE_OPTIONS")
        .env_remove("NODE_PATH")
        .arg(project.join("app.mjs"))
        .output()
        .unwrap();
    assert!(reference.status.success(), "{reference:?}");
    assert_eq!(reference.stdout, b"17:25:MODULE_NOT_FOUND\n42\ntrue\n");

    let capsule = temp.path().join("routers.fnsc");
    let (code, captured) = export_capsule(&project, "app.mjs", &capsule, &[]);
    assert_eq!(code, 1, "optional absence remains explicit: {captured}");
    assert_eq!(
        captured["source_graph"]["diagnostics"],
        serde_json::json!([])
    );
    assert_eq!(
        paths(&captured),
        [
            "app.mjs",
            "esm/adapter.mjs",
            "node_modules/router-kit/index.cjs",
            "node_modules/router-kit/one.cjs",
            "node_modules/router-kit/two.cjs",
        ]
    );
    let edges = captured["source_graph"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 7, "{captured}");
    let package_requests = edges
        .iter()
        .filter(|edge| edge["importer"]["path"] == "node_modules/router-kit/index.cjs")
        .map(|edge| {
            (
                edge["kind"].as_str().unwrap(),
                edge["specifier"].as_str().unwrap(),
                edge["state"].as_str().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        package_requests,
        [
            ("require", "./one.cjs", "resolved"),
            ("require", "./two.cjs", "resolved"),
            ("require", "optional-router-addon", "unresolved"),
            ("require_resolve", "./template.txt", "resolved"),
        ]
    );
    assert_eq!(
        captured["source_graph"]["resolution_targets"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(!paths(&captured).contains(&"asset.txt"));

    std::fs::rename(&project, temp.path().join("original-project")).unwrap();
    put(
        &project,
        "node_modules/optional-router-addon/index.js",
        "module.exports=999;",
    );
    put(
        &project,
        "esm/adapter.mjs",
        "throw new Error('replacement source');",
    );
    let (code, replayed) = replay_capsule(
        &capsule,
        captured["capsule_hash"].as_str().unwrap(),
        &project,
    );
    assert_eq!(code, 1, "{replayed}");
    assert_eq!(replayed["source_graph"], captured["source_graph"]);
    assert_eq!(replayed["replay_verified"], true);
}

#[test]
fn one_unknown_or_escaped_router_call_cannot_partially_capture_requests() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "allowed.cjs", "module.exports=42;");
    for helper in [
        "function load(request){return require(request);}",
        "const load=function(request){return require(request);};",
    ] {
        for extra in [
            "load(unknown);",
            "module.exports=load;",
            "load(...['./allowed.cjs']);",
        ] {
            put(
                root.path(),
                "app.cjs",
                &format!("'use strict'; {helper} load('./allowed.cjs'); {extra}"),
            );
            let (code, report) = run(root.path(), "app.cjs", &[]);
            assert_eq!(code, 1, "{helper} {extra}: {report}");
            assert_eq!(paths(&report), ["app.cjs"], "{helper} {extra}: {report}");
            assert_eq!(report["source_graph"]["edges"][0]["state"], "non_literal");
        }
    }
}

#[test]
fn logical_dependency_choices_match_node_and_replay_only_proved_routes() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("logical choices");
    put(
        &project,
        "app.cjs",
        r#"
const choice = process.argv[2] === 'primary' ? './primary.cjs' : '';
const selected = choice || './fallback.cjs';
console.log(require(selected).name);
console.log(require.resolve((choice && './primary.cjs') || './fallback.cjs').split('/').pop());
require('./primary.cjs' || './not-captured.cjs');
import(selected ?? unreachable).then(namespace => console.log(namespace.default.name));
"#,
    );
    put(&project, "primary.cjs", "module.exports = {name:'primary'};");
    put(&project, "fallback.cjs", "module.exports = {name:'fallback'};");

    for selection in ["primary", "fallback"] {
        let reference = Command::new("node")
            .env_remove("NODE_OPTIONS")
            .env_remove("NODE_PATH")
            .arg(project.join("app.cjs"))
            .arg(selection)
            .output()
            .unwrap();
        assert!(reference.status.success(), "{reference:?}");
        assert_eq!(
            reference.stdout,
            format!("{selection}\n{selection}.cjs\n{selection}\n").as_bytes()
        );
    }

    let capsule = temp.path().join("logical.fnsc");
    let (code, captured) = export_capsule(&project, "app.cjs", &capsule, &[]);
    assert_eq!(code, 0, "{captured}");
    assert_eq!(paths(&captured), ["app.cjs", "fallback.cjs", "primary.cjs"]);
    let edges = captured["source_graph"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 7, "{captured}");
    assert!(edges.iter().all(|edge| edge["state"] == "resolved"));
    assert_eq!(edges.iter().filter(|edge| edge["kind"] == "require").count(), 3);
    assert_eq!(edges.iter().filter(|edge| edge["kind"] == "require_resolve").count(), 2);
    assert_eq!(edges.iter().filter(|edge| edge["kind"] == "dynamic_import").count(), 2);
    assert!(edges.iter().all(|edge| {
        matches!(edge["specifier"].as_str(), Some("./primary.cjs" | "./fallback.cjs"))
    }));
    assert_node_edges(&project, &captured);
    assert_eq!(captured["execution_performed"], false);

    std::fs::rename(&project, temp.path().join("original")).unwrap();
    put(&project, "app.cjs", "throw Error('replacement source');");
    put(&project, "fallback.cjs", "throw Error('replacement dependency');");
    let (code, replayed) = replay_capsule(
        &capsule,
        captured["capsule_hash"].as_str().unwrap(),
        &project,
    );
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed["source_graph"], captured["source_graph"]);
    assert_eq!(replayed["replay_verified"], true);
    assert_eq!(replayed["execution_performed"], false);
}

#[test]
fn logical_capture_refuses_unknown_results_and_preserves_skipped_load_obligations() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "primary.cjs", "module.exports=42;");
    put(
        root.path(),
        "app.cjs",
        "const choice = flag ? './primary.cjs' : ''; require(choice || unknown);",
    );
    let (code, report) = run(root.path(), "app.cjs", &[]);
    assert_eq!(code, 1, "{report}");
    assert_eq!(paths(&report), ["app.cjs"]);
    assert_eq!(report["source_graph"]["edges"][0]["state"], "non_literal");

    put(
        root.path(),
        "app.cjs",
        "require('./primary.cjs' || require('./missing.cjs'));",
    );
    let (code, report) = run(root.path(), "app.cjs", &[]);
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["source_graph"]["fully_resolved"], false);
    let edges = report["source_graph"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 2, "{report}");
    assert!(edges.iter().any(|edge| {
        edge["specifier"] == "./primary.cjs" && edge["state"] == "resolved"
    }));
    assert!(edges.iter().any(|edge| {
        edge["specifier"] == "./missing.cjs" && edge["state"] == "unresolved"
    }));
}

#[test]
fn const_json_import_options_match_node_and_replay_shared_attribute_routes() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("shared JSON options");
    put(
        &project,
        "app.mjs",
        r#"
const attributes = {type:'json'};
const options = {with:attributes};
const forwarded = options;
const first = await import('data-kit', forwarded);
const second = await import('data-kit', {with:attributes});
const bridge = await import('./bridge.mjs');
console.log(first === second, first.default.answer, (await bridge.load()).answer);
"#,
    );
    put(
        &project,
        "bridge.mjs",
        r#"
const attributes = {type:'json'};
const options = {with:attributes};
export async function load() { return (await import('data-kit', options)).default; }
"#,
    );
    put(
        &project,
        "node_modules/data-kit/package.json",
        r#"{"exports":{"import":"./payload.json","require":"./unused.json"}}"#,
    );
    put(&project, "node_modules/data-kit/payload.json", r#"{"answer":42}"#);

    let reference = Command::new("node")
        .env_remove("NODE_OPTIONS")
        .env_remove("NODE_PATH")
        .arg(project.join("app.mjs"))
        .output()
        .unwrap();
    assert!(reference.status.success(), "{reference:?}");
    assert_eq!(reference.stdout, b"true 42 42\n");

    let capsule = temp.path().join("shared-attributes.fnsc");
    let (code, captured) = export_capsule(&project, "app.mjs", &capsule, &[]);
    assert_eq!(code, 0, "{captured}");
    assert_eq!(
        paths(&captured),
        ["app.mjs", "bridge.mjs", "node_modules/data-kit/payload.json"]
    );
    let edges = captured["source_graph"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 4, "{captured}");
    assert!(edges.iter().all(|edge| edge["kind"] == "dynamic_import"));
    let typed = edges.iter().filter(|edge| edge["specifier"] == "data-kit").collect::<Vec<_>>();
    assert_eq!(typed.len(), 3, "{captured}");
    for edge in typed {
        assert_eq!(edge["state"], "resolved");
        assert_eq!(edge["import_attributes"], serde_json::json!({"type":"json"}));
        assert_eq!(edge["target"]["path"], "node_modules/data-kit/payload.json");
        assert_eq!(edge["conditions"], serde_json::json!(["node", "import"]));
    }
    let untyped = edges.iter().find(|edge| edge["specifier"] == "./bridge.mjs").unwrap();
    assert!(untyped["import_attributes"].is_null());
    assert_node_edges(&project, &captured);
    assert_eq!(captured["execution_performed"], false);

    std::fs::rename(&project, temp.path().join("original")).unwrap();
    put(&project, "app.mjs", "throw Error('replacement source');");
    put(&project, "node_modules/data-kit/payload.json", r#"{"answer":0}"#);
    let (code, replayed) = replay_capsule(
        &capsule,
        captured["capsule_hash"].as_str().unwrap(),
        &project,
    );
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed["source_graph"], captured["source_graph"]);
    assert_eq!(replayed["replay_verified"], true);
    assert_eq!(replayed["execution_performed"], false);
}

#[test]
fn escaped_or_mutated_import_option_aliases_never_capture_typed_routes() {
    let root = tempfile::tempdir().unwrap();
    put(root.path(), "data.json", r#"{"answer":42}"#);
    for use_site in [
        "alias.with.type = 'text';",
        "Object.assign(attributes, {type:'text'});",
        "globalThis.exposed = alias;",
        "function shadow(options) {}",
        "export {attributes};",
    ] {
        put(
            root.path(),
            "app.mjs",
            &format!(
                "const attributes={{type:'json'}}; const options={{with:attributes}}; const alias=options; {use_site} import('./data.json', options); import('./data.json', {{with:attributes}});"
            ),
        );
        let (code, captured) = run(root.path(), "app.mjs", &[]);
        assert_eq!(code, 1, "{use_site}: {captured}");
        assert_eq!(captured["source_graph"]["fully_resolved"], false);
        let edges = captured["source_graph"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 2, "{captured}");
        assert!(edges.iter().all(|edge| edge["import_attributes"].is_null()));
        let diagnostics = captured["source_graph"]["diagnostics"].as_array().unwrap();
        assert_eq!(
            diagnostics.iter().filter(|notice| {
                notice["code"] == "DYNAMIC_IMPORT_ATTRIBUTES_UNSUPPORTED"
            }).count(),
            2,
            "{use_site}: {captured}"
        );
        assert_eq!(captured["execution_performed"], false);
    }
}
