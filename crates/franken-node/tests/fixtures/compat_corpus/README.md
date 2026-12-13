# Compatibility corpus

Each family directory contains a `manifest.json`. Each case contributes one result to its declared API family. Run the corpus against Node, Bun and the native engine from the repository root. Both paths must be relative. Use a fresh output directory so the command starts without metadata from an earlier report.

```sh
out=$(mktemp -d compat-run.XXXXXXXX) || exit 1
franken-node ops compat-corpus-run \
  --corpus-root crates/franken-node/tests/fixtures/compat_corpus \
  --policy legacy-risky --require-node-reference \
  --out "$out/results.json" --json
```

The historical report uses `legacy-risky`. Choose `--policy balanced` to measure the default application profile. The JSON printed to the terminal summarizes the run. The file retains each runtime's observations. See [Reading an API corpus run](../../../../../README.md#reading-an-api-corpus-run) for the comparison rule and release checks.

## Project cases

Use `compat-corpus-fixture-v2` when a case needs its own package scope or multiple input files. Set `file` to the entrypoint and list its other files in `project_files`. Paths are relative to the family directory. This example declares a package manifest and a CommonJS helper for an ES module entrypoint.

```json
{
  "schema_version": "compat-corpus-fixture-v2",
  "api_family": "path",
  "cases": [
    {
      "id": "example-path-project",
      "file": "asset-project/main.mjs",
      "project_files": [
        "asset-project/package.json",
        "asset-project/src/asset-key.cjs"
      ],
      "band": "high-value",
      "risk_band": "medium"
    }
  ]
}
```

Give each project case a dedicated directory. Its entrypoint and every declared input must be regular files. Declare nested package manifests, modules, and data files that the case needs. The runner captures the declared bytes before launching a runtime and copies them to the same relative locations in each leg's private workspace. The project receives the common workspace template and its own declared inputs. An empty `project_files` array selects this isolation for a single-file case. A missing declared file or an unsafe path stops capture. Each case can declare up to 64 additional files. Each file, including the entrypoint, can hold up to 256 KiB. The complete corpus snapshot is bounded to 128 MiB.

Project cases run the native leg with `--frozen-modules`, Bun with `--no-install`, and Node with `--no-global-search-paths` when the Node reference is enabled. These flags govern module inputs and package lookup. Filesystem and network behavior still depend on the runtime and its policy.

Cases that omit `project_files` use the existing family helper convention. In `compat-corpus-fixture-v1`, underscore-prefixed support files can be shared among cases in a family. To test a package's own resolution behavior, put its `package.json` beside the project entrypoint and list it explicitly.

A corpus containing a project case uses a `compat-corpus-v3-…` content version that binds each case to its captured file paths and bytes. Legacy-only corpora retain their `compat-corpus-v2-…` identity. Passing a case requires measured runtime outcomes under the selected policy. Checking in a fixture adds coverage to the next campaign.
