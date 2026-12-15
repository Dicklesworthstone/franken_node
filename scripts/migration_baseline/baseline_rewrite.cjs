#!/usr/bin/env node
/*
 * baseline_rewrite.cjs — reference "manual pattern" migration rewrite.
 *
 * Manual-baseline protocol (bd-reality-20260820-w0fc6.2): performs the same
 * three duties as `franken-node migrate rewrite` using conventional regex/
 * walk codemods — (1) pin engines.node where missing, (2) normalize shell-
 * wrapped package scripts, (3) qualify builtin specifiers while preserving
 * the original module system. The timing harness independently compares
 * the complete rewritten source trees after each pair of commands.
 */
"use strict";

const fs = require("fs");
const path = require("path");
const { isBuiltin } = require("module");

const root = process.argv[2];
if (!root) {
  process.stderr.write("usage: baseline_rewrite.cjs <project-dir>\n");
  process.exit(2);
}

let rewritten = 0;

// Only rewrite simple static runtime invocations. Preserve environment
// assignments and decline the whole chain when an entry needs manual review.
function normalizeScript(command, dir) {
  const segments = command.split(/(\s*&&\s*)/);
  for (let i = 0; i < segments.length; i += 2) {
    const match = /^((?:[A-Za-z_]\w*=[\w./-]+\s+)*)(node|bun)\s+([\w./-]+\.[cm]?[jt]s)$/.exec(segments[i]);
    if (!match) return command;
    const [, prefix, runtime, entry] = match;
    if (/(?:^|\s)(?:NODE_OPTIONS|BUN_OPTIONS|NODE_PATH|LD_PRELOAD|DYLD_INSERT_LIBRARIES)=/.test(prefix)) {
      return command;
    }
    if (entry.startsWith("-") || path.isAbsolute(entry) || entry.split("/").includes("..")) {
      return command;
    }
    const file = fs.lstatSync(path.join(dir, entry), { throwIfNoEntry: false });
    if (!file?.isFile()) return command;
    const delimiter = runtime === "node" && i === segments.length - 1 ? " --" : "";
    segments[i] = prefix + "franken-node run --console-only " + entry + delimiter;
  }
  return segments.join("");
}

function qualifyBuiltin(full, prefix, quote, name) {
  return isBuiltin(name) ? prefix + quote + "node:" + name + quote : full;
}

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === ".git") continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full);
      continue;
    }
    if (!entry.isFile()) continue;
    const ext = path.extname(entry.name).toLowerCase();

    if (entry.name === "package.json") {
      let manifest;
      try {
        manifest = JSON.parse(fs.readFileSync(full, "utf8"));
      } catch {
        continue;
      }
      let changed = false;
      if (!manifest.engines || typeof manifest.engines !== "object") {
        manifest.engines = {};
      }
      if (!manifest.engines.node) {
        manifest.engines.node = ">=20 <23";
        changed = true;
      }
      for (const [scriptName, command] of Object.entries(manifest.scripts || {})) {
        if (typeof command === "string") {
          const normalized = normalizeScript(command, dir);
          if (normalized !== command) {
            manifest.scripts[scriptName] = normalized;
            changed = true;
          }
        }
      }
      if (changed) {
        fs.writeFileSync(full, `${JSON.stringify(manifest, null, 2)}\n`);
        rewritten += 1;
      }
      continue;
    }

    if (/^\.[cm]?[jt]s$/.test(ext)) {
      const raw = fs.readFileSync(full, "utf8");
      const updated = raw
        .replace(
          /^([ \t]*(?:(?:const|let|var)\s+(?:[\w$]+|\{[^}\n]+\})\s*=\s*)?require\(\s*)(["'])([\w/-]+)\2(?=\s*\))/gm,
          qualifyBuiltin
        )
        .replace(
          /^([ \t]*(?:import|export)\s+(?:[^"'\n;]*?\bfrom\s+)?)(["'])([\w/-]+)\2/gm,
          qualifyBuiltin
        );
      if (updated !== raw) {
        fs.writeFileSync(full, updated);
        rewritten += 1;
      }
    }
  }
}

walk(root);
process.stdout.write(JSON.stringify({ schema_version: "baseline-v1", rewritten }, null, 2));
