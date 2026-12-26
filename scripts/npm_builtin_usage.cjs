'use strict';

// Loaded only in the separate, unscored Node process for a trusted tree.
// Capture the original helpers before wrapping any public methods.
const { getCallSites } = require('node:util');
const { createHash } = require('node:crypto');
const { writeFileSync } = require('node:fs');
const { sep, resolve } = require('node:path');
if (typeof getCallSites !== 'function') throw new Error('Node with util.getCallSites is required');
const root = resolve('node_modules') + sep;
const output = resolve('..', 'calls.json');
const selection = process.env.FRANKEN_NPM_APIS.split(',');
delete process.env.FRANKEN_NPM_APIS;
const counts = new Map();
let observing = false;
let incomplete = false;

function record(api) {
  if (observing || incomplete) return;
  observing = true;
  try {
    // record -> apply/construct -> direct caller. Never walk past Node
    // internals looking for a package to charge for their work.
    const caller = getCallSites(3, { sourceMap: false })[2];
    if (!caller || !caller.scriptName.startsWith(root)) return;
    const path = caller.scriptName.slice(root.length);
    const key = JSON.stringify([api, path, caller.lineNumber, caller.columnNumber]);
    let row = counts.get(key);
    if (!row) {
      if (counts.size >= 8192) {
        incomplete = true;
        return;
      }
      const site = createHash('sha256').update(key).digest('hex');
      row = [api, site, 0];
      counts.set(key, row);
    }
    row[2]++;
  } catch {
    incomplete = true;
  } finally {
    observing = false;
  }
}

for (const api of selection) {
  const [family, ...parts] = api.split('.');
  const name = parts.pop();
  const owner = parts.reduce((value, part) => value[part], require('node:' + family));
  const original = owner[name];
  if (typeof original !== 'function') throw new Error('unavailable API: ' + api);
  const proxy = new Proxy(original, {
    apply(target, receiver, args) {
      record(api);
      return Reflect.apply(target, receiver, args);
    },
    construct(target, args, newTarget) {
      record(api);
      return Reflect.construct(target, args, newTarget === proxy ? target : newTarget);
    },
  });
  owner[name] = proxy;
  // Capture either spelling of the same timer, without double counting.
  if (family === 'timers' && globalThis[name] === original) globalThis[name] = proxy;
}

process.on('exit', () => {
  if (!incomplete) {
    writeFileSync(output, JSON.stringify([...counts.values()]), { flag: 'wx', mode: 0o600 });
  }
});
