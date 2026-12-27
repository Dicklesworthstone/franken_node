'use strict';

// Offline build for one reviewed, immutable application source tree. No
// application file is required or evaluated while building the artifact.
const fs = require('node:fs');
const path = require('node:path');
const {createHash} = require('node:crypto');
const vm = require('node:vm');

const digest = data => createHash('sha256').update(data).digest('hex');
const prefix = '__frankenLink';
const maxBytes = 4 * 1024 * 1024;
const maxFiles = 256;

function parser(filename) {
  // Use the exact standalone parser bytes from the offline Acorn 8.17.0
  // corpus. Never resolve a parser through the application's node_modules.
  const bytes = fs.readFileSync(filename);
  if (digest(bytes) !== 'b373ccd10e9deb63654289f73216eeefcaf0405d9ee24289aabf596b91b4c318') {
    throw new Error('expected Acorn 8.17.0 dist/acorn.js');
  }
  const exports = {};
  vm.runInNewContext(bytes.toString('utf8'), {exports, module: {exports}});
  return source => exports.parse(source, {
    ecmaVersion: 2022, sourceType: 'script', allowReturnOutsideFunction: true,
  });
}

function localName(from, specifier) {
  const parts = specifier.split('/');
  if (parts[0] !== '.' && parts[0] !== '..') {
    throw new Error('expected an explicit relative .cjs file or node: builtin');
  }
  const stack = from.split('/').slice(0, -1);
  if (parts[0] === '.') parts.shift();
  while (parts[0] === '..') {
    if (!stack.length) throw new Error('import outside the entry directory');
    stack.pop();
    parts.shift();
  }
  if (!specifier.endsWith('.cjs') || parts.some(part =>
    !/^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$/.test(part) || part.toLowerCase() === 'node_modules')) {
    throw new Error('expected a local .cjs path without package directories');
  }
  return stack.concat(parts).join('/');
}

function readSource(root, name, remaining) {
  let file = root;
  for (const part of name.split('/')) {
    file = path.join(file, part);
    if (fs.lstatSync(file).isSymbolicLink()) throw new Error('symlink in source path');
  }
  const stat = fs.statSync(file);
  if (!stat.isFile() || stat.size > remaining) throw new Error('non-file or oversized source');
  const bytes = fs.readFileSync(file);
  if (bytes.length > remaining) throw new Error('oversized source');
  const source = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes);
  return {source, bytes: bytes.length, sha256: digest(bytes)};
}

// Restrict references to the CommonJS wrapper parameters. In particular a
// shadow binding or escaped require must never turn into a static import.
function linkCalls(source, parse, resolve) {
  const edits = [];
  function visit(node, parent, inFunction) {
    if (!node || typeof node.type !== 'string') return;
    if (node.type === 'WithStatement' || node.type === 'ImportExpression') {
      throw new Error('unsupported ' + node.type);
    }
    if (node.type === 'Identifier') {
      const name = node.name;
      if (name.startsWith(prefix)) throw new Error('reserved identifier ' + name);
      if ((parent.type === 'MemberExpression' && parent.property === node && !parent.computed) ||
          (parent.type === 'Property' && parent.key === node && !parent.computed && !parent.shorthand)) return;
      if (name === 'require') {
        const [arg] = parent.arguments || [];
        if (parent.type !== 'CallExpression' || parent.callee !== node || parent.optional ||
            parent.arguments.length !== 1 || arg.type !== 'Literal' || typeof arg.value !== 'string') {
          throw new Error('require must be a direct call with one string literal');
        }
        if (!/^node:[a-zA-Z0-9_/-]+$/.test(arg.value)) {
          edits.push([node.start, node.end, resolve(arg.value)]);
        }
      } else if (name === 'module') {
        if (parent.type !== 'MemberExpression' || parent.object !== node ||
            parent.computed || parent.property.name !== 'exports') {
          throw new Error('only module.exports is supported');
        }
      } else if (['__filename', '__dirname', 'eval'].includes(name) ||
                 (name === 'arguments' && !inFunction)) {
        throw new Error('unsupported wrapper reference ' + name);
      }
      return;
    }
    const nested = inFunction || node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression';
    for (const child of Object.values(node)) {
      if (Array.isArray(child)) {
        for (const item of child) visit(item, node, nested);
      } else if (child && typeof child === 'object') {
        visit(child, node, nested);
      }
    }
  }
  visit(parse(source), null, false);
  // Acorn positions and JS string slices both count UTF-16 code units.
  let start = 0;
  const chunks = [];
  for (const [from, to, target] of edits.sort((a, b) => a[0] - b[0])) {
    chunks.push(source.slice(start, from), prefix + 'Load' + target);
    start = to;
  }
  return chunks.join('') + source.slice(start);
}

// A batch is one guest execution. Snapshot each return before the next
// invocation can mutate a shared object. Publish only after all calls succeed.
const callsDriver = `
function __frankenLinkRun(fn, jobs) {
  if (typeof fn !== 'function') throw new TypeError('expected a callable module.exports');
  if (!Array.isArray(jobs) || !jobs.length || jobs.length > 256) {
    throw new RangeError('expected 1 to 256 calls');
  }
  const rows = [];
  for (const job of jobs) {
    const result = fn(job);
    if (result != null && typeof result.then === 'function') {
      throw new TypeError('expected a synchronous result');
    }
    const text = JSON.stringify(result);
    if (text === undefined) throw new TypeError('expected a JSON result');
    rows.push(text);
  }
  console.log('{"calls":[' + rows.join(',') + ']}');
}
__frankenLinkRun(module.exports, JSON.parse(process.argv[2]));
`;

function link(parse, entry, calls) {
  const root = path.dirname(path.resolve(entry));
  const modules = new Map();
  let remaining = maxBytes;
  function add(name) {
    if (modules.has(name)) return modules.get(name).id;
    if (modules.size >= maxFiles) throw new Error('too many modules');
    const {source, bytes, sha256} = readSource(root, name, remaining);
    remaining -= bytes;
    const item = {id: modules.size, name, sha256};
    modules.set(name, item);
    try {
      item.body = linkCalls(source, parse, specifier => add(localName(name, specifier)));
    } catch (error) {
      throw new Error(name + ': ' + error.message);
    }
    return item.id;
  }
  add(localName('', './' + path.basename(entry)));
  const inputs = Array.from(modules.values(), ({name, sha256}) => ({name, sha256}));
  const chunks = ['// franken-node CommonJS inputs ' + JSON.stringify(inputs),
    'const __frankenLinkApply = Reflect.apply;',
    'function __frankenLinkLoad0() { return module.exports; }'];
  for (const {id, body} of modules.values()) {
    // Keep directive prologues, top-level this, lazy evaluation and cycles.
    // A throwing initializer must be retried on the next require.
    const init = prefix + 'Init' + id;
    const cache = prefix + 'Cache' + id;
    chunks.push('function ' + init + '(exports, module) {', body, '}');
    if (id === 0) continue;
    chunks.push(
      'let ' + cache + ';',
      'function ' + prefix + 'Load' + id + '() {',
      '  if (' + cache + ') return ' + cache + '.exports;',
      '  const record = {exports: {}};',
      '  ' + cache + ' = record;',
      '  try { __frankenLinkApply(' + init + ', record.exports, [record.exports, record]); }',
      '  catch (error) { ' + cache + ' = undefined; throw error; }',
      '  return record.exports;',
      '}'
    );
  }
  chunks.push('__frankenLinkApply(__frankenLinkInit0, module.exports, [module.exports, module]);', '');
  if (calls) chunks.push(callsDriver);
  const artifact = chunks.join('\n');
  parse(artifact);
  return {artifact, inputs};
}

try {
  const args = process.argv.slice(2);
  const calls = args[0] === '--calls';
  if (calls) args.shift();
  const [acorn, entry, output] = args;
  if (args.length !== 3 || !output.endsWith('.cjs')) {
    throw new Error('usage: node scripts/link_commonjs.cjs [--calls] ACORN_JS ENTRY.cjs OUTPUT.cjs');
  }
  const {artifact, inputs} = link(parser(acorn), entry, calls);
  fs.writeFileSync(output, artifact, {flag: 'wx', mode: 0o600});
  console.log(JSON.stringify({sha256: digest(artifact), inputs}));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
