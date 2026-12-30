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

// In a zero-based loop, a branch i % m === r visits exactly the indices
// k*m+r. Keep one step per residue. A final else must name just one lane.
function periodicSteps(loop, counter, branches) {
  if (loop.init.declarations[0].init.value !== 0 || loop.test.operator !== '<') return;
  const lanes = new Map();
  let period;
  const add = (r, statement) => {
    if (statement.type === 'BlockStatement') {
      if (statement.body.length !== 1) return false;
      statement = statement.body[0];
    }
    if (lanes.has(r) || lanes.size >= 4) return false;
    lanes.set(r, statement);
    return true;
  };
  for (let branch of branches) {
    if (branch.type !== 'IfStatement') return;
    while (branch) {
      if (branch.type !== 'IfStatement') {
        if (branches.length !== 1 || lanes.size !== period - 1) return;
        let r = 0;
        while (lanes.has(r)) ++r;
        if (!add(r, branch)) return;
        break;
      }
      const {test, consequent, alternate} = branch;
      const mod = test.left;
      if (test.type !== 'BinaryExpression' || test.operator !== '===' ||
          mod.type !== 'BinaryExpression' || mod.operator !== '%' ||
          mod.left.type !== 'Identifier' || mod.left.name !== counter ||
          mod.right.type !== 'Literal' || !Number.isSafeInteger(mod.right.value) ||
          test.right.type !== 'Literal' || !Number.isSafeInteger(test.right.value)) return;
      period ??= mod.right.value;
      const r = test.right.value;
      if (period < 2 || period !== mod.right.value || r < 0 || r >= period ||
          !add(r, consequent)) return;
      branch = alternate;
    }
  }
  return {period, lanes};
}

// Distribute independent scalar updates over counted ranges.
// Neither the repeated header nor a reordered assignment may call guest
// code. In particular a later initializer must not mutate an earlier total.
function splitReductions(source, statements, index, counter, numeric, stats) {
  const loop = statements[index];
  const body = loop.body.type === 'BlockStatement' ? loop.body.body : [loop.body];
  if (!body.length || body.length > 4 || loop.body.start - loop.start > 1024 ||
      (loop.test.operator.startsWith('<') ? '++' : '--') !== loop.update.operator) return;
  const periodic = body[0].type === 'IfStatement' && periodicSteps(loop, counter, body);
  if (!periodic && body.length < 2) return;
  const steps = periodic ? periodic.lanes : body;
  const count = periodic ? steps.size : steps.length;

  const totals = new Set();
  for (let k = index - 1; k >= 0 && totals.size < count; --k) {
    const decl = statements[k];
    if (decl.type !== 'VariableDeclaration' || decl.kind !== 'let') return;
    for (const {id, init} of decl.declarations) {
      if (id.type !== 'Identifier' || id.name === counter || id.name === 'arguments' ||
          !(numeric(init) || (init?.type === 'UnaryExpression' &&
            ['+', '-'].includes(init.operator) && numeric(init.argument)))) return;
      totals.add(id.name);
    }
  }
  if (totals.size !== count) return;

  const header = source.slice(loop.start, loop.body.start);
  const loops = [];
  const p = prefix + 'Lane';
  let folded = 0;
  function emit(step, fallback, lane) {
    if (stats.folded === undefined) return fallback;
    const total = step.expression.left.name;
    const fast = foldReduction(source, loop, counter, total, numeric, {step, fallback, lane});
    if (fast) folded++;
    return fast || fallback;
  }
  for (const [r, step] of steps.entries()) {
    const expr = step.expression;
    if (step.type !== 'ExpressionStatement' || expr.type !== 'AssignmentExpression' ||
        !['=', '+=', '-=', '*=', '/=', '%='].includes(expr.operator) ||
        expr.left.type !== 'Identifier' || !totals.delete(expr.left.name)) return;
    let remaining = 64;
    let readsTotal = expr.operator !== '=';
    let readsCounter = false;
    const captures = new Set();
    const pure = node => {
      if (--remaining < 0) return false;
      if (numeric(node)) {
        if (node.type === 'Identifier') captures.add(node.name);
        return true;
      }
      if (node.type === 'Identifier') {
        if (node.name === counter) readsCounter = true;
        if (node.name === expr.left.name) readsTotal = true;
        return node.name === counter || node.name === expr.left.name;
      }
      return node.type === 'BinaryExpression' && ['+', '-', '*', '/', '%'].includes(node.operator) &&
        pure(node.left) && pure(node.right);
    };
    if (!pure(expr.right) || !readsTotal) return;
    if (!periodic) {
      loops.push(emit(step, header + '{' + source.slice(step.start, step.end) + '\n}'));
      continue;
    }
    // Keep each reduction in a small register frame. Bind the original
    // counter once per selected position. Only Numbers cross the call
    // boundary. The fallback retains the original update and rounding.
    const i = p + 'Index';
    const total = expr.left.name;
    const end = `${p}Full + (${r} < ${p}Tail ? 1 : 0)`;
    const params = [total, p + 'End', ...captures].join(', ');
    const args = [total, end, ...captures].join(', ');
    const fallback = [`for (let ${i} = 0; ${i} < ${p}End; ++${i}) {`];
    if (readsCounter) fallback.push(`const ${counter} = ${i} * ${periodic.period} + ${r};`);
    fallback.push(source.slice(step.start, step.end), '}');
    const lane = {count: p + 'End', stride: periodic.period, offset: r};
    loops.push(`${total} = (function (${params}) {`, emit(step, fallback.join('\n'), lane),
      `return ${total};`, `})(${args});`);
  }
  // A later dependent step can invalidate the whole distribution.
  if (folded) stats.folded += folded;
  if (periodic) {
    // Subtract the remainder first. All visited indices and all partial
    // products in the reconstruction are exact nonnegative safe integers.
    const cap = loop.test.right;
    const n = source.slice(cap.start, cap.end);
    return [
      `if (${n} >= 0 && ${n} <= 9007199254740991 && ${n} % 1 === 0) {`,
      `const ${p}Tail = ${n} % ${periodic.period};`,
      `const ${p}Full = (${n} - ${p}Tail) / ${periodic.period};`,
      ...loops, '} else {', source.slice(loop.start, loop.end), '}',
    ].join('\n');
  }
  return loops.join('\n');
}

// Recognize s <- (a*s + b*i*i + c*i + d) % m, or a plain sum of
// quadratic terms. Coefficients may be immutable Number inputs. Use only
// monotone operations so a single upper bound covers all intermediates.
function foldReduction(source, loop, counter, acc, numeric, split) {
  if (loop.init.declarations[0].init.value !== 0 || loop.test.operator !== '<' ||
      loop.update.operator !== '++' || acc === 'arguments') return;
  const body = split?.step ?? (loop.body.type === 'BlockStatement' && loop.body.body.length === 1
    ? loop.body.body[0] : loop.body);
  const assign = body.expression;
  if (body.type !== 'ExpressionStatement' || assign.type !== 'AssignmentExpression' ||
      assign.left.type !== 'Identifier' || assign.left.name !== acc) return;
  const isAcc = node => node.type === 'Identifier' && node.name === acc;
  let term = assign.right;
  let modulus;
  if (assign.operator === '=') {
    if (term.type !== 'BinaryExpression') return;
    if (term.operator === '%' && numeric(term.right)) {
      modulus = term.right;
      term = term.left;
    } else if (term.operator === '+' && (isAcc(term.left) || isAcc(term.right))) {
      term = isAcc(term.left) ? term.right : term.left;
    } else return;
  } else if (assign.operator !== '+=') return;

  const p = prefix + 'Fold';
  const text = node => source.slice(node.start, node.end);
  const lane = split?.lane;
  const n = lane ? lane.count : text(loop.test.right);
  // For a periodic subsequence, sample the same indices as its fallback.
  // Three visits guarantee the interpolation points are all in range.
  const bound = lane ? `((${n} - 1) * ${lane.stride} + ${lane.offset})` : n;
  const position = lane ? `${counter} = ${counter} * ${lane.stride} + ${lane.offset}; ` : '';
  const m = modulus && text(modulus);
  const inputs = new Set([acc, n]);
  if (m) inputs.add(m);
  let remaining = 48;
  function analyze(node) {
    if (--remaining < 0) return;
    if (numeric(node)) {
      const value = text(node);
      inputs.add(value);
      // Replacing zero factors by one prevents them from hiding overflow
      // elsewhere in the tree, including zero times Infinity.
      return {degree: 0, state: false, bound: '(' + value + ' || 1)'};
    }
    if (isAcc(node) && m) return {degree: 0, state: true, bound: '(' + acc + ' + ' + m + ')'};
    if (node.type === 'Identifier' && node.name === counter) {
      return {degree: 1, state: false, bound};
    }
    if (node.type !== 'BinaryExpression' || !['+', '*'].includes(node.operator)) return;
    const l = analyze(node.left), r = analyze(node.right);
    if (!l || !r) return;
    const product = node.operator === '*';
    if (product && ((l.state && (r.degree || r.state)) || (r.state && l.degree))) return;
    const degree = product ? l.degree + r.degree : Math.max(l.degree, r.degree);
    if (degree > 2) return;
    return {degree, state: l.state || r.state, bound: '(' + l.bound + node.operator + r.bound + ')'};
  }
  const shape = analyze(term);
  if (!shape || (m && !shape.state) || term.end - term.start > 2048) return;
  const checks = Array.from(inputs, v => p + 'Natural(' + v + ')');
  checks.push(n + (lane ? ' >= 3' : ' >= 2'));
  if (m) {
    checks.push(m + ' > 0', m + ' <= 33554432', shape.bound + ' <= 9007199254740991');
  } else {
    // The undivided sum of squares needs a factor of six of headroom.
    checks.push(acc + ' + ' + n + ' * ' + shape.bound + ' <= 1501199875790165');
  }
  return [
    'if (' + checks.join(' && ') + ') {',
    acc + ' = ' + p + '(' + n + ', ' + acc + ', ' + (m || '0') + ',',
    'function (' + acc + ', ' + counter + ') { ' + position + 'return (' + text(term) + '); });',
    '} else {', split?.fallback ?? text(loop), '}',
  ].join('\n');
}

// Evaluate the pure polynomial at four points to recover its coefficients.
// For m > 0 a block advances the position by h and maps s to
// a*s + (b*i+c)*i + d. Compose a block with itself to double its length.
// Every residue is below 2^25, so even the three products in c fit exactly.
const foldDriver = `
function __frankenLinkFoldNatural(x) {
  return x >= 0 && x <= 9007199254740991 && x % 1 === 0 && (x !== 0 || 1 / x > 0);
}
function __frankenLinkFold(n, s, m, step) {
  let d = step(0, 0);
  const delta = step(0, 1) - d;
  let b = (step(0, 2) - d - delta - delta) / 2;
  let c = delta - b;
  if (m === 0) {
    return s + d*n + c*n*(n-1)/2 + b*n*(n-1)*(2*n-1)/6;
  }
  let a = (step(1, 0) - d) % m;
  b %= m;
  c %= m;
  d %= m;
  s %= m;
  let i = 0, h = 1;
  while (n > 0) {
    const bit = n % 2;
    if (bit === 1) {
      s = (a*s + ((b*i+c) % m)*i + d) % m;
      i = (i+h) % m;
    }
    n = (n-bit)/2;
    d = (a*d + ((b*h+c) % m)*h + d) % m;
    c = (a*c + 2*b*h + c) % m;
    b = (a*b + b) % m;
    a = (a*a) % m;
    h = (h+h) % m;
  }
  return s;
}
`;

function arithmeticFunction(fn) {
  if (!['FunctionExpression', 'ArrowFunctionExpression'].includes(fn?.type) ||
      fn.async || fn.generator ||
      !fn.params.every(p => p.type === 'Identifier' && p.name !== 'arguments') ||
      new Set(fn.params.map(p => p.name)).size !== fn.params.length) return;
  let expr = fn.body;
  if (!fn.expression) {
    const statements = fn.body.body;
    if (statements.length !== 1 || statements[0].type !== 'ReturnStatement') return;
    expr = statements[0].argument;
  }
  if (expr) return {params: fn.params, expr};
}

// A leaf initializer can install one function, with no other executable
// statements. Its expression is checked at the call site in the leaf's
// own scope. In particular it cannot borrow a number from the importer.
function arithmeticExport(program) {
  const body = program.body.filter(stmt => stmt.directive === undefined);
  if (body.length !== 1 || body[0].type !== 'ExpressionStatement') return;
  const assignment = body[0].expression;
  if (assignment.type !== 'AssignmentExpression' || assignment.operator !== '=') return;
  const {left, right} = assignment;
  if (left.type !== 'MemberExpression' || left.computed || left.object.type !== 'Identifier') return;
  const fn = arithmeticFunction(right);
  if (!fn) return;
  if (left.object.name === 'exports') return {...fn, property: left.property.name};
  if (left.object.name === 'module' && left.property.name === 'exports') return fn;
}

// Each block has its own proof. Only immutable bindings declared earlier in
// that block survive arbitrary statements. A loop may also read its private
// counter and the accumulator initialized immediately before the loop.
function optimizeArithmetic(source, statements, edits, stats, imports) {
  const numbers = new Set();
  const helpers = new Map();
  const numeric = node => node && (
    (node.type === 'Literal' && typeof node.value === 'number') ||
    (node.type === 'Identifier' && numbers.has(node.name))
  );
  // Unary plus produces a Number or throws before the loop starts.
  const initialized = node => numeric(node) || (node?.type === 'UnaryExpression' &&
    (node.operator === '+' || (node.operator === '-' && numeric(node.argument))));
  const singleLet = node => node?.type === 'VariableDeclaration' &&
    node.kind === 'let' && node.declarations.length === 1 &&
    node.declarations[0].id.type === 'Identifier' ? node.declarations[0] : null;

  for (const [index, stmt] of statements.entries()) {
    if (stmt.type === 'VariableDeclaration' && stmt.kind === 'const') {
      for (const {id, init} of stmt.declarations) {
        if (id.type !== 'Identifier' || id.name === 'arguments') continue;
        if (initialized(init)) numbers.add(id.name);
        const fn = arithmeticFunction(init);
        if (fn && !init.id) helpers.set(id.name, fn);
      }
    }
    if (stmt.type !== 'ForStatement') continue;
    const counter = singleLet(stmt.init);
    if (!counter || !numeric(counter.init)) continue;
    const i = counter.id.name;
    const {test, update, body} = stmt;
    if (i === 'arguments' || numbers.has(i) || helpers.has(i) ||
        test?.type !== 'BinaryExpression' || !['<', '<=', '>', '>='].includes(test.operator) ||
        test.left.type !== 'Identifier' || test.left.name !== i || !numeric(test.right) ||
        update?.type !== 'UpdateExpression' || update.argument.type !== 'Identifier' ||
        update.argument.name !== i) continue;

    if (stats.split !== undefined) {
      const replacement = splitReductions(source, statements, index, i, numeric, stats);
      if (replacement) {
        edits.push([stmt.start, stmt.end, replacement]);
        stats.split++;
        continue;
      }
    }
    const acc = singleLet(statements[index - 1]);
    if (!acc || acc.id.name === i || !initialized(acc.init)) continue;
    const name = acc.id.name;
    if (stats.folded !== undefined) {
      const replacement = foldReduction(source, stmt, i, name, numeric);
      if (replacement) {
        edits.push([stmt.start, stmt.end, replacement]);
        stats.folded++;
        continue;
      }
    }
    if (stats.inlined === undefined) continue;
    const step = body.type === 'BlockStatement' && body.body.length === 1 ? body.body[0] : body;
    const assign = step.expression;
    if (step.type !== 'ExpressionStatement' || assign.type !== 'AssignmentExpression' ||
        !['=', '+=', '-=', '*=', '/=', '%='].includes(assign.operator) ||
        assign.left.type !== 'Identifier' || assign.left.name !== name) continue;
    const call = assign.right;
    if (call.type !== 'CallExpression' || call.optional) continue;
    const callee = call.callee;
    let fn = callee.type === 'Identifier' && helpers.get(callee.name);
    let guard;
    if (!fn && imports) {
      // Only a const import immediately followed by a pure accumulator
      // initializer and this loop. Unary plus on an arbitrary object could
      // run user code and replace the method between load and first use.
      const decl = statements[index - 2];
      if (decl?.type !== 'VariableDeclaration' || decl.kind !== 'const' ||
          decl.declarations.length !== 1) continue;
      if (acc.init.type === 'UnaryExpression' && !numeric(acc.init.argument)) continue;
      const {id, init} = decl.declarations[0];
      const leaf = imports.get(init);
      if (!leaf || id.type !== 'Identifier' || id.name === i || id.name === 'arguments') continue;
      fn = leaf.helper;
      const member = fn.property !== undefined;
      if (member && (callee.type !== 'MemberExpression' || callee.computed ||
          callee.optional || callee.property.name !== fn.property)) continue;
      const binding = member ? callee.object : callee;
      if (binding.type !== 'Identifier' || binding.name !== id.name) continue;
      // A prior load could have escaped and been mutated. An inherited
      // setter could intercept the assignment to a new exports object.
      // Check both before loading, without reading the property.
      let fresh = '!' + prefix + 'Cache' + leaf.id;
      if (member) fresh += ' && !(' + JSON.stringify(fn.property) + ' in {})';
      guard = {at: decl.start, name: prefix + 'Fresh' + stats.inlined, fresh};
    }
    if (!fn || fn.params.length !== call.arguments.length ||
        !call.arguments.every(a => numeric(a) ||
          (a.type === 'Identifier' && (a.name === name || a.name === i)))) continue;

    // Arguments are side-effect-free reads of Numbers, even after the
    // first iteration. Preserve every operator, grouping and rounding step.
    const args = new Map(fn.params.map((p, n) => [p.name, call.arguments[n]]));
    const captures = new Map();
    let remaining = 64;
    function render(node) {
      if (--remaining < 0) return null;
      if (node.type === 'Identifier' && args.has(node.name)) {
        const arg = args.get(node.name);
        if (arg.end - arg.start > 1024) return null;
        return arg.type === 'Identifier' ? arg.name : arg.raw;
      }
      if (guard && node.type === 'Identifier') return null;
      if (numeric(node) && node.end - node.start <= 1024) {
        // A sloppy dependency may use legacy octal syntax in a strict entry.
        if (guard) return Number.isFinite(node.value) ? String(node.value) : null;
        if (node.type === 'Literal') return node.raw;
        // The helper can still escape. Keep its original closure, but load
        // each immutable numeric capture into a register before the loop.
        if (!captures.has(node.name)) {
          captures.set(node.name, prefix + 'Number' + stats.inlined + '_' + captures.size);
        }
        return captures.get(node.name);
      }
      if (node.type !== 'BinaryExpression' ||
          !['+', '-', '*', '/', '%', '|', '&', '^', '<<', '>>', '>>>'].includes(node.operator)) {
        return null;
      }
      const left = render(node.left);
      const right = render(node.right);
      return left && right ? '(' + left + ' ' + node.operator + ' ' + right + ')' : null;
    }
    const expression = render(fn.expr);
    if (expression && Buffer.byteLength(expression) <= 1024) {
      if (captures.size) {
        const bindings = Array.from(captures, ([key, alias]) => alias + ' = ' + key);
        edits.push([stmt.start, stmt.start, ';const ' + bindings.join(', ') + ';\n']);
      }
      if (guard) {
        const fast = source.slice(stmt.start, call.start) + expression + source.slice(call.end, stmt.end);
        const slow = source.slice(stmt.start, stmt.end);
        edits.push([guard.at, guard.at, ';const ' + guard.name + ' = ' + guard.fresh + ';\n']);
        edits.push([stmt.start, stmt.end, 'if (' + guard.name + ') {\n' + fast +
          '\n} else {\n' + slow + '\n}']);
      } else {
        edits.push([call.start, call.end, expression]);
      }
      stats.inlined++;
    }
  }
}

// Recognize a closed numeric recurrence, never a particular sequence.
// Every recursive edge must decrease a coordinate without crossing zero.
// A row can then replace the entire call tree, with no cross-call cache.
function tabulate(source, fn, self) {
  if (fn.async || fn.generator || !fn.params.length || fn.params.length > 4 ||
      !fn.params.every(p => p.type === 'Identifier')) return;
  const params = fn.params.map(p => p.name);
  if (new Set([self, ...params]).size !== params.length + 1 ||
      [self, ...params].includes('arguments')) return;

  let test, base, step;
  const body = fn.body;
  const [first, second] = fn.expression ? [] : body.body;
  const result = fn.expression ? body :
    body.body.length === 1 && first.type === 'ReturnStatement' ? first.argument : null;
  if (result?.type === 'ConditionalExpression') {
    ({test, consequent: base, alternate: step} = result);
  } else if (body.body?.length === 2 && first.type === 'IfStatement' && !first.alternate &&
             first.consequent.type === 'ReturnStatement' && second.type === 'ReturnStatement') {
    test = first.test;
    base = first.consequent.argument;
    step = second.argument;
  } else return;

  // The base region includes every point with coordinate below its bound.
  const grid = test.type === 'LogicalExpression' && test.operator === '||';
  const guards = grid ? [test.left, test.right] : [test];
  if (guards.length > params.length) return;
  const coords = params.slice(0, guards.length);
  const constants = params.slice(guards.length);
  const bounds = new Map();
  for (const {type, left, operator, right} of guards) {
    if (type !== 'BinaryExpression' || left.type !== 'Identifier' ||
        !coords.includes(left.name) || right.type !== 'Literal' ||
        !Number.isSafeInteger(right.value)) return;
    const n = right.value;
    if (operator === '<') bounds.set(left.name, n);
    else if (operator === '<=' || (operator === '===' && n === 0)) bounds.set(left.name, n + 1);
    else return;
  }
  if (bounds.size !== coords.length || [...bounds.values()].some(n => n < 1 || n > 4096)) return;

  const [x, y] = coords;
  const p = prefix + 'DP';
  const index = new Map([[x, p + 'I']]);
  if (grid) index.set(y, p + 'J');
  for (const name of constants) index.set(name, name);
  const edges = new Set();
  let remaining = 128;
  let depth = 0;
  function render(node, recursive) {
    if (!node || --remaining < 0) return null;
    if (node.type === 'Identifier') return index.get(node.name) ?? null;
    if (node.type === 'Literal' && typeof node.value === 'number') return node.raw;
    if (node.type === 'UnaryExpression' && ['+', '-'].includes(node.operator)) {
      const a = render(node.argument, recursive);
      return a && '(' + node.operator + ' ' + a + ')';
    }
    if (node.type === 'BinaryExpression' && ['+', '-', '*', '/', '%'].includes(node.operator)) {
      const a = render(node.left, recursive);
      const b = render(node.right, recursive);
      return a && b && '(' + a + ' ' + node.operator + ' ' + b + ')';
    }
    if (!recursive || node.type !== 'CallExpression' || node.optional ||
        node.callee.type !== 'Identifier' || node.callee.name !== self ||
        node.arguments.length !== params.length) return null;
    const offsets = [];
    for (const [k, arg] of node.arguments.entries()) {
      const name = params[k];
      if (arg.type === 'Identifier' && arg.name === name) offsets.push(0);
      else if (k < coords.length && arg.type === 'BinaryExpression' && arg.operator === '-' &&
               arg.left.type === 'Identifier' && arg.left.name === name &&
               arg.right.type === 'Literal' && Number.isSafeInteger(arg.right.value) &&
               arg.right.value >= 1 && arg.right.value <= bounds.get(name) &&
               arg.right.value <= (grid ? 1 : 8)) offsets.push(arg.right.value);
      else return null;
    }
    const [di, dj] = offsets;
    if (!di && !dj) return null;
    edges.add(offsets.join(','));
    if (grid) return p + (di ? (dj ? 'Diagonal' : 'Above') : 'Left');
    depth = Math.max(depth, di);
    return p + 'Lag' + di;
  }
  const initial = render(base, false);
  const update = render(step, true);
  if (!initial || !update || edges.size < 2) return;

  // Leave the original function body available to every other input,
  // including negative zero, objects with coercions and large dimensions.
  const width = 128;
  const guard = coords.map(name =>
    `typeof ${name} === "number" && ${name} > 0 && ${name} <= ${grid ? width - 1 : 4095} && ${name} % 1 === 0`
  ).concat(constants.map(name => `typeof ${name} === "number"`)).join(' && ');
  const small = coords.map(name => index.get(name) + ' < ' + bounds.get(name)).join(' || ');
  const next = `const ${p}Next = ${small} ? ${initial} : ${update};`;
  const outer = `for (let ${p}I = 0; ${p}I <= ${x}; ++${p}I) {`;
  const lines = [`if (${guard}) {`];
  if (grid) {
    // At column j the old slot is from the preceding row. Save it before
    // overwriting it, since the next cell may also need its diagonal.
    // Give every possible column an own slot. Reads and writes must never
    // reach inherited accessors or depend on a guest's Array constructor.
    const row = Array(width).fill(0).join(',');
    lines.push(`const ${p}Row = [${row}];`, outer,
      `let ${p}Left, ${p}Diagonal;`,
      `for (let ${p}J = 0; ${p}J <= ${y}; ++${p}J) {`,
      `const ${p}Above = ${p}Row[${p}J];`, next,
      `${p}Row[${p}J] = ${p}Next;`, `${p}Left = ${p}Next;`, `${p}Diagonal = ${p}Above;`,
      '}', '}', `return ${p}Row[${y}];`);
  } else {
    for (let k = 1; k <= depth; ++k) lines.push(`let ${p}Lag${k};`);
    lines.push(outer, next);
    for (let k = depth; k > 1; --k) lines.push(`${p}Lag${k} = ${p}Lag${k - 1};`);
    lines.push(`${p}Lag1 = ${p}Next;`, '}', `return ${p}Lag1;`);
  }
  lines.push('}');
  const fast = lines.join('\n') + '\n';
  if (fn.expression) {
    return [fn.start, fn.end, `(${params.join(', ')}) => {\n${fast}return (${source.slice(body.start, body.end)});\n}`];
  }
  return [body.start + 1, body.start + 1, '\n' + fast];
}

// Restrict references to the CommonJS wrapper parameters. In particular a
// shadow binding or escaped require must never turn into a static import.
function linkCalls(source, parse, resolve, stats, external, entry) {
  const edits = [];
  const argvReads = [];
  let usesThis = false;
  let needsWrapper = false;
  const program = parse(source);
  const imports = entry && stats?.inlined !== undefined && !stats.commands ? new Map() : null;
  const tables = stats?.tabulated !== undefined;
  const declarations = new Map();
  if (tables) {
    for (const stmt of program.body) {
      if (stmt.type === 'FunctionDeclaration' && stmt.id.name !== 'exports') {
        declarations.set(stmt.id.name, stmt);
      }
    }
  }
  function tryTable(fn, name) {
    const edit = tabulate(source, fn, name);
    if (edit) {
      edits.push(edit);
      stats.tabulated++;
    }
  }
  function visit(node, parent, inFunction) {
    if (!node || typeof node.type !== 'string') return;
    // Arrow functions inherit the wrapper's receiver, even after it returns.
    if (node.type === 'ThisExpression' && !inFunction) usesThis = true;
    if (node.type === 'WithStatement' || node.type === 'ImportExpression') {
      throw new Error('unsupported ' + node.type);
    }
    // Named expressions have a private immutable self binding. Anonymous
    // expressions need a direct const binding in the surrounding scope.
    if (tables && node.type === 'FunctionExpression' && node.id) {
      tryTable(node, node.id.name);
    } else if (tables && node.type === 'VariableDeclaration' && node.kind === 'const') {
      for (const {id, init} of node.declarations) {
        if (id.type === 'Identifier' && !init?.id &&
            ['FunctionExpression', 'ArrowFunctionExpression'].includes(init?.type)) {
          tryTable(init, id.name);
        }
      }
    }
    if ((stats?.inlined !== undefined || stats?.split !== undefined || stats?.folded !== undefined) &&
        ((node.type === 'Program' && !imports) || node.type === 'BlockStatement')) {
      optimizeArithmetic(source, node.body, edits, stats);
    }
    if (stats?.commands && node.type === 'MemberExpression' &&
        node.object.type === 'Identifier' && node.object.name === 'process') {
      if (node.computed || node.optional || node.property.type !== 'Identifier' ||
          node.property.name !== 'argv') {
        throw new Error('commands support only direct process.argv references');
      }
      // Only pass the array directly when every use goes on to access
      // a property of that array. Keep process.argv assignable otherwise.
      if (parent.type !== 'MemberExpression' || parent.object !== node) needsWrapper = true;
      argvReads.push(node);
      return;
    }
    if (node.type === 'Identifier') {
      const name = node.name;
      // Top-level declarations can be reassigned. Require that every other
      // occurrence in this file is a direct call, even in nested scopes.
      if (declarations.size && declarations.get(name)?.id !== node &&
          !(parent.type === 'CallExpression' && parent.callee === node)) {
        declarations.delete(name);
      }
      if (name.startsWith(prefix)) throw new Error('reserved identifier ' + name);
      if ((parent.type === 'MemberExpression' && parent.property === node && !parent.computed) ||
          (parent.type === 'Property' && parent.key === node && !parent.computed && !parent.shorthand)) return;
      // Even a single input can require itself and see its partial exports.
      if (name === 'exports' || name === 'module' || name === 'require') needsWrapper = true;
      if (stats?.commands && name === 'process') {
        throw new Error('commands support only direct process.argv references');
      } else if (stats?.commands && (name === 'globalThis' || name === 'global')) {
        throw new Error('unsupported global reference in commands');
      } else if (name === 'require') {
        const [arg] = parent.arguments || [];
        if (parent.type !== 'CallExpression' || parent.callee !== node || parent.optional ||
            parent.arguments.length !== 1 || arg.type !== 'Literal' || typeof arg.value !== 'string') {
          throw new Error('require must be a direct call with one string literal');
        }
        if (stats?.commands && ['process', 'node:process'].includes(arg.value)) {
          throw new Error('commands support only direct process.argv references');
        }
        if (external && /^(?:@[a-zA-Z0-9_-]+\/)?[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$/.test(arg.value)) {
          // A bare package belongs to the deployed entry's resolver. Keep
          // its live require and report it separately from linked sources.
          external.add(arg.value);
        } else if (!/^node:[a-zA-Z0-9_/-]+$/.test(arg.value)) {
          const target = resolve(arg.value);
          if (imports && target.helper) imports.set(parent, target);
          edits.push([node.start, node.end, prefix + 'Load' + target.id]);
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
  visit(program, null, false);
  if (imports) optimizeArithmetic(source, program.body, edits, stats, imports);
  // Only a command entry receives the external dependency set. Nested
  // modules must all refer to the same process object as their entry.
  const directArgv = external !== null && !needsWrapper && !usesThis;
  for (const access of argvReads) {
    const ref = directArgv ? access : access.object;
    edits.push([ref.start, ref.end, prefix + (directArgv ? 'Argv' : 'Process')]);
  }
  for (const [name, fn] of declarations) tryTable(fn, name);
  // Acorn positions and JS string slices both count UTF-16 code units.
  let start = 0;
  const chunks = [];
  for (const [from, to, target] of edits.sort((a, b) => a[0] - b[0])) {
    chunks.push(source.slice(start, from), target);
    start = to;
  }
  const helper = !entry && stats?.inlined !== undefined && !stats.commands
    ? arithmeticExport(program) : undefined;
  return {body: chunks.join('') + source.slice(start), usesThis, directArgv, helper};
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

// Validate the full input before executing application code. Each command
// has fresh local modules, but the realm, host effects and run budget are
// shared. The supervisor still authorizes the real argv read below.
function commandsDriver(directArgv) {
  return `
function __frankenLinkCommands(argv) {
  if (argv.length !== 3) throw new RangeError('expected one command list');
  const jobs = JSON.parse(argv[2]);
  if (!Array.isArray(jobs) || !jobs.length || jobs.length > 256) {
    throw new RangeError('expected 1 to 256 commands');
  }
  const executable = argv[0], entry = argv[1];
  const count = jobs.length;
  for (let i = 0; i < count; ++i) {
    const args = jobs[i];
    if (!Array.isArray(args)) throw new TypeError('expected an argument array');
    const length = args.length;
    for (let k = 0; k < length; ++k) {
      const arg = args[k];
      if (typeof arg !== 'string' || arg.includes('\\0')) {
        throw new TypeError('expected command arguments without NUL');
      }
    }
    // JSON.parse produces a distinct array per job. It is still private
    // until the entire list has passed validation.
    args.unshift(executable, entry);
  }
  for (let i = 0; i < count; ++i) {
    __frankenLinkCommand(${directArgv ? 'jobs[i]' : '{argv: jobs[i]}, {exports: {}}'});
  }
}
__frankenLinkCommands(process.argv);
`;
}

function link(parse, entry, calls, stats) {
  const root = path.dirname(path.resolve(entry));
  const modules = new Map();
  const external = stats?.commands ? new Set() : null;
  let remaining = maxBytes;
  function add(name) {
    if (modules.has(name)) return modules.get(name);
    if (modules.size >= maxFiles) throw new Error('too many modules');
    const {source, bytes, sha256} = readSource(root, name, remaining);
    remaining -= bytes;
    const item = {id: modules.size, name, sha256};
    modules.set(name, item);
    try {
      const linked = linkCalls(source, parse, specifier => add(localName(name, specifier)), stats,
        item.id === 0 ? external : null, item.id === 0);
      Object.assign(item, linked);
    } catch (error) {
      throw new Error(name + ': ' + error.message);
    }
    return item;
  }
  add(localName('', './' + path.basename(entry)));
  if (external?.size) stats.external = [...external];
  const inputs = Array.from(modules.values(), ({name, sha256}) => ({name, sha256}));
  const chunks = ['// franken-node CommonJS inputs ' + JSON.stringify(inputs)];
  if (stats?.folded) chunks.push(foldDriver);
  const main = modules.values().next().value;
  // A standalone command that cannot observe the CommonJS wrapper needs
  // only a fresh call frame. Keep the directive prologue first in its body.
  if (main.directArgv) {
    chunks.push('function __frankenLinkCommand(__frankenLinkArgv) {', main.body, '}');
  } else {
    emitModules(chunks, modules, stats?.commands);
  }
  if (stats?.commands) chunks.push(commandsDriver(main.directArgv));
  if (calls) chunks.push(callsDriver);
  const artifact = chunks.join('\n');
  if (stats && Buffer.byteLength(artifact) > maxBytes) throw new Error('oversized inline artifact');
  parse(artifact);
  return {artifact, inputs};
}

function emitModules(chunks, modules, commands) {
  chunks.push('const __frankenLinkApply = Reflect.apply;');
  if (commands) {
    // Scope the caches and the entry record to one invocation. Cycles can
    // still reach the current entry while its initializer is running.
    chunks.push('function __frankenLinkCommand(__frankenLinkProcess, module) {');
  }
  chunks.push('function __frankenLinkLoad0() { return module.exports; }');
  let entryCall;
  for (const {id, body, usesThis} of modules.values()) {
    // Keep directive prologues, top-level this, lazy evaluation and cycles.
    // A throwing initializer must be retried on the next require.
    const init = prefix + 'Init' + id;
    const cache = prefix + 'Cache' + id;
    // Direct calls keep the initializer on the engine's normal call path.
    // Bind the CommonJS receiver explicitly whenever it can be observed.
    const record = id === 0 ? 'module' : 'record';
    const args = record + '.exports, ' + record;
    const invoke = usesThis
      ? '__frankenLinkApply(' + init + ', ' + record + '.exports, [' + args + ']);'
      : init + '(' + args + ');';
    chunks.push('function ' + init + '(exports, module) {', body, '}');
    if (id === 0) {
      entryCall = invoke;
      continue;
    }
    chunks.push(
      'let ' + cache + ';',
      'function ' + prefix + 'Load' + id + '() {',
      '  if (' + cache + ') return ' + cache + '.exports;',
      '  const record = {exports: {}};',
      '  ' + cache + ' = record;',
      '  try { ' + invoke + ' }',
      '  catch (error) { ' + cache + ' = undefined; throw error; }',
      '  return record.exports;',
      '}'
    );
  }
  chunks.push(entryCall, '');
  if (commands) chunks.push('}');
}

try {
  const args = process.argv.slice(2);
  const calls = args[0] === '--calls';
  const commands = args[0] === '--commands';
  if (calls || commands) args.shift();
  const inline = args[0] === '--inline-arithmetic';
  if (inline) args.shift();
  const split = args[0] === '--split-reductions';
  if (split) args.shift();
  const fold = args[0] === '--fold-reductions';
  if (fold) args.shift();
  const table = args[0] === '--tabulate';
  if (table) args.shift();
  const stats = commands || inline || split || fold || table ? {
    ...(commands && {commands: true}),
    ...(inline && {inlined: 0}), ...(split && {split: 0}),
    ...(fold && {folded: 0}), ...(table && {tabulated: 0}),
  } : null;
  const [acorn, entry, output] = args;
  if (args.length !== 3 || !output.endsWith('.cjs')) {
    throw new Error('usage: node scripts/link_commonjs.cjs [--calls|--commands] [--inline-arithmetic] [--split-reductions] [--fold-reductions] [--tabulate] ACORN_JS ENTRY.cjs OUTPUT.cjs');
  }
  const {artifact, inputs} = link(parser(acorn), entry, calls, stats);
  fs.writeFileSync(output, artifact, {flag: 'wx', mode: 0o600});
  console.log(JSON.stringify({sha256: digest(artifact), inputs, ...stats}));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
