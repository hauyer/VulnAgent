// Bounded route -> sink data-flow slices for JS/TS sources.
//
// Scope is deliberately small and honest:
//   * intra-procedural only (one handler body, no inter-procedural taint);
//   * depth <= max_depth assignment hops, <= max_paths paths per route;
//   * every emitted relation carries relation_status:
//       "sliced"          a tainted value was traced into a sink call argument
//       "callgraph_only"  a sink call exists in the handler but argument
//                         propagation could not be shown
//       "unresolved"      no sink call in the handler at all
//   * guards are *recorded*, never assumed to be effective.
//
// Input (stdin JSON): {root, files:[{path,sha256}], routes:[{entry_file,entry_line}],
//                      sink_patterns:[...], max_depth, max_paths}
// Output (stdout JSON): {schema_version, routes:[...], summary:{...}}

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const ts = require(process.env.VULNAGENT_TYPESCRIPT_ENTRY);

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_FILES = 2500;
const DEFAULT_MAX_DEPTH = 4;
const DEFAULT_MAX_PATHS = 16;

const REQUEST_OBJECTS = new Set(["req", "request", "ctx", "c", "event"]);
const SOURCE_MEMBERS = new Set(["body", "query", "params", "headers", "files", "formData"]);
const GUARD_PATTERNS = [
  /startsWith\s*\(/,
  /\.includes\s*\(/,
  /path\.resolve\s*\(/,
  /normalize\s*\(/,
  /typeof\s+\w+\s*===?\s*["']/,
  /Array\.isArray\s*\(/,
  /Number\.isInteger\s*\(/,
  /parseInt\s*\(/,
];
let activeSourceFile = null;

const GUARD_CALLEES = /(auth|authenticate|authorize|requireuser|requirelogin|isadmin|istrusted|verifytoken|checksession|currentuser)/i;

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function safeRelative(value) {
  if (typeof value !== "string" || !value || value.includes("\0")) return null;
  const normalized = value.replace(/\\/g, "/");
  if (normalized.startsWith("/") || /^[a-zA-Z]:/.test(normalized)) return null;
  const parts = [];
  for (const part of normalized.split("/")) {
    if (!part || part === ".") continue;
    if (part === "..") return null;
    parts.push(part);
  }
  return parts.length ? parts.join("/") : null;
}

function lineOf(source, position) {
  return source.getLineAndCharacterOfPosition(position).line + 1;
}

function calleeText(node) {
  if (!node) return "";
  if (ts.isIdentifier(node)) return node.text;
  if (ts.isPropertyAccessExpression(node)) return calleeText(node.expression) + "." + node.name.text;
  return "";
}

function unwrap(node) {
  let current = node;
  while (current && (ts.isParenthesizedExpression(current) || ts.isAsExpression(current)
      || ts.isNonNullExpression(current) || ts.isTypeAssertionExpression(current))) {
    current = current.expression;
  }
  return current;
}

function identifiersIn(node) {
  const out = new Set();
  const stack = [node];
  while (stack.length) {
    const current = stack.pop();
    if (!current) continue;
    if (ts.isIdentifier(current)) {
      out.add(current.text);
      continue;
    }
    for (const child of childrenOf(current)) stack.push(child);
  }
  return out;
}

function isRequestSource(node, sourceNames) {
  const current = unwrap(node);
  if (!current) return false;
  if (ts.isPropertyAccessExpression(current)) {
    const base = calleeText(current.expression);
    if (REQUEST_OBJECTS.has(base) && SOURCE_MEMBERS.has(current.name.text)) return true;
    // ctx.request.body / req.query.x etc.
    if (ts.isPropertyAccessExpression(current.expression)
        && REQUEST_OBJECTS.has(calleeText(current.expression.expression))
        && SOURCE_MEMBERS.has(current.expression.name.text)) {
      return true;
    }
  }
  if (ts.isElementAccessExpression(current)) {
    const text = calleeText(current.expression);
    if (REQUEST_OBJECTS.has(text)) return false;
  }
  for (const name of sourceNames) {
    if (ts.isIdentifier(current) && current.text === name) return true;
  }
  return false;
}

function guardLabels(node) {
  const labels = [];
  const text = node.getText ? node.getText() : "";
  for (const pattern of GUARD_PATTERNS) {
    const hit = text.match(pattern);
    if (hit) labels.push(hit[0].replace(/\s+/g, "").replace(/\($/, ""));
  }
  const stack = [node];
  while (stack.length) {
    const current = stack.pop();
    if (!current) continue;
    if (ts.isCallExpression(current)) {
      const name = calleeText(current.expression);
      if (name && GUARD_CALLEES.test(name)) labels.push(name.split(".").pop());
    }
    for (const child of childrenOf(current)) stack.push(child);
  }
  return Array.from(new Set(labels));
}

function childrenOf(node) {
  // ``ts.forEachChild`` misses some children of variable declarations and call
  // expressions in this TypeScript build, so walk the concrete child list
  // (tokens included; they carry no identifiers and are ignored by callers).
  if (!activeSourceFile || !node || typeof node.getChildren !== "function") return [];
  try {
    return node.getChildren(activeSourceFile);
  } catch (_) {
    return [];
  }
}

function isSinkCall(node, sinkPatterns) {
  if (!ts.isCallExpression(node)) return null;
  const name = calleeText(node.expression);
  if (!name) return null;
  for (const pattern of sinkPatterns) {
    if (!pattern) continue;
    if (name.includes(pattern) || name.endsWith(pattern)) return name;
  }
  return null;
}

function findEnclosingFunction(sf, line) {
  activeSourceFile = sf;
  let best = null;
  function visit(node) {
    if (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node)
        || ts.isArrowFunction(node) || ts.isMethodDeclaration(node)) {
      const start = lineOf(sf, node.getStart(sf));
      const end = lineOf(sf, node.getEnd());
      if (start <= line && line <= end) {
        if (!best || start > lineOf(sf, best.getStart(sf))) best = node;
      }
    }
    for (const child of childrenOf(node)) visit(child);
  }
  visit(sf);
  return best;
}

function functionBody(fn) {
  if (fn.body && ts.isBlock(fn.body)) return fn.body;
  return fn.body || null;
}

function buildFunctionIndex(sources) {
  const index = new Map();
  const add = (name, rel, sf, fn) => {
    if (!name || !functionBody(fn) || index.has(name)) return;
    index.set(name, { rel, sf, fn });
  };
  for (const [rel, sf] of sources.entries()) {
    activeSourceFile = sf;
    const visit = (node) => {
      if (ts.isFunctionDeclaration(node) && node.name && ts.isIdentifier(node.name)) {
        add(node.name.text, rel, sf, node);
      } else if (ts.isVariableDeclaration(node)
          && ts.isIdentifier(node.name) && node.initializer
          && (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))) {
        // `export const run = async (req) => { ... }` is the shape most
        // Next.js/Hono/SvelteKit handlers take; without it a second hop into
        // those helpers can never be resolved.
        add(node.name.text, rel, sf, node.initializer);
      } else if (ts.isMethodDeclaration(node) && node.name && ts.isIdentifier(node.name)) {
        // Class methods are reached as `this.repo.run()`; keying on the bare
        // method name keeps resolution rule-based instead of type-aware.
        add(node.name.text, rel, sf, node);
      }
      for (const child of childrenOf(node)) visit(child);
    };
    visit(sf);
  }
  return index;
}

function calleeName(node) {
  const text = calleeText(node);
  if (!text) return "";
  return text.split(".").pop();
}

function scanFunction(
  ctx, sf, rel, fn, tainted, baseDepth, sourceNames, guards, paths,
) {
  activeSourceFile = sf;
  const body = functionBody(fn);
  if (!body) return { sliced: 0, callgraphOnly: false, depth: baseDepth };
  let sliced = 0;
  let callgraphOnly = false;
  let depthReached = baseDepth;
  const statements = ts.isBlock(body) ? body.statements : [body];

  for (const statement of statements) {
    for (const label of guardLabels(statement)) guards.add(label);

    // Propagation: `const x = req.body.y` / `let p = x + "/"` / assignments.
    const stack = [statement];
    while (stack.length) {
      const current = stack.pop();
      if (!current) continue;
      if (ts.isVariableDeclaration(current) || ts.isBinaryExpression(current)) {
        const target = ts.isVariableDeclaration(current) ? current.name : current.left;
        const initializer = ts.isVariableDeclaration(current) ? current.initializer : current.right;
        if (target && initializer) {
          let depth = isRequestSource(initializer, sourceNames) ? 1 : 0;
          for (const id of identifiersIn(initializer)) {
            if (tainted.has(id)) depth = Math.max(depth, tainted.get(id) + 1);
          }
          if (depth > 0 && depth <= ctx.maxDepth) {
            for (const id of identifiersIn(target)) {
              if (!REQUEST_OBJECTS.has(id)) {
                tainted.set(id, Math.min(depth, tainted.get(id) ?? depth));
                depthReached = Math.max(depthReached, depth);
              }
            }
          }
        }
      }
      for (const child of childrenOf(current)) stack.push(child);
    }

    // Sinks and one-hop propagation into locally declared helpers.
    const callStack = [statement];
    while (callStack.length) {
      const current = callStack.pop();
      if (!current) continue;
      if (ts.isCallExpression(current)) {
        const sink = isSinkCall(current, ctx.sinkPatterns);
        const taintedArgs = [];
        for (const arg of current.arguments || []) {
          if (isRequestSource(arg, sourceNames)) taintedArgs.push("request");
          for (const id of identifiersIn(arg)) {
            if (tainted.has(id)) taintedArgs.push(id);
          }
        }
        const unique = Array.from(new Set(taintedArgs));
        if (sink) {
          if (unique.length && paths.length < ctx.maxPaths) {
            paths.push({
              sink_file: rel,
              sink_line: lineOf(sf, current.getStart(sf)),
              callee: sink,
              tainted: unique.slice(0, 8),
              guards: Array.from(guards).slice(0, 8),
            });
            sliced += 1;
          } else if (!unique.length) {
            callgraphOnly = true;
          }
        } else if (unique.length) {
          const name = calleeName(current.expression);
          const target = name ? ctx.index.get(name) : null;
          const key = target ? `${target.rel}#${name}` : "";
          if (target && !ctx.visited.has(key) && baseDepth < ctx.maxDepth) {
            ctx.visited.add(key);
            const inner = new Map();
            const args = current.arguments || [];
            (target.fn.parameters || []).forEach((param, position) => {
              if (!ts.isIdentifier(param.name) || position >= args.length) return;
              const argument = args[position];
              let depth = isRequestSource(argument, sourceNames) ? 1 : 0;
              for (const id of identifiersIn(argument)) {
                if (tainted.has(id)) depth = Math.max(depth, tainted.get(id) + 1);
              }
              if (depth > 0) {
                inner.set(param.name.text, Math.min(depth, ctx.maxDepth));
              }
            });
            if (inner.size) {
              const sub = scanFunction(
                ctx, target.sf, target.rel, target.fn, inner,
                baseDepth + 1, new Set(), guards, paths,
              );
              sliced += sub.sliced;
              callgraphOnly = callgraphOnly || sub.callgraphOnly;
              depthReached = Math.max(depthReached, sub.depth);
            }
          }
        }
      }
      for (const child of childrenOf(current)) callStack.push(child);
    }
  }

  return { sliced, callgraphOnly, depth: depthReached };
}

function sliceRoute(sf, rel, fn, sinkPatterns, maxDepth, maxPaths, index) {
  activeSourceFile = sf;
  const result = {
    relation_status: "unresolved",
    paths: [],
    guards: [],
    depth_reached: 0,
    reason: "",
  };
  if (!functionBody(fn)) {
    result.reason = "handler_without_body";
    return result;
  }
  // Parameter-derived names (destructured or aliased request objects).
  const sourceNames = new Set();
  for (const param of fn.parameters || []) {
    if (ts.isIdentifier(param.name)) sourceNames.add(param.name.text);
  }
  const ctx = {
    sinkPatterns,
    maxDepth,
    maxPaths,
    index,
    visited: new Set([`${rel}#${(fn.name && fn.name.text) || "<handler>"}`]),
  };
  const paths = [];
  const guards = new Set();
  const scan = scanFunction(
    ctx, sf, rel, fn, new Map(), 1, sourceNames, guards, paths,
  );

  result.paths = paths;
  result.guards = Array.from(guards).slice(0, 8);
  result.depth_reached = scan.depth;
  if (paths.length) result.relation_status = "sliced";
  else if (scan.callgraphOnly) result.relation_status = "callgraph_only";
  if (!result.reason) {
    result.reason = result.relation_status === "sliced" ? ""
      : (result.relation_status === "callgraph_only" ? "sink_without_tainted_argument" : "no_sink_call");
  }
  return result;
}

function main() {
  let request;
  try {
    request = JSON.parse(fs.readFileSync(0, "utf8"));
  } catch (_) {
    process.stdout.write(JSON.stringify({ schema_version: 1, error: "invalid_request" }));
    return 2;
  }
  if (!request || typeof request.root !== "string" || !Array.isArray(request.files)
      || !Array.isArray(request.routes) || !Array.isArray(request.sink_patterns)) {
    process.stdout.write(JSON.stringify({ schema_version: 1, error: "invalid_request_shape" }));
    return 2;
  }
  const maxDepth = Number.isInteger(request.max_depth) && request.max_depth > 0
    ? Math.min(request.max_depth, 8) : DEFAULT_MAX_DEPTH;
  const maxPaths = Number.isInteger(request.max_paths) && request.max_paths > 0
    ? Math.min(request.max_paths, 64) : DEFAULT_MAX_PATHS;
  const sinkPatterns = request.sink_patterns
    .filter((item) => typeof item === "string" && item.trim())
    .slice(0, 64);

  const root = fs.realpathSync(request.root);
  const sources = new Map();
  let filesRead = 0;
  let identityErrors = 0;
  let parseErrors = 0;
  for (const item of request.files.slice(0, MAX_FILES)) {
    const rel = safeRelative(item && item.path);
    if (!rel || typeof item.sha256 !== "string") continue;
    const absolute = path.resolve(root, ...rel.split("/"));
    const relativeToRoot = path.relative(root, absolute);
    if (!relativeToRoot || relativeToRoot.startsWith("..") || path.isAbsolute(relativeToRoot)) continue;
    try {
      const bytes = fs.readFileSync(absolute);
      if (bytes.length > MAX_FILE_BYTES) continue;
      if (sha256(bytes) !== item.sha256.toLowerCase()) {
        identityErrors += 1;
        continue;
      }
      const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      const ext = path.extname(rel).toLowerCase();
      const kind = ext === ".tsx" ? ts.ScriptKind.TSX
        : (ext === ".jsx" ? ts.ScriptKind.JSX : ts.ScriptKind.TS);
      const sf = ts.createSourceFile(absolute, text, ts.ScriptTarget.Latest, true, kind);
      if (sf.parseDiagnostics.length) {
        parseErrors += 1;
        continue;
      }
      sources.set(rel, sf);
      filesRead += 1;
    } catch (_) {
      continue;
    }
  }

  const routes = [];
  const functionIndex = buildFunctionIndex(sources);
  for (const route of request.routes.slice(0, 500)) {
    const rel = safeRelative(route && route.entry_file);
    const line = route && Number.isInteger(route.entry_line) ? route.entry_line : 0;
    const sf = rel ? sources.get(rel) : null;
    if (!sf || line < 1) {
      routes.push({ entry_file: rel, entry_line: line,
        relation_status: "unresolved", paths: [], guards: [],
        depth_reached: 0, reason: "entry_file_unavailable" });
      continue;
    }
    const fn = findEnclosingFunction(sf, line);
    if (!fn) {
      routes.push({ entry_file: rel, entry_line: line,
        relation_status: "unresolved", paths: [], guards: [],
        depth_reached: 0, reason: "no_enclosing_handler" });
      continue;
    }
    const sliced = sliceRoute(sf, rel, fn, sinkPatterns, maxDepth, maxPaths, functionIndex);
    routes.push({
      entry_file: rel,
      entry_line: line,
      handler_line: lineOf(sf, fn.getStart(sf)),
      relation_status: sliced.relation_status,
      paths: sliced.paths,
      guards: sliced.guards,
      depth_reached: sliced.depth_reached,
      reason: sliced.reason,
    });
  }

  const summary = {
    files_parsed: filesRead,
    routes: routes.length,
    sliced: routes.filter((r) => r.relation_status === "sliced").length,
    callgraph_only: routes.filter((r) => r.relation_status === "callgraph_only").length,
    unresolved: routes.filter((r) => r.relation_status === "unresolved").length,
    identity_errors: identityErrors,
    parse_errors: parseErrors,
    max_depth: maxDepth,
    max_paths: maxPaths,
  };
  process.stdout.write(JSON.stringify({ schema_version: 1, routes, summary }));
  return 0;
}

process.exitCode = main();


