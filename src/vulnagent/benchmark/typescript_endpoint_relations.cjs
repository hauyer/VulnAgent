"use strict";

// AST-only TypeScript/JavaScript route-to-sink linker. This helper parses
// authorized source files; it never loads or executes target modules.
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const ts = require(process.env.VULNAGENT_TYPESCRIPT_ENTRY);

const MAX_FILES = 2500;
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_TOTAL_BYTES = 128 * 1024 * 1024;
const MAX_AST_NODES = 1_500_000;
const MAX_SUGGESTION_ROUTE_SCANS = 500;
const MAX_SUGGESTION_PAIR_SCANS = 100_000;
const HTTP_METHODS = new Set(["get", "post", "put", "patch", "delete", "head", "options", "all"]);
const DECORATOR_METHODS = new Set(["Get", "Post", "Put", "Patch", "Delete", "Head", "Options", "All"]);

function sha256(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

function safeRelative(value) {
  if (typeof value !== "string" || !value || value.includes("\\")) return null;
  const parts = value.split("/");
  if (parts.some((part) => !part || part === "." || part === "..")) return null;
  if (path.posix.isAbsolute(value)) return null;
  return parts.join("/");
}

function lineOf(source, position) {
  return source.getLineAndCharacterOfPosition(position).line + 1;
}

function propertyName(node) {
  if (!node) return null;
  if (ts.isIdentifier(node) || ts.isPrivateIdentifier(node)) return node.text;
  if (ts.isStringLiteralLike(node) || ts.isNumericLiteral(node)) return node.text;
  return null;
}

function modifierSet(node) {
  if (!ts.canHaveModifiers(node)) return new Set();
  return new Set((ts.getModifiers(node) || []).map((item) => item.kind));
}

function isExported(node) {
  const modifiers = modifierSet(node);
  return modifiers.has(ts.SyntaxKind.ExportKeyword) || modifiers.has(ts.SyntaxKind.DefaultKeyword);
}

function functionLike(node) {
  return ts.isFunctionDeclaration(node)
    || ts.isMethodDeclaration(node)
    || ts.isConstructorDeclaration(node)
    || ts.isFunctionExpression(node)
    || ts.isArrowFunction(node);
}

function nodeName(node) {
  if (node.name) return propertyName(node.name);
  const parent = node.parent;
  if (parent && ts.isVariableDeclaration(parent) && parent.initializer === node) {
    return propertyName(parent.name);
  }
  if (parent && (ts.isPropertyAssignment(parent) || ts.isPropertyDeclaration(parent))
      && parent.initializer === node) {
    return propertyName(parent.name);
  }
  if (parent && ts.isBinaryExpression(parent) && parent.right === node
      && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
    return propertyName(parent.left);
  }
  return null;
}

function classNameFor(node) {
  let current = node.parent;
  while (current) {
    if (ts.isClassDeclaration(current) || ts.isClassExpression(current)) {
      return propertyName(current.name) || "default";
    }
    current = current.parent;
  }
  return null;
}

function calleeText(node) {
  return node.getText().slice(0, 512);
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
      || !Array.isArray(request.candidates) || !Array.isArray(request.sink_patterns)) {
    process.stdout.write(JSON.stringify({ schema_version: 1, error: "invalid_request_shape" }));
    return 2;
  }

  const root = fs.realpathSync(request.root);
  const files = request.files.slice(0, MAX_FILES);
  const fileStates = new Map();
  const sourceFiles = new Map();
  const fileHashes = new Map();
  let totalBytes = 0;
  let astNodes = 0;
  let skipped = Math.max(0, request.files.length - files.length);
  let parseErrors = 0;
  let identityErrors = 0;

  for (const item of files) {
    const rel = safeRelative(item && item.path);
    if (!rel || typeof item.sha256 !== "string") {
      fileStates.set(String(item && item.path), { status: "invalid_inventory_path" });
      continue;
    }
    const absolute = path.resolve(root, ...rel.split("/"));
    const relativeToRoot = path.relative(root, absolute);
    if (!relativeToRoot || relativeToRoot.startsWith("..") || path.isAbsolute(relativeToRoot)) {
      fileStates.set(rel, { status: "path_escape" });
      continue;
    }
    try {
      let componentPath = root;
      let componentSymlink = false;
      for (const part of rel.split("/")) {
        componentPath = path.join(componentPath, part);
        if (fs.lstatSync(componentPath).isSymbolicLink()) {
          componentSymlink = true;
          break;
        }
      }
      if (componentSymlink) {
        fileStates.set(rel, { status: "symlink_component" });
        continue;
      }
      const realAbsolute = fs.realpathSync(absolute);
      const realRelativeToRoot = path.relative(root, realAbsolute);
      if (!realRelativeToRoot || realRelativeToRoot.startsWith("..")
          || path.isAbsolute(realRelativeToRoot)) {
        fileStates.set(rel, { status: "path_escape" });
        continue;
      }
      const stat = fs.lstatSync(absolute);
      if (!stat.isFile() || stat.isSymbolicLink()) {
        fileStates.set(rel, { status: "not_regular_file" });
        continue;
      }
      if (stat.size > MAX_FILE_BYTES || totalBytes + stat.size > MAX_TOTAL_BYTES) {
        skipped += 1;
        fileStates.set(rel, { status: "size_budget" });
        continue;
      }
      const bytes = fs.readFileSync(absolute);
      totalBytes += bytes.length;
      const digest = sha256(bytes);
      if (digest !== item.sha256) {
        identityErrors += 1;
        fileStates.set(rel, { status: "identity_mismatch", sha256: digest });
        continue;
      }
      const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      const extension = path.extname(rel).toLowerCase();
      const scriptKind = extension === ".tsx" ? ts.ScriptKind.TSX
        : (extension === ".jsx" ? ts.ScriptKind.JSX : ts.ScriptKind.TS);
      const source = ts.createSourceFile(absolute, text, ts.ScriptTarget.Latest, true, scriptKind);
      if (source.parseDiagnostics.length) {
        parseErrors += source.parseDiagnostics.length;
        fileStates.set(rel, { status: "parse_error", sha256: digest });
        continue;
      }
      let fileNodeCount = 0;
      const nodes = [source];
      while (nodes.length) {
        const current = nodes.pop();
        fileNodeCount += 1;
        if (astNodes + fileNodeCount > MAX_AST_NODES) break;
        ts.forEachChild(current, (child) => nodes.push(child));
      }
      if (astNodes + fileNodeCount > MAX_AST_NODES) {
        skipped += 1;
        fileStates.set(rel, { status: "ast_node_budget", sha256: digest });
        continue;
      }
      astNodes += fileNodeCount;
      sourceFiles.set(rel, { absolute, text, source, sha256: digest });
      fileHashes.set(rel, digest);
      fileStates.set(rel, { status: "parsed", sha256: digest });
    } catch (_) {
      fileStates.set(rel, { status: "read_error" });
    }
  }

  const functions = [];
  const functionByNode = new WeakMap();
  const enclosingFunctionByNode = new WeakMap();
  const functionsByFileName = new Map();
  const functionsByFileClass = new Map();
  const classIdsByFileName = new Map();
  const classes = [];
  const importsByFile = new Map();
  const instanceTypesByFile = new Map();
  const exportsByFile = new Map();

  function pushMap(map, key, value) {
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(value);
  }
  function mapKey(file, name) { return `${file}\u0000${name}`; }
  function classKey(file, className, methodName) {
    return `${file}\u0000${className}\u0000${methodName}`;
  }

  for (const [rel, item] of sourceFiles) {
    const source = item.source;
    function visit(node, className = null, ownerInfo = null) {
      let nextClass = className;
      if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) {
        nextClass = propertyName(node.name) || "default";
        const classId = `${rel}::class:${nextClass}@${lineOf(source, node.getStart(source))}`;
        classes.push({ id: classId, file: rel, name: nextClass, node, source,
          start_line: lineOf(source, node.getStart(source)),
          end_line: lineOf(source, Math.max(node.getStart(source), node.getEnd(source) - 1)),
          exported: isExported(node) });
        pushMap(classIdsByFileName, mapKey(rel, nextClass), classes[classes.length - 1]);
      }
      let nextOwner = ownerInfo;
      if (functionLike(node)) {
        const name = nodeName(node) || `anonymous@${lineOf(source, node.getStart(source))}`;
        const ownerClass = classNameFor(node) || nextClass;
        const start = node.getStart(source);
        const end = node.getEnd();
        const info = {
          id: `${rel}::${ownerClass ? `${ownerClass}.` : ""}${name}@${lineOf(source, start)}`,
          file: rel, name, class_name: ownerClass, node, source,
          start_line: lineOf(source, start),
          end_line: lineOf(source, Math.max(start, end - 1)),
          has_body: Boolean(node.body),
          exported: isExported(node),
        };
        functions.push(info);
        functionByNode.set(node, info);
        nextOwner = info;
        pushMap(functionsByFileName, mapKey(rel, name), info);
        if (ownerClass) pushMap(functionsByFileClass, classKey(rel, ownerClass, name), info);
      }
      enclosingFunctionByNode.set(node, nextOwner);
      ts.forEachChild(node, (child) => visit(child, nextClass, nextOwner));
    }
    visit(source);
  }
  const fileStatusCounts = {};
  for (const state of fileStates.values()) {
    fileStatusCounts[state.status] = (fileStatusCounts[state.status] || 0) + 1;
  }

  for (const [rel, item] of sourceFiles) {
    const imports = new Map();
    const instanceTypes = new Map();
    const exports = new Map();
    for (const statement of item.source.statements) {
      if (ts.isImportDeclaration(statement) && ts.isStringLiteralLike(statement.moduleSpecifier)) {
        const target = resolveModule(rel, statement.moduleSpecifier.text);
        if (!target) continue;
        const clause = statement.importClause;
        if (clause && clause.name) imports.set(clause.name.text, {
          file: target, name: "default", kind: "default",
        });
        if (clause && clause.namedBindings && ts.isNamespaceImport(clause.namedBindings)) {
          imports.set(clause.namedBindings.name.text, { file: target, name: "*", kind: "namespace" });
        } else if (clause && clause.namedBindings && ts.isNamedImports(clause.namedBindings)) {
          for (const element of clause.namedBindings.elements) {
            imports.set(element.name.text, {
              file: target, name: (element.propertyName || element.name).text, kind: "named",
            });
          }
        }
      } else if (ts.isExportDeclaration(statement)
          && statement.moduleSpecifier && ts.isStringLiteralLike(statement.moduleSpecifier)
          && statement.exportClause && ts.isNamedExports(statement.exportClause)) {
        const target = resolveModule(rel, statement.moduleSpecifier.text);
        if (!target) continue;
        for (const element of statement.exportClause.elements) {
          exports.set(element.name.text, {
            file: target, name: (element.propertyName || element.name).text, kind: "named",
          });
        }
      } else if (ts.isExportDeclaration(statement) && statement.exportClause
          && ts.isNamedExports(statement.exportClause)) {
        for (const element of statement.exportClause.elements) {
          exports.set(element.name.text, {
            file: rel, name: (element.propertyName || element.name).text, kind: "local",
          });
        }
      }
    }
    function visitInstances(node) {
      if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer
          && ts.isNewExpression(node.initializer)) {
        const targetName = expressionName(node.initializer.expression);
        if (targetName) instanceTypes.set(node.name.text, targetName);
      }
      ts.forEachChild(node, visitInstances);
    }
    visitInstances(item.source);
    importsByFile.set(rel, imports);
    instanceTypesByFile.set(rel, instanceTypes);
    exportsByFile.set(rel, exports);
  }

  function resolveModule(fromFile, specifier) {
    if (!specifier.startsWith(".")) return null;
    const base = path.posix.normalize(path.posix.join(path.posix.dirname(fromFile), specifier));
    const choices = [base, ...[".ts", ".tsx", ".mts", ".cts", ".js", ".jsx"].map((ext) => base + ext),
      ...["index.ts", "index.tsx", "index.mts", "index.cts", "index.js", "index.jsx"].map((name) => `${base}/${name}`)];
    return choices.find((candidate) => sourceFiles.has(candidate)) || null;
  }

  function expressionName(node) {
    if (ts.isIdentifier(node)) return node.text;
    if (ts.isPropertyAccessExpression(node)) {
      const left = expressionName(node.expression);
      return left ? `${left}.${node.name.text}` : node.name.text;
    }
    return null;
  }

  // Add direct exports after imports are indexed; exported symbols resolve only
  // to concrete function/class declarations in the parsed inventory.
  for (const [rel, item] of sourceFiles) {
    const exports = exportsByFile.get(rel);
    for (const info of functions) {
      if (info.file === rel && info.exported && info.name && info.name !== "anonymous") {
        exports.set(info.name, { file: rel, name: info.name, kind: "local" });
      }
    }
    for (const klass of classes) {
      if (klass.file === rel && klass.exported) {
        exports.set(klass.name, { file: rel, name: klass.name, kind: "class" });
        if (modifierSet(klass.node).has(ts.SyntaxKind.DefaultKeyword)) {
          exports.set("default", { file: rel, name: klass.name, kind: "class" });
        }
      }
    }
    for (const statement of item.source.statements) {
      if (ts.isExportAssignment(statement) && !statement.isExportEquals) {
        const name = expressionName(statement.expression);
        if (name) exports.set("default", { file: rel, name, kind: "local" });
      }
      if (ts.isFunctionDeclaration(statement) && statement.name
          && modifierSet(statement).has(ts.SyntaxKind.DefaultKeyword)) {
        exports.set("default", { file: rel, name: statement.name.text, kind: "local" });
      }
    }
  }

  function bodyFunctions(file, name) {
    return (functionsByFileName.get(mapKey(file, name)) || []).filter((item) => item.has_body);
  }
  function classMethods(file, className, methodName) {
    return (functionsByFileClass.get(classKey(file, className, methodName)) || [])
      .filter((item) => item.has_body);
  }
  function resolveExport(ref) {
    if (!ref || !sourceFiles.has(ref.file)) return [];
    if (ref.kind === "class") return classes.filter((item) =>
      item.file === ref.file && item.name === ref.name);
    const symbol = (exportsByFile.get(ref.file) || new Map()).get(ref.name);
    if (symbol && symbol.file !== ref.file) return resolveExport(symbol);
    if (symbol && symbol.kind === "class") return classes.filter((item) =>
      item.file === ref.file && item.name === symbol.name);
    return bodyFunctions(ref.file, ref.name);
  }
  function resolveIdentifier(file, name, ownerClass = null) {
    const local = bodyFunctions(file, name);
    if (local.length === 1) return local;
    if (local.length > 1) return [];
    const imported = (importsByFile.get(file) || new Map()).get(name);
    if (!imported) return [];
    return resolveExport(imported);
  }
  function resolveProperty(file, node, ownerClass = null) {
    const name = node.name.text;
    if (ts.isIdentifier(node.expression) && node.expression.text === "this" && ownerClass) {
      return classMethods(file, ownerClass, name);
    }
    if (ts.isIdentifier(node.expression)) {
      const base = node.expression.text;
      const imported = (importsByFile.get(file) || new Map()).get(base);
      if (imported) {
        if (imported.kind === "namespace") {
          const targetExport = (exportsByFile.get(imported.file) || new Map()).get(name);
          return targetExport ? resolveExport(targetExport) : [];
        }
        const targetRef = (exportsByFile.get(imported.file) || new Map()).get(imported.name);
        const className = targetRef && targetRef.kind === "class"
          ? targetRef.name : imported.name;
        return classMethods(imported.file, className, name);
      }
      const instanceName = (instanceTypesByFile.get(file) || new Map()).get(base);
      if (instanceName) {
        const importedClass = (importsByFile.get(file) || new Map()).get(instanceName);
        if (importedClass && importedClass.kind !== "namespace") {
          const targetRef = (exportsByFile.get(importedClass.file) || new Map())
            .get(importedClass.name);
          const className = targetRef && targetRef.kind === "class"
            ? targetRef.name : importedClass.name;
          return classMethods(importedClass.file, className, name);
        }
        return classMethods(file, instanceName, name);
      }
      return classMethods(file, base, name);
    }
    return [];
  }
  function resolveReference(file, node, ownerClass = null) {
    if (ts.isIdentifier(node)) return resolveIdentifier(file, node.text, ownerClass);
    if (ts.isPropertyAccessExpression(node)) return resolveProperty(file, node, ownerClass);
    if (ts.isElementAccessExpression(node) && node.argumentExpression
        && ts.isStringLiteralLike(node.argumentExpression)) {
      return resolveProperty(file, { expression: node.expression, name: { text: node.argumentExpression.text } }, ownerClass);
    }
    return [];
  }
  function nearestFunction(file, node) {
    return enclosingFunctionByNode.get(node) || null;
  }

  const graph = new Map();
  for (const info of functions) {
    if (!info.has_body) continue;
    const edges = new Set();
    function visitCalls(node) {
      if (ts.isCallExpression(node) && nearestFunction(info.file, node) === info) {
        const resolved = resolveReference(info.file, node.expression, info.class_name);
        if (resolved.length === 1) edges.add(resolved[0].id);
      }
      ts.forEachChild(node, visitCalls);
    }
    if (info.node.body) visitCalls(info.node.body);
    graph.set(info.id, [...edges].sort());
  }

  const routes = [];
  let unresolvedRoutes = 0;
  function literalPath(node) {
    return node && (ts.isStringLiteralLike(node) || ts.isNoSubstitutionTemplateLiteral(node))
      ? node.text.slice(0, 512) : null;
  }
  function routeReceiver(node) {
    const text = expressionName(node) || "";
    const base = text.split(".").pop() || "";
    return /^(app|router|server|api|fastify|koa|express|[A-Za-z0-9_$]*(?:Router|App|Server))$/i.test(base);
  }
  for (const [rel, item] of sourceFiles) {
    function visit(node) {
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
        const method = node.expression.name.text;
        if (HTTP_METHODS.has(method.toLowerCase())) {
          let args = node.arguments;
          let routePath = literalPath(args[0]);
          let receiver = node.expression.expression;
          if (!routePath && ts.isCallExpression(receiver)
              && ts.isPropertyAccessExpression(receiver.expression)
              && receiver.expression.name.text === "route") {
            routePath = literalPath(receiver.arguments[0]);
            receiver = receiver.expression.expression;
          }
          if (routePath !== null && routeReceiver(receiver) && args.length > 1) {
            const handlerArg = args[args.length - 1];
            const refs = collectHandlerRefs(rel, handlerArg, nearestFunction(rel, node)?.class_name || null);
            const handler = refs.length ? refs[refs.length - 1] : null;
            if (handler) routes.push({
              method: method.toUpperCase(), route_path: routePath,
              route_file: rel, route_line: lineOf(item.source, node.getStart(item.source)),
              handler_id: handler.id, handler_file: handler.file,
              handler_name: handler.name, handler_start_line: handler.start_line,
              handler_end_line: handler.end_line,
            });
            else unresolvedRoutes += 1;
          }
        }
      }
      if (ts.isMethodDeclaration(node)) {
        const info = functionByNode.get(node);
        if (info) {
          const decorators = ts.canHaveDecorators(node) ? (ts.getDecorators(node) || []) : [];
          for (const decorator of decorators) {
            if (!ts.isCallExpression(decorator.expression)
                || !ts.isIdentifier(decorator.expression.expression)
                || !DECORATOR_METHODS.has(decorator.expression.expression.text)) continue;
            const routePath = literalPath(decorator.expression.arguments[0]);
            if (routePath === null) continue;
            routes.push({
              method: decorator.expression.expression.text.toUpperCase(), route_path: routePath,
              route_file: rel, route_line: lineOf(item.source, decorator.getStart(item.source)),
              handler_id: info.id, handler_file: info.file, handler_name: info.name,
              handler_start_line: info.start_line, handler_end_line: info.end_line,
            });
          }
        }
      }
      ts.forEachChild(node, visit);
    }
    visit(item.source);
  }

  function collectHandlerRefs(file, expression, ownerClass, depth = 0) {
    if (!expression || depth > 8) return [];
    if (functionLike(expression)) {
      const info = functionByNode.get(expression);
      return info && info.has_body ? [info] : [];
    }
    if (ts.isIdentifier(expression) || ts.isPropertyAccessExpression(expression)
        || ts.isElementAccessExpression(expression)) {
      return resolveReference(file, expression, ownerClass).filter((item) => item.has_body);
    }
    if (ts.isCallExpression(expression)) {
      const refs = [];
      for (const argument of expression.arguments) {
        refs.push(...collectHandlerRefs(file, argument, ownerClass, depth + 1));
      }
      return refs;
    }
    if (ts.isArrayLiteralExpression(expression)) {
      return expression.elements.flatMap((item) => collectHandlerRefs(file, item, ownerClass, depth + 1));
    }
    return [];
  }

  const patterns = [];
  for (const value of request.sink_patterns) {
    if (typeof value !== "string" || value.length > 256) continue;
    try { patterns.push(new RegExp(value, "i")); } catch (_) { /* invalid patterns cannot match */ }
  }
  const sinksByFile = new Map();
  for (const [rel, item] of sourceFiles) {
    const sinks = [];
    function visit(node) {
      if (ts.isCallExpression(node) && patterns.some((pattern) => {
        pattern.lastIndex = 0;
        return pattern.test(node.getText(item.source).slice(0, 8192));
      })) {
        const enclosing = nearestFunction(rel, node);
        if (enclosing) sinks.push({
          file: rel, line: lineOf(item.source, node.getStart(item.source)),
          end_line: lineOf(item.source, Math.max(node.getStart(item.source), node.getEnd() - 1)),
          callee: calleeText(node.expression), enclosing_id: enclosing.id,
        });
      }
      ts.forEachChild(node, visit);
    }
    visit(item.source);
    sinksByFile.set(rel, sinks.sort((a, b) => a.line - b.line || a.callee.localeCompare(b.callee)));
  }

  function shortestPath(start, destination, maxDepth, maxNodes) {
    if (start === destination) return [start];
    const queue = [[start, [start]]];
    const visited = new Set([start]);
    while (queue.length && visited.size <= maxNodes) {
      const [current, prior] = queue.shift();
      if (prior.length - 1 >= maxDepth) continue;
      for (const target of graph.get(current) || []) {
        if (visited.has(target)) continue;
        const next = [...prior, target];
        if (target === destination) return next;
        visited.add(target);
        queue.push([target, next]);
      }
    }
    return null;
  }
  function reachablePaths(start, maxDepth, maxNodes) {
    const paths = new Map([[start, [start]]]);
    const queue = [start];
    let cursor = 0;
    while (cursor < queue.length && paths.size <= maxNodes) {
      const current = queue[cursor++];
      const prior = paths.get(current);
      if (!prior || prior.length - 1 >= maxDepth) continue;
      for (const target of graph.get(current) || []) {
        if (paths.has(target)) continue;
        paths.set(target, [...prior, target]);
        queue.push(target);
        if (paths.size > maxNodes) break;
      }
    }
    return paths;
  }
  function isTestPath(value) {
    return /(?:^|\/)(?:__tests__|tests?|fixtures?)(?:\/|$)|\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(value);
  }
  function usedHashes(route, sink, callPath) {
    const rels = new Set([route.route_file, route.handler_file, sink.file]);
    for (const id of callPath || []) {
      const file = id.split("::", 1)[0];
      rels.add(file);
    }
    const result = {};
    for (const rel of [...rels].sort()) {
      if (fileHashes.has(rel)) result[rel] = fileHashes.get(rel);
    }
    return result;
  }

  const results = [];
  for (let index = 0; index < request.candidates.length; index += 1) {
    const candidate = request.candidates[index] || {};
    const entryFile = safeRelative(candidate.entry_file);
    const sinkFile = safeRelative(candidate.sink_file);
    const entryLine = Number.isInteger(candidate.entry_line) ? candidate.entry_line : null;
    const sinkLine = Number.isInteger(candidate.sink_line) ? candidate.sink_line : null;
    let result = { index, status: "unknown", reason: "unresolved_location" };
    if (!entryFile || !entryLine || !sinkFile || !sinkLine) {
      results.push(result);
      continue;
    }
    if (!sourceFiles.has(entryFile) || !sourceFiles.has(sinkFile)) {
      const state = fileStates.get(entryFile) || fileStates.get(sinkFile);
      result = {
        index, status: "unknown",
        reason: state && state.status === "identity_mismatch" ? "source_identity_mismatch"
          : state && state.status === "parse_error" ? "typescript_parse_unavailable"
          : state && state.status === "size_budget" ? "typescript_source_budget_exceeded"
          : "typescript_source_unavailable",
      };
      results.push(result);
      continue;
    }
    const routeChoices = routes.filter((route) => route.handler_file === entryFile
      && route.handler_start_line <= entryLine && entryLine <= route.handler_end_line);
    if (!routeChoices.length) {
      results.push({ index, status: "unknown", reason: "typescript_route_not_resolved" });
      continue;
    }
    const sinkChoices = (sinksByFile.get(sinkFile) || []).filter((call) =>
      call.line - 2 <= sinkLine && sinkLine <= call.end_line + 2);
    sinkChoices.sort((a, b) => {
      const da = Math.max(a.line - sinkLine, sinkLine - a.end_line, 0);
      const db = Math.max(b.line - sinkLine, sinkLine - b.end_line, 0);
      return da - db || a.line - b.line || a.callee.localeCompare(b.callee);
    });
    if (!sinkChoices.length) {
      results.push({ index, status: "unknown", reason: patterns.length
        ? "typescript_sink_not_ast_confirmed" : "typescript_sink_patterns_unavailable" });
      continue;
    }
    const bestDistance = Math.max(sinkChoices[0].line - sinkLine, sinkLine - sinkChoices[0].end_line, 0);
    if (sinkChoices.length > 1) {
      const nextDistance = Math.max(sinkChoices[1].line - sinkLine, sinkLine - sinkChoices[1].end_line, 0);
      if (bestDistance === nextDistance) {
        results.push({ index, status: "unknown", reason: "typescript_sink_location_ambiguous" });
        continue;
      }
    }
    let links = [];
    for (const route of routeChoices) {
      const callPath = shortestPath(route.handler_id, sinkChoices[0].enclosing_id,
        Number.isInteger(request.max_depth) ? request.max_depth : 16,
        Number.isInteger(request.max_nodes) ? request.max_nodes : 4096);
      if (callPath) links.push({ route, sink: sinkChoices[0], call_path: callPath });
    }
    links.sort((a, b) => a.call_path.length - b.call_path.length
      || a.route.route_line - b.route.route_line || a.route.handler_id.localeCompare(b.route.handler_id));
    if (!links.length) {
      results.push({ index, status: "unknown", reason: "typescript_no_static_callgraph_path" });
      continue;
    }
    const link = links[0];
    results.push({
      index, status: "resolved", route: link.route, sink: link.sink,
      call_path: link.call_path, used_file_hashes: usedHashes(link.route, link.sink, link.call_path),
    });
  }

  const maxSuggestions = Number.isInteger(request.max_suggestions)
    ? Math.min(Math.max(request.max_suggestions, 0), 100) : 0;
  const suggestionPool = [];
  const suggestionStats = {
    route_count_available: 0,
    routes_considered: 0,
    relation_pairs_examined: 0,
    search_truncated: false,
  };
  if (maxSuggestions > 0) {
    const sinksByFunction = new Map();
    for (const calls of sinksByFile.values()) {
      for (const sink of calls) {
        if (isTestPath(sink.file)) continue;
        if (!sinksByFunction.has(sink.enclosing_id)) sinksByFunction.set(sink.enclosing_id, []);
        sinksByFunction.get(sink.enclosing_id).push(sink);
      }
    }
    const orderedRoutes = [...routes].filter((route) =>
      !isTestPath(route.route_file) && !isTestPath(route.handler_file))
      .sort((a, b) => a.route_file.localeCompare(b.route_file)
        || a.route_line - b.route_line || a.handler_id.localeCompare(b.handler_id));
    suggestionStats.route_count_available = orderedRoutes.length;
    const routesToScan = orderedRoutes.slice(0, MAX_SUGGESTION_ROUTE_SCANS);
    if (routesToScan.length < orderedRoutes.length) suggestionStats.search_truncated = true;
    for (const route of routesToScan) {
      if (suggestionStats.relation_pairs_examined >= MAX_SUGGESTION_PAIR_SCANS) {
        suggestionStats.search_truncated = true;
        break;
      }
      suggestionStats.routes_considered += 1;
      const paths = reachablePaths(
        route.handler_id,
        Number.isInteger(request.max_depth) ? request.max_depth : 16,
        Number.isInteger(request.max_nodes) ? request.max_nodes : 4096,
      );
      const routePool = [];
      let pairBudgetHit = false;
      for (const [functionId, callPath] of paths) {
        for (const sink of sinksByFunction.get(functionId) || []) {
          suggestionStats.relation_pairs_examined += 1;
          routePool.push({ route, sink, call_path: callPath });
          if (suggestionStats.relation_pairs_examined >= MAX_SUGGESTION_PAIR_SCANS) {
            pairBudgetHit = true;
            suggestionStats.search_truncated = true;
            break;
          }
        }
        if (pairBudgetHit) break;
      }
      routePool.sort((a, b) => a.call_path.length - b.call_path.length
        || Number(b.route.handler_file === b.sink.file) - Number(a.route.handler_file === a.sink.file)
        || a.route.handler_file.localeCompare(b.route.handler_file)
        || a.sink.file.localeCompare(b.sink.file)
        || a.sink.line - b.sink.line
        || a.route.handler_id.localeCompare(b.route.handler_id));
      suggestionPool.push(...routePool.slice(0, 8));
      if (pairBudgetHit) break;
    }
  }
  suggestionPool.sort((a, b) => a.call_path.length - b.call_path.length
    || Number(b.route.handler_file === b.sink.file) - Number(a.route.handler_file === a.sink.file)
    || a.route.handler_file.localeCompare(b.route.handler_file)
    || a.sink.file.localeCompare(b.sink.file)
    || a.sink.line - b.sink.line
    || a.route.handler_id.localeCompare(b.route.handler_id));
  const suggestions = [];
  const suggestionPairs = new Set();
  for (const link of suggestionPool) {
    const pairKey = `${link.route.handler_file}:${link.route.handler_start_line}:${link.sink.file}:${link.sink.line}`;
    if (suggestionPairs.has(pairKey)) continue;
    suggestionPairs.add(pairKey);
    suggestions.push({
      status: "resolved", route: link.route, sink: link.sink,
      call_path: link.call_path,
      used_file_hashes: usedHashes(link.route, link.sink, link.call_path),
    });
    if (suggestions.length >= maxSuggestions) break;
  }

  let validSuggestions = suggestions;
  for (const [rel, item] of sourceFiles) {
    try {
      const after = sha256(fs.readFileSync(item.absolute));
      if (after !== item.sha256) {
        identityErrors += 1;
        fileStates.set(rel, { status: "changed_during_analysis", sha256: after });
      }
    } catch (_) {
      identityErrors += 1;
      fileStates.set(rel, { status: "read_error_after_analysis" });
    }
  }
  if (identityErrors) {
    for (const item of results) {
      if (item.status === "resolved" && Object.keys(item.used_file_hashes || {})
          .some((rel) => fileStates.get(rel)?.status !== "parsed")) {
        item.status = "unknown";
        item.reason = "source_identity_mismatch";
        delete item.route; delete item.sink; delete item.call_path; delete item.used_file_hashes;
      }
    }
    validSuggestions = validSuggestions.filter((item) =>
      !Object.keys(item.used_file_hashes || {}).some((rel) =>
        fileStates.get(rel)?.status !== "parsed"));
  }
  for (const key of Object.keys(fileStatusCounts)) delete fileStatusCounts[key];
  for (const state of fileStates.values()) {
    fileStatusCounts[state.status] = (fileStatusCounts[state.status] || 0) + 1;
  }
  process.stdout.write(JSON.stringify({
    schema_version: 1,
    status: "completed",
    files_seen: request.files.length,
    files_parsed: sourceFiles.size,
    files_skipped_by_budget: skipped,
    parse_error_count: parseErrors,
    identity_error_count: identityErrors,
    unsupported_route_count: unresolvedRoutes,
    route_count: routes.length,
    sink_call_count: [...sinksByFile.values()].reduce((sum, items) => sum + items.length, 0),
    ast_node_count: astNodes,
    file_status_counts: fileStatusCounts,
    coverage_complete: skipped === 0 && parseErrors === 0 && identityErrors === 0
      && Object.keys(fileStatusCounts).every((status) => status === "parsed"),
    node_version: process.version,
    typescript_version: ts.version,
    results,
    suggestions: validSuggestions,
    suggestion_stats: suggestionStats,
  }));
  return 0;
}

try {
  process.exitCode = main();
} catch (error) {
  // Do not serialize paths, source contents or arbitrary exception text.
  process.stdout.write(JSON.stringify({
    schema_version: 1, status: "failed", error_kind: error && error.name || "Error",
  }));
  process.exitCode = 1;
}
