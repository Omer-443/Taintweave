import fs from "node:fs";
import path from "node:path";
import { parse } from "@babel/parser";
import _traverse from "@babel/traverse";
import * as t from "@babel/types";
import { resolveImport } from "./resolver.js";
import { analyzePythonFile, type PyExportedHelper } from "./pythonAnalyzer.js";
import {
  RULES,
  EXEC_SINK_NAMES,
  PATH_SINK_METHODS,
  SQL_SINK_METHODS,
  SSRF_HTTP_METHODS,
  createTaint,
  getCalleeName,
  getSqlSinkConfidence,
  hasShellTrueOption,
  isAllowlistCall,
  isHtmlSanitizerCall,
  isNonSanitizerCall,
  isParameterizedSqlCall
} from "./rules.js";
import type {
  CoverageReport,
  Finding,
  RuleId,
  ScanError,
  ScanResult,
  TaintState
} from "./types.js";

const traverse =
  (_traverse as unknown as { default?: typeof _traverse.default }).default ??
  (_traverse as unknown as typeof _traverse.default);

const SCANNABLE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".py"]);
const IGNORED_DIRS = new Set([
  "node_modules",
  "dist",
  "coverage",
  ".git",
  ".agents",
  ".next",
  ".turbo",
  ".cache",
  "build",
  "out"
]);

interface ExportedHelperSummary {
  returnsParam: boolean;
  returnsTaintedSource: TaintState | null;
  sinkCalls: Array<{
    ruleId: RuleId;
    sink: string;
    line: number;
    column: number;
    paramIndex: number;
  }>;
}

interface FileAnalysisContext {
  filePath: string;
  taintScopes: Array<Map<string, TaintState>>;
  importedHelpers: Map<string, { targetFile: string; exportName: string }>;
  localFunctions: Map<string, t.Function>;
  execAliases: Set<string>;
  llmInstances: Set<string>;
  findings: Finding[];
  coverage: CoverageReport;
}

function getTaint(name: string, ctx: FileAnalysisContext): TaintState | null {
  for (let i = ctx.taintScopes.length - 1; i >= 0; i--) {
    const found = ctx.taintScopes[i].get(name);
    if (found) return found;
  }
  return null;
}

function clearTaint(name: string, ctx: FileAnalysisContext): void {
  for (let i = ctx.taintScopes.length - 1; i >= 0; i--) {
    ctx.taintScopes[i].delete(name);
  }
}

function setTaint(name: string, taint: TaintState, ctx: FileAnalysisContext): void {
  const currentScope = ctx.taintScopes[ctx.taintScopes.length - 1];
  currentScope.set(name, taint);
}

function collectFiles(dir: string): { files: string[]; filesSkipped: number } {
  const files: string[] = [];
  let filesSkipped = 0;
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (IGNORED_DIRS.has(entry.name)) {
      continue;
    }
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      const sub = collectFiles(fullPath);
      files.push(...sub.files);
      filesSkipped += sub.filesSkipped;
    } else if (entry.isFile()) {
      if (SCANNABLE_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
        files.push(path.resolve(fullPath));
      } else {
        filesSkipped += 1;
      }
    }
  }
  return { files, filesSkipped };
}

function parseFile(filePath: string, astCache?: Map<string, t.File>): t.File {
  const cached = astCache?.get(filePath);
  if (cached) return cached;
  const code = fs.readFileSync(filePath, "utf8");
  const isJsx = filePath.endsWith(".tsx") || filePath.endsWith(".jsx");
  const ast = parse(code, {
    sourceType: "module",
    plugins: isJsx ? ["typescript", "jsx"] : ["typescript"]
  });
  astCache?.set(filePath, ast);
  return ast;
}

const OPENAI_RESPONSES_RE = /^(openai|client|ai|llm|oai)\.responses\.create$/;
const ANTHROPIC_MESSAGES_RE = /^(anthropic|client|claude)\.messages\.create$/;
const GOOGLE_GENAI_RE = /\.(?:generateContent|generateContentStream)$/;

function isLlmSourceCall(calleeName: string): string | null {
  if (calleeName.endsWith(".chat.completions.create")) {
    return "openai";
  }
  if (OPENAI_RESPONSES_RE.test(calleeName)) {
    return "openai-responses";
  }
  if (ANTHROPIC_MESSAGES_RE.test(calleeName)) {
    return "anthropic";
  }
  if (GOOGLE_GENAI_RE.test(calleeName)) {
    return "google-genai";
  }
  if (
    calleeName === "generateText" ||
    calleeName === "streamText" ||
    calleeName === "generateObject" ||
    calleeName === "streamObject"
  ) {
    return `vercel-ai:${calleeName}`;
  }
  if (
    /\.(?:invoke|stream|batch|call|predict|run)$/.test(calleeName) &&
    /(?:llm|model|chain|chat|agent|openai|anthropic|gemini|runnable|sql)/i.test(calleeName)
  ) {
    return "langchain";
  }
  return null;
}

function bindPatternTaint(
  pattern: t.Node,
  taint: TaintState,
  ctx: FileAnalysisContext
): void {
  if (t.isIdentifier(pattern)) {
    setTaint(pattern.name, taint, ctx);
    return;
  }
  if (t.isObjectPattern(pattern)) {
    for (const prop of pattern.properties) {
      if (t.isObjectProperty(prop)) {
        bindPatternTaint(prop.value, taint, ctx);
      } else if (t.isRestElement(prop)) {
        bindPatternTaint(prop.argument, taint, ctx);
      }
    }
    return;
  }
  if (t.isArrayPattern(pattern)) {
    for (const elem of pattern.elements) {
      if (elem) {
        bindPatternTaint(elem, taint, ctx);
      }
    }
    return;
  }
  if (t.isAssignmentPattern(pattern)) {
    bindPatternTaint(pattern.left, taint, ctx);
  }
}

function evaluateExpressionTaint(
  node: t.Node | null | undefined,
  ctx: FileAnalysisContext,
  helperCache: Map<string, Map<string, ExportedHelperSummary>>
): TaintState | null {
  if (!node) {
    return null;
  }

  if (t.isAwaitExpression(node)) {
    return evaluateExpressionTaint(node.argument, ctx, helperCache);
  }

  if (t.isTSAsExpression(node) || t.isTSTypeAssertion(node) || t.isTSNonNullExpression(node)) {
    return evaluateExpressionTaint(node.expression, ctx, helperCache);
  }

  if (t.isIdentifier(node)) {
    return getTaint(node.name, ctx);
  }

  if (t.isMemberExpression(node)) {
    return evaluateExpressionTaint(node.object, ctx, helperCache);
  }

  if (t.isOptionalMemberExpression(node)) {
    return evaluateExpressionTaint(node.object, ctx, helperCache);
  }

  if (t.isBinaryExpression(node) && node.operator === "+") {
    const left = evaluateExpressionTaint(node.left, ctx, helperCache);
    if (left) return left;
    return evaluateExpressionTaint(node.right, ctx, helperCache);
  }

  if (t.isTemplateLiteral(node)) {
    for (const expr of node.expressions) {
      const exprTaint = evaluateExpressionTaint(expr, ctx, helperCache);
      if (exprTaint) return exprTaint;
    }
    return null;
  }

  if (t.isArrayExpression(node)) {
    for (const elem of node.elements) {
      if (elem && !t.isSpreadElement(elem)) {
        const elemTaint = evaluateExpressionTaint(elem, ctx, helperCache);
        if (elemTaint) return elemTaint;
      }
    }
    return null;
  }

  if (t.isCallExpression(node) || t.isOptionalCallExpression(node)) {
    const calleeName = getCalleeName(node.callee);

    // Sanitizers
    if (isHtmlSanitizerCall(calleeName) || isAllowlistCall(calleeName)) {
      return null;
    }

    // Explicit non-sanitizer: z.string().parse(tainted) keeps taint
    if (isNonSanitizerCall(calleeName)) {
      for (const arg of node.arguments) {
        const argTaint = evaluateExpressionTaint(arg, ctx, helperCache);
        if (argTaint) {
          return {
            ...argTaint,
            hops: [...argTaint.hops, `${calleeName} (non-sanitizer)`]
          };
        }
      }
      return null;
    }

    // Direct LLM SDK source call or tracked LLM constructor instance
    let sourceKind = isLlmSourceCall(calleeName);
    if (!sourceKind && calleeName.includes(".")) {
      const dotIdx = calleeName.lastIndexOf(".");
      const receiver = calleeName.slice(0, dotIdx);
      const method = calleeName.slice(dotIdx + 1);
      if (
        ctx.llmInstances.has(receiver) &&
        /^(?:invoke|stream|batch|call|predict|run|generateContent|generateContentStream)$/.test(
          method
        )
      ) {
        sourceKind = "langchain:instance";
      }
    }
    if (sourceKind) {
      ctx.coverage.sourcesFound += 1;
      return createTaint(sourceKind, calleeName, "high");
    }

    // 1-hop imported helper call
    const imported = ctx.importedHelpers.get(calleeName);
    if (imported) {
      const helpers = getExportedHelpers(imported.targetFile, helperCache);
      const summary = helpers.get(imported.exportName);
      if (summary) {
        if (summary.returnsTaintedSource) {
          ctx.coverage.crossFileResolved += 1;
          return {
            ...summary.returnsTaintedSource,
            hops: [...summary.returnsTaintedSource.hops, `${calleeName} (1-hop)`]
          };
        }
        if (summary.returnsParam) {
          for (const arg of node.arguments) {
            const argTaint = evaluateExpressionTaint(arg, ctx, helperCache);
            if (argTaint) {
              ctx.coverage.crossFileResolved += 1;
              return {
                ...argTaint,
                hops: [...argTaint.hops, `${calleeName} (1-hop)`]
              };
            }
          }
        }
      }
    }

    // Unknown local or unmodeled helper call: propagate taint from arguments or receiver with low confidence
    if (t.isMemberExpression(node.callee) || t.isOptionalMemberExpression(node.callee)) {
      const objTaint = evaluateExpressionTaint(node.callee.object, ctx, helperCache);
      if (objTaint) {
        return {
          ...objTaint,
          confidence: "low",
          hops: [...objTaint.hops, `${calleeName || "method"} (low-confidence)`]
        };
      }
    }
    for (const arg of node.arguments) {
      const argTaint = evaluateExpressionTaint(arg, ctx, helperCache);
      if (argTaint) {
        ctx.coverage.unresolvedDispatches += 1;
        return {
          ...argTaint,
          confidence: "low",
          hops: [...argTaint.hops, `${calleeName || "call"} (low-confidence)`]
        };
      }
    }
  }

  return null;
}

function getExportedHelpers(
  targetFile: string,
  helperCache: Map<string, Map<string, ExportedHelperSummary>>,
  astCache?: Map<string, t.File>
): Map<string, ExportedHelperSummary> {
  const cached = helperCache.get(targetFile);
  if (cached) {
    return cached;
  }

  const summaries = new Map<string, ExportedHelperSummary>();
  helperCache.set(targetFile, summaries);

  let ast: t.File;
  try {
    ast = parseFile(targetFile, astCache);
  } catch {
    return summaries;
  }

  const analyzeFnNode = (name: string, fn: t.Function) => {
    const paramNames = fn.params
      .map((p) => (t.isIdentifier(p) ? p.name : null))
      .filter((n): n is string => n !== null);

    let returnsParam = false;
    let returnsTaintedSource: TaintState | null = null;
    const sinkCalls: ExportedHelperSummary["sinkCalls"] = [];

    const dummyCtx: FileAnalysisContext = {
      filePath: targetFile,
      taintScopes: [new Map()],
      importedHelpers: new Map(),
      localFunctions: new Map(),
      execAliases: new Set(),
      llmInstances: new Set(),
      findings: [],
      coverage: {
        filesScanned: 0,
        filesSkipped: 0,
        scanStatus: "complete",
        sourcesFound: 0,
        flowsTraced: 0,
        crossFileResolved: 0,
        unresolvedImports: 0,
        unresolvedDispatches: 0
      }
    };

    for (let i = 0; i < paramNames.length; i++) {
      setTaint(paramNames[i], createTaint(`param:${i}`, paramNames[i], "high"), dummyCtx);
    }

    const checkStmtForSinks = (stmt: t.Node) => {
      if (t.isExpressionStatement(stmt)) {
        const expr = t.isAwaitExpression(stmt.expression)
          ? stmt.expression.argument
          : stmt.expression;
        if (t.isCallExpression(expr)) {
          const cName = getCalleeName(expr.callee);
          const sName = cName.split(".").pop() ?? cName;
          if ((EXEC_SINK_NAMES.has(sName) || dummyCtx.execAliases.has(cName)) && expr.arguments.length > 0) {
            const argTaint = evaluateExpressionTaint(expr.arguments[0], dummyCtx, helperCache);
            if (argTaint && argTaint.sourceKind.startsWith("param:")) {
              const paramIndex = Number(argTaint.sourceKind.split(":")[1]);
              sinkCalls.push({
                ruleId: "llm-to-exec",
                sink: sName,
                line: expr.loc?.start.line ?? 1,
                column: (expr.loc?.start.column ?? 0) + 1,
                paramIndex
              });
            }
          } else if (sName === "spawn" && expr.arguments.length > 0) {
            const cmdTaint = evaluateExpressionTaint(expr.arguments[0], dummyCtx, helperCache);
            if (cmdTaint && cmdTaint.sourceKind.startsWith("param:")) {
              const paramIndex = Number(cmdTaint.sourceKind.split(":")[1]);
              sinkCalls.push({
                ruleId: "llm-to-exec",
                sink: "spawn",
                line: expr.loc?.start.line ?? 1,
                column: (expr.loc?.start.column ?? 0) + 1,
                paramIndex
              });
            }
          } else if (SQL_SINK_METHODS.has(sName) && expr.arguments.length > 0 && !isParameterizedSqlCall(expr.arguments)) {
            const qTaint = evaluateExpressionTaint(expr.arguments[0], dummyCtx, helperCache);
            if (qTaint && qTaint.sourceKind.startsWith("param:")) {
              const paramIndex = Number(qTaint.sourceKind.split(":")[1]);
              sinkCalls.push({
                ruleId: "llm-to-sql",
                sink: cName,
                line: expr.loc?.start.line ?? 1,
                column: (expr.loc?.start.column ?? 0) + 1,
                paramIndex
              });
            }
          }
        }
      }
    };

    const bodyNodes = t.isBlockStatement(fn.body) ? fn.body.body : [fn.body];
    for (const stmt of bodyNodes) {
      checkStmtForSinks(stmt);
      if (t.isReturnStatement(stmt) && stmt.argument) {
        const retTaint = evaluateExpressionTaint(stmt.argument, dummyCtx, helperCache);
        if (retTaint) {
          if (retTaint.sourceKind.startsWith("param:")) {
            returnsParam = true;
          } else {
            returnsTaintedSource = retTaint;
          }
        }
      } else if (!t.isStatement(stmt)) {
        const retTaint = evaluateExpressionTaint(stmt, dummyCtx, helperCache);
        if (retTaint) {
          if (retTaint.sourceKind.startsWith("param:")) {
            returnsParam = true;
          } else {
            returnsTaintedSource = retTaint;
          }
        }
      }
    }

    summaries.set(name, { returnsParam, returnsTaintedSource, sinkCalls });
  };

  traverse(ast, {
    ExportNamedDeclaration(p) {
      const decl = p.node.declaration;
      if (t.isFunctionDeclaration(decl) && decl.id) {
        analyzeFnNode(decl.id.name, decl);
      } else if (t.isVariableDeclaration(decl)) {
        for (const d of decl.declarations) {
          if (
            t.isIdentifier(d.id) &&
            (t.isArrowFunctionExpression(d.init) || t.isFunctionExpression(d.init))
          ) {
            analyzeFnNode(d.id.name, d.init);
          }
        }
      }
    }
  });

  return summaries;
}

function recordFinding(
  ctx: FileAnalysisContext,
  ruleId: RuleId,
  sink: string,
  taint: TaintState,
  loc: t.SourceLocation | null | undefined
): void {
  const rule = RULES[ruleId];
  ctx.coverage.flowsTraced += 1;
  ctx.findings.push({
    ruleId,
    severity: rule.severity,
    confidence: taint.confidence,
    message: `${rule.description} Source: ${taint.sourceKind}`,
    file: ctx.filePath,
    line: loc?.start.line ?? 1,
    column: (loc?.start.column ?? 0) + 1,
    sourceKind: taint.sourceKind,
    sink,
    hops: [...taint.hops, sink]
  });
}

function analyzeFile(
  filePath: string,
  helperCache: Map<string, Map<string, ExportedHelperSummary>>,
  pyHelperCache: Map<string, Map<string, PyExportedHelper>>,
  astCache?: Map<string, t.File>
): { findings: Finding[]; coverage: CoverageReport; error?: ScanError } {
  if (filePath.endsWith(".py")) {
    return analyzePythonFile(filePath, pyHelperCache);
  }
  const coverage: CoverageReport = {
    filesScanned: 1,
    filesSkipped: 0,
    scanStatus: "complete",
    sourcesFound: 0,
    flowsTraced: 0,
    crossFileResolved: 0,
    unresolvedImports: 0,
    unresolvedDispatches: 0
  };

  let ast: t.File;
  try {
    ast = parseFile(filePath, astCache);
  } catch (err) {
    return {
      findings: [],
      coverage,
      error: {
        file: filePath,
        message: err instanceof Error ? err.message : String(err)
      }
    };
  }

  const ctx: FileAnalysisContext = {
    filePath,
    taintScopes: [new Map()],
    importedHelpers: new Map(),
    localFunctions: new Map(),
    execAliases: new Set(),
    llmInstances: new Set(),
    findings: [],
    coverage
  };

  traverse(ast, {
    Function: {
      enter() {
        ctx.taintScopes.push(new Map());
      },
      exit() {
        ctx.taintScopes.pop();
      }
    },

    ImportDeclaration(p) {
      const specifier = p.node.source.value;
      const resolved = resolveImport(filePath, specifier);
      if (resolved.isUnresolved) {
        ctx.coverage.unresolvedImports += 1;
        return;
      }
      if (resolved.resolvedPath) {
        for (const spec of p.node.specifiers) {
          if (t.isImportSpecifier(spec)) {
            const importedName = t.isIdentifier(spec.imported)
              ? spec.imported.name
              : spec.imported.value;
            ctx.importedHelpers.set(spec.local.name, {
              targetFile: resolved.resolvedPath,
              exportName: importedName
            });
          }
        }
      }
    },

    FunctionDeclaration(p) {
      if (p.node.id) {
        ctx.localFunctions.set(p.node.id.name, p.node);
      }
    },

    VariableDeclarator(p) {
      if (!p.node.init) return;
      if (
        t.isIdentifier(p.node.id) &&
        t.isCallExpression(p.node.init) &&
        (getCalleeName(p.node.init.callee) === "promisify" ||
          getCalleeName(p.node.init.callee) === "util.promisify") &&
        p.node.init.arguments.length > 0 &&
        EXEC_SINK_NAMES.has(getCalleeName(p.node.init.arguments[0]))
      ) {
        ctx.execAliases.add(p.node.id.name);
      }
      if (t.isIdentifier(p.node.id) && p.node.init) {
        const initCallee =
          t.isNewExpression(p.node.init) || t.isCallExpression(p.node.init)
            ? getCalleeName(p.node.init.callee)
            : "";
        if (
          /^(?:OpenAI|ChatOpenAI|ChatAnthropic|ChatGoogleGenerativeAI|Anthropic|GoogleGenerativeAI|LLMChain|SqlDatabaseChain|createSqlAgent|createOpenAIAgent|createReactAgent)$/.test(
            initCallee
          ) ||
          /^(?:LLMChain|SqlDatabaseChain)\.fromLLM$/.test(initCallee)
        ) {
          ctx.llmInstances.add(p.node.id.name);
        }
        if (
          initCallee === "createSqlAgent" ||
          initCallee === "SqlDatabaseChain" ||
          initCallee === "SqlDatabaseChain.fromLLM"
        ) {
          ctx.coverage.sourcesFound += 1;
          recordFinding(
            ctx,
            "llm-to-sql",
            initCallee,
            createTaint("langchain:sql-agent", `${initCallee} (implicit LLM-to-SQL)`),
            p.node.loc
          );
        }
      }
      const taint = evaluateExpressionTaint(p.node.init, ctx, helperCache);
      if (taint) {
        bindPatternTaint(p.node.id, taint, ctx);
      }
    },

    AssignmentExpression(p) {
      // Check innerHTML assignment sink: el.innerHTML = tainted
      if (
        t.isMemberExpression(p.node.left) &&
        t.isIdentifier(p.node.left.property, { name: "innerHTML" })
      ) {
        const rhsTaint = evaluateExpressionTaint(p.node.right, ctx, helperCache);
        if (rhsTaint) {
          recordFinding(ctx, "llm-to-html", "innerHTML", rhsTaint, p.node.loc);
        }
        return;
      }

      if (t.isIdentifier(p.node.left)) {
        const rhsTaint = evaluateExpressionTaint(p.node.right, ctx, helperCache);
        if (rhsTaint) {
          setTaint(p.node.left.name, rhsTaint, ctx);
        } else {
          clearTaint(p.node.left.name, ctx);
        }
      }
    },

    ForOfStatement(p) {
      const rightTaint = evaluateExpressionTaint(p.node.right, ctx, helperCache);
      if (rightTaint && t.isVariableDeclaration(p.node.left)) {
        for (const decl of p.node.left.declarations) {
          bindPatternTaint(decl.id, rightTaint, ctx);
        }
      }
    },

    JSXAttribute(p) {
      if (!t.isJSXIdentifier(p.node.name, { name: "dangerouslySetInnerHTML" })) {
        return;
      }
      const val = p.node.value;
      if (!t.isJSXExpressionContainer(val) || !t.isObjectExpression(val.expression)) {
        return;
      }
      for (const prop of val.expression.properties) {
        if (
          t.isObjectProperty(prop) &&
          t.isIdentifier(prop.key, { name: "__html" })
        ) {
          const taint = evaluateExpressionTaint(prop.value, ctx, helperCache);
          if (taint) {
            recordFinding(
              ctx,
              "llm-to-html",
              "dangerouslySetInnerHTML.__html",
              taint,
              prop.loc
            );
          }
        }
      }
    },

    CallExpression(p) {
      const calleeName = getCalleeName(p.node.callee);

      // Register Vercel AI tool({ execute: async (args) => ... })
      if (calleeName === "tool" && p.node.arguments.length > 0) {
        const arg0 = p.node.arguments[0];
        if (t.isObjectExpression(arg0)) {
          for (const prop of arg0.properties) {
            if (
              t.isObjectProperty(prop) &&
              t.isIdentifier(prop.key, { name: "execute" }) &&
              (t.isArrowFunctionExpression(prop.value) || t.isFunctionExpression(prop.value))
            ) {
              ctx.coverage.sourcesFound += 1;
              for (const param of prop.value.params) {
                bindPatternTaint(
                  param,
                  createTaint("vercel-ai:tool", "tool.execute", "high"),
                  ctx
                );
              }
            }
          }
        }
      }

      // Register MCP server.tool(name, [schema,] async (args) => ...) or server.registerTool(name, config, async (args) => ...)
      if (
        (calleeName === "server.tool" ||
          calleeName === "mcp.tool" ||
          calleeName === "mcpServer.tool" ||
          calleeName === "server.registerTool" ||
          calleeName === "mcp.registerTool" ||
          calleeName === "mcpServer.registerTool") &&
        p.node.arguments.length >= 2
      ) {
        const lastArg = p.node.arguments[p.node.arguments.length - 1];
        if (t.isArrowFunctionExpression(lastArg) || t.isFunctionExpression(lastArg)) {
          ctx.coverage.sourcesFound += 1;
          for (const param of lastArg.params) {
            bindPatternTaint(
              param,
              createTaint("mcp:server.tool", calleeName, "high"),
              ctx
            );
          }
        }
      }

      // Register MCP server.setRequestHandler(CallToolRequestSchema | GetPromptRequestSchema, async (request) => ...)
      if (
        calleeName.endsWith(".setRequestHandler") &&
        p.node.arguments.length >= 2
      ) {
        const schemaName = getCalleeName(p.node.arguments[0]);
        const handler = p.node.arguments[1];
        if (
          (schemaName === "CallToolRequestSchema" ||
            schemaName === "GetPromptRequestSchema") &&
          (t.isArrowFunctionExpression(handler) || t.isFunctionExpression(handler))
        ) {
          ctx.coverage.sourcesFound += 1;
          if (handler.params.length > 0) {
            bindPatternTaint(
              handler.params[0],
              createTaint(`mcp:${schemaName}`, calleeName, "high"),
              ctx
            );
          }
        }
      }

      // 1-hop imported helper sink calls
      const importedHelper = ctx.importedHelpers.get(calleeName);
      if (importedHelper) {
        const helpers = getExportedHelpers(importedHelper.targetFile, helperCache, astCache);
        const summary = helpers.get(importedHelper.exportName);
        if (summary && summary.sinkCalls.length > 0) {
          for (const sinkCall of summary.sinkCalls) {
            const arg = p.node.arguments[sinkCall.paramIndex];
            const argTaint = evaluateExpressionTaint(arg, ctx, helperCache);
            if (argTaint) {
              ctx.coverage.crossFileResolved += 1;
              ctx.coverage.flowsTraced += 1;
              const rule = RULES[sinkCall.ruleId];
              ctx.findings.push({
                ruleId: sinkCall.ruleId,
                severity: rule.severity,
                confidence: argTaint.confidence,
                message: `${rule.description} Source: ${argTaint.sourceKind}`,
                file: importedHelper.targetFile,
                line: sinkCall.line,
                column: sinkCall.column,
                sourceKind: argTaint.sourceKind,
                sink: sinkCall.sink,
                hops: [...argTaint.hops, `${calleeName} (1-hop)`, sinkCall.sink]
              });
            }
          }
        }
      }

      // Dynamic bracket dispatch: obj[key](taintedArg)
      if (t.isMemberExpression(p.node.callee) && p.node.callee.computed) {
        for (const arg of p.node.arguments) {
          if (evaluateExpressionTaint(arg, ctx, helperCache)) {
            ctx.coverage.unresolvedDispatches += 1;
            break;
          }
        }
      }

      // Sink 1: exec / execSync / eval / vm.runIn*Context / promisify(exec) / spawn
      const shortName = calleeName.split(".").pop() ?? calleeName;
      if (
        (EXEC_SINK_NAMES.has(shortName) ||
          ctx.execAliases.has(calleeName) ||
          calleeName === "vm.runInNewContext" ||
          calleeName === "vm.runInThisContext") &&
        p.node.arguments.length > 0
      ) {
        const cmdTaint = evaluateExpressionTaint(p.node.arguments[0], ctx, helperCache);
        if (cmdTaint) {
          recordFinding(ctx, "llm-to-exec", calleeName, cmdTaint, p.node.loc);
        }
      } else if (shortName === "spawn" && p.node.arguments.length >= 1) {
        const cmdTaint = evaluateExpressionTaint(p.node.arguments[0], ctx, helperCache);
        if (cmdTaint) {
          recordFinding(ctx, "llm-to-exec", "spawn", cmdTaint, p.node.loc);
        } else if (p.node.arguments.length >= 2) {
          const opts = p.node.arguments[p.node.arguments.length - 1];
          if (hasShellTrueOption(opts)) {
            for (let i = 1; i < p.node.arguments.length - 1; i++) {
              const argTaint = evaluateExpressionTaint(p.node.arguments[i], ctx, helperCache);
              if (argTaint) {
                recordFinding(ctx, "llm-to-exec", "spawn(shell:true)", argTaint, p.node.loc);
                break;
              }
            }
          }
        }
      }

      // Sink 2: SQL injection
      if (
        t.isMemberExpression(p.node.callee) &&
        SQL_SINK_METHODS.has(shortName) &&
        p.node.arguments.length > 0
      ) {
        if (!isParameterizedSqlCall(p.node.arguments)) {
          const queryTaint = evaluateExpressionTaint(p.node.arguments[0], ctx, helperCache);
          if (queryTaint) {
            const sqlConfidence = getSqlSinkConfidence(calleeName, p.node.arguments[0]);
            const effectiveTaint: TaintState =
              sqlConfidence === "low" ? { ...queryTaint, confidence: "low" } : queryTaint;
            recordFinding(ctx, "llm-to-sql", calleeName, effectiveTaint, p.node.loc);
          }
        }
      }

      // Sink 3: Path traversal (fs.*)
      if (PATH_SINK_METHODS.has(shortName) && p.node.arguments.length > 0) {
        const pathArg = p.node.arguments[0];
        const isBasename =
          t.isCallExpression(pathArg) && getCalleeName(pathArg.callee) === "path.basename";
        if (!isBasename) {
          const pathTaint = evaluateExpressionTaint(pathArg, ctx, helperCache);
          if (pathTaint) {
            recordFinding(ctx, "llm-to-path", calleeName, pathTaint, p.node.loc);
          }
        }
      }

      // Sink 4: SSRF (fetch, axios, http/https)
      const isSsrfCall =
        calleeName === "fetch" ||
        calleeName === "axios" ||
        (/^(?:axios|http|https)\./.test(calleeName) && SSRF_HTTP_METHODS.has(shortName));
      if (isSsrfCall && p.node.arguments.length > 0) {
        const urlArg = p.node.arguments[0];
        const urlTaint = evaluateExpressionTaint(urlArg, ctx, helperCache);
        if (urlTaint) {
          const isHardcodedOrigin =
            t.isTemplateLiteral(urlArg) &&
            /^https?:\/\//i.test(urlArg.quasis[0]?.value.raw ?? "");
          const effectiveTaint: TaintState = isHardcodedOrigin
            ? { ...urlTaint, confidence: "low" }
            : urlTaint;
          recordFinding(ctx, "llm-to-ssrf", calleeName, effectiveTaint, p.node.loc);
        }
      }
    },

    NewExpression(p) {
      const calleeName = getCalleeName(p.node.callee);
      if (calleeName === "Function") {
        for (const arg of p.node.arguments) {
          const argTaint = evaluateExpressionTaint(arg, ctx, helperCache);
          if (argTaint) {
            recordFinding(ctx, "llm-to-exec", "new Function", argTaint, p.node.loc);
            break;
          }
        }
      }
      if (
        (calleeName === "DynamicTool" || calleeName === "DynamicStructuredTool") &&
        p.node.arguments.length > 0 &&
        t.isObjectExpression(p.node.arguments[0])
      ) {
        for (const prop of p.node.arguments[0].properties) {
          if (
            t.isObjectProperty(prop) &&
            t.isIdentifier(prop.key, { name: "func" }) &&
            (t.isArrowFunctionExpression(prop.value) || t.isFunctionExpression(prop.value))
          ) {
            ctx.coverage.sourcesFound += 1;
            for (const param of prop.value.params) {
              bindPatternTaint(param, createTaint(`langchain:${calleeName}`, `${calleeName} param`), ctx);
            }
          }
        }
      }
    }
  });

  return { findings: ctx.findings, coverage: ctx.coverage };
}

export async function scanProject(targetDir: string): Promise<ScanResult> {
  const absTarget = path.resolve(targetDir);
  if (!fs.existsSync(absTarget)) {
    throw new Error(`Target directory does not exist: ${absTarget}`);
  }

  const stat = fs.statSync(absTarget);
  const collected = stat.isDirectory()
    ? collectFiles(absTarget)
    : { files: [absTarget], filesSkipped: 0 };
  const files = collected.files;
  const helperCache = new Map<string, Map<string, ExportedHelperSummary>>();
  const pyHelperCache = new Map<string, Map<string, PyExportedHelper>>();
  const astCache = new Map<string, t.File>();

  const findings: Finding[] = [];
  const errors: ScanError[] = [];
  const coverage: CoverageReport = {
    filesScanned: 0,
    filesSkipped: collected.filesSkipped,
    scanStatus: "complete",
    sourcesFound: 0,
    flowsTraced: 0,
    crossFileResolved: 0,
    unresolvedImports: 0,
    unresolvedDispatches: 0
  };

  for (const file of files) {
    const res = analyzeFile(file, helperCache, pyHelperCache, astCache);
    findings.push(...res.findings);
    if (res.error) {
      errors.push(res.error);
    }
    coverage.filesScanned += res.coverage.filesScanned;
    coverage.sourcesFound += res.coverage.sourcesFound;
    coverage.flowsTraced += res.coverage.flowsTraced;
    coverage.crossFileResolved += res.coverage.crossFileResolved;
    coverage.unresolvedImports += res.coverage.unresolvedImports;
    coverage.unresolvedDispatches += res.coverage.unresolvedDispatches;
  }

  if (errors.length > 0 || (coverage.filesScanned === 0 && coverage.filesSkipped > 0)) {
    coverage.scanStatus = "incomplete";
  }

  return { findings, coverage, errors };
}
