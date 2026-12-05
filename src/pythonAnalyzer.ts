import fs from "node:fs";
import path from "node:path";
import type {
  Confidence,
  CoverageReport,
  Finding,
  RuleId,
  ScanError
} from "./types.js";

export interface PyExportedHelper {
  name: string;
  paramNames: string[];
  returnsTaintedSource?: TaintInfo;
  returnsParam?: boolean;
  sinkCalls: Array<{
    ruleId: RuleId;
    sink: string;
    paramIndex: number;
    confidence: Confidence;
  }>;
}

interface TaintInfo {
  sourceKind: string;
  confidence: Confidence;
  hops: string[];
  sanitizedFor?: Set<RuleId>;
}

interface PyStatement {
  line: number;
  column: number;
  indent: number;
  text: string;
  decorators: string[];
}

const DB_RECEIVER_RE = /(?:^|\.)(?:cursor|cur|conn|connection|db|session|engine|sql|sqlite|psycopg|mysql|pool)$/i;
const SHELL_FUNCS = new Set([
  "os.system",
  "os.popen",
  "eval",
  "exec"
]);
const SUBPROCESS_FUNCS = new Set([
  "subprocess.run",
  "subprocess.Popen",
  "subprocess.call",
  "subprocess.check_output",
  "subprocess.check_call",
  "Popen"
]);
const HTML_SINKS = new Set([
  "Markup",
  "markupsafe.Markup",
  "flask.Markup",
  "mark_safe",
  "django.utils.safestring.mark_safe",
  "HTMLResponse",
  "render_template_string",
  "flask.render_template_string",
  "jinja2.Template",
  "Template"
]);
const SSRF_SINKS = new Set([
  "requests.get",
  "requests.post",
  "requests.put",
  "requests.delete",
  "requests.request",
  "httpx.get",
  "httpx.post",
  "urllib.request.urlopen"
]);
const PATH_SINKS = new Set([
  "open"
]);

/**
 * Splits Python source into logical statements, respecting indentation,
 * multiline brackets (), [], {}, and triple-quoted strings.
 */
function parsePythonStatements(code: string): PyStatement[] {
  const lines = code.split(/\r?\n/);
  const statements: PyStatement[] = [];
  let i = 0;
  let pendingDecorators: string[] = [];

  while (i < lines.length) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();

    if (!trimmed || trimmed.startsWith("#")) {
      i++;
      continue;
    }

    const indent = rawLine.length - rawLine.trimStart().length;
    const startLine = i + 1;
    const startCol = indent + 1;

    let combined = trimmed;
    let bracketDepth = countBracketDelta(trimmed);
    let inTriple = hasUnclosedTripleQuote(trimmed);

    while ((bracketDepth > 0 || inTriple || combined.endsWith("\\")) && i + 1 < lines.length) {
      i++;
      const nextRaw = lines[i];
      const nextTrimmed = nextRaw.trim();
      if (combined.endsWith("\\")) {
        combined = combined.slice(0, -1) + " " + nextTrimmed;
      } else {
        combined += "\n" + nextRaw;
      }
      bracketDepth = countBracketDelta(combined);
      inTriple = hasUnclosedTripleQuote(combined);
    }

    // Strip trailing inline comment outside strings
    const cleanText = stripInlineComment(combined).trim();

    if (cleanText.startsWith("@")) {
      pendingDecorators.push(cleanText);
      i++;
      continue;
    }

    statements.push({
      line: startLine,
      column: startCol,
      indent,
      text: cleanText,
      decorators: pendingDecorators
    });
    pendingDecorators = [];
    i++;
  }

  return statements;
}

function countBracketDelta(text: string): number {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const prev = i > 0 ? text[i - 1] : "";
    if (prev === "\\") continue;
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === "(" || ch === "[" || ch === "{") depth++;
      else if (ch === ")" || ch === "]" || ch === "}") depth--;
    }
  }
  return Math.max(0, depth);
}

function hasUnclosedTripleQuote(text: string): boolean {
  const tripleDouble = (text.match(/"""/g) ?? []).length;
  const tripleSingle = (text.match(/'''/g) ?? []).length;
  return tripleDouble % 2 !== 0 || tripleSingle % 2 !== 0;
}

function stripInlineComment(text: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const prev = i > 0 ? text[i - 1] : "";
    if (prev === "\\") continue;
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === "#" && !inSingle && !inDouble) {
      return text.slice(0, i);
    }
  }
  return text;
}

function splitArgs(argsStr: string): string[] {
  const args: string[] = [];
  let current = "";
  let depth = 0;
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < argsStr.length; i++) {
    const ch = argsStr[i];
    const prev = i > 0 ? argsStr[i - 1] : "";
    if (prev !== "\\") {
      if (ch === "'" && !inDouble) inSingle = !inSingle;
      else if (ch === '"' && !inSingle) inDouble = !inDouble;
      else if (!inSingle && !inDouble) {
        if (ch === "(" || ch === "[" || ch === "{") depth++;
        else if (ch === ")" || ch === "]" || ch === "}") depth--;
        else if (ch === "," && depth === 0) {
          args.push(current.trim());
          current = "";
          continue;
        }
      }
    }
    current += ch;
  }
  if (current.trim()) args.push(current.trim());
  return args;
}

function isStaticStringLiteral(expr: string): boolean {
  const t = expr.trim();
  if (/^[rRuU]?(["'])(?:(?!\1)[^\\]|\\.)*\1$/.test(t)) return true;
  if (/^[rRuU]?("""[\s\S]*"""|'''[\s\S]*''')$/.test(t)) return true;
  return false;
}

function extractIdentifiers(expr: string): string[] {
  // Remove string literals except f-string {expressions}
  const cleaned = expr.replace(/f(["'])(.*?)\1/gs, (_m, _q, inner: string) => {
    const parts: string[] = [];
    const re = /\{([^}]+)\}/g;
    let match: RegExpExecArray | null;
    while ((match = re.exec(inner)) !== null) {
      parts.push(match[1]);
    }
    return " " + parts.join(" ") + " ";
  });
  const withoutStrings = cleaned
    .replace(/("""[\s\S]*?"""|'''[\s\S]*?''')/g, " ")
    .replace(/(["'])(?:(?!\1)[^\\]|\\.)*\1/g, " ");

  const ids = withoutStrings.match(/\b[A-Za-z_][A-Za-z0-9_]*\b/g) ?? [];
  return ids;
}

function isTaintedExpr(
  expr: string,
  scope: Map<string, TaintInfo>,
  ruleId?: RuleId
): TaintInfo | null {
  // Check sanitizers
  if (ruleId === "llm-to-exec" && /\bshlex\.quote\s*\(/.test(expr)) {
    return null;
  }
  if (
    ruleId === "llm-to-html" &&
    /\b(?:html\.escape|bleach\.clean|markupsafe\.escape)\s*\(/.test(expr)
  ) {
    return null;
  }

  const ids = extractIdentifiers(expr);
  for (const id of ids) {
    const info = scope.get(id);
    if (info) {
      if (ruleId && info.sanitizedFor?.has(ruleId)) continue;
      return info;
    }
  }
  return null;
}

function detectPythonLlmSource(expr: string): string | null {
  if (/\b(?:chat\.completions\.create|completions\.create|responses\.create|ChatCompletion\.create)\s*\(/.test(expr)) {
    return "openai-chat";
  }
  if (/\bmessages\.(?:create|stream)\s*\(/.test(expr)) {
    return "anthropic-messages";
  }
  if (/\b(?:generate_content|generate_content_async)\s*\(/.test(expr)) {
    return "openai-responses";
  }
  if (/\blitellm\.(?:completion|acompletion)\s*\(/.test(expr)) {
    return "openai-chat";
  }
  if (/\bollama\.(?:chat|generate)\s*\(/.test(expr)) {
    return "ollama-chat";
  }
  if (/\b(?:llm|model|chain|chat|agent)\.(?:invoke|ainvoke|stream|astream)\s*\(/.test(expr)) {
    return "vercel-generateText";
  }
  return null;
}

function resolvePythonImport(fromFile: string, moduleSpec: string): string | null {
  const dir = path.dirname(fromFile);
  if (!moduleSpec.startsWith(".")) {
    // Try resolving absolute package import from current dir or ancestor dirs
    const parts = moduleSpec.split(".").filter(Boolean);
    let searchDir = dir;
    for (let up = 0; up < 4; up++) {
      const candidateFile = path.join(searchDir, ...parts) + ".py";
      if (fs.existsSync(candidateFile)) return candidateFile;
      const candidateInit = path.join(searchDir, ...parts, "__init__.py");
      if (fs.existsSync(candidateInit)) return candidateInit;
      const parent = path.dirname(searchDir);
      if (parent === searchDir) break;
      searchDir = parent;
    }
    return null;
  }

  let relPath = moduleSpec;
  let baseDir = dir;

  if (moduleSpec.startsWith("..")) {
    baseDir = path.dirname(dir);
    relPath = moduleSpec.slice(2);
  } else if (moduleSpec.startsWith(".")) {
    relPath = moduleSpec.slice(1);
  }

  const parts = relPath.split(".").filter(Boolean);
  const candidateFile = path.join(baseDir, ...parts) + ".py";
  if (fs.existsSync(candidateFile)) return candidateFile;

  const candidateInit = path.join(baseDir, ...parts, "__init__.py");
  if (fs.existsSync(candidateInit)) return candidateInit;

  return null;
}

function summarizePythonHelpers(
  filePath: string,
  cache: Map<string, Map<string, PyExportedHelper>>
): Map<string, PyExportedHelper> {
  const cached = cache.get(filePath);
  if (cached) return cached;

  const result = new Map<string, PyExportedHelper>();
  cache.set(filePath, result);

  let code = "";
  try {
    code = fs.readFileSync(filePath, "utf8");
  } catch {
    return result;
  }

  const stmts = parsePythonStatements(code);
  let currentFn: PyExportedHelper | null = null;
  let fnIndent = -1;

  for (const st of stmts) {
    if (currentFn && st.indent <= fnIndent) {
      currentFn = null;
      fnIndent = -1;
    }

    const defMatch = st.text.match(/^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)/);
    if (defMatch) {
      const name = defMatch[1];
      const params = defMatch[2]
        .split(",")
        .map((p) => p.trim().split(":")[0].split("=")[0].trim().replace(/^\*+/, ""))
        .filter((p) => p && p !== "self" && p !== "cls");
      currentFn = { name, paramNames: params, sinkCalls: [] };
      fnIndent = st.indent;
      result.set(name, currentFn);
      continue;
    }

    if (currentFn) {
      // Track if this helper returns a tainted LLM source or one of its parameters
      const srcKind = detectPythonLlmSource(st.text);
      if (srcKind && !currentFn.returnsTaintedSource) {
        if (/^return\s+/.test(st.text)) {
          currentFn.returnsTaintedSource = {
            sourceKind: srcKind,
            confidence: "high",
            hops: [`${currentFn.name}()`]
          };
        }
      }
      const retMatch = st.text.match(/^return\s+([\s\S]+)$/);
      if (retMatch) {
        const retExpr = retMatch[1].trim();
        const retSrc = detectPythonLlmSource(retExpr);
        if (retSrc) {
          currentFn.returnsTaintedSource = {
            sourceKind: retSrc,
            confidence: "high",
            hops: [`${currentFn.name}()`]
          };
        } else if (currentFn.paramNames.some((p) => new RegExp(`\\b${p}\\b`).test(retExpr))) {
          currentFn.returnsParam = true;
        }
      }

      const callMatch = st.text.match(/([A-Za-z_][A-Za-z0-9_.]*)\s*\(([\s\S]*)\)/);
      if (callMatch) {
        const callee = callMatch[1];
        const args = splitArgs(callMatch[2]);
        for (let idx = 0; idx < currentFn.paramNames.length; idx++) {
          const pName = currentFn.paramNames[idx];
          const re = new RegExp(`\\b${pName}\\b`);
          if (args.some((a) => re.test(a))) {
            if (SHELL_FUNCS.has(callee) || SUBPROCESS_FUNCS.has(callee)) {
              currentFn.sinkCalls.push({
                ruleId: "llm-to-exec",
                sink: callee,
                paramIndex: idx,
                confidence: "high"
              });
            } else if (/\.executemany?$|\.execute$/.test(callee)) {
              currentFn.sinkCalls.push({
                ruleId: "llm-to-sql",
                sink: callee,
                paramIndex: idx,
                confidence: DB_RECEIVER_RE.test(callee.replace(/\.executemany?$|\.execute$/, ""))
                  ? "high"
                  : "low"
              });
            } else if (HTML_SINKS.has(callee)) {
              currentFn.sinkCalls.push({
                ruleId: "llm-to-html",
                sink: callee,
                paramIndex: idx,
                confidence: "high"
              });
            }
          }
        }
      }
    }
  }

  return result;
}

export function analyzePythonFile(
  filePath: string,
  helperCache: Map<string, Map<string, PyExportedHelper>>
): { findings: Finding[]; coverage: CoverageReport; error?: ScanError } {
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
  const findings: Finding[] = [];

  let code = "";
  try {
    code = fs.readFileSync(filePath, "utf8");
  } catch (err) {
    return {
      findings,
      coverage,
      error: {
        file: filePath,
        message: err instanceof Error ? err.message : String(err)
      }
    };
  }

  const stmts = parsePythonStatements(code);
  const moduleScope = new Map<string, TaintInfo>();
  let fnScope: Map<string, TaintInfo> | null = null;
  let fnIndent = -1;

  const importedHelpers = new Map<string, PyExportedHelper>();

  const getScope = (): Map<string, TaintInfo> => {
    if (fnScope) {
      const merged = new Map(moduleScope);
      for (const [k, v] of fnScope) merged.set(k, v);
      return merged;
    }
    return moduleScope;
  };

  const setBinding = (name: string, info: TaintInfo) => {
    if (fnScope) fnScope.set(name, info);
    else moduleScope.set(name, info);
  };

  for (const st of stmts) {
    if (fnScope && st.indent <= fnIndent) {
      fnScope = null;
      fnIndent = -1;
    }

    const text = st.text;

    // 1. Imports
    const fromImport = text.match(/^from\s+(\.{0,2}[A-Za-z0-9_.]*)\s+import\s+(.+)$/);
    if (fromImport) {
      const modSpec = fromImport[1];
      const names = fromImport[2]
        .replace(/[()]/g, "")
        .split(",")
        .map((n) => n.trim().split(/\s+as\s+/)[0].trim())
        .filter(Boolean);

      const resolved = resolvePythonImport(filePath, modSpec);
      if (resolved) {
        coverage.crossFileResolved++;
        const helpers = summarizePythonHelpers(resolved, helperCache);
        for (const n of names) {
          const h = helpers.get(n);
          if (h) importedHelpers.set(n, h);
        }
      } else if (modSpec.startsWith(".")) {
        coverage.unresolvedImports++;
      }
      continue;
    }

    // 2. Function definitions & MCP tool decorators
    const defMatch = text.match(/^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)/);
    if (defMatch) {
      fnScope = new Map<string, TaintInfo>();
      fnIndent = st.indent;

      const isMcpTool = st.decorators.some((d) =>
        /@(?:mcp|server)\.(?:tool|call_tool)\b/.test(d)
      );
      const isAgentTool = !isMcpTool && st.decorators.some((d) =>
        /@(?:[A-Za-z_][A-Za-z0-9_]*\.)?tool\b/.test(d)
      );
      if (isMcpTool || isAgentTool) {
        const params = defMatch[2]
          .split(",")
          .map((p) => p.trim().split(":")[0].split("=")[0].trim().replace(/^\*+/, ""))
          .filter((p) => p && p !== "self" && p !== "cls" && p !== "ctx" && p !== "context");
        for (const p of params) {
          coverage.sourcesFound++;
          fnScope.set(p, {
            sourceKind: isMcpTool ? "mcp-tool" : "langchain:tool",
            confidence: "high",
            hops: [isMcpTool ? `mcp.tool param ${p}` : `@tool param ${p}`]
          });
        }
      }
      continue;
    }

    // 3. `for` / `async for` loops
    const forMatch = text.match(/^(?:async\s+)?for\s+([A-Za-z_][A-Za-z0-9_,\s]*)\s+in\s+(.+):$/);
    if (forMatch) {
      const targetVars = forMatch[1].split(",").map((v) => v.trim()).filter(Boolean);
      const iterExpr = forMatch[2];
      const scope = getScope();
      const tainted = isTaintedExpr(iterExpr, scope);
      const directSource = detectPythonLlmSource(iterExpr);
      if (tainted || directSource) {
        if (directSource) coverage.sourcesFound++;
        for (const v of targetVars) {
          setBinding(v, {
            sourceKind: directSource ?? tainted!.sourceKind,
            confidence: tainted?.confidence ?? "high",
            hops: [...(tainted?.hops ?? [directSource!]), `for ${v}`]
          });
        }
      }
      continue;
    }

    // 4. `with` / `async with` statements
    const withMatch = text.match(/^(?:async\s+)?with\s+(.+?)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)\s*:$/);
    if (withMatch) {
      const ctxExpr = withMatch[1];
      const asVar = withMatch[2];
      const directSource = detectPythonLlmSource(ctxExpr);
      const tainted = isTaintedExpr(ctxExpr, getScope());
      if (directSource || tainted) {
        if (directSource) coverage.sourcesFound++;
        setBinding(asVar, {
          sourceKind: directSource ?? tainted!.sourceKind,
          confidence: tainted?.confidence ?? "high",
          hops: [...(tainted?.hops ?? [directSource!]), `with as ${asVar}`]
        });
      }
      continue;
    }

    // 5. Assignments (including tuple unpacking and augmented +=)
    const assignMatch = text.match(/^([A-Za-z_][A-Za-z0-9_,\s*]*?)\s*(\+?=)\s*([\s\S]+)$/);
    if (assignMatch && !text.startsWith("return ") && !text.startsWith("if ") && !text.startsWith("elif ")) {
      const lhs = assignMatch[1];
      const rhs = assignMatch[3];
      const scope = getScope();

      const directSource = detectPythonLlmSource(rhs);
      const tainted = isTaintedExpr(rhs, scope);

      // Check 1-hop imported helper return-taint
      let importedReturnTaint: TaintInfo | null = null;
      if (!directSource && !tainted) {
        const rhsCall = rhs.match(/^([A-Za-z_][A-Za-z0-9_.]*)\s*\(/);
        if (rhsCall) {
          const helper = importedHelpers.get(rhsCall[1]);
          if (helper?.returnsTaintedSource) {
            coverage.crossFileResolved++;
            importedReturnTaint = helper.returnsTaintedSource;
          }
        }
      }

      if (directSource) {
        coverage.sourcesFound++;
        const vars = lhs.split(",").map((v) => v.trim().replace(/^\*/, "")).filter(Boolean);
        for (const v of vars) {
          setBinding(v, {
            sourceKind: directSource,
            confidence: "high",
            hops: [`${v} = ${directSource}`]
          });
        }
      } else if (importedReturnTaint) {
        const vars = lhs.split(",").map((v) => v.trim().replace(/^\*/, "")).filter(Boolean);
        for (const v of vars) {
          setBinding(v, {
            sourceKind: importedReturnTaint.sourceKind,
            confidence: importedReturnTaint.confidence,
            hops: [...importedReturnTaint.hops, `${v} = ...`]
          });
        }
      } else if (tainted) {
        const sanitizedFor = new Set<RuleId>(tainted.sanitizedFor ?? []);
        if (/\bshlex\.quote\s*\(/.test(rhs)) sanitizedFor.add("llm-to-exec");
        if (/\b(?:html\.escape|bleach\.clean|markupsafe\.escape)\s*\(/.test(rhs)) {
          sanitizedFor.add("llm-to-html");
        }
        const vars = lhs.split(",").map((v) => v.trim().replace(/^\*/, "")).filter(Boolean);
        for (const v of vars) {
          setBinding(v, {
            sourceKind: tainted.sourceKind,
            confidence: tainted.confidence,
            hops: [...tainted.hops, `${v} = ...`],
            sanitizedFor
          });
        }
      } else if (assignMatch[2] === "=") {
        const vars = lhs.split(",").map((v) => v.trim().replace(/^\*/, "")).filter(Boolean);
        for (const v of vars) {
          scope.delete(v);
        }
      }
    }

    // 6. Sink checks on any call in statement
    const scope = getScope();
    checkPythonSinks(text, st.line, st.column, filePath, scope, importedHelpers, findings, coverage);
  }

  return { findings, coverage };
}

function checkPythonSinks(
  text: string,
  line: number,
  column: number,
  filePath: string,
  scope: Map<string, TaintInfo>,
  importedHelpers: Map<string, PyExportedHelper>,
  findings: Finding[],
  coverage: CoverageReport
): void {
  // Ignore statements that are just assigning a static string literal
  const assignStatic = text.match(/^[A-Za-z_][A-Za-z0-9_,\s*]*?\s*=\s*([\s\S]+)$/);
  if (assignStatic && isStaticStringLiteral(assignStatic[1])) return;

  const callRe = /([A-Za-z_][A-Za-z0-9_.]*)\s*\(([\s\S]*)\)/;
  const match = text.match(callRe);
  if (!match) return;

  const callee = match[1];
  const argsStr = match[2];
  const args = splitArgs(argsStr);
  if (args.length === 0) return;

  // Cross-file imported helper call
  const helper = importedHelpers.get(callee);
  if (helper) {
    for (const sc of helper.sinkCalls) {
      const arg = args[sc.paramIndex];
      if (!arg) continue;
      const tainted = isTaintedExpr(arg, scope, sc.ruleId);
      if (tainted) {
        coverage.flowsTraced++;
        const conf = tainted.confidence === "low" ? "low" : sc.confidence;
        findings.push({
          ruleId: sc.ruleId,
          severity: conf === "high" ? "error" : "warning",
          confidence: conf,
          message: `Untrusted LLM output from ${tainted.sourceKind} flows into ${callee} -> ${sc.sink}`,
          file: filePath,
          line,
          column,
          sourceKind: tainted.sourceKind,
          sink: `${callee} -> ${sc.sink}`,
          hops: [...tainted.hops, `${callee}(...) -> ${sc.sink}`]
        });
      }
    }
    return;
  }

  // 1. Command execution
  if (SHELL_FUNCS.has(callee)) {
    const firstArg = args[0];
    if (!isStaticStringLiteral(firstArg)) {
      const tainted = isTaintedExpr(firstArg, scope, "llm-to-exec");
      if (tainted) {
        coverage.flowsTraced++;
        findings.push({
          ruleId: "llm-to-exec",
          severity: tainted.confidence === "high" ? "error" : "warning",
          confidence: tainted.confidence,
          message: `Untrusted LLM output from ${tainted.sourceKind} flows into ${callee}`,
          file: filePath,
          line,
          column,
          sourceKind: tainted.sourceKind,
          sink: callee,
          hops: [...tainted.hops, callee]
        });
      }
    }
    return;
  }

  if (SUBPROCESS_FUNCS.has(callee)) {
    const hasShellTrue = args.some((a) => /\bshell\s*=\s*True\b/.test(a));
    if (hasShellTrue) {
      const firstArg = args[0];
      if (!isStaticStringLiteral(firstArg)) {
        const tainted = isTaintedExpr(firstArg, scope, "llm-to-exec");
        if (tainted) {
          coverage.flowsTraced++;
          findings.push({
            ruleId: "llm-to-exec",
            severity: tainted.confidence === "high" ? "error" : "warning",
            confidence: tainted.confidence,
            message: `Untrusted LLM output from ${tainted.sourceKind} flows into ${callee}(shell=True)`,
            file: filePath,
            line,
            column,
            sourceKind: tainted.sourceKind,
            sink: `${callee}(shell=True)`,
            hops: [...tainted.hops, `${callee}(shell=True)`]
          });
        }
      }
    }
    return;
  }

  // 2. SQL injection
  if (/\.executemany?$|\.execute$/.test(callee)) {
    const queryArg = args[0];
    // Safe if queryArg is a static string literal (e.g. parameterized query)
    if (!isStaticStringLiteral(queryArg)) {
      const tainted = isTaintedExpr(queryArg, scope, "llm-to-sql");
      if (tainted) {
        const receiver = callee.replace(/\.executemany?$|\.execute$/, "");
        const isDb = DB_RECEIVER_RE.test(receiver);
        const conf: Confidence = isDb && tainted.confidence === "high" ? "high" : "low";
        coverage.flowsTraced++;
        findings.push({
          ruleId: "llm-to-sql",
          severity: conf === "high" ? "error" : "warning",
          confidence: conf,
          message: `Untrusted LLM output from ${tainted.sourceKind} flows into ${callee}`,
          file: filePath,
          line,
          column,
          sourceKind: tainted.sourceKind,
          sink: callee,
          hops: [...tainted.hops, callee]
        });
      }
    }
    return;
  }

  // 3. Unsafe HTML
  if (HTML_SINKS.has(callee)) {
    const firstArg = args[0];
    if (!isStaticStringLiteral(firstArg)) {
      const tainted = isTaintedExpr(firstArg, scope, "llm-to-html");
      if (tainted) {
        coverage.flowsTraced++;
        findings.push({
          ruleId: "llm-to-html",
          severity: tainted.confidence === "high" ? "error" : "warning",
          confidence: tainted.confidence,
          message: `Untrusted LLM output from ${tainted.sourceKind} flows into ${callee}`,
          file: filePath,
          line,
          column,
          sourceKind: tainted.sourceKind,
          sink: callee,
          hops: [...tainted.hops, callee]
        });
      }
    }
    return;
  }

  // 4. SSRF
  if (SSRF_SINKS.has(callee)) {
    const firstArg = args[0];
    if (!isStaticStringLiteral(firstArg)) {
      const tainted = isTaintedExpr(firstArg, scope, "llm-to-ssrf");
      if (tainted) {
        coverage.flowsTraced++;
        findings.push({
          ruleId: "llm-to-ssrf",
          severity: tainted.confidence === "high" ? "error" : "warning",
          confidence: tainted.confidence,
          message: `Untrusted LLM output from ${tainted.sourceKind} flows into ${callee}`,
          file: filePath,
          line,
          column,
          sourceKind: tainted.sourceKind,
          sink: callee,
          hops: [...tainted.hops, callee]
        });
      }
    }
    return;
  }

  // 5. Path Traversal
  if (PATH_SINKS.has(callee)) {
    const firstArg = args[0];
    if (!isStaticStringLiteral(firstArg)) {
      const tainted = isTaintedExpr(firstArg, scope, "llm-to-path");
      if (tainted) {
        coverage.flowsTraced++;
        findings.push({
          ruleId: "llm-to-path",
          severity: tainted.confidence === "high" ? "error" : "warning",
          confidence: tainted.confidence,
          message: `Untrusted LLM output from ${tainted.sourceKind} flows into ${callee}`,
          file: filePath,
          line,
          column,
          sourceKind: tainted.sourceKind,
          sink: callee,
          hops: [...tainted.hops, callee]
        });
      }
    }
  }
}
