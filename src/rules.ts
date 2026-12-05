import * as t from "@babel/types";
import type { RuleId, TaintState } from "./types.js";

export interface RuleDefinition {
  id: RuleId;
  severity: "error" | "warning";
  description: string;
}

export const RULES: Record<RuleId, RuleDefinition> = {
  "llm-to-exec": {
    id: "llm-to-exec",
    severity: "error",
    description:
      "Tainted LLM output or tool argument flows into shell command execution (exec, execSync, or spawn with shell: true)."
  },
  "llm-to-sql": {
    id: "llm-to-sql",
    severity: "error",
    description:
      "Tainted LLM output or tool argument flows into an unparameterized SQL query."
  },
  "llm-to-html": {
    id: "llm-to-html",
    severity: "error",
    description:
      "Tainted LLM output or tool argument flows into dangerouslySetInnerHTML.__html or innerHTML without DOMPurify.sanitize."
  },
  "llm-to-path": {
    id: "llm-to-path",
    severity: "error",
    description:
      "Tainted LLM output or tool argument flows into a filesystem path operation without path.basename sanitization."
  },
  "llm-to-ssrf": {
    id: "llm-to-ssrf",
    severity: "warning",
    description:
      "Tainted LLM output or tool argument flows into an outbound HTTP request URL (SSRF risk)."
  }
};

export const SQL_SINK_METHODS = new Set([
  "query",
  "execute",
  "raw",
  "run",
  "all",
  "get",
  "exec",
  "$queryRawUnsafe",
  "$executeRawUnsafe"
]);

const DB_RECEIVER_RE =
  /(?:^|\.)(db|pool|client|prisma|pg|mysql|sqlite|sql|knex|drizzle|sequelize|conn|connection|queryRunner)\./i;
const SQL_KEYWORD_RE = /\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|WITH)\b/i;

function extractStaticText(node: t.Node | undefined): string {
  if (!node) return "";
  if (t.isStringLiteral(node)) return node.value;
  if (t.isTemplateLiteral(node)) {
    return node.quasis.map((q) => q.value.raw).join(" ");
  }
  if (t.isBinaryExpression(node) && node.operator === "+") {
    return `${extractStaticText(node.left)} ${extractStaticText(node.right)}`;
  }
  return "";
}

export function getSqlSinkConfidence(
  calleeName: string,
  queryArg: t.Node | undefined
): "high" | "low" {
  if (
    calleeName.endsWith(".$queryRawUnsafe") ||
    calleeName.endsWith(".$executeRawUnsafe") ||
    DB_RECEIVER_RE.test(calleeName)
  ) {
    return "high";
  }
  const text = extractStaticText(queryArg);
  if (SQL_KEYWORD_RE.test(text)) {
    return "high";
  }
  return "low";
}

export const EXEC_SINK_NAMES = new Set(["exec", "execSync", "eval"]);

export const PATH_SINK_METHODS = new Set([
  "readFile",
  "readFileSync",
  "writeFile",
  "writeFileSync",
  "appendFile",
  "rm",
  "rmSync",
  "unlink",
  "unlinkSync",
  "createReadStream",
  "createWriteStream"
]);

export const SSRF_HTTP_METHODS = new Set([
  "get",
  "post",
  "put",
  "delete",
  "request"
]);

export const ALLOWLIST_HELPERS = new Set([
  "allowlist",
  "isAllowed",
  "validateAllowlist",
  "assertAllowed"
]);

export function getCalleeName(callee: t.Node): string {
  if (t.isIdentifier(callee)) {
    return callee.name;
  }
  if (t.isMemberExpression(callee)) {
    const obj = getCalleeName(callee.object);
    const prop = t.isIdentifier(callee.property)
      ? callee.property.name
      : t.isStringLiteral(callee.property)
        ? callee.property.value
        : "";
    return obj ? `${obj}.${prop}` : prop;
  }
  return "";
}

export function isNonSanitizerCall(calleeName: string): boolean {
  // Zod schema parsing validates shape/type but does NOT sanitize strings for exec/SQL/HTML.
  if (
    calleeName === "parse" ||
    calleeName === "safeParse" ||
    calleeName === "parseAsync" ||
    calleeName.endsWith(".parse") ||
    calleeName.endsWith(".safeParse") ||
    calleeName.endsWith(".parseAsync")
  ) {
    return true;
  }
  return false;
}

export function isHtmlSanitizerCall(calleeName: string): boolean {
  return (
    calleeName === "DOMPurify.sanitize" ||
    calleeName === "sanitizeHtml" ||
    calleeName === "purify.sanitize"
  );
}

export function isAllowlistCall(calleeName: string): boolean {
  const shortName = calleeName.split(".").pop() ?? calleeName;
  return ALLOWLIST_HELPERS.has(shortName);
}

export function hasShellTrueOption(node: t.Node | undefined): boolean {
  if (!node || !t.isObjectExpression(node)) {
    return false;
  }
  return node.properties.some(
    (prop) =>
      t.isObjectProperty(prop) &&
      t.isIdentifier(prop.key, { name: "shell" }) &&
      t.isBooleanLiteral(prop.value, { value: true })
  );
}

export function isParameterizedSqlCall(args: t.Node[]): boolean {
  if (args.length < 2) {
    return false;
  }
  const queryArg = args[0];
  const paramsArg = args[1];
  const isStaticQuery =
    t.isStringLiteral(queryArg) ||
    (t.isTemplateLiteral(queryArg) && queryArg.expressions.length === 0);
  return isStaticQuery && t.isArrayExpression(paramsArg);
}

export function createTaint(
  sourceKind: string,
  hop: string,
  confidence: TaintState["confidence"] = "high"
): TaintState {
  return {
    tainted: true,
    sourceKind,
    hops: [hop],
    confidence
  };
}
