import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import zlib from "node:zlib";
import { scanProject } from "./analyzer.js";
import { formatSarif } from "./formatters.js";
import type { Confidence, Finding, RuleId } from "./types.js";

const MAX_FILES_PER_REQUEST = 10;
const MAX_TOTAL_BYTES = 250 * 1024; // 250 KB total code size
const MAX_BODY_BYTES = 320 * 1024; // 320 KB raw JSON payload
const DEFAULT_GROQ_MODEL = "llama-3.3-70b-versatile";
const ALLOWED_EXTENSIONS = new Set([".js", ".ts", ".jsx", ".tsx", ".py"]);
const MAX_GITHUB_ARCHIVE_BYTES = 10 * 1024 * 1024; // 10 MB compressed
const MAX_GITHUB_TOTAL_BYTES = 2 * 1024 * 1024; // 2 MB extracted source
const MAX_GITHUB_FILES = 150;
// Repository downloads can be slow on free or geographically distant hosts.
// Keep a generous ceiling; callers should not fail after a short transient stall.
const GITHUB_FETCH_TIMEOUT_MS = Number(process.env.GITHUB_FETCH_TIMEOUT_MS) || 300_000;
const SERVER_REQUEST_TIMEOUT_MS = Number(process.env.SERVER_REQUEST_TIMEOUT_MS) || 600_000;
const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  ".next",
  "coverage",
  ".turbo",
  ".cache"
]);

function loadLocalEnv(): void {
  const envPath = path.resolve(process.cwd(), ".env");
  if (!fs.existsSync(envPath)) return;
  try {
    const lines = fs.readFileSync(envPath, "utf8").split(/\r?\n/);
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      const eqIdx = line.indexOf("=");
      if (eqIdx <= 0) continue;
      const key = line.slice(0, eqIdx).trim();
      let val = line.slice(eqIdx + 1).trim();
      if (
        (val.startsWith('"') && val.endsWith('"')) ||
        (val.startsWith("'") && val.endsWith("'"))
      ) {
        val = val.slice(1, -1);
      }
      if (!(key in process.env)) {
        process.env[key] = val;
      }
    }
  } catch {
    // Ignore unreadable .env
  }
}

loadLocalEnv();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export interface WebScanFile {
  name: string;
  content: string;
}

export interface ExplainResponse {
  configured: boolean;
  source: "groq" | "fallback";
  status: "ok" | "not_configured" | "rate_limited" | "error";
  model?: string;
  explanation: string;
  error?: string;
}

function resolvePublicDir(): string {
  const localPublic = path.join(__dirname, "web", "public");
  if (fs.existsSync(localPublic)) return localPublic;
  const srcPublic = path.resolve(__dirname, "..", "src", "web", "public");
  if (fs.existsSync(srcPublic)) return srcPublic;
  return localPublic;
}

const SECURITY_HEADERS: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer"
};

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  payload: unknown
): void {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...SECURITY_HEADERS
  });
  res.end(body);
}

async function readJsonBody(
  req: http.IncomingMessage,
  maxBytes = MAX_BODY_BYTES
): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    req.on("data", (chunk: Buffer) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        reject(new PayloadTooLargeError(`Request body exceeds ${maxBytes} bytes`));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      if (settled) return;
      settled = true;
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(raw.trim() ? JSON.parse(raw) : {});
      } catch {
        reject(new BadRequestError("Invalid JSON request body"));
      }
    });

    req.on("error", (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

class BadRequestError extends Error {}
class PayloadTooLargeError extends Error {}

function sanitizeRelativeFilename(name: string, index: number): string {
  const trimmed = name.trim().replace(/\\/g, "/");
  const base = path.posix.basename(trimmed) || `snippet-${index + 1}.ts`;
  const ext = path.posix.extname(base).toLowerCase();
  if (!ALLOWED_EXTENSIONS.has(ext)) {
    throw new BadRequestError(
      `Unsupported file extension "${ext || "(none)"}" for "${base}". Allowed: .js, .ts, .jsx, .tsx, .py`
    );
  }
  const safeBase = base.replace(/[^a-zA-Z0-9._-]/g, "_");
  return safeBase;
}

export function deterministicExplain(finding: Finding): string {
  const hopChain =
    finding.hops && finding.hops.length > 0
      ? finding.hops.join(" -> ")
      : `${finding.sourceKind} -> ${finding.sink}`;

  const ruleGuidance: Record<RuleId, string> = {
    "llm-to-exec": [
      "**Risk:** Untrusted LLM output or tool argument reaches a command execution sink (`exec`, `execSync`, `spawn` with `shell: true`), enabling arbitrary OS command injection.",
      "**Recommended Fix:**",
      "1. Replace shell execution with `execFile` or `spawn` with `shell: false` and pass arguments as an array.",
      "2. Enforce a strict allowlist (e.g. `ALLOWED_COMMANDS.has(cmd)` or `switch`) before invoking any process.",
      "3. Note: `z.string().parse(...)` only validates type, not command safety."
    ].join("\n"),
    "llm-to-sql": [
      "**Risk:** Untrusted LLM output or tool argument is interpolated or concatenated into a SQL query, enabling SQL injection.",
      "**Recommended Fix:**",
      "1. Use parameterized queries / prepared statements (e.g., `db.query('SELECT * FROM users WHERE id = $1', [id])` or `?` placeholders).",
      "2. Never build SQL strings with template literals or `+` concatenation from model outputs.",
      "3. Validate identifiers/sort columns against a strict static allowlist if dynamic clauses are needed."
    ].join("\n"),
    "llm-to-html": [
      "**Risk:** Untrusted LLM output or tool argument flows into `dangerouslySetInnerHTML.__html` or `innerHTML`, enabling Cross-Site Scripting (XSS).",
      "**Recommended Fix:**",
      "1. Render plain text via React JSX (`{value}`) or `textContent` whenever rich HTML is not required.",
      "2. If HTML rendering is required, wrap the value in `DOMPurify.sanitize(value)` immediately before assignment."
    ].join("\n"),
    "llm-to-path": [
      "**Risk:** Untrusted LLM output or tool argument flows into a filesystem path operation, enabling arbitrary file read/write/delete (Path Traversal).",
      "**Recommended Fix:**",
      "1. Strip directory components with `path.basename(input)` and resolve within an allowlisted base directory.",
      "2. Reject any path containing `..` or outside the intended root."
    ].join("\n"),
    "llm-to-ssrf": [
      "**Risk:** Untrusted LLM output or tool argument flows into an outbound HTTP request URL, enabling Server-Side Request Forgery (SSRF).",
      "**Recommended Fix:**",
      "1. Enforce a strict hostname/origin allowlist before calling `fetch`, `axios`, or `http.get`.",
      "2. Block private/loopback IP ranges and metadata endpoints (e.g., `169.254.169.254`)."
    ].join("\n")
  };

  const guidance =
    ruleGuidance[finding.ruleId] ??
    "**Risk:** Untrusted LLM output reaches a sensitive sink.\n**Recommended Fix:** Validate against a strict allowlist or apply context-appropriate sanitization.";

  return [
    `Rule: ${finding.ruleId} (${finding.confidence} confidence)`,
    `Flow: ${hopChain}`,
    "",
    guidance,
    "",
    "**False-Positive Check:** Verify whether the value is constrained by a strict static allowlist or parameterized/sanitized before the sink."
  ].join("\n");
}

async function handleExplain(
  finding: Finding,
  code?: string
): Promise<ExplainResponse> {
  const apiKey = process.env.GROQ_API_KEY?.trim();
  const model = process.env.GROQ_MODEL?.trim() || DEFAULT_GROQ_MODEL;

  if (!apiKey) {
    return {
      configured: false,
      source: "fallback",
      status: "not_configured",
      explanation: deterministicExplain(finding)
    };
  }

  const prompt = [
    "You are a concise application security engineer reviewing a static taint-analysis finding from llm-flow-guard.",
    `Rule: ${finding.ruleId} (confidence: ${finding.confidence})`,
    `Location: ${finding.file}:${finding.line}:${finding.column}`,
    `Source: ${finding.sourceKind}`,
    `Sink: ${finding.sink}`,
    `Hops: ${(finding.hops ?? []).join(" -> ")}`,
    code ? `Code snippet:\n\`\`\`\n${code.slice(0, 4000)}\n\`\`\`` : "",
    "",
    "Provide:",
    "1. Why this flow is risky (1-2 sentences).",
    "2. A concrete, minimal code fix.",
    "3. A quick false-positive check."
  ]
    .filter(Boolean)
    .join("\n");

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);

  try {
    const response = await fetch(
      "https://api.groq.com/openai/v1/chat/completions",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`
        },
        body: JSON.stringify({
          model,
          temperature: 0.2,
          max_tokens: 450,
          messages: [
            {
              role: "system",
              content:
                "You are a concise AppSec assistant. Give accurate, actionable remediation advice."
            },
            { role: "user", content: prompt }
          ]
        }),
        signal: controller.signal
      }
    );

    if (response.status === 429) {
      return {
        configured: true,
        source: "fallback",
        status: "rate_limited",
        model,
        explanation: deterministicExplain(finding),
        error:
          "Groq free-tier rate limit reached (HTTP 429). Showing deterministic rule-based remediation."
      };
    }

    if (!response.ok) {
      return {
        configured: true,
        source: "fallback",
        status: "error",
        model,
        explanation: deterministicExplain(finding),
        error: `Groq API returned HTTP ${response.status}. Showing deterministic rule-based remediation.`
      };
    }

    const data = (await response.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    const content = data.choices?.[0]?.message?.content?.trim();
    if (!content) {
      return {
        configured: true,
        source: "fallback",
        status: "error",
        model,
        explanation: deterministicExplain(finding),
        error: "Groq returned an empty response. Showing deterministic fallback."
      };
    }

    return {
      configured: true,
      source: "groq",
      status: "ok",
      model,
      explanation: content
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : "Network error";
    return {
      configured: true,
      source: "fallback",
      status: "error",
      model,
      explanation: deterministicExplain(finding),
      error: `Groq request failed (${message}). Showing deterministic rule-based remediation.`
    };
  } finally {
    clearTimeout(timeout);
  }
}

function getContentType(filePath: string): string {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === ".html") return "text/html; charset=utf-8";
  if (ext === ".css") return "text/css; charset=utf-8";
  if (ext === ".js") return "application/javascript; charset=utf-8";
  if (ext === ".json") return "application/json; charset=utf-8";
  return "text/plain; charset=utf-8";
}

function parseGithubRepoUrl(rawUrl: string): { owner: string; repo: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new BadRequestError("Invalid GitHub URL.");
  }
  if (parsed.protocol !== "https:") {
    throw new BadRequestError("GitHub URL must use https://.");
  }
  if (parsed.hostname !== "github.com" && parsed.hostname !== "www.github.com") {
    throw new BadRequestError("Only github.com repository URLs are supported.");
  }
  const parts = parsed.pathname.replace(/^\/+|\/+$/g, "").split("/");
  if (parts.length < 2) {
    throw new BadRequestError("URL must point to a GitHub repository (e.g. https://github.com/owner/repo).");
  }
  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/i, "");
  if (!/^[A-Za-z0-9_.-]+$/.test(owner) || !/^[A-Za-z0-9_.-]+$/.test(repo)) {
    throw new BadRequestError("Invalid GitHub owner or repository name.");
  }
  return { owner, repo };
}

function readNullTerminated(buf: Buffer, start: number, end: number): string {
  const slice = buf.subarray(start, end);
  const nullIdx = slice.indexOf(0);
  return slice.subarray(0, nullIdx === -1 ? slice.length : nullIdx).toString("utf8");
}

function extractCodeFilesFromTarGz(
  gzBuffer: Buffer,
  destDir: string
): { fileCount: number; totalBytes: number; truncated: boolean } {
  const tarBuffer = zlib.gunzipSync(gzBuffer, {
    maxOutputLength: 32 * 1024 * 1024
  });
  let offset = 0;
  let fileCount = 0;
  let totalBytes = 0;
  let truncated = false;

  while (offset + 512 <= tarBuffer.length) {
    const header = tarBuffer.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;

    const name = readNullTerminated(header, 0, 100);
    const prefix = readNullTerminated(header, 345, 500);
    const fullPath = prefix ? `${prefix}/${name}` : name;
    const sizeOctal = readNullTerminated(header, 124, 136).trim();
    const size = sizeOctal ? parseInt(sizeOctal, 8) : 0;
    const typeFlag = header[156];
    const dataStart = offset + 512;
    const dataBlocks = Math.ceil(size / 512) * 512;
    offset = dataStart + dataBlocks;

    if (Number.isNaN(size) || size < 0 || dataStart + size > tarBuffer.length) {
      break;
    }

    const isRegularFile = typeFlag === 0 || typeFlag === 48; // '\0' or '0'
    if (!isRegularFile || size === 0) continue;

    // Strip top-level <repo>-<sha>/ folder
    const slashIdx = fullPath.indexOf("/");
    const relPath = slashIdx >= 0 ? fullPath.slice(slashIdx + 1) : fullPath;
    if (!relPath || relPath.includes("..")) continue;

    const segments = relPath.split("/");
    if (segments.some((s) => IGNORED_DIRS.has(s))) continue;

    const ext = path.extname(relPath).toLowerCase();
    if (!ALLOWED_EXTENSIONS.has(ext)) continue;

    if (fileCount >= MAX_GITHUB_FILES || totalBytes + size > MAX_GITHUB_TOTAL_BYTES) {
      truncated = true;
      break;
    }

    const resolvedDestDir = path.resolve(destDir);
    const targetPath = path.resolve(resolvedDestDir, relPath);
    if (!targetPath.startsWith(resolvedDestDir + path.sep)) continue;

    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    fs.writeFileSync(targetPath, tarBuffer.subarray(dataStart, dataStart + size));
    fileCount += 1;
    totalBytes += size;
  }

  return { fileCount, totalBytes, truncated };
}

async function runNormalizedScan(
  tmpDir: string,
  minConfidence: Confidence
): Promise<{ result: Awaited<ReturnType<typeof scanProject>>; sarif: unknown }> {
  const rawResult = await scanProject(tmpDir);
  const findings =
    minConfidence === "high"
      ? rawResult.findings.filter((f) => f.confidence === "high")
      : rawResult.findings;

  const normalizedFindings = findings.map((f) => ({
    ...f,
    file: path.relative(tmpDir, f.file).replace(/\\/g, "/") || path.basename(f.file)
  }));

  const result = {
    ...rawResult,
    findings: normalizedFindings
  };
  const sarif = JSON.parse(formatSarif(result));
  return { result, sarif };
}

async function readResponseWithLimit(
  res: Response,
  maxBytes: number
): Promise<Buffer> {
  if (!res.body) {
    const ab = await res.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      throw new PayloadTooLargeError(
        `Repository archive exceeds ${maxBytes / (1024 * 1024)} MB limit.`
      );
    }
    return Buffer.from(ab);
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new PayloadTooLargeError(
          `Repository archive exceeds ${maxBytes / (1024 * 1024)} MB limit.`
        );
      }
      chunks.push(value);
    }
  }
  return Buffer.concat(chunks, total);
}

export function createAppServer(): http.Server {
  const publicDir = path.resolve(resolvePublicDir());
  const staticCache = new Map<string, { contentType: string; body: Buffer }>();

  return http.createServer(async (req, res) => {
    const method = req.method ?? "GET";
    const reqUrl = new URL(req.url ?? "/", "http://localhost");
    const pathname = reqUrl.pathname;

    try {
      if (method === "GET" && pathname === "/health") {
        sendJson(res, 200, {
          ok: true,
          service: "llm-flow-guard",
          version: "0.1.0",
          groqConfigured: Boolean(process.env.GROQ_API_KEY?.trim())
        });
        return;
      }

      if (method === "POST" && pathname === "/api/scan") {
        const body = (await readJsonBody(req)) as {
          files?: WebScanFile[];
          code?: string;
          filename?: string;
          minConfidence?: Confidence;
        };

        const rawFiles: WebScanFile[] = Array.isArray(body.files)
          ? body.files
          : typeof body.code === "string"
            ? [{ name: body.filename || "snippet.ts", content: body.code }]
            : [];

        if (rawFiles.length === 0) {
          sendJson(res, 400, {
            error: "Provide at least one file or code snippet to scan."
          });
          return;
        }

        if (rawFiles.length > MAX_FILES_PER_REQUEST) {
          sendJson(res, 400, {
            error: `Too many files (${rawFiles.length}). Maximum ${MAX_FILES_PER_REQUEST} files per web scan.`
          });
          return;
        }

        let totalBytes = 0;
        const sanitizedFiles: WebScanFile[] = rawFiles.map((file, idx) => {
          if (typeof file?.content !== "string") {
            throw new BadRequestError("Each file must have string content.");
          }
          totalBytes += Buffer.byteLength(file.content, "utf8");
          if (totalBytes > MAX_TOTAL_BYTES) {
            throw new PayloadTooLargeError(
              `Total code size exceeds ${MAX_TOTAL_BYTES / 1024} KB limit.`
            );
          }
          return {
            name: sanitizeRelativeFilename(file.name || `snippet-${idx + 1}.ts`, idx),
            content: file.content
          };
        });

        const minConfidence: Confidence =
          body.minConfidence === "high" ? "high" : "low";

        const tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "lfg-web-"));
        try {
          await Promise.all(
            sanitizedFiles.map((file) =>
              fs.promises.writeFile(path.join(tmpDir, file.name), file.content, "utf8")
            )
          );

          const { result, sarif } = await runNormalizedScan(tmpDir, minConfidence);
          sendJson(res, 200, { result, sarif });
        } finally {
          await fs.promises.rm(tmpDir, { recursive: true, force: true });
        }
        return;
      }

      if (method === "POST" && pathname === "/api/scan-github") {
        const body = (await readJsonBody(req)) as {
          url?: string;
          minConfidence?: Confidence;
        };

        if (typeof body.url !== "string" || !body.url.trim()) {
          sendJson(res, 400, { error: "Provide a GitHub repository URL." });
          return;
        }

        const { owner, repo } = parseGithubRepoUrl(body.url);
        const archiveUrl = `https://codeload.github.com/${owner}/${repo}/tar.gz/HEAD`;

        const ghRes = await fetch(archiveUrl, {
          signal: AbortSignal.timeout(GITHUB_FETCH_TIMEOUT_MS),
          headers: { "User-Agent": "llm-flow-guard" }
        });

        if (!ghRes.ok) {
          const msg =
            ghRes.status === 404
              ? `Repository ${owner}/${repo} not found or is private.`
              : `GitHub returned HTTP ${ghRes.status}.`;
          sendJson(res, ghRes.status === 404 ? 404 : 502, { error: msg });
          return;
        }

        const contentLength = Number(ghRes.headers.get("content-length") || 0);
        if (contentLength > MAX_GITHUB_ARCHIVE_BYTES) {
          sendJson(res, 413, {
            error: `Repository archive exceeds ${MAX_GITHUB_ARCHIVE_BYTES / (1024 * 1024)} MB limit.`
          });
          return;
        }

        const archiveBuffer = await readResponseWithLimit(ghRes, MAX_GITHUB_ARCHIVE_BYTES);

        const tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "lfg-gh-"));
        try {
          const { fileCount, truncated } = extractCodeFilesFromTarGz(
            archiveBuffer,
            tmpDir
          );

          if (fileCount === 0) {
            sendJson(res, 400, {
              error: "No .js, .ts, .jsx, .tsx, or .py files found in this repository."
            });
            return;
          }

          const minConfidence: Confidence =
            body.minConfidence === "high" ? "high" : "low";

          const { result, sarif } = await runNormalizedScan(tmpDir, minConfidence);

          sendJson(res, 200, {
            result,
            sarif,
            repo: `${owner}/${repo}`,
            filesScanned: fileCount,
            truncated
          });
        } finally {
          await fs.promises.rm(tmpDir, { recursive: true, force: true });
        }
        return;
      }

      if (method === "POST" && pathname === "/api/explain") {
        const body = (await readJsonBody(req)) as {
          finding?: Finding;
          code?: string;
        };

        if (!body.finding || !body.finding.ruleId || !body.finding.sink) {
          sendJson(res, 400, {
            error: "Missing valid finding object in request body."
          });
          return;
        }

        const explanation = await handleExplain(body.finding, body.code);
        sendJson(res, 200, explanation);
        return;
      }

      if (method === "GET") {
        const relPath = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
        const resolved = path.resolve(publicDir, relPath);
        if (resolved !== publicDir && !resolved.startsWith(publicDir + path.sep)) {
          res.writeHead(403, SECURITY_HEADERS);
          res.end("Forbidden");
          return;
        }
        let cached = staticCache.get(resolved);
        if (!cached) {
          const stat = await fs.promises.stat(resolved).catch(() => null);
          if (stat?.isFile()) {
            const body = await fs.promises.readFile(resolved);
            cached = { contentType: getContentType(resolved), body };
            staticCache.set(resolved, cached);
          }
        }
        if (cached) {
          res.writeHead(200, {
            "Content-Type": cached.contentType,
            "Cache-Control": "public, max-age=300",
            ...SECURITY_HEADERS
          });
          res.end(cached.body);
          return;
        }
      }

      sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      if (err instanceof BadRequestError) {
        sendJson(res, 400, { error: err.message });
        return;
      }
      if (err instanceof PayloadTooLargeError) {
        sendJson(res, 413, { error: err.message });
        return;
      }
      // Keep internal paths and implementation details out of public responses.
      console.error("Request failed:", err);
      sendJson(res, 500, { error: "Internal server error. Check server logs for details." });
    }
  });
}

const isMainModule =
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMainModule) {
  const port = Number(process.env.PORT || 3000);
  const host = "0.0.0.0";
  const server = createAppServer();
  server.requestTimeout = SERVER_REQUEST_TIMEOUT_MS;
  server.keepAliveTimeout = 65_000;
  server.headersTimeout = Math.max(66_000, SERVER_REQUEST_TIMEOUT_MS + 1_000);

  server.listen(port, host, () => {
    console.log(`llm-flow-guard web UI listening on http://${host}:${port}`);
  });

  const shutdown = () => {
    server.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}
