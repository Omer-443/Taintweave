# llm-flow-guard

Static taint analyzer for TypeScript, JavaScript, and Python applications that use LLM SDKs and MCP servers. Built on pure Node.js, TypeScript, and `@babel/parser` / `@babel/traverse` with zero Python or Semgrep runtime dependencies.

## Installation

```bash
npm install -g llm-flow-guard
```

Or run directly with `npx`:

```bash
npx llm-flow-guard scan <dir>
```

## CLI Usage

```bash
llm-flow-guard scan <dir> [--format text|json|sarif] [--min-confidence high|low]
```

### Options

- `--format <text|json|sarif>`: Output format (default: `text`). Supports human-readable terminal output, structured JSON, and SARIF v2.1.0.
- `--min-confidence <high|low>`: Minimum finding confidence to report (default: `low`). Use `high` in CI pipelines to filter out `low`-confidence findings (e.g., unknown local helpers or ambiguous `.query()`/`.execute()` calls).

### Exit Codes

- `0`: Scan completed with no findings.
- `1`: One or more findings detected.
- `2`: Invalid CLI arguments or fatal scan error with no findings.

## Library Usage

```ts
import {
  scanProject,
  formatText,
  formatJson,
  formatSarif
} from "llm-flow-guard";

const result = await scanProject("./src");
console.log(formatText(result));
console.log(formatJson(result));
console.log(formatSarif(result));
```

## Rules (v1)

| Rule ID | Description | Safe When |
| --- | --- | --- |
| `llm-to-exec` | Tainted LLM/MCP input reaches `exec`, `execSync`, or `spawn` with `shell: true` | Arguments are static literals or strictly allowlisted |
| `llm-to-sql` | Tainted LLM/MCP input reaches SQL calls via template literals or string concatenation | Queries are parameterized |
| `llm-to-html` | Tainted LLM/MCP input reaches `dangerouslySetInnerHTML.__html` or `innerHTML` | Wrapped in `DOMPurify.sanitize(...)` |
| `llm-to-path` | Tainted LLM/MCP input reaches filesystem path operations (`fs.readFileSync`, `open`, etc.) | Stripped with `path.basename(...)` or allowlisted |
| `llm-to-ssrf` | Tainted LLM/MCP input reaches outbound HTTP requests (`fetch`, `axios`, `requests.get`, etc.) | Validated against a strict origin/hostname allowlist |

## Sources, Sanitizers, and Non-Sanitizers

- **Supported Sources (v1):**
  - Vercel AI SDK: `generateText`, `streamText`, `tool`
  - MCP: `server.tool`
  - OpenAI / Anthropic: `chat.completions.create`, `responses.create`, `messages.create`
- **Sanitizers:**
  - `DOMPurify.sanitize(...)` for HTML sinks
  - Parameterized SQL queries
  - Static literals / strict allowlists for command execution
- **Non-Sanitizers:**
  - `z.string()` (and `z.string().parse(...)`) is **not** a sanitizer and preserves taint.
  - Unknown local helpers propagate taint with `confidence: "low"`.

## Known v1 Limitations

- **1-hop cross-file resolution (`depth = 1`):** Resolves 1-hop relative ES6 imports (mapping `.js` specifiers to `.ts` when needed). Deeper import chains or path-alias imports are reported as `unresolved`.
- **No dynamic bracket dispatch:** Dynamic property/method lookups (e.g. `handlers[name](input)`) are not resolved.
- **No multi-step local reassignments inside helpers:** Taint tracking inside imported helper functions is single-hop and does not trace complex multi-step local reassignments.

## Empirical Benchmark

| Repository | Files | Sources | Cross-File Resolved | Findings |
| --- | ---: | ---: | ---: | --- |
| `SamMorrowDrums/mcp-typescript-starter` | 7 | 8 | 0 | 0 |
| `g0t4/mcp-server-commands` | 16 | 2 | 0 | 1 (`llm-to-exec` at `src/prompts.ts:60`) |
| `modelcontextprotocol/servers` (`src/everything`) | 85 | 25 | 0 | 0 |
| `modelcontextprotocol/servers` (`src/filesystem`) | 55 | 14 | 3 | 0 |

## Web UI Quickstart

Start the lightweight local web interface:

```bash
npm run build
npm run web
```

Then open `http://localhost:3000`. The web UI supports:
- Pasting/editing JS, TS, JSX, TSX, or Python snippets
- Scanning public GitHub repositories directly via URL (`POST /api/scan-github`)
- Built-in sample snippets (`llm-to-exec`, `llm-to-sql`, `llm-to-html`, Zod non-sanitizer trap, and clean safe code)
- Uploading up to 10 files (max 250 KB total per request)
- Filtering by `--min-confidence` (`low` | `high`) and exporting JSON or SARIF v2.1.0
- Graceful offline/degraded heuristic fallback if the backend is unavailable

## Optional Groq Integration (`qwen/qwen3.8-27b`)

Each finding card includes an **Explain Fix** button backed by `POST /api/explain`.

- Set `GROQ_API_KEY` (and optionally `GROQ_MODEL`, defaulting to `qwen/qwen3.8-27b`) in your environment to enable AI-assisted remediation and false-positive checks.
- `GROQ_API_KEY` is strictly server-side and never exposed to client-side HTML/JS.
- **Safe Fallback:** If `GROQ_API_KEY` is unset, a network error occurs, or Groq free-tier rate limits (`HTTP 429`) are hit, `POST /api/explain` automatically returns a deterministic rule-based remediation so core taint scanning and triage always work.

## Render Free-Tier Deployment

This repository includes a [`render.yaml`](render.yaml) blueprint configured for Render's free Node web service (`plan: free`):

- Binds to `0.0.0.0` on `process.env.PORT || 3000`
- Exposes `GET /health` for Render health checks
- Enforces strict web upload limits (max 10 files / 250 KB total) to stay well within 512 MB RAM

### Fallback Deployment Alternatives

If you hit Render free-tier limits (512 MB RAM, 15-minute idle spin-down, no persistent disk, or 750 free hours/month):

1. **Static Frontend + Local CLI Workflow:** Host `src/web/public` on a static host (Render Static Site, Vercel, or GitHub Pages) for quick snippet triage, and run heavy multi-file repository scans locally via `npx llm-flow-guard scan <dir>`.
2. **Alternative Node / Container Hosts:** Deploy the Node server (`npm run build && npm start`) to Railway, Fly.io, Koyeb, or local Docker when longer uptime or larger memory limits are needed.
