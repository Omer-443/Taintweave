# Project Invariants (v1 Full Build)
- Stack: Pure Node.js + TypeScript (ESM). Zero Python or Semgrep runtime dependencies.
- Parser: Use `@babel/parser` and `@babel/traverse` only. Never execute target code.
- Sources (v1): Vercel AI SDK (`generateText`, `streamText`, `tool`), MCP `server.tool`, and OpenAI chat/response chains.
- Language Semantics: Track assignments, object/array destructuring, `await`, and `for await...of` loops.
- Cross-file: Resolve 1-hop relative ES6 imports (`depth = 1`), mapping `.js` specifiers to `.ts` when needed. Report deeper or alias imports as `unresolved`.
- Rules (v1):
  1. Command execution (`exec`, `execSync`, `spawn` with `shell: true`) — safe only when args are static literals or strictly allowlisted.
  2. SQL injection (template literals or string concatenation into SQL calls) — safe when parameterized.
  3. Unsafe HTML (`dangerouslySetInnerHTML.__html` or `innerHTML`) — safe when wrapped in `DOMPurify.sanitize`.
- Sanitizers: `z.string()` is NOT a sanitizer (keep tainted). Unknown local helpers propagate taint with `confidence: "low"`.
- Output & Telemetry: Always report `sourcesFound`, `flowsTraced`, `crossFileResolved`, and `unresolvedDispatches` alongside findings (terminal, JSON, SARIF v2.1.0).