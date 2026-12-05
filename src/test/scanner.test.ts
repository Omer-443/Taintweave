import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanProject, formatText, formatJson, formatSarif } from "../index.js";

const FIXTURES_DIR = path.resolve(process.cwd(), "fixtures/day1");

describe("llm-flow-guard Day-1 fixtures", () => {
  it("detects OpenAI -> exec", async () => {
    const res = await scanProject(path.join(FIXTURES_DIR, "01-openai-exec.ts"));
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].ruleId, "llm-to-exec");
  });

  it("detects Anthropic -> SQL", async () => {
    const res = await scanProject(path.join(FIXTURES_DIR, "02-anthropic-sql.ts"));
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].ruleId, "llm-to-sql");
  });

  it("detects streamText -> dangerouslySetInnerHTML.__html", async () => {
    const res = await scanProject(path.join(FIXTURES_DIR, "03-stream-html.tsx"));
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].ruleId, "llm-to-html");
  });

  it("detects Vercel AI tool -> execSync", async () => {
    const res = await scanProject(path.join(FIXTURES_DIR, "04-vercel-tool-exec.ts"));
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].ruleId, "llm-to-exec");
  });

  it("detects MCP server.tool -> SQL", async () => {
    const res = await scanProject(path.join(FIXTURES_DIR, "05-mcp-tool-sql.ts"));
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].ruleId, "llm-to-sql");
  });

  it("resolves 1-hop .js -> .ts import and counts unresolved alias", async () => {
    const res = await scanProject(path.join(FIXTURES_DIR, "06-cross-file.ts"));
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].ruleId, "llm-to-exec");
    assert.equal(res.coverage.crossFileResolved, 1);
    assert.equal(res.coverage.unresolvedImports, 1);
  });

  it("produces zero findings on clean negative fixture", async () => {
    const res = await scanProject(path.join(FIXTURES_DIR, "07-clean-negative.ts"));
    assert.equal(res.findings.length, 0);
  });

  it("does NOT treat z.string().parse() as a sanitizer", async () => {
    const res = await scanProject(path.join(FIXTURES_DIR, "08-zod-trap.ts"));
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].ruleId, "llm-to-exec");
  });

  it("scans full day1 directory and formats text, json, and sarif", async () => {
    const res = await scanProject(FIXTURES_DIR);
    assert.equal(res.findings.length, 7);
    assert.ok(res.coverage.sourcesFound >= 7);
    assert.equal(res.coverage.flowsTraced, 7);

    const text = formatText(res);
    assert.ok(text.includes("Coverage:"));

    const json = JSON.parse(formatJson(res));
    assert.equal(json.findings.length, 7);

    const sarif = JSON.parse(formatSarif(res));
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].results.length, 7);
  });
});

describe("llm-flow-guard edge cases", () => {
  it("tracks unresolved relative and alias imports", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lfg-imports-"));
    try {
      const file = path.join(tmpDir, "index.ts");
      fs.writeFileSync(
        file,
        `import { a } from "./missing.js";\nimport { b } from "@/alias/mod";\nexport const x = [a, b];\n`
      );
      const res = await scanProject(tmpDir);
      assert.equal(res.coverage.unresolvedImports, 2);
      assert.equal(res.findings.length, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("tracks dynamic bracket dispatch in unresolvedDispatches", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lfg-dispatch-"));
    try {
      const file = path.join(tmpDir, "dispatch.ts");
      fs.writeFileSync(
        file,
        `declare const openai: any;\ndeclare const handlers: Record<string, (s: string) => void>;\nasync function run(p: string, key: string) {\n  const r = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: p }] });\n  handlers[key](r.choices[0].message.content);\n}\n`
      );
      const res = await scanProject(tmpDir);
      assert.ok(res.coverage.unresolvedDispatches >= 1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("does not flag parameterized SQL or DOMPurify.sanitize or non-LLM create()", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lfg-safe-"));
    try {
      const file = path.join(tmpDir, "safe.ts");
      fs.writeFileSync(
        file,
        `import DOMPurify from "dompurify";\ndeclare const twilio: any;\ndeclare const db: any;\ndeclare const el: HTMLElement;\nasync function handle(tainted: string) {\n  const msg = await twilio.messages.create({ body: "hi" });\n  await db.query("SELECT * FROM logs WHERE msg = $1", [tainted]);\n  el.innerHTML = DOMPurify.sanitize(tainted);\n  return msg;\n}\n`
      );
      const res = await scanProject(tmpDir);
      assert.equal(res.coverage.sourcesFound, 0);
      assert.equal(res.findings.length, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("isolates taint bindings across separate functions in the same file", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lfg-scope-"));
    try {
      const file = path.join(tmpDir, "scopes.ts");
      fs.writeFileSync(
        file,
        `import { exec } from "node:child_process";\ndeclare const openai: any;\nasync function first(p: string) {\n  const r = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: p }] });\n  const data = r.choices[0].message.content;\n  return data;\n}\nfunction second() {\n  const data = "ls -la";\n  exec(data);\n}\n`
      );
      const res = await scanProject(tmpDir);
      assert.equal(res.findings.length, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("tags ambiguous non-DB .query()/.execute() with low confidence vs high for SQL", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lfg-sql-conf-"));
    try {
      const file = path.join(tmpDir, "sqlconf.ts");
      fs.writeFileSync(
        file,
        `declare const openai: any;\ndeclare const searchIndex: any;\ndeclare const db: any;\nasync function run(p: string) {\n  const r = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: p }] });\n  const term = r.choices[0].message.content;\n  searchIndex.query(term);\n  db.query(\`SELECT * FROM users WHERE name = '\${term}'\`);\n}\n`
      );
      const res = await scanProject(tmpDir);
      assert.equal(res.findings.length, 2);
      assert.equal(res.findings[0].confidence, "low");
      assert.equal(res.findings[1].confidence, "high");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("filters low-confidence findings with --min-confidence high", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lfg-cli-conf-"));
    try {
      const file = path.join(tmpDir, "cli-conf.ts");
      fs.writeFileSync(
        file,
        `declare const openai: any;\ndeclare const searchIndex: any;\nasync function run(p: string) {\n  const r = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: p }] });\n  searchIndex.query(r.choices[0].message.content);\n}\n`
      );
      const cliPath = path.resolve(process.cwd(), "dist/cli.js");
      const out = execFileSync(
        process.execPath,
        [cliPath, "scan", tmpDir, "--format", "json", "--min-confidence", "high"],
        { encoding: "utf8" }
      );
      const parsed = JSON.parse(out);
      assert.equal(parsed.findings.length, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("detects server.registerTool and promisify(exec)", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lfg-mcp-reg-"));
    try {
      const file = path.join(tmpDir, "reg.ts");
      fs.writeFileSync(
        file,
        `import { exec } from "node:child_process";\nimport { promisify } from "node:util";\ndeclare const server: any;\nconst execAsync = promisify(exec);\nserver.registerTool("run", { description: "run" }, async ({ cmd }: { cmd: string }) => {\n  return await execAsync(cmd);\n});\n`
      );
      const res = await scanProject(tmpDir);
      assert.equal(res.coverage.sourcesFound, 1);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, "llm-to-exec");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("detects server.setRequestHandler(CallToolRequestSchema, ...) and spawn(cmd)", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lfg-mcp-req-"));
    try {
      const file = path.join(tmpDir, "req.ts");
      fs.writeFileSync(
        file,
        `import { spawn } from "node:child_process";\ndeclare const server: any;\ndeclare const CallToolRequestSchema: any;\nserver.setRequestHandler(CallToolRequestSchema, async (request: any) => {\n  const bin = request.params.arguments.bin;\n  return spawn(bin, []);\n});\n`
      );
      const res = await scanProject(tmpDir);
      assert.equal(res.coverage.sourcesFound, 1);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, "llm-to-exec");
      assert.equal(res.findings[0].confidence, "high");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("detects 1-hop cross-file sink calls", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lfg-1hop-sink-"));
    try {
      fs.writeFileSync(
        path.join(tmpDir, "runner.ts"),
        `import { execSync } from "node:child_process";\nexport function runProcess(cmd: string) {\n  execSync(cmd);\n}\n`
      );
      fs.writeFileSync(
        path.join(tmpDir, "handler.ts"),
        `import { runProcess } from "./runner.js";\ndeclare const server: any;\nserver.tool("exec", async ({ cmd }: { cmd: string }) => {\n  runProcess(cmd);\n});\n`
      );
      const res = await scanProject(tmpDir);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, "llm-to-exec");
      assert.ok(res.coverage.crossFileResolved >= 1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
