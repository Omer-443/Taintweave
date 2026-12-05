import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { scanProject } from "../analyzer.js";

test("OWASP 2026 & LangChain/Next.js coverage", async (t) => {
  await t.test("detects LangChain .call/.invoke, eval, and new Function", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "llmsec-lc-"));
    try {
      fs.writeFileSync(
        path.join(dir, "lc.ts"),
        [
          "const res1 = await chatModel.invoke('hi');",
          "eval(res1);",
          "const res2 = await llmChain.call({ input: 'hi' });",
          "const fn = new Function(res2);"
        ].join("\n")
      );
      const res = await scanProject(dir);
      assert.equal(res.coverage.sourcesFound, 2);
      assert.equal(res.findings.length, 2);
      assert.ok(res.findings.every((f) => f.ruleId === "llm-to-exec"));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  await t.test("detects SQLite db.run tainted SQL vs safe parameterized db.run", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "llmsec-sqlite-"));
    try {
      fs.writeFileSync(
        path.join(dir, "sqlite.ts"),
        [
          "const { text } = await generateText({ model, prompt: 'hi' });",
          "db.run(`INSERT INTO logs VALUES ('${text}')`);",
          "db.run('INSERT INTO logs VALUES (?)', [text]);"
        ].join("\n")
      );
      const res = await scanProject(dir);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, "llm-to-sql");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  await t.test("detects llm-to-path on fs.readFileSync and ignores path.basename", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "llmsec-path-"));
    try {
      fs.writeFileSync(
        path.join(dir, "paths.ts"),
        [
          "import fs from 'node:fs';",
          "import path from 'node:path';",
          "const { text } = await generateText({ model, prompt: 'hi' });",
          "fs.readFileSync(text, 'utf8');",
          "fs.readFileSync(path.basename(text), 'utf8');"
        ].join("\n")
      );
      const res = await scanProject(dir);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, "llm-to-path");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  await t.test("detects llm-to-ssrf with high vs low confidence", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "llmsec-ssrf-"));
    try {
      fs.writeFileSync(
        path.join(dir, "ssrf.ts"),
        [
          "const { text } = await generateText({ model, prompt: 'hi' });",
          "await fetch(text);",
          "await fetch(`https://api.example.com/items/${text}`);"
        ].join("\n")
      );
      const res = await scanProject(dir);
      assert.equal(res.findings.length, 2);
      assert.equal(res.findings[0].ruleId, "llm-to-ssrf");
      assert.equal(res.findings[0].confidence, "high");
      assert.equal(res.findings[1].ruleId, "llm-to-ssrf");
      assert.equal(res.findings[1].confidence, "low");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  await t.test("resolves @/* tsconfig.json path alias cross-file", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "llmsec-alias-"));
    try {
      fs.writeFileSync(
        path.join(dir, "tsconfig.json"),
        JSON.stringify({
          compilerOptions: {
            baseUrl: ".",
            paths: { "@/*": ["src/*"] }
          }
        })
      );
      fs.mkdirSync(path.join(dir, "src", "lib"), { recursive: true });
      fs.writeFileSync(
        path.join(dir, "src", "lib", "runner.ts"),
        [
          "import { execSync } from 'node:child_process';",
          "export function runCmd(cmd: string) { execSync(cmd); }"
        ].join("\n")
      );
      fs.writeFileSync(
        path.join(dir, "src", "app.ts"),
        [
          "import { runCmd } from '@/lib/runner';",
          "const { text } = await generateText({ model, prompt: 'hi' });",
          "runCmd(text);"
        ].join("\n")
      );
      const res = await scanProject(dir);
      assert.equal(res.coverage.crossFileResolved, 1);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, "llm-to-exec");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
