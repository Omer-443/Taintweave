import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { scanProject } from "../analyzer.js";

test("Brutal real-world & adversarial suite", async (t) => {
  await t.test("real-repo chat-to-your-database detects implicit createSqlAgent llm-to-sql", async () => {
    const repoDir = path.resolve(process.cwd(), "fixtures/real-repos/chat-to-your-database");
    const res = await scanProject(repoDir);
    assert.ok(res.coverage.sourcesFound >= 1);
    assert.ok(res.findings.some((f) => f.ruleId === "llm-to-sql" && f.sink === "createSqlAgent"));
  });

  await t.test("resolves JSONC tsconfig.json with trailing commas and comments", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "llmsec-jsonc-"));
    try {
      fs.writeFileSync(
        path.join(dir, "tsconfig.json"),
        `{
          // Next.js style JSONC
          "compilerOptions": {
            "baseUrl": ".",
            "paths": {
              "@/*": ["./src/*"],
            },
          },
        }`
      );
      fs.mkdirSync(path.join(dir, "src", "lib"), { recursive: true });
      fs.writeFileSync(
        path.join(dir, "src", "lib", "execHelper.ts"),
        `import { exec } from "node:child_process"; export function run(c: string) { exec(c); }`
      );
      fs.writeFileSync(
        path.join(dir, "src", "app.ts"),
        `import { run } from "@/lib/execHelper";
         const { text } = await generateText({ model, prompt: "hi" });
         run(text);`
      );
      const res = await scanProject(dir);
      assert.equal(res.coverage.crossFileResolved, 1);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, "llm-to-exec");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  await t.test("tracks arbitrary variable names via constructor binding (new ChatOpenAI)", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "llmsec-ctor-"));
    try {
      fs.writeFileSync(
        path.join(dir, "ctor.ts"),
        `const x = new ChatOpenAI({ temperature: 0 });
         const out = await x.call({ input: "hi" });
         eval(out);`
      );
      const res = await scanProject(dir);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, "llm-to-exec");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  await t.test("clears taint on reassignment to safe literal", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "llmsec-reassign-"));
    try {
      fs.writeFileSync(
        path.join(dir, "reassign.ts"),
        `import { exec } from "node:child_process";
         let { text } = await generateText({ model, prompt: "hi" });
         text = "echo safe";
         exec(text);`
      );
      const res = await scanProject(dir);
      assert.equal(res.findings.length, 0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  await t.test("resolves Python absolute package imports (from services.runner import run_cmd)", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "llmsec-pyabs-"));
    try {
      fs.mkdirSync(path.join(dir, "services"), { recursive: true });
      fs.writeFileSync(
        path.join(dir, "services", "runner.py"),
        `import os\ndef run_cmd(c):\n    os.system(c)\n`
      );
      fs.writeFileSync(
        path.join(dir, "main.py"),
        `from services.runner import run_cmd\nresp = client.chat.completions.create(model="gpt-4o", messages=[])\nrun_cmd(resp.choices[0].message.content)\n`
      );
      const res = await scanProject(dir);
      assert.equal(res.coverage.crossFileResolved, 1);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, "llm-to-exec");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  await t.test("reports incomplete scan when only unsupported files exist", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "llmsec-unsup-"));
    try {
      fs.writeFileSync(path.join(dir, "main.go"), "package main\nfunc main() {}\n");
      const res = await scanProject(dir);
      assert.equal(res.coverage.filesScanned, 0);
      assert.equal(res.coverage.filesSkipped, 1);
      assert.equal(res.coverage.scanStatus, "incomplete");
      assert.equal(res.findings.length, 0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  await t.test("reports incomplete scan on TS syntax error", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "llmsec-parseerr-"));
    try {
      fs.writeFileSync(path.join(dir, "broken.ts"), "const x = (;\n");
      const res = await scanProject(dir);
      assert.equal(res.errors.length, 1);
      assert.equal(res.coverage.scanStatus, "incomplete");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  await t.test("Python: clears taint on safe literal reassignment and catches builtin exec()", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "llmsec-py-exec-"));
    try {
      fs.writeFileSync(
        path.join(dir, "app.py"),
        `resp = client.chat.completions.create(model="gpt-4o", messages=[])\nout = resp.choices[0].message.content\nexec(out)\nout = "safe_literal"\nimport os\nos.system(out)\n`
      );
      const res = await scanProject(dir);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, "llm-to-exec");
      assert.equal(res.findings[0].line, 3);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  await t.test("TS: catches nested destructuring -> exec and innerHTML assignment vs DOMPurify", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "llmsec-ts-brutal-"));
    try {
      fs.writeFileSync(
        path.join(dir, "app.ts"),
        `import { generateText } from "ai";\nimport { exec } from "node:child_process";\nimport DOMPurify from "dompurify";\nasync function run(el: HTMLElement) {\n  const { text: { cmd } } = await generateText({ model: {} as any, prompt: "hi" }) as any;\n  exec(cmd);\n  el.innerHTML = cmd;\n  el.innerHTML = DOMPurify.sanitize(cmd);\n}\n`
      );
      const res = await scanProject(dir);
      const rules = res.findings.map((f) => f.ruleId).sort();
      assert.deepEqual(rules, ["llm-to-exec", "llm-to-html"]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
