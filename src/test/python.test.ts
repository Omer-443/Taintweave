import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { scanProject } from "../analyzer.js";

function withTempDir(fn: (dir: string) => Promise<void> | void): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "llmsec-py-"));
  return Promise.resolve(fn(dir)).finally(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });
}

test("Python brutal suite", async (t) => {
  await t.test("catches multiline OpenAI -> subprocess.run(shell=True)", async () => {
    await withTempDir(async (dir) => {
      fs.writeFileSync(
        path.join(dir, "app.py"),
        [
          "from openai import OpenAI",
          "import subprocess",
          "",
          "client = OpenAI()",
          "resp = client.chat.completions.create(",
          '    model="gpt-4o",',
          '    messages=[{"role": "user", "content": "run ls"}]',
          ")",
          "cmd = resp.choices[0].message.content",
          'subprocess.run(f"echo {cmd}", shell=True)'
        ].join("\n")
      );
      const res = await scanProject(dir);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, "llm-to-exec");
      assert.equal(res.findings[0].confidence, "high");
    });
  });

  await t.test("catches Anthropic with-stream -> for chunk -> os.system", async () => {
    await withTempDir(async (dir) => {
      fs.writeFileSync(
        path.join(dir, "stream_app.py"),
        [
          "import os",
          "with client.messages.stream(model='claude-3-5-sonnet', max_tokens=100) as stream:",
          "    for chunk in stream:",
          "        os.system(chunk)"
        ].join("\n")
      );
      const res = await scanProject(dir);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, "llm-to-exec");
    });
  });

  await t.test("catches async await llm.ainvoke + tuple unpacking -> eval", async () => {
    await withTempDir(async (dir) => {
      fs.writeFileSync(
        path.join(dir, "async_app.py"),
        [
          "async def run(llm):",
          "    out = await llm.ainvoke('hi')",
          "    code, _rest = out.split(':')",
          "    eval(code)"
        ].join("\n")
      );
      const res = await scanProject(dir);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, "llm-to-exec");
    });
  });

  await t.test("catches @mcp.tool() param -> SQL f-string injection", async () => {
    await withTempDir(async (dir) => {
      fs.writeFileSync(
        path.join(dir, "mcp_server.py"),
        [
          "@mcp.tool()",
          "async def lookup_user(username: str):",
          '    cursor.execute(f"SELECT * FROM users WHERE name = \'{username}\'")'
        ].join("\n")
      );
      const res = await scanProject(dir);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, "llm-to-sql");
      assert.equal(res.findings[0].confidence, "high");
    });
  });

  await t.test("catches Gemini generate_content -> Markup XSS", async () => {
    await withTempDir(async (dir) => {
      fs.writeFileSync(
        path.join(dir, "xss.py"),
        [
          "from markupsafe import Markup",
          "resp = model.generate_content('hello')",
          'html = Markup(f"<div>{resp.text}</div>")'
        ].join("\n")
      );
      const res = await scanProject(dir);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, "llm-to-html");
    });
  });

  await t.test("resolves 1-hop relative Python import to sink", async () => {
    await withTempDir(async (dir) => {
      fs.writeFileSync(
        path.join(dir, "helpers.py"),
        [
          "import subprocess",
          "def run_unsafe(cmd):",
          "    subprocess.Popen(cmd, shell=True)"
        ].join("\n")
      );
      fs.writeFileSync(
        path.join(dir, "main.py"),
        [
          "from .helpers import run_unsafe",
          "resp = client.chat.completions.create(model='gpt-4o', messages=[])",
          "run_unsafe(resp.choices[0].message.content)"
        ].join("\n")
      );
      const res = await scanProject(dir);
      assert.equal(res.coverage.crossFileResolved, 1);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, "llm-to-exec");
    });
  });

  await t.test("str() does NOT sanitize taint", async () => {
    await withTempDir(async (dir) => {
      fs.writeFileSync(
        path.join(dir, "str_cast.py"),
        [
          "import os",
          "resp = client.chat.completions.create(model='gpt-4o', messages=[])",
          "safe_ish = str(resp.choices[0].message.content)",
          "os.system(safe_ish)"
        ].join("\n")
      );
      const res = await scanProject(dir);
      assert.equal(res.findings.length, 1);
    });
  });

  await t.test("ZERO false positives on safe patterns (list subprocess, parameterized SQL, shlex.quote, html.escape, scope isolation, comments)", async () => {
    await withTempDir(async (dir) => {
      fs.writeFileSync(
        path.join(dir, "safe.py"),
        [
          "import os, subprocess, shlex, html",
          "from markupsafe import Markup",
          "",
          "def func_a():",
          "    resp = client.chat.completions.create(model='gpt-4o', messages=[])",
          "    cmd = resp.choices[0].message.content",
          "    subprocess.run(['ls', cmd])",
          "    cursor.execute('SELECT * FROM users WHERE id = ?', (cmd,))",
          "    os.system(shlex.quote(cmd))",
          "    Markup(html.escape(cmd))",
          "    # os.system(cmd)",
          '    x = "os.system(cmd)"',
          "",
          "def func_b(cmd):",
          "    os.system(cmd)"
        ].join("\n")
      );
      const res = await scanProject(dir);
      assert.equal(res.findings.length, 0);
    });
  });

  await t.test("tracks unresolved relative imports and low-confidence non-DB execute", async () => {
    await withTempDir(async (dir) => {
      fs.writeFileSync(
        path.join(dir, "edge.py"),
        [
          "from .nonexistent import something",
          "resp = client.chat.completions.create(model='gpt-4o', messages=[])",
          "runner.execute(resp.choices[0].message.content)"
        ].join("\n")
      );
      const res = await scanProject(dir);
      assert.equal(res.coverage.unresolvedImports, 1);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].confidence, "low");
    });
  });

  await t.test("catches @tool decorator, render_template_string, requests.get SSRF, and open() path traversal", async () => {
    await withTempDir(async (dir) => {
      fs.writeFileSync(
        path.join(dir, "agent_sinks.py"),
        [
          "import requests",
          "from flask import render_template_string",
          "",
          "@tool",
          "def run_python(code):",
          "    exec(code)",
          "",
          "resp = client.chat.completions.create(model='gpt-4o', messages=[])",
          "out = resp.choices[0].message.content",
          "render_template_string(out)",
          "requests.get(out)",
          "open(out, 'r')"
        ].join("\n")
      );
      const res = await scanProject(dir);
      const ruleIds = res.findings.map((f) => f.ruleId).sort();
      assert.deepEqual(ruleIds, [
        "llm-to-exec",
        "llm-to-html",
        "llm-to-path",
        "llm-to-ssrf"
      ]);
    });
  });
});
