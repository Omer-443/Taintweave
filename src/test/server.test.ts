import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type http from "node:http";
import { createAppServer, deterministicExplain } from "../server.js";

describe("llm-flow-guard web server", () => {
  let server: http.Server;
  let baseUrl: string;
  const originalGroqKey = process.env.GROQ_API_KEY;

  before(async () => {
    delete process.env.GROQ_API_KEY;
    server = createAppServer();
    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address();
    if (!addr || typeof addr === "string") {
      throw new Error("Unexpected server address");
    }
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    if (originalGroqKey !== undefined) {
      process.env.GROQ_API_KEY = originalGroqKey;
    }
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  });

  it("returns ok on GET /health", async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.equal(res.status, 200);
    const data = (await res.json()) as {
      ok: boolean;
      service: string;
      groqConfigured: boolean;
    };
    assert.equal(data.ok, true);
    assert.equal(data.service, "llm-flow-guard");
    assert.equal(data.groqConfigured, false);
  });

  it("scans submitted TypeScript snippet on POST /api/scan", async () => {
    const code = `
      import OpenAI from "openai";
      import { exec } from "node:child_process";
      const openai = new OpenAI();
      export async function run(prompt: string) {
        const res = await openai.chat.completions.create({
          model: "gpt-4o-mini",
          messages: [{ role: "user", content: prompt }]
        });
        const cmd = res.choices[0].message.content;
        exec(cmd);
      }
    `;
    const res = await fetch(`${baseUrl}/api/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        files: [{ name: "agent.ts", content: code }],
        minConfidence: "low"
      })
    });
    assert.equal(res.status, 200);
    const data = (await res.json()) as {
      result: { findings: Array<{ ruleId: string }>; coverage: { filesScanned: number } };
      sarif: { version: string };
    };
    assert.equal(data.result.coverage.filesScanned, 1);
    assert.ok(data.result.findings.some((f) => f.ruleId === "llm-to-exec"));
    assert.equal(data.sarif.version, "2.1.0");
  });

  it("rejects >10 files on POST /api/scan", async () => {
    const files = Array.from({ length: 11 }, (_, i) => ({
      name: `f${i}.ts`,
      content: "export const x = 1;"
    }));
    const res = await fetch(`${baseUrl}/api/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ files })
    });
    assert.equal(res.status, 400);
  });

  it("returns deterministic fallback on POST /api/explain when GROQ_API_KEY is unset", async () => {
    const res = await fetch(`${baseUrl}/api/explain`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        finding: {
          ruleId: "llm-to-sql",
          severity: "error",
          confidence: "high",
          message: "SQL injection",
          file: "app.ts",
          line: 10,
          column: 5,
          sourceKind: "anthropic.messages.create",
          sink: "db.query",
          hops: ["anthropic.messages.create", "userId", "db.query"]
        }
      })
    });
    assert.equal(res.status, 200);
    const data = (await res.json()) as {
      configured: boolean;
      source: string;
      status: string;
      explanation: string;
    };
    assert.equal(data.configured, false);
    assert.equal(data.source, "fallback");
    assert.equal(data.status, "not_configured");
    assert.match(data.explanation, /parameterized queries/i);
  });

  it("formats deterministicExplain for all rules", () => {
    const text = deterministicExplain({
      ruleId: "llm-to-html",
      severity: "warning",
      confidence: "high",
      message: "XSS",
      file: "ui.tsx",
      line: 4,
      column: 2,
      sourceKind: "streamText",
      sink: "innerHTML",
      hops: ["streamText", "innerHTML"]
    });
    assert.match(text, /DOMPurify\.sanitize/);
  });
});
