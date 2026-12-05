const MAX_FILES = 10;
const MAX_TOTAL_BYTES = 250 * 1024;

const SAMPLES = {
  "llm-to-exec": {
    filename: "exec-agent.ts",
    code: `import OpenAI from "openai";
import { exec } from "node:child_process";

const openai = new OpenAI();

export async function runTool(userPrompt: string) {
  const res = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: userPrompt }]
  });
  const cmd = res.choices[0].message.content ?? "";
  exec(cmd);
}`
  },
  "llm-to-sql": {
    filename: "sql-agent.ts",
    code: `import Anthropic from "@anthropic-ai/sdk";

const client = new Anthropic();

export async function lookupUser(db: { query: (sql: string) => unknown }, prompt: string) {
  const msg = await client.messages.create({
    model: "claude-3-5-sonnet-latest",
    max_tokens: 256,
    messages: [{ role: "user", content: prompt }]
  });
  const userId = msg.content[0].text;
  return db.query(\`SELECT * FROM users WHERE id = '\${userId}'\`);
}`
  },
  "llm-to-html": {
    filename: "render-output.tsx",
    code: `import { streamText } from "ai";

export async function renderSummary(prompt: string, container: HTMLElement) {
  const result = await streamText({
    model: {} as never,
    prompt
  });
  let html = "";
  for await (const chunk of result.textStream) {
    html += chunk;
  }
  container.innerHTML = html;
}`
  },
  "zod-trap": {
    filename: "zod-trap.ts",
    code: `import OpenAI from "openai";
import { z } from "zod";
import { execSync } from "node:child_process";

const openai = new OpenAI();
const CmdSchema = z.string();

export async function runValidated(prompt: string) {
  const res = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: prompt }]
  });
  const parsed = CmdSchema.parse(res.choices[0].message.content);
  execSync(parsed);
}`
  },
  "clean-safe": {
    filename: "safe-agent.ts",
    code: `import OpenAI from "openai";
import { execFile } from "node:child_process";

const openai = new OpenAI();
const ALLOWED = new Set(["status", "version"]);

export async function runSafe(db: { query: (sql: string, params: unknown[]) => unknown }, prompt: string) {
  const res = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: prompt }]
  });
  const action = res.choices[0].message.content ?? "";
  if (ALLOWED.has(action)) {
    execFile("git", [action]);
  }
  return db.query("SELECT * FROM logs WHERE action = $1", [action]);
}`
  }
};

let activeMode = "snippet";
let uploadedFiles = [];
let lastScanPayload = null;
let backendOnline = false;

const els = {
  backendStatus: document.getElementById("backendStatus"),
  sampleSelect: document.getElementById("sampleSelect"),
  minConfidence: document.getElementById("minConfidence"),
  runScanBtn: document.getElementById("runScanBtn"),
  filenameInput: document.getElementById("filenameInput"),
  codeInput: document.getElementById("codeInput"),
  fileInput: document.getElementById("fileInput"),
  fileList: document.getElementById("fileList"),
  snippetMode: document.getElementById("snippetMode"),
  uploadMode: document.getElementById("uploadMode"),
  githubMode: document.getElementById("githubMode"),
  githubUrlInput: document.getElementById("githubUrlInput"),
  diagnosticBanner: document.getElementById("diagnosticBanner"),
  findingsContainer: document.getElementById("findingsContainer"),
  copyJsonBtn: document.getElementById("copyJsonBtn"),
  downloadJsonBtn: document.getElementById("downloadJsonBtn"),
  copySarifBtn: document.getElementById("copySarifBtn"),
  downloadSarifBtn: document.getElementById("downloadSarifBtn"),
  statFiles: document.getElementById("statFiles"),
  statSources: document.getElementById("statSources"),
  statFlows: document.getElementById("statFlows"),
  statCrossFile: document.getElementById("statCrossFile"),
  statUnresolvedImports: document.getElementById("statUnresolvedImports"),
  statUnresolvedDispatches: document.getElementById("statUnresolvedDispatches")
};

function showBanner(msg, isError = false) {
  els.diagnosticBanner.textContent = msg;
  els.diagnosticBanner.classList.remove("hidden", "error");
  if (isError) els.diagnosticBanner.classList.add("error");
}

function hideBanner() {
  els.diagnosticBanner.classList.add("hidden");
}

function loadSample(key) {
  const sample = SAMPLES[key];
  if (!sample) return;
  els.filenameInput.value = sample.filename;
  els.codeInput.value = sample.code;
}

async function checkHealth() {
  try {
    const res = await fetch("/health", { cache: "no-store" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    backendOnline = true;
    els.backendStatus.textContent = data.groqConfigured
      ? "Backend Online · Groq Ready"
      : "Backend Online · Deterministic Explain";
    els.backendStatus.classList.add("ok");
    els.backendStatus.classList.remove("offline");
  } catch {
    backendOnline = false;
    els.backendStatus.textContent = "Offline / Degraded Mode";
    els.backendStatus.classList.add("offline");
    els.backendStatus.classList.remove("ok");
  }
}

function offlineHeuristicScan(files) {
  const findings = [];
  let sourcesFound = 0;
  for (const file of files) {
    const lines = file.content.split(/\r?\n/);
    const hasSource = /(chat\.completions\.create|messages\.create|generateText|streamText|server\.tool)/.test(
      file.content
    );
    if (hasSource) sourcesFound++;
    lines.forEach((line, idx) => {
      if (/\b(exec|execSync|spawn)\s*\(/.test(line) && !/ALLOWED/.test(file.content)) {
        findings.push({
          ruleId: "llm-to-exec",
          severity: "error",
          confidence: "low",
          message: "Offline heuristic: potential LLM output reaching command execution.",
          file: file.name,
          line: idx + 1,
          column: 1,
          sourceKind: "heuristic-source",
          sink: "exec",
          hops: ["heuristic-source", "exec"]
        });
      }
      if (/\.query\s*\(\s*`[^`]*\$\{/.test(line)) {
        findings.push({
          ruleId: "llm-to-sql",
          severity: "error",
          confidence: "low",
          message: "Offline heuristic: template literal interpolation in SQL query.",
          file: file.name,
          line: idx + 1,
          column: 1,
          sourceKind: "heuristic-source",
          sink: "db.query",
          hops: ["heuristic-source", "db.query"]
        });
      }
      if (/(innerHTML\s*=|dangerouslySetInnerHTML)/.test(line) && !/DOMPurify\.sanitize/.test(line)) {
        findings.push({
          ruleId: "llm-to-html",
          severity: "warning",
          confidence: "low",
          message: "Offline heuristic: unsafe HTML assignment without DOMPurify.sanitize.",
          file: file.name,
          line: idx + 1,
          column: 1,
          sourceKind: "heuristic-source",
          sink: "innerHTML",
          hops: ["heuristic-source", "innerHTML"]
        });
      }
    });
  }
  return {
    result: {
      findings,
      coverage: {
        filesScanned: files.length,
        sourcesFound,
        flowsTraced: findings.length,
        crossFileResolved: 0,
        unresolvedImports: 0,
        unresolvedDispatches: 0
      },
      errors: []
    },
    sarif: null
  };
}

function renderResults(payload) {
  lastScanPayload = payload;
  const { result, sarif } = payload;
  const c = result.coverage;

  els.statFiles.textContent = String(c.filesScanned);
  els.statSources.textContent = String(c.sourcesFound);
  els.statFlows.textContent = String(c.flowsTraced);
  els.statCrossFile.textContent = String(c.crossFileResolved);
  els.statUnresolvedImports.textContent = String(c.unresolvedImports);
  els.statUnresolvedDispatches.textContent = String(c.unresolvedDispatches);

  els.copyJsonBtn.disabled = false;
  els.downloadJsonBtn.disabled = false;
  els.copySarifBtn.disabled = !sarif;
  els.downloadSarifBtn.disabled = !sarif;

  if (!result.findings.length) {
    els.findingsContainer.innerHTML =
      '<p class="empty-state">✅ No tainted flows detected for the selected confidence threshold.</p>';
    return;
  }

  els.findingsContainer.innerHTML = "";
  result.findings.forEach((f, idx) => {
    const card = document.createElement("div");
    card.className = `finding-card ${f.confidence}`;
    card.innerHTML = `
      <div class="finding-head">
        <div class="finding-title">
          <strong>${escapeHtml(f.ruleId)}</strong>
          <span class="badge ${f.confidence}">${escapeHtml(f.confidence)}</span>
          <span>${escapeHtml(f.file)}:${f.line}:${f.column}</span>
        </div>
        <button class="btn secondary explain-btn" data-index="${idx}">Explain Fix</button>
      </div>
      <div class="finding-meta">
        <div>Source: <code>${escapeHtml(f.sourceKind)}</code></div>
        <div>Sink: <code>${escapeHtml(f.sink)}</code></div>
      </div>
      <div class="hops">${escapeHtml((f.hops || []).join(" → "))}</div>
      <div class="explain-box hidden" id="explain-${idx}"></div>
    `;
    els.findingsContainer.appendChild(card);
  });

  document.querySelectorAll(".explain-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const idx = Number(btn.getAttribute("data-index"));
      const finding = result.findings[idx];
      const box = document.getElementById(`explain-${idx}`);
      btn.disabled = true;
      btn.textContent = "Explaining…";
      box.classList.remove("hidden");
      box.textContent = "Generating remediation guidance…";

      try {
        const code = activeMode === "snippet" ? els.codeInput.value : "";
        const res = await fetch("/api/explain", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ finding, code })
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        const label =
          data.source === "groq"
            ? `AI Explanation (${data.model})`
            : `Deterministic Fallback (${data.status})`;
        box.innerHTML = `<div class="explain-meta">${escapeHtml(label)}${data.error ? " — " + escapeHtml(data.error) : ""}</div>${escapeHtml(data.explanation)}`;
      } catch {
        box.innerHTML = `<div class="explain-meta">Offline Deterministic Fallback</div>Rule ${escapeHtml(finding.ruleId)}: validate/allowlist untrusted LLM output or use parameterized/sanitized APIs before ${escapeHtml(finding.sink)}.`;
      } finally {
        btn.disabled = false;
        btn.textContent = "Explain Fix";
      }
    });
  });
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function runScan() {
  hideBanner();
  const minConfidence = els.minConfidence.value;

  if (activeMode === "github") {
    const url = els.githubUrlInput.value.trim();
    if (!url) {
      showBanner("Please enter a GitHub repository URL.", true);
      return;
    }
    els.runScanBtn.disabled = true;
    els.runScanBtn.textContent = "Cloning & Scanning…";
    try {
      const res = await fetch("/api/scan-github", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, minConfidence })
      });
      const data = await res.json();
      if (!res.ok) {
        showBanner(data.error || `GitHub scan failed (HTTP ${res.status})`, true);
        return;
      }
      if (data.truncated) {
        showBanner(`Scanned ${data.filesScanned} files from ${data.repo} (limit reached; remaining files skipped).`, false);
      }
      renderResults(data);
    } catch {
      showBanner("Backend unavailable — GitHub repo scanning requires the server to be running.", true);
    } finally {
      els.runScanBtn.disabled = false;
      els.runScanBtn.textContent = "Run Scan";
    }
    return;
  }

  const files =
    activeMode === "snippet"
      ? [{ name: els.filenameInput.value.trim() || "snippet.ts", content: els.codeInput.value }]
      : uploadedFiles;

  if (!files.length || (activeMode === "snippet" && !files[0].content.trim())) {
    showBanner("Please provide code or select at least one file to scan.", true);
    return;
  }

  els.runScanBtn.disabled = true;
  els.runScanBtn.textContent = "Scanning…";

  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ files, minConfidence })
    });
    const data = await res.json();
    if (!res.ok) {
      showBanner(data.error || `Scan failed (HTTP ${res.status})`, true);
      return;
    }
    renderResults(data);
  } catch {
    showBanner(
      "Backend unavailable — running offline heuristic fallback. For full AST taint analysis, start the server or run `npx llm-flow-guard scan <dir>`.",
      false
    );
    renderResults(offlineHeuristicScan(files));
  } finally {
    els.runScanBtn.disabled = false;
    els.runScanBtn.textContent = "Run Scan";
  }
}

document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    tab.classList.add("active");
    activeMode = tab.getAttribute("data-mode");
    els.snippetMode.classList.toggle("hidden", activeMode !== "snippet");
    els.uploadMode.classList.toggle("hidden", activeMode !== "upload");
    els.githubMode.classList.toggle("hidden", activeMode !== "github");
  });
});

els.sampleSelect.addEventListener("change", () => loadSample(els.sampleSelect.value));
els.runScanBtn.addEventListener("click", runScan);

els.fileInput.addEventListener("change", async (e) => {
  hideBanner();
  const selected = Array.from(e.target.files || []);
  if (selected.length > MAX_FILES) {
    showBanner(`Too many files selected (${selected.length}). Maximum is ${MAX_FILES}.`, true);
    uploadedFiles = [];
    els.fileList.innerHTML = "";
    return;
  }

  let totalBytes = 0;
  const loaded = [];
  for (const file of selected) {
    totalBytes += file.size;
    if (totalBytes > MAX_TOTAL_BYTES) {
      showBanner("Selected files exceed 250 KB total limit.", true);
      uploadedFiles = [];
      els.fileList.innerHTML = "";
      return;
    }
    loaded.push({ name: file.name, content: await file.text() });
  }

  uploadedFiles = loaded;
  els.fileList.innerHTML = loaded
    .map((f) => `<li>${escapeHtml(f.name)} (${(f.content.length / 1024).toFixed(1)} KB)</li>`)
    .join("");
});

function downloadFile(filename, content) {
  const blob = new Blob([content], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

els.copyJsonBtn.addEventListener("click", () => {
  if (lastScanPayload) navigator.clipboard.writeText(JSON.stringify(lastScanPayload.result, null, 2));
});
els.downloadJsonBtn.addEventListener("click", () => {
  if (lastScanPayload) downloadFile("llm-flow-guard-results.json", JSON.stringify(lastScanPayload.result, null, 2));
});
els.copySarifBtn.addEventListener("click", () => {
  if (lastScanPayload?.sarif) navigator.clipboard.writeText(JSON.stringify(lastScanPayload.sarif, null, 2));
});
els.downloadSarifBtn.addEventListener("click", () => {
  if (lastScanPayload?.sarif) downloadFile("llm-flow-guard.sarif.json", JSON.stringify(lastScanPayload.sarif, null, 2));
});

loadSample("llm-to-exec");
checkHealth();
