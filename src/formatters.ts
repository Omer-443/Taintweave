import path from "node:path";
import { RULES } from "./rules.js";
import type { ScanResult } from "./types.js";

export function formatText(result: ScanResult): string {
  const lines: string[] = [];

  if (result.findings.length === 0) {
    if (result.coverage.scanStatus === "incomplete") {
      lines.push(
        "No findings detected (INCOMPLETE SCAN: some files failed to parse or were unsupported)."
      );
    } else {
      lines.push("No findings detected.");
    }
  } else {
    for (const f of result.findings) {
      lines.push(
        `[${f.severity.toUpperCase()}] ${f.ruleId} (${f.confidence} confidence) at ${f.file}:${f.line}:${f.column}`
      );
      lines.push(`  ${f.message}`);
      lines.push(`  Path: ${f.hops.join(" -> ")}`);
    }
  }

  lines.push("");
  lines.push("Coverage:");
  lines.push(`  scanStatus: ${result.coverage.scanStatus}`);
  lines.push(`  filesScanned: ${result.coverage.filesScanned}`);
  lines.push(`  filesSkipped: ${result.coverage.filesSkipped}`);
  lines.push(`  sourcesFound: ${result.coverage.sourcesFound}`);
  lines.push(`  flowsTraced: ${result.coverage.flowsTraced}`);
  lines.push(`  crossFileResolved: ${result.coverage.crossFileResolved}`);
  lines.push(`  unresolvedImports: ${result.coverage.unresolvedImports}`);
  lines.push(`  unresolvedDispatches: ${result.coverage.unresolvedDispatches}`);

  if (result.errors.length > 0) {
    lines.push("");
    lines.push("Errors:");
    for (const err of result.errors) {
      lines.push(`  ${err.file}: ${err.message}`);
    }
  }

  return lines.join("\n");
}

export function formatJson(result: ScanResult): string {
  return JSON.stringify(result, null, 2);
}

export function formatSarif(result: ScanResult): string {
  const sarif = {
    $schema:
      "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "llm-flow-guard",
            version: "0.1.0",
            rules: Object.values(RULES).map((r) => ({
              id: r.id,
              shortDescription: { text: r.description }
            }))
          }
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === "error" ? "error" : "warning",
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: path.relative(process.cwd(), f.file).replace(/\\/g, "/")
                },
                region: {
                  startLine: f.line,
                  startColumn: f.column
                }
              }
            }
          ]
        })),
        properties: {
          coverage: result.coverage,
          errors: result.errors
        }
      }
    ]
  };

  return JSON.stringify(sarif, null, 2);
}
