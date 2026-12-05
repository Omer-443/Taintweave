#!/usr/bin/env node
import { scanProject } from "./analyzer.js";
import { formatJson, formatSarif, formatText } from "./formatters.js";

type OutputFormat = "text" | "json" | "sarif";
type MinConfidence = "high" | "low";

function parseArgs(argv: string[]): {
  targetDir: string;
  format: OutputFormat;
  minConfidence: MinConfidence;
} {
  const args = argv.slice(2);
  if (args.length === 0 || args[0] !== "scan") {
    throw new Error(
      "Usage: llm-flow-guard scan <dir> [--format text|json|sarif] [--min-confidence high|low]"
    );
  }

  let targetDir = ".";
  let format: OutputFormat = "text";
  let minConfidence: MinConfidence = "low";

  for (let i = 1; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--format") {
      const next = args[++i];
      if (next !== "text" && next !== "json" && next !== "sarif") {
        throw new Error(`Invalid format: ${next}. Expected text, json, or sarif.`);
      }
      format = next;
    } else if (arg === "--min-confidence") {
      const next = args[++i];
      if (next !== "high" && next !== "low") {
        throw new Error(`Invalid min-confidence: ${next}. Expected high or low.`);
      }
      minConfidence = next;
    } else if (!arg.startsWith("-")) {
      targetDir = arg;
    }
  }

  return { targetDir, format, minConfidence };
}

async function main(): Promise<void> {
  try {
    const { targetDir, format, minConfidence } = parseArgs(process.argv);
    const rawResult = await scanProject(targetDir);
    const result =
      minConfidence === "high"
        ? {
            ...rawResult,
            findings: rawResult.findings.filter((f) => f.confidence === "high")
          }
        : rawResult;

    if (format === "json") {
      console.log(formatJson(result));
    } else if (format === "sarif") {
      console.log(formatSarif(result));
    } else {
      console.log(formatText(result));
    }

    if (
      (result.errors.length > 0 || result.coverage.scanStatus === "incomplete") &&
      result.findings.length === 0
    ) {
      process.exitCode = 2;
      return;
    }

    process.exitCode = result.findings.length > 0 ? 1 : 0;
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 2;
  }
}

void main();
