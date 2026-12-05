export type Confidence = "high" | "low";

export type RuleId =
  | "llm-to-exec"
  | "llm-to-sql"
  | "llm-to-html"
  | "llm-to-path"
  | "llm-to-ssrf";

export interface TaintState {
  tainted: boolean;
  sourceKind: string;
  hops: string[];
  confidence: Confidence;
}

export interface Finding {
  ruleId: RuleId;
  severity: "error" | "warning";
  confidence: Confidence;
  message: string;
  file: string;
  line: number;
  column: number;
  sourceKind: string;
  sink: string;
  hops: string[];
}

export interface CoverageReport {
  filesScanned: number;
  filesSkipped: number;
  scanStatus: "complete" | "incomplete";
  sourcesFound: number;
  flowsTraced: number;
  crossFileResolved: number;
  unresolvedImports: number;
  unresolvedDispatches: number;
}

export interface ScanError {
  file: string;
  message: string;
}

export interface ScanResult {
  findings: Finding[];
  coverage: CoverageReport;
  errors: ScanError[];
}
