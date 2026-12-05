---
trigger: model_decision
description: "Apply when modifying package.json, CLI entrypoints, tsconfig.json, or SARIF/JSON output formatters."
---
# npm Package & CLI Standards
1. Dual export: Provide both `bin` CLI (`npx <pkg> scan <dir>`) and typed programmatic `exports` (`scanProject`).
2. Exit codes: `0` = clean, `1` = findings detected, `2` = fatal parse/config error.
3. SARIF output must conform to SARIF v2.1.0 schema with exact file URI, startLine, and startColumn.