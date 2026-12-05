---
trigger: model_decision
description: "Apply when creating or editing AST traversal, taint propagation, import resolution, or rules in src/."
---
# AST & Taint Architecture Rules
1. Parse `.ts`, `.tsx`, `.js`, and `.jsx` cleanly with `@babel/parser` (`sourceType: "module"` and plugins `["typescript", "jsx"]`).
2. Model taint state per scope/binding: `{ tainted: boolean, sourceKind: string, hops: string[], confidence: "high" | "low" }`.
3. Propagate taint across `VariableDeclarator`, `AssignmentExpression`, `ObjectPattern`/`ArrayPattern` destructuring, `AwaitExpression`, and `ForOfStatement` (`await: true`).
4. For 1-hop imports (`import { x } from "./helper.js"`), resolve `./helper.ts` or `./helper.js` relative to the current file and inspect exported functions/values without recursing past depth 1.
5. Never treat `execFile(..., [taintedArg])` or `z.string().parse(tainted)` as a safe sanitizer.