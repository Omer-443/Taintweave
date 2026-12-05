---
name: day1-benchmark
description: "Runs the Day-1 falsification benchmark comparing the engine or Semgrep CE rules against the 8 seeded LLM taint fixtures. Do not use for unit testing individual AST helpers."
---
# Day-1 Benchmark Protocol
1. Execute Semgrep CE with custom rules against `fixtures/day1/` and parse counts for `caught`, `missed`, and `false_positive`.
2. Run the local TypeScript engine against the same 8 fixtures.
3. Output a compact Markdown comparison table (Fixture | Expected | Semgrep CE | Local Engine | Notes).
4. Flag any discrepancy on Fixture 8 (`z.string()` trap) or Fixture 6 (1-hop `.js` -> `.ts` import + unresolved alias).