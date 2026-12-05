---
name: add-sdk-model
description: "Adds a new LLM SDK source or sink definition to the analyzer with unit and fixture tests. Do not use for refactoring core taint traversal logic."
---
# Adding an SDK Source/Sink Model
1. Read `references/schema-spec.md` before modifying YAML or extractor definitions.
2. Add the declarative source/sink entry with exact property access paths (e.g., `choices[0].message.content`).
3. Create 1 positive taint fixture and 1 true-negative sanitized fixture in `fixtures/sdk/`.
4. Run `npx vitest run tests/sdk.test.ts` to verify zero regressions.