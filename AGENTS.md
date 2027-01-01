# Repository Guidelines

## Current Repository State

This workspace is currently empty and has no `.git` directory. There are no source files, build manifests, tests, assets, or commit history. Establish the project stack and tooling before adding repository-specific commands or conventions.

## Project Structure & Module Organization

No application structure exists yet. When code is added, keep production source code in a dedicated source directory, automated tests in a separate test tree, and shared static assets under a clearly named assets directory. Keep dependency manifests, build configuration, and contributor documentation at the repository root.

## Build, Test, and Development Commands

No build, test, lint, or development commands are available because no tooling has been configured. Define commands in the selected project manifest or a root `Makefile`, verify that they work from a clean checkout, and document them here. Do not add placeholder commands until their implementations exist.

## Coding Style & Naming Conventions

No formatter, linter, indentation rule, or naming standard has been established. Choose tooling appropriate to the language, commit its configuration, and run it before submitting changes. Use clear, descriptive names for files, functions, components, and tests. Follow the conventions of the selected framework where they exist.

## Testing Guidelines

No testing framework or coverage threshold is configured. Add a framework with the initial implementation and document the exact test command. Name tests after the behavior they verify. Cover core workflows and add regression tests for bug fixes. Define a coverage target only after the project's risk profile is known.

## Commit & Pull Request Guidelines

There is no Git history to derive commit conventions from. Use concise imperative commit subjects and keep unrelated changes separate. Pull requests should explain the problem, summarize the solution, list verification steps, and link related issues. Include screenshots or recordings for visible interface changes.

## Configuration & Secrets

Never commit credentials, private keys, or local environment files. Provide a documented example configuration file for required settings and keep generated build output out of version control.



Behavioral guidelines to reduce common LLM coding mistakes. Merge with project-specific instructions as needed.

**Tradeoff:** These guidelines bias toward caution over speed. For trivial tasks, use judgment.

## 1. Think Before Coding

**Don't assume. Don't hide confusion. Surface tradeoffs.**

Before implementing:
- State your assumptions explicitly. If uncertain, ask.
- If multiple interpretations exist, present them - don't pick silently.
- If a simpler approach exists, say so. Push back when warranted.
- If something is unclear, stop. Name what's confusing. Ask.

## 2. Simplicity First

**Minimum code that solves the problem. Nothing speculative.**

- No features beyond what was asked.
- No abstractions for single-use code.
- No "flexibility" or "configurability" that wasn't requested.
- No error handling for impossible scenarios.
- If you write 200 lines and it could be 50, rewrite it.

Ask yourself: "Would a senior engineer say this is overcomplicated?" If yes, simplify.

## 3. Surgical Changes

**Touch only what you must. Clean up only your own mess.**

When editing existing code:
- Don't "improve" adjacent code, comments, or formatting.
- Don't refactor things that aren't broken.
- Match existing style, even if you'd do it differently.
- If you notice unrelated dead code, mention it - don't delete it.

When your changes create orphans:
- Remove imports/variables/functions that YOUR changes made unused.
- Don't remove pre-existing dead code unless asked.

The test: Every changed line should trace directly to the user's request.

## 4. Goal-Driven Execution

**Define success criteria. Loop until verified.**

Transform tasks into verifiable goals:
- "Add validation" → "Write tests for invalid inputs, then make them pass"
- "Fix the bug" → "Write a test that reproduces it, then make it pass"
- "Refactor X" → "Ensure tests pass before and after"

For multi-step tasks, state a brief plan:
```
1. [Step] → verify: [check]
2. [Step] → verify: [check]
3. [Step] → verify: [check]
```

Strong success criteria let you loop independently. Weak criteria ("make it work") require constant clarification.

---

**These guidelines are working if:** fewer unnecessary changes in diffs, fewer rewrites due to overcomplication, and clarifying questions come before implementation rather than after mistakes.
