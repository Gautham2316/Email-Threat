# Agent Handoff

Use this checklist when transferring work between Antigravity (Gemini) and Codex. It supplements `AGENTS.md`; it does not grant permission to edit.

## Handoff rules

- Antigravity is the primary implementation agent. Only one agent may write to project files at a time.
- Antigravity must stop editing and report the resulting files, diff, tests, and limitations before Codex starts review.
- Codex is the independent reviewer, test runner, and release assistant. Review is read-only. If the user explicitly authorizes a specific fix and file scope, Codex must leave reviewer mode and become the sole writer for that fix; Antigravity must remain stopped.
- A handoff document is coordination only. No agent may infer permission to edit from its existence or contents; changes require the user's approval.
- After review, Antigravity must wait. It may resume only after the user understands the findings and approves the next implementation step and scope.
- The user approves Git operations separately. Never stage, commit, push, reset, checkout, rebase, merge, or force-push without explicit approval.

## Implementation-to-review handoff

**Task / scope:**

**Implementation approved by user:**

**Permitted files:**

**Prohibited files:**

**Changed files:**

**Summary of changes:**

**Tests run and results (include exact commands):**

**Known limitations / risks:**

**Review focus:**

**User decisions required:**

**Writer stopped; reviewer may begin read-only review:** Yes / No

## Review results

**Task / scope reviewed:**

**Files reviewed:**

**Findings (severity, file and line, explanation):**

**Tests run and results (include exact commands):**

**Known limitations / unverified areas:**

**Recommended next step:**

**User decisions required before any edits or Git operations:**

**Reviewer remained read-only:** Yes / No
