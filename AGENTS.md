# Shared Agent Instructions

These instructions apply to both OpenAI Codex and Google Antigravity (Gemini) when working in this repository.

## Project context

- Project: AI-Powered Email Threat Detection (Email-Threat, SIH 2026 PS26106).
- Phase 1 and Phase 2 are completed and pushed.
- Expected working branch: `hansika-deployment`.
- Python virtual environment: `.venv`.
- Full test command from the repository root (PowerShell): `.\.venv\Scripts\python.exe -m unittest discover -s tests`.

## Agent responsibilities and file ownership

- Antigravity with Gemini is the primary implementation agent.
- Codex is the independent, read-only reviewer, test runner, and release assistant.
- The reviewer must remain read-only. Do not let the reviewer modify project files.
- Only one agent may have write permission at a time. Never have both agents edit the same files simultaneously.
- For implementation work, Antigravity is the sole writer by default. Before a handoff, the writer must stop editing; the reviewer then inspects the resulting working tree read-only.
- Agents must inspect the existing code and relevant tests before proposing changes.
- Explain implementation decisions in beginner-friendly language.

## Project safety

- Preserve all approved Phase 1 and Phase 2 behavior.
- Never inspect, modify, delete, stage, or commit `attachment_parser_diff.txt`.
- Never change `src/email_parser.py` without the user's explicit approval.
- Do not introduce dependencies without explaining why and obtaining approval.
- Never weaken authentication, security checks, or threat detection to make tests pass.
- Never silently invent evidence or substitute unsupported default values.
- Never claim tests passed unless they were actually run; report failures and environment limitations honestly.
- Do not make unrelated refactors.
- Do not execute email attachments or suspicious files.

## Git safety

- Never automatically stage, commit, push, reset, rebase, merge, force-push, or otherwise change Git state.
- Obtain the user's explicit approval before any Git state-changing operation.
- Never use `git add .`, `git add -A`, or `git commit -a`.
- Before requesting approval for a Git operation, inspect and report the exact Git status and complete relevant diff. Stage only explicitly approved paths.

## Implementation workflow

1. Understand the task and inspect relevant existing files and tests.
2. Explain the proposed approach and scope before implementation.
3. Implement only changes the user approved.
4. Run focused tests.
5. Run the complete test suite.
6. Run `git diff --check`.
7. Review for security issues, regressions, and unintended changes.
8. Report changed files, test commands and results, and remaining risks.
