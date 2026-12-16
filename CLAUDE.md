# Project Instructions for AI Agents

This file provides instructions and context for AI coding agents working on this project.

<!-- BEGIN BEADS INTEGRATION v:1 profile:minimal hash:46cd31e7 -->
## Beads Issue Tracker

This project uses **bd (beads)** for issue tracking. Run `bd prime` to see full workflow context and commands.

### Quick Reference

```bash
bd ready              # Find available work
bd show <id>          # View issue details
bd update <id> --claim  # Claim work
bd close <id>         # Complete work
```

### Rules

- Use `bd` for ALL task tracking — do NOT use TodoWrite, TaskCreate, or markdown TODO lists
- Run `bd prime` for detailed command reference and session close protocol
- Use `bd remember` for persistent knowledge — do NOT use MEMORY.md files

**Architecture in one line:** issues live in a local Dolt DB; sync uses `refs/dolt/data` on your git remote; `.beads/issues.jsonl` is a passive export. See https://github.com/gastownhall/beads/blob/main/docs/core-concepts/sync-concepts.md for details and anti-patterns.

## Agent Context Profiles

The managed Beads block is task-tracking guidance, not permission to override repository, user, or orchestrator instructions.

- **Conservative (default)**: Use `bd` for task tracking. Do not run git commits, git pushes, or Dolt remote sync unless explicitly asked. At handoff, report changed files, validation, and suggested next commands.
- **Minimal**: Keep tool instruction files as pointers to `bd prime`; use the same conservative git policy unless active instructions say otherwise.
- **Team-maintainer**: Only when the repository explicitly opts in, agents may close beads, run quality gates, commit, and push as part of session close. A current "do not commit" or "do not push" instruction still wins.

## Session Completion

This protocol applies when ending a Beads implementation workflow. It is subordinate to explicit user, repository, and orchestrator instructions.

1. **File issues for remaining work** - Create beads for anything that needs follow-up
2. **Run quality gates** (if code changed) - Tests, linters, builds
3. **Update issue status** - Close finished work, update in-progress items
4. **Handle git/sync by active profile**:
   ```bash
   # Conservative/minimal/default: report status and proposed commands; wait for approval.
   git status

   # Team-maintainer opt-in only, unless current instructions forbid it:
   git pull --rebase
   bd dolt push
   git push
   git status
   ```
5. **Hand off** - Summarize changes, validation, issue status, and any blocked sync/commit/push step

**Critical rules:**
- Explicit user or orchestrator instructions override this Beads block.
- Do not commit or push without clear authority from the active profile or the current user request.
- If a required sync or push is blocked, stop and report the exact command and error.
<!-- END BEADS INTEGRATION -->


## Build & Test

```bash
export GHIDRA_INSTALL_DIR=~/cerg/ghidra        # Ghidra 12.x install (local: 12.0.4)
tools/build-jar.sh                             # extension jar via javac (fast, no Gradle)
# Installable zip (Gradle needs JDK 21, not the system JDK 25):
#   cd extension && JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 $GHIDRA_INSTALL_DIR/support/gradle/gradlew buildExtension
.venv/bin/python -m pytest -q                  # ~2 min; integration tests need the jar + GHIDRA_INSTALL_DIR
.venv/bin/ruff check src && .venv/bin/ruff format --check src
```

Rebuild the jar after any Java change before running tests: the integration tests load
`extension/build/libs/GhidraMCP.jar`.

## Architecture Overview

Python MCP server (`src/ghidra_mcp`) → HTTP on 127.0.0.1 → Java backend (`extension/`).
- `core/GhidraAnalysisService` (upstream) + `core/ExtendedAnalysisService` (fork) do all Ghidra
  work on an explicit `Program`; results are records in `Model` / `ExtModel` (Gson, snake_case).
- `http/BackendHttpServer` dispatches routes; fork routes live in `http/ExtendedRoutes`. Every
  request may carry `program=` (name or project path), resolved via `ProgramProvider`.
- Providers: `gui/GuiProgramProvider` (writes on the Swing thread), `headless/ProjectProgramProvider`
  (whole project, cached programs, write lock, read-only fallback), upstream's
  `HeadlessProgramProvider` (unused by our headless path but kept for upstream parity).
- Python: `server.py` (upstream tools) calls `extended_tools.register_extended_tools` and
  `offload_sync_tools`; `headless.py` runs PyGhidra on the main thread; `call.py` is
  `ghidra-mcp-call`.

## Conventions & Patterns

- Keep upstream files (`GhidraAnalysisService`, `Model`, `BackendHttpServer`, `server.py`,
  `cli.py`, `headless.py`) close to upstream; put fork code in the fork-only files and add one-line
  hooks. Upstream remote: `upstream` (LaurieWired/GhidraMCP).
- Errors: throw `McpException` with a stable code (Java); Python tools raise `ToolError`.
- Writes go through a `write(program, name, action)` transaction helper, which runs via
  `ProgramProvider.runWrite`. Never do long work (saves, analysis) on the Swing thread.
- Every new MCP tool that touches a program takes `program: str | None = None` (enforced by
  `tests/test_server.py::test_every_program_tool_accepts_program`).
- Python: ruff, line length 100. Java: tabs, Ghidra style.
