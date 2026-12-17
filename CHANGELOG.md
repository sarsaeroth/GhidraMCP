# Changelog (fork)

Changes on top of upstream LaurieWired/GhidraMCP 2.0 (`a9532d0`). The fork previously carried a
monolithic plugin and a separate `bridge_pyghidra.py`; both were replaced when it moved onto
upstream's 2.0 structure (branch `port-upstream`, December 2026).

## Unreleased

### Added
- **Project mode and multi-program support.** `ghidra-mcp --headless --project DIR
  --project-name NAME` serves every program in a project. Every tool takes an optional `program`
  (name or project path) that never changes the default selection, so concurrent agents can't
  operate on each other's binary (this was a real failure mode with the old global
  `select_program`). GUI mode serves all open programs and can open more from the project.
  `list_programs`, `select_program`, `open_program`, `project_status`.
- **Read-only fallback.** If another process holds the project lock, the project opens
  read-only; writes fail with `READ_ONLY`.
- **Saving.** `save_program`; headless project sessions save changed programs on exit
  (`--discard` to skip). Saves run off the Swing thread.
- **Search.** `search_memory` (hex with `??`), `search_instructions` and `search_scalars` (paged),
  `search_decompiled` (resumable with `next_function_offset`).
- **Data types.** `list_data_types`, `get_data_type`, `create_struct`, `add_struct_field`,
  `create_enum`, `add_enum_member`, `apply_data_type`.
- **Call graph.** `get_call_graph` (multi-level edges; upstream's `get_function_calls` covers one
  level with call sites).
- **Editing.** `patch_bytes` (clears and re-disassembles overlapping instructions), `assemble`
  (several instructions), `create_function`, `delete_function`, `create_label`, `undefine`,
  `disassemble_at`, `undo`, `redo`.
- **Analysis.** `analysis_status`, `reanalyze` (runs to completion headless).
- **Scripts.** `run_script` / `list_scripts` run Java or PyGhidra scripts in-process on the live
  program, in the GUI and headless. They replace the old `analyzeHeadless` subprocess, which could
  not open a project the server already held.
- **Imports.** `import_program` loads a binary into the served project, applies the cached PDB
  matching the binary's exact GUID and age (the old code took any cached version), analyzes with an
  optional timeout, runs post-scripts (FindCrypt by default), and saves.
  `list_projects`, `--pdb-cache`, `--scripts-dir`.
- **`ghidra-mcp-call`.** Runs MCP tools from the shell, with `+` batching and schema-aware
  arguments. Replaces `cli_helper.py`.
- **Concurrency.** The backend serves requests on a thread pool with serialized headless writes;
  synchronous MCP tools run in worker threads instead of blocking the event loop. Slow tools use
  a 900 s request timeout.
- **GUI mode works alongside the user.** `select_program` pins the agents' default instead of
  switching the user's tab; `program=`/`open_program` open project programs in the background;
  every MCP change is an undo step named `MCP: …` (a script run is one step); `undo`/`redo`
  stop at changes MCP did not make unless `force=true`; `run_script` refuses scripts that
  would open dialogs unless `interactive=true`; the cursor tools take `program` and report when
  the cursor is in another program.
- `tools/build-jar.sh` builds the extension jar without Gradle; ruff config and a CI lint step.
  CI now runs on every branch.

### Changed
- Tool names follow upstream 2.0: `read_bytes` → `read_memory`; `get_callers`/`get_callees` →
  `get_call_graph(direction=…)` or `get_function_calls`; `import_into_master` →
  `import_program`; `list_open_programs` → `list_programs`. Results are JSON objects, not text.
- `scripts/SetPdbFromCache.java` matches the exact PDB GUID and age and finds the cache through
  Ghidra's settings directory.
- Bulk decompile and vault tooling moved to `tools/cerg/` with `CERG_*` environment overrides.

### Removed
- `bridge_pyghidra.py` (use `ghidra-mcp --headless --project …`), `cli_helper.py` (use
  `ghidra-mcp-call`), the old Maven build, `patches/` and `diffs/` (all in git history).
- `import_binary` (subprocess import into another project); use `import_program` in a project
  session for that project.
