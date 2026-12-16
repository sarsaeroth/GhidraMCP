# Example PR drafts for flat/* branches

Each section below is a ready-to-paste `gh pr create --title ... --body ...` payload.
All branches target upstream `main` (LaurieWired/GhidraMCP) and contain a single commit.

---

## 1 — flat/headless-import

**Title:** `feat: import_binary tool — headless ingestion from MCP`

**Body:**
```
## Summary
- Adds `import_binary` and `list_projects` MCP tools that shell out to `analyzeHeadless`, removing the need to import binaries through the Ghidra GUI.
- New `--ghidra-path` and `--projects-dir` CLI flags so the bridge can locate the analyzer and a default project root.
- Python-only — no plugin changes.

## Test plan
- [ ] `python bridge_mcp_ghidra.py --ghidra-path /path/to/ghidra --projects-dir /tmp/p ...`
- [ ] Call `import_binary("/bin/ls")` from an MCP client; expect a `Project: …` + analysis-summary string back
- [ ] Call `list_projects()`; expect the newly-created project listed as `(valid)`
- [ ] Repeat `import_binary` with the same path: expect `-overwrite` reimport without error
- [ ] Call with `--ghidra-path` unset: expect a clear error pointing at the missing flag
```

---

## 2 — flat/memory-search

**Title:** `feat: search_memory — hex pattern scan with '??' wildcards`

**Body:**
```
## Summary
- New `/search_memory` endpoint + `search_memory` MCP tool. Accepts hex patterns like `48 8B 05` or `FF 15 ?? ?? ?? ??` and returns matches with the containing function.
- Caps results (`max`) and supports optional start/end address bounds.

## Test plan
- [ ] Build the plugin; restart Ghidra; load a known sample
- [ ] `search_memory("48 8B 05")` over a Win64 binary — expect addresses with `MOV RAX, [RIP+disp32]` context
- [ ] Wildcard test: `search_memory("FF 15 ?? ?? ?? ??")` — confirm wildcard bytes match
- [ ] Odd-length pattern → expect "Invalid hex pattern" error
- [ ] `max=5` with many matches → expect exactly 5 results
```

---

## 3 — flat/data-types

**Title:** `feat: data type management — list/create struct/enum + apply`

**Body:**
```
## Summary
- Adds 7 endpoints/tools for working with Ghidra's data type manager: `list_data_types`, `get_data_type`, `create_struct`, `add_struct_field`, `create_enum`, `add_enum_member`, `apply_data_type`.
- All mutating ops run inside `SwingUtilities.invokeAndWait` + a program transaction; errors surface as plain-text responses.

## Test plan
- [ ] `list_data_types("/DWARF")` on a DWARF-stripped binary → expect category-not-found or empty list
- [ ] `create_struct("Foo")` → `add_struct_field("Foo", "bar", "int")` → `get_data_type("Foo")` shows the field
- [ ] `create_enum("Flags")` → `add_enum_member("Flags", "READ", "0x1")` → `get_data_type("Flags")` shows the member
- [ ] `apply_data_type("0x00401000", "Foo")` on a defined data slot — listing now shows the struct
- [ ] Re-running `create_struct("Foo")` triggers `REPLACE_HANDLER` cleanly
```

---

## 4 — flat/call-graph

**Title:** `feat: call graph traversal — callers, callees, combined`

**Body:**
```
## Summary
- `get_call_graph(name, depth)` produces both directions; `get_callers` and `get_callees` give one direction each.
- Recursive walk with visited-set guards prints `(recursive: …)` instead of looping forever.

## Test plan
- [ ] `get_callers("main", 2)` on a small binary — confirm two-level caller tree, indented by depth
- [ ] `get_callees("main", 3)` — confirm callees walked three levels
- [ ] Pick a known recursive function → confirm `(recursive: …)` marker appears, no infinite loop
- [ ] Function with no callers → expect `Callers of: X` with empty tree
- [ ] Unknown function name → `Function not found: …`
```

---

## 5 — flat/script-execution

**Title:** `feat: run_script — execute Ghidra scripts via headless`

**Body:**
```
## Summary
- `run_script(project, program, body, type)` writes the script body to a temp dir and runs it through `analyzeHeadless -readOnly -postScript`.
- `list_scripts()` enumerates Ghidra's built-in script directories.
- Python-only — no plugin changes.

## Test plan
- [ ] Submit a one-line Java script (`println("hi");`) → expect `hi` in the captured output
- [ ] Submit a Python script (`script_type="python"`) → confirm it runs under Ghidra's Jython
- [ ] Long-running script with `timeout=5` → expect `Script timed out after 5s`
- [ ] `list_scripts()` with no args → expect the built-in `Features/Base/ghidra_scripts` listed
- [ ] `list_scripts("/non/existent")` → expect `No script directories found.`
```

---

## 6 — flat/patch-editing

**Title:** `feat: patch_bytes / read_bytes / assemble — in-place binary edits`

**Body:**
```
## Summary
- `read_bytes` returns a hex+ASCII dump (capped at 4096 bytes).
- `patch_bytes` writes hex (with whitespace tolerated) and echoes original/new bytes for audit.
- `assemble` resolves an instruction via Ghidra's Assembler, writes the bytes, and re-disassembles the patch site.

## Test plan
- [ ] `read_bytes("0x00401000", 32)` → expect 2 lines of 16-byte hex dump with ASCII column
- [ ] `patch_bytes("0x00401000", "90 90 90")` → confirm response shows original 3 bytes and new `90 90 90`
- [ ] Listing window shows `NOP NOP NOP` after the patch
- [ ] `assemble("0x00401000", "MOV EAX, 1")` → expect `Bytes: B8 01 00 00 00` (or platform equivalent)
- [ ] `patch_bytes(..., "AB")` (odd length) → expect error response
```

---

## 7 — flat/reanalysis

**Title:** `feat: reanalyze + analysis_status — trigger and inspect auto-analysis`

**Body:**
```
## Summary
- `reanalyze` triggers `AutoAnalysisManager.reAnalyzeAll` over the whole program or an optional address range.
- `analysis_status` returns program name, in-progress flag, function/symbol counts, and memory totals.
- Useful after applying new types or patches so prototype/signature propagation runs again.

## Test plan
- [ ] On a freshly loaded binary, `analysis_status` → `Analyzing: NO (idle)` once Ghidra finishes
- [ ] `reanalyze` (no args) → `Full reanalysis triggered…`; status shortly after shows `Analyzing: YES (in progress)`
- [ ] `reanalyze("0x00401000", "0x00401100")` → range form; confirm only that range is re-walked
- [ ] After `apply_data_type` + `reanalyze`, prototype propagation visible in the decompiler
- [ ] Call with no program loaded → `No program loaded`
```

---

## Notes for whoever opens these

- All seven branches are independent, single-commit, rooted at `main`. They can land in any order.
- Each one keeps the upstream `bridge_mcp_ghidra.py` MCP-tool docstring style intact (multi-line docstrings on `@mcp.tool()` are load-bearing — they're the descriptions the MCP client surfaces to the LLM). Internal helpers have no docstrings.
- No Java compile run locally; the upstream CI's `mvn clean package` is the gate.
