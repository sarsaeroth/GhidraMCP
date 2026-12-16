# GhidraMCP (bridge_pyghidra.py) — changelog

Changes to the in-process pyghidra bridge. Each entry: the problem it fixes or
the capability it adds, and how to use it. Patch files are under `patches/`.

## Multi-agent program isolation — `program=` kwarg + lock
Patch: `patches/0003-multi-agent-program-isolation.patch`
Issue/design: `patches/0002-multi-agent-program-isolation.DESIGN.md`

**Problem.** The bridge holds a single global "current program" set by
`select_program`. With one client that's fine, but when several clients drive
the bridge concurrently (e.g. parallel sub-agents each auditing a different
binary), their `select_program` calls race: an operating tool can run against
the program another client just selected and silently return the wrong binary's
data. This produced a false "binary X is mislabeled, re-import it" conclusion in
practice.

**Change.** A `with_program` decorator is applied to every program-operating
tool (decompile/list/xref/rename/patch/etc. — 43 tools). It:
- serializes program-bound tool calls on a re-entrant `_program_lock`, and
- adds an optional `program` keyword. When provided, that program is selected
  and the *entire* call runs under the lock, so no concurrent client can
  re-select mid-call.

`select_program` also now takes the lock.

**How to use.**
- Single client / interactive: nothing changes. Keep using `select_program`
  once, then call tools; `program` defaults to `None` (current selection).
- Multiple concurrent clients/agents: pass `program=` on **every** operating
  call instead of relying on a prior `select_program`. Example:
  ```
  decompile_function(name="SslDecryptPacket", program="/ncryptsslp.dll")
  list_exports(program="/mpsvc.dll")
  ```
  This makes select+operate atomic and race-free.

**Compatibility.** Fully backward compatible — `program=None` reproduces the
old behavior exactly. Requires a bridge restart to load. Validate after restart
that tool schemas advertise the `program` kwarg (it is added via an augmented
`__signature__`; if a FastMCP version ignores that, the lock still serializes
calls so there is no regression, but per-call `program` would need explicit
signature params instead).

## import_into_master — apply cached PDB + fix post-analysis save
Patch: `patches/0001-import_into_master-apply-cached-pdb-and-fix-save.patch`

**Problem 1 (no symbols).** `import_into_master` ran auto-analysis but never
applied PDBs, so freshly imported binaries had only `FUN_`-style names. Ghidra's
PDB auto-discovery does not search the local symbol cache that `fetch_pdbs.py`
populates.

**Problem 2 (analysis not saved).** After analysis the code cancelled the task
monitor to stop its timeout timer, then reused that *cancelled* monitor for
`getDomainFile().save(monitor)` — which throws `CancelledException` every time.
Result: the analyzed program was persisted **without** its analysis (every
import logged "save failed").

**Change.**
1. Before analysis, locate the cached PDB (MS symbol-server cache layout, as
   populated by `fetch_pdbs.py`) and point `PdbUniversalAnalyzer` /`PdbAnalyzer`
   at it — an in-process port of `scripts/SetPdbFromCache.java`. Names now come
   from the PDB.
2. Save with a fresh `TaskMonitor.DUMMY` instead of the cancelled monitor, so
   the analyzed state actually reaches disk.

**How to use.** Run `fetch_pdbs.py <binary>` first (populates the cache), then
`import_into_master(binary_path=..., program_name=...)`. The import log reports
`pdb applied: <name>.pdb` on success. Requires a bridge restart to load.
