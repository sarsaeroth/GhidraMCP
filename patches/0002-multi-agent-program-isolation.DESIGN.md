# Multi-agent program isolation — design / issue draft

Companion to a forthcoming code patch. This is written so it can be pasted into
a GitHub issue, with the PR implementing the fix below.

## Problem

`bridge_pyghidra.py` keeps a single module-level "current program" pointer set
by `select_program(path)`. Every operating tool (`decompile_function`,
`list_exports`, `get_xrefs_to`, …) reads that global. The bridge is one process
serving one stdio connection, so when multiple clients/agents drive it
concurrently (multi-agent orchestration), their calls interleave:

```
agent A: select_program("/foo.dll")
agent B: select_program("/bar.dll")     # clobbers the global
agent A: decompile_function("x")         # now runs against /bar.dll  <-- WRONG
```

### Observed impact
With concurrent sub-agents auditing *different* binaries, results
cross-contaminate. In one session this produced a false "binary X is mislabeled
as binary Y, re-import it" conclusion (it was just Y's data served for X's
selection) — a destructive recommendation that was luckily caught. Parallel
agents on the *same* program are unaffected.

## Root cause
Program identity is global state, not bound to the request. `select_program` and
the subsequent operating call are two separate MCP requests with nothing tying
them to the same caller.

## Fix (proposed)

Make program selection per-call and atomic:

1. Add a module-level re-entrant lock:
   ```python
   import threading
   _program_lock = threading.RLock()
   ```
2. Add an optional `program: str = None` parameter to every program-operating
   tool. Resolve + operate under the lock so select+op is atomic:
   ```python
   def _resolve_program(program=None):
       # caller must hold _program_lock
       if program is not None:
           _do_select(program)          # existing select_program body, factored out
       return _ensure_program()         # current global, now race-free under lock
   ```
   ```python
   @mcp.tool()
   def decompile_function(name: str, program: str = None) -> str:
       with _program_lock:
           prog = _resolve_program(program)
           ...                          # operate on prog, not the bare global
   ```
3. `select_program` keeps working for interactive/legacy single-client use, but
   multi-agent callers pass `program=` on every operating call and never rely on
   sticky global selection.

### Tools to update (the operating set)
`decompile_function`, `decompile_function_by_address`, `disassemble_function`,
`list_exports`, `list_imports`, `list_functions`, `list_data_items`,
`list_segments`, `search_functions_by_name`, `search_memory`, `read_bytes`,
`get_xrefs_to`, `get_xrefs_from`, `get_callers`, `get_callees`,
`get_call_graph`, `get_function_by_address`, `get_current_address/function`,
plus the write tools (`rename_*`, `set_*`, `patch_bytes`, `assemble`) which must
take the lock too.

### Why not thread-local / per-connection state
Sub-agents share one stdio connection and FastMCP may dispatch sequential calls
from the same agent on different worker threads, so thread-local current-program
does not survive an agent's select→operate sequence. Binding program to the
request (explicit param) is the only robust option.

### Compatibility
`program=None` preserves current behavior exactly, so existing single-client
usage and the interactive `select_program` workflow are unaffected. The change
is purely additive at the API level.

## Status
IMPLEMENTED in `patches/0003-multi-agent-program-isolation.patch` (via a
`with_program` decorator applied to all 43 program-operating tools, rather than
hand-editing each signature). This file remains the issue/background writeup.
Requires a bridge restart to take effect; cannot be runtime-validated before
then. See `CHANGELOG.md` for usage.
