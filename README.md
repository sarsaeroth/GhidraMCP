# GhidraMCP (custom fork)

An [MCP](https://modelcontextprotocol.io) server that lets LLM clients drive
[Ghidra](https://ghidra-sre.org) for reverse engineering. This is a fork of
[LaurieWired/GhidraMCP](https://github.com/LaurieWired/GhidraMCP), released under the same
Apache 2.0 license. It adds headless import, memory and decompilation search, data-type
editing, call graphs, script execution, patching, re-analysis, multi-program support, and
a second bridge that runs in-process with no GUI.

## Two ways to run it

| | `bridge_mcp_ghidra.py` (GUI/HTTP) | `bridge_pyghidra.py` (headless) |
|---|---|---|
| How it talks to Ghidra | HTTP to the `GhidraMCPPlugin` running inside the Ghidra GUI | Ghidra's Java API in-process via [PyGhidra](https://pypi.org/project/pyghidra/)/JPype |
| Needs Ghidra GUI open | Yes, with the plugin enabled | No |
| Interactive state | `get_current_address` / `get_current_function` follow the GUI cursor | No cursor; use `select_program` or `program=` |
| Concurrency | Single GUI tool state | Calls serialised on a lock; pass `program=` per call for race-free multi-agent use |
| Default SSE port | 8081 | 8082 |

Both expose the same core tool names (list/decompile/rename/xrefs/types/patch/…), so a
client can switch between them with no changes.

## Requirements

- Ghidra **11.3.2** for the plugin (the version `pom.xml`, `extension.properties` and CI
  build against). `bridge_pyghidra.py` uses Ghidra 12 APIs (`ProgramLoader.builder`) and
  has been run against 12.0.4.
- JDK 17+ (the build targets Java 17; CI uses JDK 21)
- Maven (only to build the plugin)
- Python 3.10+ with:
  ```bash
  python -m venv .venv && . .venv/bin/activate
  pip install -r requirements.txt   # mcp, requests
  pip install pyghidra              # only for bridge_pyghidra.py / cli_helper.py
  ```

## Option A: Ghidra plugin + HTTP bridge

### Build and install the plugin

1. Copy these jars from your Ghidra install into `lib/`:
   ```
   Ghidra/Features/Base/lib/Base.jar
   Ghidra/Features/Decompiler/lib/Decompiler.jar
   Ghidra/Framework/Docking/lib/Docking.jar
   Ghidra/Framework/Generic/lib/Generic.jar
   Ghidra/Framework/Project/lib/Project.jar
   Ghidra/Framework/SoftwareModeling/lib/SoftwareModeling.jar
   Ghidra/Framework/Utility/lib/Utility.jar
   Ghidra/Framework/Gui/lib/Gui.jar
   ```
2. Build: `mvn clean package assembly:single`. The output is `target/GhidraMCP-*.zip`.
3. In Ghidra, go to **File → Install Extensions → +**, pick the zip, and restart.
4. Enable it under **File → Configure → Developer → GhidraMCPPlugin**.
5. Optional: change the port under **Edit → Tool Options → GhidraMCP HTTP Server**
   (default `8080`).

### Run the bridge

stdio (Claude Desktop, Claude Code, and similar):

```json
{
  "mcpServers": {
    "ghidra": {
      "command": "/ABSOLUTE/PATH/.venv/bin/python",
      "args": [
        "/ABSOLUTE/PATH/bridge_mcp_ghidra.py",
        "--ghidra-server", "http://127.0.0.1:8080/",
        "--ghidra-path", "/path/to/ghidra",
        "--projects-dir", "/path/to/projects",
        "--scripts-dir", "/ABSOLUTE/PATH/scripts"
      ]
    }
  }
}
```

SSE (Cline, 5ire, and other remote clients):

```bash
python bridge_mcp_ghidra.py --transport sse --mcp-host 127.0.0.1 --mcp-port 8081 \
    --ghidra-server http://127.0.0.1:8080/
# client URL: http://127.0.0.1:8081/sse
```

`--ghidra-path`, `--projects-dir` and `--scripts-dir` are only needed for
`import_binary` / `list_projects`, which shell out to `analyzeHeadless`. Imports run
`scripts/FindCryptConstants.java` as a post-script.

## Option B: Headless PyGhidra bridge

No GUI or plugin is needed. The bridge opens a Ghidra project directly.

```bash
python bridge_pyghidra.py \
    --ghidra-path /path/to/ghidra \
    --projects-dir /path/to/projects \
    --project-name myproject \
    [--program /crypt32.dll] [--scripts-dir ./scripts] \
    [--read-only] [--transport sse --mcp-port 8082] [--verbose]
```

- If another process holds the project's write lock, the bridge falls back to
  **read-only** mode. `--read-only` forces that mode.
- `import_into_master` imports and analyses a binary into the open project. It applies
  a cached PDB from the MS symbol-server cache layout when one exists.
- **Multi-agent use:** pass `program="/name.dll"` on every call instead of relying on
  `select_program`. That makes selecting and operating a single atomic step. See
  `CHANGELOG.md` and `patches/0002-multi-agent-program-isolation.DESIGN.md`.

## Tools

The core tool set is shared by both bridges:

- **Listing:** `list_functions`, `list_methods`, `list_classes`, `list_namespaces`,
  `list_segments`, `list_imports`, `list_exports`, `list_data_items`, `list_strings`
- **Lookup / search:** `search_functions_by_name`, `get_function_by_address`,
  `search_memory` (hex with `??` wildcards)
- **Code:** `decompile_function`, `decompile_function_by_address`, `disassemble_function`
- **Xrefs / call graph:** `get_xrefs_to`, `get_xrefs_from`, `get_function_xrefs`,
  `get_callers`, `get_callees`, `get_call_graph`
- **Annotate:** `rename_function`, `rename_function_by_address`, `rename_data`,
  `rename_variable`, `set_decompiler_comment`, `set_disassembly_comment`,
  `set_function_prototype`, `set_local_variable_type`
- **Data types:** `list_data_types`, `get_data_type`, `create_struct`, `add_struct_field`,
  `create_enum`, `add_enum_member`, `apply_data_type`
- **Bytes / patching:** `read_bytes`, `patch_bytes`, `assemble`
- **Analysis / projects / scripts:** `reanalyze`, `analysis_status`, `import_binary`,
  `list_projects`, `run_script`, `list_scripts`

Only the HTTP bridge has `get_current_address`/`get_current_function` (GUI cursor),
`search_decompiled`, `search_instructions`, `search_scalars`, `create_function`,
`delete_function`, `create_label`, `undefine`, `disassemble_at`, `save_program`,
`undo`/`redo`, `list_open_programs`, `select_program` and `open_program`.

Only the PyGhidra bridge has `list_programs`, `select_program`, `current_program`,
`project_status` and `import_into_master`.

## Other files

| Path | Purpose |
|---|---|
| `cli_helper.py` | Small pyghidra CLI for quick queries when no MCP bridge is running (`list_programs`, `decompile`, `xrefs_to`, …) |
| `decompile_dll.py`, `scripts/decompile_all.py` | Dump every function of a program to per-function `.c` files |
| `gen_stage1_pages.py`, `fixup_missing_pages.py`, `verify_stage1_coverage.py` | Turn decompilation dumps into Markdown vault pages and check coverage |
| `scripts/FindCryptConstants.java` | Ghidra script that tags crypto constants (used as an import post-script) |
| `scripts/SetPdbFromCache.java` | Point the PDB analyzers at a local symbol cache |
| `scripts/seh_filter_extract.py` | Extract C-specific SEH filter RVAs from `.pdata`/`.xdata` |
| `patches/` | Patches and design notes for `bridge_pyghidra.py` (see `CHANGELOG.md`) |
| `diffs/` | Per-feature diffs and PR drafts for upstreaming |

## Development

```bash
mvn clean package assembly:single   # build the plugin zip (needs lib/*.jar)
python -m py_compile bridge_*.py    # quick syntax check of the bridges
```

CI (`.github/workflows/build.yml`) downloads Ghidra 11.3.2, copies the jars into `lib/`,
and builds the extension zip on pushes and PRs to `main`.

### Issue tracking

This repo uses [beads](https://github.com/gastownhall/beads) (`bd`) for issues:

```bash
bd ready            # unblocked work
bd show <id>        # details
bd create "title"   # file an issue
bd close <id>
```

## Security note

The plugin's HTTP server and the bridges have **no authentication**. `run_script`,
`patch_bytes` and `import_binary` can run code or modify programs. **The plugin currently
listens on all interfaces (`0.0.0.0:8080`)**, so firewall that port, and don't expose any
of these ports to untrusted networks.

## License

Apache 2.0. See `LICENSE`. Original work © LaurieWired.
