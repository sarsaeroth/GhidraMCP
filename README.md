# GhidraMCP (fork)

An [MCP](https://modelcontextprotocol.io) server that lets LLM clients reverse engineer binaries
with [Ghidra](https://ghidra-sre.org). This is a fork of
[LaurieWired/GhidraMCP](https://github.com/LaurieWired/GhidraMCP) 2.0 (Apache 2.0). It keeps
upstream's architecture and tools, and adds:

- **Multi-program / project mode:** serve a whole Ghidra project. Every tool takes an optional
  `program`, so parallel agents can each work on a different binary without stepping on a shared
  "current program".
- **More tools:** byte, instruction, scalar and decompiled-code search; data types (structs,
  enums); multi-level call graphs; patching and assembling; creating and deleting functions and
  labels; undefine/disassemble; undo/redo; save; re-analysis.
- **In-process scripts:** run Ghidra scripts (Java or PyGhidra) against the live program.
- **Project imports:** import a binary into the served project, apply a matching PDB from a local
  symbol cache (exact GUID and age), analyze, and run post-scripts such as FindCrypt.
- **`ghidra-mcp-call`:** run any tool once from the shell, with no MCP client.
- **Concurrency:** requests run in parallel; headless writes are serialized safely.

## How it works

```
MCP client ──stdio/HTTP──▶ ghidra-mcp (Python, src/ghidra_mcp)
                               │  HTTP, 127.0.0.1 only
                               ▼
                 GhidraMCP backend (Java, extension/)
                 ├─ GUI: GhidraMCPPlugin inside Ghidra (open programs, cursor)
                 └─ headless: PyGhidra in-process (one binary, or a whole project)
```

The Java backend does all the Ghidra work (`core/`). Both modes share it, so GUI and headless
behave the same. It binds to loopback only, and rejects browser (`Origin`) and DNS-rebinding
(`Host`) requests and wrong HTTP methods.

## Requirements

- Ghidra **12.x** (CI builds against 12.1.4; also tested with 12.0.4) and JDK 21
- Python 3.10+ ([uv](https://docs.astral.sh/uv/) recommended). Headless mode needs
  [PyGhidra](https://pypi.org/project/pyghidra/) (`ghidra-mcp[headless]`).

## Install the Ghidra extension

Build it (or take `GhidraMCP-artifact` from CI):

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.x_PUBLIC
cd extension && $GHIDRA_INSTALL_DIR/support/gradle/gradlew buildExtension   # -> extension/dist/*.zip
```

Then in Ghidra:
1. Go to **File → Install Extensions → +**, pick the zip, and restart.
2. Enable **File → Configure → Developer → GhidraMCPPlugin**.
3. Optionally change the port under **Edit → Tool Options → GhidraMCP HTTP Server** (default
   8080).

Headless mode also loads the backend from this extension. If you installed an older GhidraMCP
(pre-2.0) extension, remove it, or pass `--extension-jar extension/build/libs/GhidraMCP.jar`.
Without Gradle, `tools/build-jar.sh` builds just that jar with `javac`.

## Run the MCP server

From a checkout:

```bash
uv sync --extra headless          # or: pip install -e '.[headless]'
```

### GUI mode (Ghidra running with the plugin)

```json
{
  "mcpServers": {
    "ghidra": {
      "command": "uv",
      "args": ["run", "--directory", "/ABS/PATH/GhidraMCP", "ghidra-mcp",
               "--ghidra-server", "http://127.0.0.1:8080/"]
    }
  }
}
```

Claude Code: `claude mcp add ghidra -- uv run --directory /ABS/PATH/GhidraMCP ghidra-mcp`

GUI mode is built to work alongside you without taking over Ghidra:
- The default program follows your active tab. `select_program` pins a different default for
  agents but never switches your view.
- Programs an agent asks for by `program=` (or `open_program`) open in the background, with no
  new tab. Their changes are saved when the plugin shuts down, unless you have the same program
  open (then Ghidra asks you, as usual).
- Every agent change is one undo step named `MCP: …`, so you can see and undo it with Ctrl+Z.
  The agent's `undo`/`redo` stop at your changes (`force=true` overrides).
- Scripts that call `ask*` or `popup` would open a dialog, so `run_script` refuses them unless
  `interactive=true` (someone is there to answer). In the GUI, Ghidra ignores script args for
  `ask*`.
- `get_current_address`/`get_current_function` report where your cursor is, and fail clearly
  if it is in a different program from the one requested.

### Headless: one binary

```bash
ghidra-mcp --headless --binary /path/to/target.exe [--project DIR]
```

This imports and analyzes the binary into a temporary project. With `--project`, the project is
kept and changes are saved on exit.

### Headless: a whole project

```bash
ghidra-mcp --headless --project ~/projects --project-name windows \
    [--program /crypt32.dll] [--scripts-dir DIR] [--pdb-cache DIR] [--read-only]
```

- Every program in the project is available. `list_programs` shows them, and tools take
  `program="crypt32.dll"` or `program="/folder/crypt32.dll"`.
- Programs open on first use and stay open. Changed programs are saved on exit (`--discard`
  to skip).
- If another process holds the project lock, the server falls back to **read-only**: reads work,
  and writes fail with `READ_ONLY`. If that process is Ghidra itself, connect to its plugin
  (GUI mode) to make changes.
- `import_program` adds binaries to the project (see below).

For any server mode, `--transport streamable-http --mcp-port 8081` serves MCP at
`http://127.0.0.1:8081/mcp` for clients that connect to a URL.

### Several agents at once

Give every call an explicit `program`. `select_program` changes the default for **every** client
of the server. Requests run concurrently: the backend uses 4 threads (`-Dghidramcp.threads=N`),
and headless writes, scripts and imports take a write lock so concurrent transactions can't
undo each other.

## Tools

Upstream's tools, all with an optional `program`:
- `get_program_info`
- listing: `list_functions`, `list_classes`, `list_namespaces`, `list_segments`, `list_imports`,
  `list_exports`, `list_data_items`, `list_strings`, `search_functions_by_name`
- functions: `get_function_by_address`, `decompile_function(_by_address)`, `disassemble_function`
- references: `get_xrefs_to/from`, `get_function_xrefs`, `get_function_calls`
- memory: `read_memory`
- editing: `rename_function(_by_address)`, `rename_data`, `rename_variable`,
  `set_function_prototype`, `set_local_variable_type`, `set_decompiler/disassembly_comment`
- GUI only: `get_current_address`, `get_current_function`

Fork additions:

| Area | Tools |
|---|---|
| Programs | `list_programs`, `select_program`, `open_program`, `save_program`, `project_status` |
| Search | `search_memory` (hex, `??` wildcards), `search_instructions` (regex), `search_scalars`, `search_decompiled` (regex, resumable via `next_function_offset`) |
| Data types | `list_data_types`, `get_data_type`, `create_struct`, `add_struct_field`, `create_enum`, `add_enum_member`, `apply_data_type` |
| Call graph | `get_call_graph` (callers/callees/both, depth ≤ 6) |
| Patching | `patch_bytes`, `assemble` (`;`-separated), `create_function`, `delete_function`, `create_label`, `undefine`, `disassemble_at`, `undo`, `redo` (MCP's own changes only, unless `force`) |
| Analysis | `analysis_status`, `reanalyze` (blocks until done in headless) |
| Scripts | `list_scripts`, `run_script` (file name/path or inline `body`; Java or Python; one undo step) |
| Project (headless) | `import_program`, `list_projects` |

Errors come back as MCP tool errors with a stable code, such as `[AMBIGUOUS_NAME] …`,
`[BAD_ADDRESS] …` or `[READ_ONLY] …`.

### Importing into a project

`import_program(binary_path, folder="/", name=None, overwrite=False, analyze=True,
analysis_timeout=600, apply_pdb=True, run_findcrypt=True, post_scripts=None)`:

1. Loads the binary into the served project.
2. If `<pdb-cache>/<name>.pdb/<GUID><AGE>/<name>.pdb` exists for the binary's exact CodeView GUID
   and age, it points the PDB analyzers at that file. The default cache is Ghidra's
   `<user settings>/symbols`, the layout `fetch_pdbs.py` and Ghidra's symbol server use.
3. Analyzes the program, then runs post-scripts. `scripts/FindCryptConstants.java` runs by
   default. A failing post-script is reported, not fatal.
4. Saves.

## `ghidra-mcp-call`: tools from the shell

```bash
ghidra-mcp-call --project ~/projects --project-name windows --program crypt32.dll \
    decompile_function name=CryptUnprotectData \
    + get_call_graph name=CryptUnprotectData direction=callers depth=3
ghidra-mcp-call --ghidra-server http://127.0.0.1:8080/ get_program_info
ghidra-mcp-call --project ~/projects --project-name windows --list-tools
```

Arguments are `key=value`. Values for string parameters stay strings; other values are parsed
as JSON. Separate several calls with `+` so Ghidra starts once. Each result is printed as JSON.

## Repository layout

| Path | What |
|---|---|
| `extension/` | Ghidra extension (Gradle). `core/`: analysis services, models, script runner. `http/`: backend server and routes. `gui/`, `headless/`: program providers, importer |
| `src/ghidra_mcp/` | Python package: `cli.py` (`ghidra-mcp`), `server.py` (upstream tools), `extended_tools.py` (fork tools), `headless.py`, `backend.py`, `call.py` (`ghidra-mcp-call`) |
| `scripts/` | Ghidra scripts: `FindCryptConstants.java`, `SetPdbFromCache.java`, `decompile_all.py`, `seh_filter_extract.py` (all runnable via `run_script`) |
| `tools/build-jar.sh` | Build the extension jar with `javac` (no Gradle) |
| `tools/cerg/` | Bulk decompile and vault-page tooling (`CERG_*` env vars configure paths) |
| `tests/` | pytest: unit tests plus headless integration tests against real Ghidra |

Fork-only Java lives in `ExtendedAnalysisService`, `ExtendedRoutes`, `ExtModel`,
`ProgramSelectors`, `ScriptRunner` and `headless/Project*`. Fork-only Python lives in
`extended_tools.py` and `call.py`. Upstream files carry only small hooks, which keeps future
upstream merges easy.

## Development

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra
tools/build-jar.sh                      # or gradle buildExtension in extension/
uv run pytest                           # integration tests need the jar + GHIDRA_INSTALL_DIR
uv run ruff check src && uv run ruff format --check src
```

CI (`.github/workflows/build.yml`) builds the extension and Python package against Ghidra 12.1.4,
lints, and runs the full test suite on every push.

Issues are tracked with [beads](https://github.com/gastownhall/beads): `bd ready`, `bd show <id>`.

## Security

The backend listens on 127.0.0.1 only and refuses cross-origin and rebinding requests, but it has
no authentication. Any local process can call it. `run_script`, `patch_bytes` and
`import_program` run code or modify programs, so don't run it on a shared multi-user host.

## License

Apache 2.0 (see `LICENSE`). Original work © LaurieWired.
