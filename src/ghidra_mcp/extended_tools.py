"""The fork's MCP tools beyond upstream's set: search, data types, call graphs, patching,
code-unit edits, analysis control and undo history. Registered by server.create_server; kept in
their own module so upstream changes to server.py merge cleanly.

Every program tool takes an optional `program` (name or project path)."""

from __future__ import annotations

import functools
import logging
from pathlib import Path
from typing import Any, Literal

import anyio.to_thread
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

from ghidra_mcp.backend import BackendError, GhidraBackend

Result = dict[str, Any]

logger = logging.getLogger("ghidra_mcp")


def offload_sync_tools(mcp: FastMCP) -> None:
    """Runs synchronous tools in worker threads. FastMCP calls them directly on the event loop,
    so one slow backend call (a decompile, a search, an import) would block every other client
    of an HTTP transport. The backend handles concurrent requests."""
    try:
        tools = mcp._tool_manager.list_tools()
    except AttributeError:  # FastMCP internals changed; keep the default behavior
        logger.warning("Could not offload tools to threads; calls will run serially")
        return
    for tool in tools:
        if tool.is_async:
            continue
        tool.fn = _threaded(tool.fn)
        tool.is_async = True


def _threaded(fn):
    @functools.wraps(fn)
    async def run(**kwargs):
        return await anyio.to_thread.run_sync(functools.partial(fn, **kwargs))

    return run


# Operations that decompile many functions or run analysis can take minutes.
SLOW_TIMEOUT = 900.0


CAP_PROJECT = "project"


def register_extended_tools(
    mcp: FastMCP, backend: GhidraBackend, capabilities: set[str] | None = None
) -> None:
    """Registers the extended tools. Project tools (import, list_projects) are registered when
    the backend serves a project, or when its capabilities are unknown."""
    project_mode = capabilities is None or CAP_PROJECT in capabilities

    def call(
        method: str, endpoint: str, program: str | None, timeout: float | None = None, **params
    ) -> Any:
        try:
            return backend.request(method, endpoint, {"program": program, **params}, timeout)
        except BackendError as e:
            raise ToolError(str(e)) from e

    def get(endpoint: str, program: str | None, **params: Any) -> Any:
        return call("GET", endpoint, program, **params)

    def post(endpoint: str, program: str | None, **params: Any) -> Any:
        return call("POST", endpoint, program, **params)

    # ---- Program -------------------------------------------------------------------------

    @mcp.tool()
    def save_program(program: str | None = None) -> Result:
        """Save the program to its project file so edits survive a restart. Headless project
        sessions also save changed programs on exit."""
        return post("save_program", program)

    @mcp.tool()
    def project_status() -> Result:
        """Mode, project name and location, whether it is read-only (another process holds
        the project lock), the default program, and how many programs are open."""
        return get("project", None)

    # ---- Scripts -------------------------------------------------------------------------

    @mcp.tool()
    def list_scripts(filter: str | None = None) -> list[Result]:
        """List Ghidra scripts (.java/.py) available to run_script, optionally filtered by a
        substring of the file name."""
        return get("scripts", None, filter=filter)

    @mcp.tool()
    def run_script(
        script: str | None = None,
        body: str | None = None,
        type: Literal["java", "python"] = "java",
        args: list[str] | None = None,
        interactive: bool = False,
        program: str | None = None,
    ) -> Result:
        """Run a Ghidra script in-process against the live program and return its output.
        Give either `script` (a file name from list_scripts, or an absolute path) or `body`
        (source text: a Java class extending GhidraScript, or Python when PyGhidra is
        available). The script sees currentProgram, and its changes apply to the program like
        any other edit (one undo step). Headless, ask* calls read `args` in order. In the
        Ghidra GUI they open dialogs, so scripts that prompt are refused unless
        `interactive` is set and the user will answer them."""
        if not script and not body:
            raise ToolError("[MISSING_PARAMETER] script or body is required")
        return call(
            "POST",
            "run_script",
            program,
            SLOW_TIMEOUT,
            script=script,
            body=body,
            type=type,
            args="\n".join(args or []),
            interactive=interactive,
        )

    if project_mode:

        @mcp.tool()
        def import_program(
            binary_path: str,
            folder: str = "/",
            name: str | None = None,
            overwrite: bool = False,
            analyze: bool = True,
            analysis_timeout: int = 600,
            apply_pdb: bool = True,
            run_findcrypt: bool = True,
            post_scripts: list[str] | None = None,
        ) -> Result:
            """Import a binary into the served project (headless project mode), apply a
            matching PDB from the local symbol cache (exact GUID/age), auto-analyze, run
            post-analysis scripts (FindCryptConstants.java by default), and save. The new program
            is then usable via `program=<path>`."""
            scripts = (["FindCryptConstants.java"] if run_findcrypt else []) + (post_scripts or [])
            return call(
                "POST",
                "import_program",
                None,
                max(SLOW_TIMEOUT, analysis_timeout + 300),
                binary_path=binary_path,
                folder=folder,
                name=name,
                overwrite=overwrite,
                no_analysis=not analyze,
                analysis_timeout=analysis_timeout,
                no_pdb=not apply_pdb,
                post_scripts="\n".join(scripts),
            )

        @mcp.tool()
        def list_projects(project_dir: str | None = None) -> list[Result]:
            """List Ghidra projects (*.gpr) in a directory; by default the one containing the
            served project."""
            if project_dir is None:
                project_dir = str(Path(get("project", None)["location"]).parent)
            root = Path(project_dir).expanduser()
            if not root.is_dir():
                raise ToolError(f"[NOT_FOUND] Not a directory: {root}")
            return [
                {
                    "name": gpr.stem,
                    "path": str(gpr.with_suffix("")),
                    "locked": gpr.with_suffix(".lock").exists(),
                }
                for gpr in sorted(root.glob("*.gpr"))
            ]

    # ---- Search --------------------------------------------------------------------------

    @mcp.tool()
    def search_memory(
        pattern: str,
        start: str | None = None,
        end: str | None = None,
        offset: int = 0,
        limit: int = 100,
        program: str | None = None,
    ) -> Result:
        """Find a byte pattern in memory, e.g. "48 8b 05 ?? ?? ?? ??" or "e8????????"
        ('??' matches any byte). Optionally bounded by start/end addresses. Each match includes
        the containing function."""
        return get(
            "search_memory",
            program,
            pattern=pattern,
            start=start,
            end=end,
            offset=offset,
            limit=limit,
        )

    @mcp.tool()
    def search_instructions(
        pattern: str,
        case_sensitive: bool = False,
        offset: int = 0,
        limit: int = 100,
        program: str | None = None,
    ) -> Result:
        """Search disassembly text with a regex, e.g. "CALL.*Crypt" or "XOR EAX,EAX"."""
        return get(
            "search_instructions",
            program,
            pattern=pattern,
            case_sensitive=case_sensitive,
            offset=offset,
            limit=limit,
        )

    @mcp.tool()
    def search_scalars(
        value: str, offset: int = 0, limit: int = 100, program: str | None = None
    ) -> Result:
        """Find instructions with an immediate operand equal to value (decimal or 0x hex), e.g.
        a magic constant or an NTSTATUS code."""
        return get("search_scalars", program, value=value, offset=offset, limit=limit)

    @mcp.tool()
    def search_decompiled(
        pattern: str,
        case_sensitive: bool = False,
        function_offset: int = 0,
        max_functions: int = 200,
        max_results: int = 50,
        program: str | None = None,
    ) -> Result:
        """Search decompiled C with a regex across functions (in address order). Decompiling is
        slow, so one call covers at most max_functions functions; to continue, call again with
        function_offset=next_function_offset (null when every function has been searched)."""
        return call(
            "GET",
            "search_decompiled",
            program,
            SLOW_TIMEOUT,
            pattern=pattern,
            case_sensitive=case_sensitive,
            function_offset=function_offset,
            max_functions=max_functions,
            max_results=max_results,
        )

    # ---- Data types ----------------------------------------------------------------------

    @mcp.tool()
    def list_data_types(
        category: str | None = None,
        filter: str | None = None,
        offset: int = 0,
        limit: int = 100,
        program: str | None = None,
    ) -> Result:
        """List data types, optionally under a category path (e.g. "/winnt.h") and/or whose
        name contains filter (case-insensitive)."""
        return get(
            "data_types", program, category=category, filter=filter, offset=offset, limit=limit
        )

    @mcp.tool()
    def get_data_type(name: str, program: str | None = None) -> Result:
        """Describe a data type: kind, size, and struct/union fields or enum members. Accepts C
        names such as "char *" or "MY_STRUCT[4]"."""
        return get("data_type", program, name=name)

    @mcp.tool()
    def create_struct(
        name: str, category: str | None = None, size: int = 0, program: str | None = None
    ) -> Result:
        """Create an empty struct (size 0 grows as fields are added)."""
        return post("create_struct", program, name=name, category=category, size=size)

    @mcp.tool()
    def add_struct_field(
        struct_name: str,
        field_type: str,
        field_name: str | None = None,
        offset: int = -1,
        comment: str | None = None,
        program: str | None = None,
    ) -> Result:
        """Add a field to a struct. offset=-1 appends; otherwise the field replaces whatever is
        at that offset, growing the struct if needed. Returns the updated struct."""
        return post(
            "add_struct_field",
            program,
            struct_name=struct_name,
            field_name=field_name,
            field_type=field_type,
            offset=offset,
            comment=comment,
        )

    @mcp.tool()
    def create_enum(
        name: str, category: str | None = None, size: int = 4, program: str | None = None
    ) -> Result:
        """Create an empty enum of 1, 2, 4 or 8 bytes."""
        return post("create_enum", program, name=name, category=category, size=size)

    @mcp.tool()
    def add_enum_member(
        enum_name: str, member_name: str, value: str, program: str | None = None
    ) -> Result:
        """Add a member to an enum. value is decimal or 0x hex. Returns the updated enum."""
        return post(
            "add_enum_member", program, enum_name=enum_name, member_name=member_name, value=value
        )

    @mcp.tool()
    def apply_data_type(address: str, type_name: str, program: str | None = None) -> Result:
        """Define data of a type at an address (e.g. a struct over a global), clearing
        conflicting data."""
        return post("apply_data_type", program, address=address, type_name=type_name)

    # ---- Call graph ----------------------------------------------------------------------

    @mcp.tool()
    def get_call_graph(
        address: str | None = None,
        name: str | None = None,
        direction: Literal["both", "callers", "callees"] = "both",
        depth: int = 2,
        program: str | None = None,
    ) -> Result:
        """Multi-level call graph around a function (by address, preferred, or name) as edges
        {caller, callee, depth}, depth up to 6. For one level with call sites use
        get_function_calls."""
        if not address and not name:
            raise ToolError("[MISSING_PARAMETER] address or name is required")
        return get(
            "call_graph", program, address=address, name=name, direction=direction, depth=depth
        )

    # ---- Patching and code units ---------------------------------------------------------

    @mcp.tool()
    def patch_bytes(address: str, bytes: str, program: str | None = None) -> Result:
        """Overwrite memory with hex bytes, e.g. "90 90" or "c3". Instructions in the range are
        cleared and re-disassembled. Returns old and new bytes."""
        return post("patch_bytes", program, address=address, bytes=bytes)

    @mcp.tool()
    def assemble(address: str, instruction: str, program: str | None = None) -> Result:
        """Assemble instruction(s) at an address and write them, e.g. "MOV EAX, 0x1; RET"
        (separate several with ';')."""
        return post("assemble", program, address=address, instruction=instruction)

    @mcp.tool()
    def create_function(
        address: str, name: str | None = None, program: str | None = None
    ) -> Result:
        """Create a function at an address that analysis missed."""
        return post("create_function", program, address=address, name=name)

    @mcp.tool()
    def delete_function(address: str, program: str | None = None) -> Result:
        """Delete the function starting at an address; its instructions stay."""
        return post("delete_function", program, address=address)

    @mcp.tool()
    def create_label(address: str, name: str, program: str | None = None) -> Result:
        """Create a user-defined label at an address."""
        return post("create_label", program, address=address, name=name)

    @mcp.tool()
    def undefine(address: str, length: int = 1, program: str | None = None) -> Result:
        """Clear instructions and data over [address, address+length) so the bytes can be
        re-disassembled or re-typed."""
        return post("undefine", program, address=address, length=length)

    @mcp.tool()
    def disassemble_at(address: str, program: str | None = None) -> Result:
        """Disassemble at an address, following flow (e.g. after undefine)."""
        return post("disassemble_at", program, address=address)

    @mcp.tool()
    def undo(steps: int = 1, force: bool = False, program: str | None = None) -> Result:
        """Undo the last change(s) made through MCP. The undo list is shared with the Ghidra
        user, so undo stops at a change MCP did not make (`stopped_at`; CONFLICT if it is
        the very next one). Pass force=true only when the user asks for that change to be
        undone."""
        return post("undo", program, steps=steps, force=force)

    @mcp.tool()
    def redo(steps: int = 1, force: bool = False, program: str | None = None) -> Result:
        """Redo previously undone MCP change(s); like undo, stops at others' changes unless
        force=true."""
        return post("redo", program, steps=steps, force=force)

    # ---- Analysis ------------------------------------------------------------------------

    @mcp.tool()
    def analysis_status(program: str | None = None) -> Result:
        """Whether auto-analysis is running or has run, with function/symbol/memory counts."""
        return get("analysis_status", program)

    @mcp.tool()
    def reanalyze(
        start: str | None = None, end: str | None = None, program: str | None = None
    ) -> Result:
        """Re-run auto-analysis on a range (or the whole program). Headless: returns when
        analysis finishes. GUI: Ghidra runs it in the background; poll analysis_status."""
        return call("POST", "reanalyze", program, SLOW_TIMEOUT, start=start, end=end)
