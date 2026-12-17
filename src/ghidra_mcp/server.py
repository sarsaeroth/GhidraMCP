"""MCP tool definitions."""

from __future__ import annotations

from typing import Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

from ghidra_mcp.backend import BackendError, GhidraBackend
from ghidra_mcp.extended_tools import offload_sync_tools, register_extended_tools

CAP_GUI_CONTEXT = "gui_context"
CAP_PROJECT = "project"

GUI_ONLY_TOOLS = ("get_current_address", "get_current_function")

INSTRUCTIONS = """\
Tools for reverse engineering the program open in Ghidra. Call get_program_info first to confirm
which binary you are working on. Addresses are hex strings such as "0x401000". List tools are
paginated: pass offset/limit and check has_more. Prefer the address-based tools for modifications,
since function names can be ambiguous.

Several programs can be available at once (list_programs). Every program tool takes an optional
`program` (a name such as "crypt32.dll" or a project path such as "/win/crypt32.dll"); without it
the current program is used. When several agents share this server, always pass `program` rather
than relying on select_program, which changes the default for everyone.
"""

Result = dict[str, Any]


def create_server(
    backend: GhidraBackend,
    host: str = "127.0.0.1",
    port: int = 8081,
    capabilities: set[str] | None = None,
) -> FastMCP:
    """Builds the MCP server.

    `capabilities` comes from the backend's /health. When it is None (backend not reachable at
    startup) every tool is registered.
    """
    mcp = FastMCP("ghidra-mcp", instructions=INSTRUCTIONS, host=host, port=port)
    gui_context = capabilities is None or CAP_GUI_CONTEXT in capabilities

    def call(method: str, endpoint: str, **params: Any) -> Any:
        try:
            return backend.request(method, endpoint, params)
        except BackendError as e:
            raise ToolError(str(e)) from e

    def get(endpoint: str, program: str | None = None, **params: Any) -> Any:
        return call("GET", endpoint, program=program, **params)

    def post(endpoint: str, program: str | None = None, **params: Any) -> Any:
        return call("POST", endpoint, program=program, **params)

    # ---- Program ---------------------------------------------------------------------------

    @mcp.tool()
    def get_program_info(program: str | None = None) -> Result:
        """Identify the target program: name, format, language/architecture, compiler spec,
        image base, address range, size, entry points, and hashes."""
        return get("program_info", program)

    @mcp.tool()
    def list_programs() -> list[Result]:
        """List the programs available: open programs (open=true, the default one current=true)
        and, when a project is available, the project's other program files."""
        return get("programs")

    @mcp.tool()
    def select_program(program: str) -> Result:
        """Make a program the default for calls that do not pass `program`. Affects every client
        of this server; with several agents, pass `program` on each call instead. In the
        Ghidra GUI this does not switch the user's view; without it the default follows the
        user's active tab."""
        return post("select_program", selector=program)

    @mcp.tool()
    def open_program(path: str) -> Result:
        """Open a program from the project by path or unique name, without changing the
        default program. In the Ghidra GUI it opens in the background (no new tab); passing
        `program` to any tool does the same automatically."""
        return post("open_program", path=path)

    # ---- Listings --------------------------------------------------------------------------

    @mcp.tool()
    def list_functions(
        offset: int = 0, limit: int = 100, filter: str | None = None, program: str | None = None
    ) -> Result:
        """List functions (name and entry address), optionally filtered by a case-insensitive
        substring of the name."""
        return get("functions", program, offset=offset, limit=limit, filter=filter)

    @mcp.tool()
    def list_methods(offset: int = 0, limit: int = 100, program: str | None = None) -> list[str]:
        """Deprecated: use list_functions. Lists function names only."""
        page = get("functions", program, offset=offset, limit=limit)
        return [f["name"] for f in page["items"]]

    @mcp.tool()
    def search_functions_by_name(
        query: str, offset: int = 0, limit: int = 100, program: str | None = None
    ) -> Result:
        """Search for functions whose name contains the given substring (case-insensitive)."""
        if not query:
            raise ToolError("[MISSING_PARAMETER] query is required")
        return get("functions", program, offset=offset, limit=limit, filter=query)

    @mcp.tool()
    def list_classes(offset: int = 0, limit: int = 100, program: str | None = None) -> Result:
        """List class namespaces (fully qualified names)."""
        return get("classes", program, offset=offset, limit=limit)

    @mcp.tool()
    def list_namespaces(offset: int = 0, limit: int = 100, program: str | None = None) -> Result:
        """List all non-global namespaces (fully qualified names)."""
        return get("namespaces", program, offset=offset, limit=limit)

    @mcp.tool()
    def list_segments(offset: int = 0, limit: int = 100, program: str | None = None) -> Result:
        """List memory blocks with address range, size, and permissions."""
        return get("segments", program, offset=offset, limit=limit)

    @mcp.tool()
    def list_imports(offset: int = 0, limit: int = 100, program: str | None = None) -> Result:
        """List imported (external) symbols and their libraries."""
        return get("imports", program, offset=offset, limit=limit)

    @mcp.tool()
    def list_exports(offset: int = 0, limit: int = 100, program: str | None = None) -> Result:
        """List exported symbols / entry points."""
        return get("exports", program, offset=offset, limit=limit)

    @mcp.tool()
    def list_data_items(offset: int = 0, limit: int = 100, program: str | None = None) -> Result:
        """List defined data with address, label, type, and value."""
        return get("data", program, offset=offset, limit=limit)

    @mcp.tool()
    def list_strings(
        offset: int = 0, limit: int = 200, filter: str | None = None, program: str | None = None
    ) -> Result:
        """List defined strings with their addresses, optionally filtered by a case-insensitive
        substring of the content."""
        return get("strings", program, offset=offset, limit=limit, filter=filter)

    # ---- Functions -------------------------------------------------------------------------

    @mcp.tool()
    def get_function_by_address(address: str, program: str | None = None) -> Result:
        """Get the function at or containing an address: name, signature, body range,
        calling convention."""
        return get("function", program, address=address)

    if gui_context:

        @mcp.tool()
        def get_current_address(program: str | None = None) -> Result:
            """Get the address currently selected in the Ghidra GUI listing. Fails with
            CONFLICT, naming the right program, if the cursor is in another program."""
            return get("current_address", program)

        @mcp.tool()
        def get_current_function(program: str | None = None) -> Result:
            """Get the function containing the address currently selected in the Ghidra GUI."""
            return get("current_function", program)

    @mcp.tool()
    def decompile_function(name: str, program: str | None = None) -> Result:
        """Decompile a function by name and return C pseudocode. Fails if the name is ambiguous;
        use decompile_function_by_address in that case."""
        return get("decompile", program, name=name)

    @mcp.tool()
    def decompile_function_by_address(address: str, program: str | None = None) -> Result:
        """Decompile the function at or containing an address and return C pseudocode."""
        return get("decompile_function", program, address=address)

    @mcp.tool()
    def disassemble_function(
        address: str, offset: int = 0, limit: int = 500, program: str | None = None
    ) -> Result:
        """Disassemble the instructions in a function's body (address, bytes, instruction,
        end-of-line comment)."""
        return get("disassemble_function", program, address=address, offset=offset, limit=limit)

    # ---- References ------------------------------------------------------------------------

    @mcp.tool()
    def get_xrefs_to(
        address: str, offset: int = 0, limit: int = 100, program: str | None = None
    ) -> Result:
        """List references to an address, with the function each reference comes from."""
        return get("xrefs_to", program, address=address, offset=offset, limit=limit)

    @mcp.tool()
    def get_xrefs_from(
        address: str, offset: int = 0, limit: int = 100, program: str | None = None
    ) -> Result:
        """List references from a single instruction or data address."""
        return get("xrefs_from", program, address=address, offset=offset, limit=limit)

    @mcp.tool()
    def get_function_xrefs(
        name: str | None = None,
        address: str | None = None,
        offset: int = 0,
        limit: int = 100,
        program: str | None = None,
    ) -> Result:
        """List references to a function's entry point, by name or (preferably) address."""
        if not name and not address:
            raise ToolError("[MISSING_PARAMETER] name or address is required")
        return get(
            "function_xrefs", program, name=name, address=address, offset=offset, limit=limit
        )

    @mcp.tool()
    def get_function_calls(
        address: str,
        direction: Literal["both", "callers", "callees"] = "both",
        offset: int = 0,
        limit: int = 100,
        program: str | None = None,
    ) -> Result:
        """Function-level call graph, one level deep. Callers are call sites that reach this
        function; callees are calls made from anywhere in its body, including indirect calls
        (direct=false). offset/limit apply to each list separately."""
        return get(
            "function_calls",
            program,
            address=address,
            direction=direction,
            offset=offset,
            limit=limit,
        )

    # ---- Memory ----------------------------------------------------------------------------

    @mcp.tool()
    def read_memory(address: str, length: int = 64, program: str | None = None) -> Result:
        """Read up to 4096 bytes of program memory as hex and ASCII. Unmapped or uninitialized
        bytes are shown as '??' and listed in `gaps`."""
        return get("read_memory", program, address=address, length=length)

    # ---- Modifications ---------------------------------------------------------------------

    @mcp.tool()
    def rename_function_by_address(
        function_address: str, new_name: str, program: str | None = None
    ) -> Result:
        """Rename the function at or containing an address."""
        return post(
            "rename_function_by_address",
            program,
            function_address=function_address,
            new_name=new_name,
        )

    @mcp.tool()
    def rename_function(old_name: str, new_name: str, program: str | None = None) -> Result:
        """Rename a function by its current name. Fails if the name is ambiguous; prefer
        rename_function_by_address."""
        return post("rename_function", program, old_name=old_name, new_name=new_name)

    @mcp.tool()
    def rename_data(address: str, new_name: str, program: str | None = None) -> Result:
        """Rename the label of defined data (or an existing symbol) at an address."""
        return post("rename_data", program, address=address, new_name=new_name)

    @mcp.tool()
    def rename_variable(
        old_name: str,
        new_name: str,
        function_address: str | None = None,
        function_name: str | None = None,
        program: str | None = None,
    ) -> Result:
        """Rename a local variable or parameter as shown in the decompiler. Identify the function
        by function_address (preferred) or function_name."""
        if not function_address and not function_name:
            raise ToolError("[MISSING_PARAMETER] function_address or function_name is required")
        return post(
            "rename_variable",
            program,
            function_address=function_address,
            function_name=function_name,
            old_name=old_name,
            new_name=new_name,
        )

    @mcp.tool()
    def set_function_prototype(
        function_address: str, prototype: str, program: str | None = None
    ) -> Result:
        """Set a function's signature from a C prototype, e.g. "int foo(char *buf, int len)"."""
        return post(
            "set_function_prototype",
            program,
            function_address=function_address,
            prototype=prototype,
        )

    @mcp.tool()
    def set_local_variable_type(
        function_address: str, variable_name: str, new_type: str, program: str | None = None
    ) -> Result:
        """Set the data type of a decompiler variable, e.g. "char *", "DWORD", "MY_STRUCT *"."""
        return post(
            "set_local_variable_type",
            program,
            function_address=function_address,
            variable_name=variable_name,
            new_type=new_type,
        )

    @mcp.tool()
    def set_decompiler_comment(address: str, comment: str, program: str | None = None) -> Result:
        """Set the pre-comment at an address (shown in the decompiler). An empty comment clears
        it."""
        return post("set_decompiler_comment", program, address=address, comment=comment)

    @mcp.tool()
    def set_disassembly_comment(address: str, comment: str, program: str | None = None) -> Result:
        """Set the end-of-line comment at an address (shown in the disassembly). An empty comment
        clears it."""
        return post("set_disassembly_comment", program, address=address, comment=comment)

    register_extended_tools(mcp, backend, capabilities)
    offload_sync_tools(mcp)

    return mcp
