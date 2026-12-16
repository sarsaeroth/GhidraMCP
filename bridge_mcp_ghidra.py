# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "requests>=2,<3",
#     "mcp>=1.2.0,<2",
# ]
# ///

import sys
import os
import subprocess
import requests
import argparse
import logging
from urllib.parse import urljoin

from mcp.server.fastmcp import FastMCP
import tempfile

DEFAULT_GHIDRA_SERVER = "http://127.0.0.1:8080/"

logger = logging.getLogger(__name__)

mcp = FastMCP("ghidra-mcp")

# Initialize ghidra_server_url with default value
ghidra_server_url = DEFAULT_GHIDRA_SERVER

# Path to Ghidra installation (set via --ghidra-path or auto-detected)
ghidra_path = None

# Default project directory for headless imports
ghidra_projects_dir = None

# Path to bundled scripts (FindCryptConstants, etc.)
scripts_dir = None

def safe_get(endpoint: str, params: dict = None) -> list:
    """
    Perform a GET request with optional query parameters.
    """
    if params is None:
        params = {}

    url = urljoin(ghidra_server_url, endpoint)

    try:
        response = requests.get(url, params=params, timeout=5)
        response.encoding = 'utf-8'
        if response.ok:
            return response.text.splitlines()
        else:
            return [f"Error {response.status_code}: {response.text.strip()}"]
    except Exception as e:
        return [f"Request failed: {str(e)}"]

def safe_post(endpoint: str, data: dict | str) -> str:
    try:
        url = urljoin(ghidra_server_url, endpoint)
        if isinstance(data, dict):
            response = requests.post(url, data=data, timeout=5)
        else:
            response = requests.post(url, data=data.encode("utf-8"), timeout=5)
        response.encoding = 'utf-8'
        if response.ok:
            return response.text.strip()
        else:
            return f"Error {response.status_code}: {response.text.strip()}"
    except Exception as e:
        return f"Request failed: {str(e)}"

@mcp.tool()
def list_methods(offset: int = 0, limit: int = 100) -> list:
    """
    List all function names in the program with pagination.
    """
    return safe_get("methods", {"offset": offset, "limit": limit})

@mcp.tool()
def list_classes(offset: int = 0, limit: int = 100) -> list:
    """
    List all namespace/class names in the program with pagination.
    """
    return safe_get("classes", {"offset": offset, "limit": limit})

@mcp.tool()
def decompile_function(name: str) -> str:
    """
    Decompile a specific function by name and return the decompiled C code.
    """
    return safe_post("decompile", name)

@mcp.tool()
def rename_function(old_name: str, new_name: str) -> str:
    """
    Rename a function by its current name to a new user-defined name.
    """
    return safe_post("renameFunction", {"oldName": old_name, "newName": new_name})

@mcp.tool()
def rename_data(address: str, new_name: str) -> str:
    """
    Rename a data label at the specified address.
    """
    return safe_post("renameData", {"address": address, "newName": new_name})

@mcp.tool()
def list_segments(offset: int = 0, limit: int = 100) -> list:
    """
    List all memory segments in the program with pagination.
    """
    return safe_get("segments", {"offset": offset, "limit": limit})

@mcp.tool()
def list_imports(offset: int = 0, limit: int = 100) -> list:
    """
    List imported symbols in the program with pagination.
    """
    return safe_get("imports", {"offset": offset, "limit": limit})

@mcp.tool()
def list_exports(offset: int = 0, limit: int = 100) -> list:
    """
    List exported functions/symbols with pagination.
    """
    return safe_get("exports", {"offset": offset, "limit": limit})

@mcp.tool()
def list_namespaces(offset: int = 0, limit: int = 100) -> list:
    """
    List all non-global namespaces in the program with pagination.
    """
    return safe_get("namespaces", {"offset": offset, "limit": limit})

@mcp.tool()
def list_data_items(offset: int = 0, limit: int = 100) -> list:
    """
    List defined data labels and their values with pagination.
    """
    return safe_get("data", {"offset": offset, "limit": limit})

@mcp.tool()
def search_functions_by_name(query: str, offset: int = 0, limit: int = 100) -> list:
    """
    Search for functions whose name contains the given substring.
    """
    if not query:
        return ["Error: query string is required"]
    return safe_get("searchFunctions", {"query": query, "offset": offset, "limit": limit})

@mcp.tool()
def rename_variable(function_name: str, old_name: str, new_name: str) -> str:
    """
    Rename a local variable within a function.
    """
    return safe_post("renameVariable", {
        "functionName": function_name,
        "oldName": old_name,
        "newName": new_name
    })

@mcp.tool()
def get_function_by_address(address: str) -> str:
    """
    Get a function by its address.
    """
    return "\n".join(safe_get("get_function_by_address", {"address": address}))

@mcp.tool()
def get_current_address() -> str:
    """
    Get the address currently selected by the user.
    """
    return "\n".join(safe_get("get_current_address"))

@mcp.tool()
def get_current_function() -> str:
    """
    Get the function currently selected by the user.
    """
    return "\n".join(safe_get("get_current_function"))

@mcp.tool()
def list_functions() -> list:
    """
    List all functions in the database.
    """
    return safe_get("list_functions")

@mcp.tool()
def decompile_function_by_address(address: str) -> str:
    """
    Decompile a function at the given address.
    """
    return "\n".join(safe_get("decompile_function", {"address": address}))

@mcp.tool()
def disassemble_function(address: str) -> list:
    """
    Get assembly code (address: instruction; comment) for a function.
    """
    return safe_get("disassemble_function", {"address": address})

@mcp.tool()
def set_decompiler_comment(address: str, comment: str) -> str:
    """
    Set a comment for a given address in the function pseudocode.
    """
    return safe_post("set_decompiler_comment", {"address": address, "comment": comment})

@mcp.tool()
def set_disassembly_comment(address: str, comment: str) -> str:
    """
    Set a comment for a given address in the function disassembly.
    """
    return safe_post("set_disassembly_comment", {"address": address, "comment": comment})

@mcp.tool()
def rename_function_by_address(function_address: str, new_name: str) -> str:
    """
    Rename a function by its address.
    """
    return safe_post("rename_function_by_address", {"function_address": function_address, "new_name": new_name})

@mcp.tool()
def set_function_prototype(function_address: str, prototype: str) -> str:
    """
    Set a function's prototype.
    """
    return safe_post("set_function_prototype", {"function_address": function_address, "prototype": prototype})

@mcp.tool()
def set_local_variable_type(function_address: str, variable_name: str, new_type: str) -> str:
    """
    Set a local variable's type.
    """
    return safe_post("set_local_variable_type", {"function_address": function_address, "variable_name": variable_name, "new_type": new_type})

@mcp.tool()
def get_xrefs_to(address: str, offset: int = 0, limit: int = 100) -> list:
    """
    Get all references to the specified address (xref to).
    
    Args:
        address: Target address in hex format (e.g. "0x1400010a0")
        offset: Pagination offset (default: 0)
        limit: Maximum number of references to return (default: 100)
        
    Returns:
        List of references to the specified address
    """
    return safe_get("xrefs_to", {"address": address, "offset": offset, "limit": limit})

@mcp.tool()
def get_xrefs_from(address: str, offset: int = 0, limit: int = 100) -> list:
    """
    Get all references from the specified address (xref from).
    
    Args:
        address: Source address in hex format (e.g. "0x1400010a0")
        offset: Pagination offset (default: 0)
        limit: Maximum number of references to return (default: 100)
        
    Returns:
        List of references from the specified address
    """
    return safe_get("xrefs_from", {"address": address, "offset": offset, "limit": limit})

@mcp.tool()
def get_function_xrefs(name: str, offset: int = 0, limit: int = 100) -> list:
    """
    Get all references to the specified function by name.
    
    Args:
        name: Function name to search for
        offset: Pagination offset (default: 0)
        limit: Maximum number of references to return (default: 100)
        
    Returns:
        List of references to the specified function
    """
    return safe_get("function_xrefs", {"name": name, "offset": offset, "limit": limit})

@mcp.tool()
def list_strings(offset: int = 0, limit: int = 2000, filter: str = None) -> list:
    """
    List all defined strings in the program with their addresses.
    
    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum number of strings to return (default: 2000)
        filter: Optional filter to match within string content
        
    Returns:
        List of strings with their addresses
    """
    params = {"offset": offset, "limit": limit}
    if filter:
        params["filter"] = filter
    return safe_get("strings", params)

def _find_headless_analyzer():
    """Locate the analyzeHeadless script relative to Ghidra install path."""
    if ghidra_path is None:
        return None
    candidates = [
        os.path.join(ghidra_path, "support", "analyzeHeadless"),
        os.path.join(ghidra_path, "support", "analyzeHeadless.bat"),
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


@mcp.tool()
def import_binary(binary_path: str, project_name: str = None, project_dir: str = None,
                  analysis_timeout: int = 600, run_findcrypt: bool = True) -> str:
    """
    Import a binary into a Ghidra project using headless analysis.
    Creates the project if it doesn't exist. Runs auto-analysis on the binary.
    By default, also runs FindCryptConstants as a post-analysis script to identify
    known cryptographic constants (SHA, AES, Blowfish, etc.).

    Args:
        binary_path: Absolute path to the binary file to import.
        project_name: Name for the Ghidra project (defaults to binary filename).
        project_dir: Directory for Ghidra projects (defaults to configured projects dir).
        analysis_timeout: Timeout in seconds for analysis per file (default 600).
        run_findcrypt: Run the FindCryptConstants script after analysis (default True).

    Returns:
        Status message with project location and analysis summary.
    """
    headless = _find_headless_analyzer()
    if headless is None:
        return ("Error: Cannot find analyzeHeadless. "
                "Set --ghidra-path to your Ghidra installation directory.")

    if not os.path.isfile(binary_path):
        return f"Error: Binary not found: {binary_path}"

    if project_dir is None:
        project_dir = ghidra_projects_dir or os.path.join(os.path.expanduser("~"), "cerg", "projects")
    os.makedirs(project_dir, exist_ok=True)

    if project_name is None:
        base = os.path.basename(binary_path)
        project_name = base.split(".")[0].replace(" ", "_")

    cmd = [
        headless,
        project_dir,
        project_name,
        "-import", binary_path,
        "-overwrite",
        "-analysisTimeoutPerFile", str(analysis_timeout),
    ]

    # Wire in FindCryptConstants as a post-script
    findcrypt_script = None
    if run_findcrypt and scripts_dir:
        findcrypt_script = os.path.join(scripts_dir, "FindCryptConstants.java")
        if os.path.isfile(findcrypt_script):
            cmd.extend(["-scriptPath", scripts_dir,
                        "-postScript", "FindCryptConstants.java"])
        else:
            findcrypt_script = None  # not found, skip silently

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=analysis_timeout + 120)
        output_lines = result.stdout.splitlines()

        # Separate import/analysis summary from FindCrypt output
        summary = []
        findcrypt_output = []
        in_findcrypt = False
        for line in output_lines:
            stripped = line.strip()
            if "FindCryptConstants" in stripped and "Scanning" in stripped:
                in_findcrypt = True
            if in_findcrypt:
                if any(k in stripped for k in ["FOUND:", "IMMEDIATE:", "Scan complete", "===", "---", "Scanning"]):
                    findcrypt_output.append(stripped)
            else:
                lower = stripped.lower()
                if any(k in lower for k in ["import", "analyz", "error", "warning", "report", "save"]):
                    summary.append(stripped)

        status = "SUCCESS" if result.returncode == 0 else f"FAILED (exit code {result.returncode})"
        stderr_msg = ""
        if result.returncode != 0 and result.stderr:
            stderr_msg = "\n\nStderr:\n" + result.stderr[-2000:]

        parts = [
            f"Headless import {status}",
            f"Project: {project_dir}/{project_name}",
            f"Binary: {binary_path}",
            "",
            "Import/Analysis:",
            "\n".join(summary[-20:]),
        ]
        if findcrypt_output:
            parts.extend(["", "Crypto Constants:", "\n".join(findcrypt_output)])
        elif findcrypt_script:
            parts.extend(["", "Crypto Constants: (none detected)"])

        return "\n".join(parts) + stderr_msg
    except subprocess.TimeoutExpired:
        return f"Error: Headless analysis timed out after {analysis_timeout + 120}s"
    except Exception as e:
        return f"Error running headless analysis: {str(e)}"


@mcp.tool()
def list_projects(project_dir: str = None) -> str:
    """
    List existing Ghidra projects in the projects directory.

    Args:
        project_dir: Directory to scan (defaults to configured projects dir).

    Returns:
        List of project names and their .gpr files.
    """
    if project_dir is None:
        project_dir = ghidra_projects_dir or os.path.join(os.path.expanduser("~"), "cerg", "projects")

    if not os.path.isdir(project_dir):
        return f"Projects directory does not exist: {project_dir}"

    projects = []
    for f in sorted(os.listdir(project_dir)):
        if f.endswith(".gpr"):
            name = f[:-4]
            rep_dir = os.path.join(project_dir, name + ".rep")
            has_rep = os.path.isdir(rep_dir)
            projects.append(f"{name}  {'(valid)' if has_rep else '(no .rep)'}")

    if not projects:
        return f"No Ghidra projects found in {project_dir}"

    return f"Projects in {project_dir}:\n" + "\n".join(projects)


@mcp.tool()
def search_memory(pattern: str, start: str = None, end: str = None, max_results: int = 100) -> str:
    """
    Search memory for a hex byte pattern. Supports wildcards with '??'.

    Args:
        pattern: Hex byte pattern (e.g. "48 8B 05", "FF 15 ?? ?? ?? ??", "deadbeef")
        start: Start address for search range (default: program start)
        end: End address for search range (default: program end)
        max_results: Maximum number of results to return (default: 100)

    Returns:
        List of addresses where the pattern was found, with context.
    """
    params = {"pattern": pattern, "max": max_results}
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    return "\n".join(safe_get("search_memory", params))

@mcp.tool()
def list_data_types(category: str = None, offset: int = 0, limit: int = 100) -> list:
    """
    List data types in the program, optionally filtered by category path.

    Args:
        category: Category path to list (e.g. "/DWARF", "/Win32"). Omit for root.
        offset: Pagination offset (default: 0)
        limit: Maximum number of results (default: 100)
    """
    params = {"offset": offset, "limit": limit}
    if category:
        params["category"] = category
    return safe_get("list_data_types", params)


@mcp.tool()
def get_data_type(name: str) -> str:
    """
    Get detailed info about a data type (struct fields, enum members, size, etc.)

    Args:
        name: Name of the data type to look up.
    """
    return "\n".join(safe_get("get_data_type", {"name": name}))


@mcp.tool()
def create_struct(name: str, category: str = None, size: int = 0) -> str:
    """
    Create a new struct data type.

    Args:
        name: Name for the struct.
        category: Category path (e.g. "/MyTypes"). Defaults to root.
        size: Initial size in bytes (0 for growable).
    """
    data = {"name": name, "size": str(size)}
    if category:
        data["category"] = category
    return safe_post("create_struct", data)


@mcp.tool()
def add_struct_field(struct_name: str, field_name: str, field_type: str,
                     offset: int = -1, comment: str = None) -> str:
    """
    Add a field to an existing struct.

    Args:
        struct_name: Name of the struct to modify.
        field_name: Name for the new field.
        field_type: Data type of the field (e.g. "int", "char[16]", "pointer").
        offset: Byte offset within struct (-1 to append).
        comment: Optional comment for the field.
    """
    data = {"struct_name": struct_name, "field_name": field_name, "field_type": field_type}
    if offset >= 0:
        data["offset"] = str(offset)
    if comment:
        data["comment"] = comment
    return safe_post("add_struct_field", data)


@mcp.tool()
def create_enum(name: str, category: str = None, size: int = 4) -> str:
    """
    Create a new enum data type.

    Args:
        name: Name for the enum.
        category: Category path (e.g. "/MyTypes"). Defaults to root.
        size: Size in bytes (default: 4).
    """
    data = {"name": name, "size": str(size)}
    if category:
        data["category"] = category
    return safe_post("create_enum", data)


@mcp.tool()
def add_enum_member(enum_name: str, member_name: str, value: str) -> str:
    """
    Add a member to an existing enum.

    Args:
        enum_name: Name of the enum to modify.
        member_name: Name of the new member.
        value: Integer value (decimal or hex like "0x10").
    """
    return safe_post("add_enum_member", {
        "enum_name": enum_name, "member_name": member_name, "value": value
    })


@mcp.tool()
def apply_data_type(address: str, type_name: str) -> str:
    """
    Apply a data type at a given address in the listing.

    Args:
        address: Address to apply the type at (e.g. "0x00401000").
        type_name: Name of the data type to apply.
    """
    return safe_post("apply_data_type", {"address": address, "type_name": type_name})


@mcp.tool()
def get_call_graph(name: str, depth: int = 3) -> str:
    """
    Get the call graph for a function — both callers and callees.

    Args:
        name: Function name.
        depth: How many levels deep to traverse (default: 3).
    """
    return "\n".join(safe_get("get_call_graph", {"name": name, "depth": depth}))


@mcp.tool()
def get_callers(name: str, depth: int = 1) -> str:
    """
    Get functions that call the named function (xrefs-to, call-type only).

    Args:
        name: Function name.
        depth: How many levels up to traverse (default: 1).
    """
    return "\n".join(safe_get("get_callers", {"name": name, "depth": depth}))


@mcp.tool()
def get_callees(name: str, depth: int = 1) -> str:
    """
    Get functions called by the named function.

    Args:
        name: Function name.
        depth: How many levels down to traverse (default: 1).
    """
    return "\n".join(safe_get("get_callees", {"name": name, "depth": depth}))


@mcp.tool()
def run_script(project_name: str, program_name: str, script_body: str,
               script_type: str = "java", project_dir: str = None,
               timeout: int = 300) -> str:
    """
    Execute a Ghidra script against a program using the headless analyzer.
    The script runs in a separate headless process with full Ghidra API access.

    Args:
        project_name: Name of the Ghidra project containing the program.
        program_name: Name of the program/binary within the project.
        script_body: The script source code to execute.
        script_type: "java" or "python" (default: "java").
        project_dir: Project directory (defaults to configured projects dir).
        timeout: Execution timeout in seconds (default: 300).

    Returns:
        Script output (stdout/stderr).
    """
    if ghidra_path is None:
        return "Error: --ghidra-path not set. Cannot run headless scripts."

    headless = os.path.join(ghidra_path, "support", "analyzeHeadless")
    if not os.path.isfile(headless):
        return f"Error: analyzeHeadless not found at {headless}"

    if project_dir is None:
        if ghidra_projects_dir is not None:
            project_dir = ghidra_projects_dir
        else:
            project_dir = os.path.join(os.path.expanduser("~"), "cerg", "projects")

    if script_type == "java":
        ext = ".java"
    else:
        ext = ".py"

    with tempfile.TemporaryDirectory() as tmpdir:
        script_file = os.path.join(tmpdir, "MCPScript" + ext)
        with open(script_file, "w") as f:
            f.write(script_body)

        cmd = [
            headless,
            project_dir,
            project_name,
            "-process", program_name,
            "-noanalysis",
            "-readOnly",
            "-scriptPath", tmpdir,
            "-postScript", "MCPScript" + ext,
        ]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            output = result.stdout
            if result.stderr:
                output += "\n--- stderr ---\n" + result.stderr[-2000:]

            # Extract script output (lines after the script starts)
            lines = output.splitlines()
            script_output = []
            capture = False
            for line in lines:
                if "MCPScript" in line or capture:
                    capture = True
                    script_output.append(line)

            if script_output:
                return "\n".join(script_output[-100:])
            if output:
                return output[-3000:]
            return "(no output)"
        except subprocess.TimeoutExpired:
            return f"Error: Script timed out after {timeout}s"
        except Exception as e:
            return f"Error running script: {str(e)}"


@mcp.tool()
def list_scripts(script_dirs: str = None) -> str:
    """
    List available Ghidra scripts in the default script directories.

    Args:
        script_dirs: Comma-separated list of directories to search. Defaults to Ghidra's built-in script dirs.

    Returns:
        List of script files found.
    """
    if ghidra_path is None:
        return "Error: --ghidra-path not set."

    dirs = []
    if script_dirs:
        for d in script_dirs.split(","):
            dirs.append(d.strip())
    else:
        # default Ghidra script directories
        ghidra_scripts = os.path.join(ghidra_path, "Ghidra", "Features", "Base", "ghidra_scripts")
        if os.path.isdir(ghidra_scripts):
            dirs.append(ghidra_scripts)
        home_scripts = os.path.join(os.path.expanduser("~"), "ghidra_scripts")
        if os.path.isdir(home_scripts):
            dirs.append(home_scripts)

    if not dirs:
        return "No script directories found."

    results = []
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for f in sorted(os.listdir(d)):
            if f.endswith((".java", ".py")):
                results.append(f"{d}/{f}")

    if not results:
        return "No scripts found."
    return f"Found {len(results)} script(s):\n" + "\n".join(results[:200])


@mcp.tool()
def patch_bytes(address: str, hex_bytes: str) -> str:
    """
    Write hex bytes at a given address in program memory.

    Args:
        address: Target address (e.g. "0x00401000").
        hex_bytes: Hex string of bytes to write (e.g. "90 90 90" or "CC").
    """
    return safe_post("patch_bytes", {"address": address, "bytes": hex_bytes})


@mcp.tool()
def read_bytes(address: str, length: int = 16) -> str:
    """
    Read bytes from program memory at a given address. Returns hex dump.

    Args:
        address: Start address (e.g. "0x00401000").
        length: Number of bytes to read (default: 16, max: 4096).
    """
    return "\n".join(safe_get("read_bytes", {"address": address, "length": length}))


@mcp.tool()
def assemble(address: str, instruction: str) -> str:
    """
    Assemble an instruction and write it at the given address.
    Replaces the existing instruction bytes.

    Args:
        address: Address to write the instruction at (e.g. "0x00401000").
        instruction: Assembly instruction (e.g. "NOP", "MOV EAX, 0", "JMP 0x401050").
    """
    return safe_post("assemble", {"address": address, "instruction": instruction})


@mcp.tool()
def reanalyze(start: str = None, end: str = None) -> str:
    """
    Trigger Ghidra's auto-analysis on the current program.
    Useful after patching bytes, defining new types, or creating functions.

    Args:
        start: Start address of range to reanalyze (omit for full program).
        end: End address of range to reanalyze (omit for full program).
    """
    params = {}
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    return "\n".join(safe_get("reanalyze", params))


@mcp.tool()
def analysis_status() -> str:
    """
    Get the current analysis status of the program (analyzing, function count, etc.)
    """
    return "\n".join(safe_get("analysis_status"))


@mcp.tool()
def create_function(address: str, name: str = None) -> str:
    """
    Create a function at the given address. Use when analysis missed a function
    (common in stripped, packed, or obfuscated code).

    Args:
        address: Entry point address in hex (e.g. "0x401000")
        name: Optional name for the new function (default: Ghidra's FUN_ naming)

    Returns:
        Result message with the created function's name and entry point.
    """
    params = {"address": address}
    if name:
        params["name"] = name
    return safe_post("create_function", params)

@mcp.tool()
def delete_function(address: str) -> str:
    """
    Delete the function at the given address, leaving its instructions intact.

    Args:
        address: Entry point address of the function in hex

    Returns:
        Result message.
    """
    return safe_post("delete_function", {"address": address})

@mcp.tool()
def create_label(address: str, name: str) -> str:
    """
    Create a user-defined label (symbol) at an address.

    Args:
        address: Address in hex (e.g. "0x401000")
        name: Label name

    Returns:
        Result message.
    """
    return safe_post("create_label", {"address": address, "name": name})

@mcp.tool()
def undefine(address: str, length: int = 1) -> str:
    """
    Clear code units (instructions or data) over a range, returning it to
    undefined bytes. Useful before re-disassembling misidentified regions.

    Args:
        address: Start address in hex
        length: Number of bytes to clear (default: 1)

    Returns:
        Result message.
    """
    return safe_post("undefine", {"address": address, "length": length})

@mcp.tool()
def disassemble_at(address: str) -> str:
    """
    Disassemble at an address, following flow. Pairs with undefine() to fix
    regions Ghidra parsed incorrectly, or with patch_bytes() after an edit.

    Args:
        address: Address in hex to begin disassembly at

    Returns:
        Result message with the number of instructions created.
    """
    return safe_post("disassemble_at", {"address": address})

@mcp.tool()
def save_program() -> str:
    """
    Save the current program to its project file. Renames, comments, types, and
    byte patches live only in memory until this is called.

    Returns:
        Result message.
    """
    return safe_post("save_program", {})

@mcp.tool()
def undo(steps: int = 1) -> str:
    """
    Undo the last change(s) to the program.

    Args:
        steps: Number of changes to undo (default: 1)

    Returns:
        Result message naming what was undone.
    """
    return safe_post("undo", {"steps": steps})

@mcp.tool()
def redo(steps: int = 1) -> str:
    """
    Redo previously undone change(s).

    Args:
        steps: Number of changes to redo (default: 1)

    Returns:
        Result message naming what was redone.
    """
    return safe_post("redo", {"steps": steps})

@mcp.tool()
def search_decompiled(pattern: str, max_functions: int = 200, max_results: int = 50,
                      case_sensitive: bool = False) -> list:
    """
    Search decompiled C output across functions for a regex pattern. Answers
    questions like "which functions call VirtualAlloc" that a name search cannot.

    Decompilation is expensive; max_functions bounds how many are decompiled.

    Args:
        pattern: Regular expression to match against decompiled C
        max_functions: Maximum functions to decompile (default: 200)
        max_results: Maximum matches to return (default: 50)
        case_sensitive: Match case-sensitively (default: False)

    Returns:
        Matching functions with the matching line from their decompilation.
    """
    return safe_get("search_decompiled", {
        "pattern": pattern,
        "max_functions": max_functions,
        "max_results": max_results,
        "case_sensitive": str(case_sensitive).lower(),
    })

@mcp.tool()
def search_instructions(pattern: str, max_results: int = 100, case_sensitive: bool = False) -> list:
    """
    Search disassembly text for a regex pattern across the whole program.

    Args:
        pattern: Regular expression matched against each instruction's text
        max_results: Maximum matches to return (default: 100)
        case_sensitive: Match case-sensitively (default: False)

    Returns:
        Matching addresses with instruction text and containing function.
    """
    return safe_get("search_instructions", {
        "pattern": pattern,
        "max_results": max_results,
        "case_sensitive": str(case_sensitive).lower(),
    })

@mcp.tool()
def search_scalars(value: str, max_results: int = 100) -> list:
    """
    Find instructions using a specific scalar (immediate) operand value.
    Useful for tracking constants: magic numbers, sizes, XOR keys, hashes.

    Args:
        value: Scalar value, decimal or hex with 0x prefix (e.g. "0x1000", "4096")
        max_results: Maximum matches to return (default: 100)

    Returns:
        Matching addresses with instruction text and containing function.
    """
    return safe_get("search_scalars", {"value": value, "max_results": max_results})

@mcp.tool()
def list_open_programs() -> list:
    """
    List programs currently open in the Ghidra tool, marking the active one.
    Every other tool operates on the active program.

    Returns:
        Open program names with their project paths.
    """
    return safe_get("list_open_programs")

@mcp.tool()
def select_program(name: str) -> str:
    """
    Make an already-open program the active one, so subsequent tool calls
    operate on it.

    Args:
        name: Program name or project path, as shown by list_open_programs()

    Returns:
        Result message.
    """
    return safe_post("select_program", {"name": name})

@mcp.tool()
def open_program(path: str) -> str:
    """
    Open a program from the current Ghidra project and make it active. Use after
    import_binary() to work on a newly imported sample.

    Args:
        path: Project path of the program (e.g. "/samples/malware.exe")

    Returns:
        Result message.
    """
    return safe_post("open_program", {"path": path})


def main():
    parser = argparse.ArgumentParser(description="MCP server for Ghidra")
    parser.add_argument("--ghidra-server", type=str, default=DEFAULT_GHIDRA_SERVER,
                        help=f"Ghidra server URL, default: {DEFAULT_GHIDRA_SERVER}")
    parser.add_argument("--mcp-host", type=str, default="127.0.0.1",
                        help="Host to run MCP server on (only used for sse), default: 127.0.0.1")
    parser.add_argument("--mcp-port", type=int,
                        help="Port to run MCP server on (only used for sse), default: 8081")
    parser.add_argument("--transport", type=str, default="stdio", choices=["stdio", "sse"],
                        help="Transport protocol for MCP, default: stdio")
    parser.add_argument("--ghidra-path", type=str, default=None,
                        help="Path to Ghidra installation directory (for headless analysis)")
    parser.add_argument("--projects-dir", type=str, default=None,
                        help="Directory for Ghidra projects (default: ~/cerg/projects)")
    parser.add_argument("--scripts-dir", type=str, default=None,
                        help="Directory containing bundled Ghidra scripts (FindCryptConstants, etc.)")
    args = parser.parse_args()

    # Use the global variable to ensure it's properly updated
    global ghidra_server_url, ghidra_path, ghidra_projects_dir, scripts_dir
    if args.ghidra_server:
        ghidra_server_url = args.ghidra_server
    if args.ghidra_path:
        ghidra_path = args.ghidra_path
    if args.projects_dir:
        ghidra_projects_dir = args.projects_dir
    if args.scripts_dir:
        scripts_dir = args.scripts_dir
    
    if args.transport == "sse":
        try:
            # Set up logging
            log_level = logging.INFO
            logging.basicConfig(level=log_level)
            logging.getLogger().setLevel(log_level)

            # Configure MCP settings
            mcp.settings.log_level = "INFO"
            if args.mcp_host:
                mcp.settings.host = args.mcp_host
            else:
                mcp.settings.host = "127.0.0.1"

            if args.mcp_port:
                mcp.settings.port = args.mcp_port
            else:
                mcp.settings.port = 8081

            logger.info(f"Connecting to Ghidra server at {ghidra_server_url}")
            logger.info(f"Starting MCP server on http://{mcp.settings.host}:{mcp.settings.port}/sse")
            logger.info(f"Using transport: {args.transport}")

            mcp.run(transport="sse")
        except KeyboardInterrupt:
            logger.info("Server stopped by user")
    else:
        mcp.run()
        
if __name__ == "__main__":
    main()

