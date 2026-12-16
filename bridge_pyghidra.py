#!/usr/bin/env python3
"""
Headless PyGhidra-based MCP bridge for Ghidra.

Runs Ghidra's full API in-process via PyGhidra — no GUI, no HTTP hop.
Exposes the same MCP tool interface as bridge_mcp_ghidra.py but calls
the Ghidra Java API directly through JPype.

Usage:
  python3 bridge_pyghidra.py --ghidra-path /path/to/ghidra \\
      --projects-dir /path/to/projects \\
      --project-name myproject \\
      [--program /programname]
"""

import argparse
import logging
import os
import sys
import tempfile
import subprocess
from pathlib import Path
from typing import Optional

from mcp.server.fastmcp import FastMCP

import pyghidra

logger = logging.getLogger(__name__)
mcp = FastMCP("ghidra-pyghidra")

# ── Module state ──────────────────────────────────────────────────────
# Populated in main() after pyghidra.start() is called.
_ghidra_path: Optional[str] = None
_projects_dir: Optional[str] = None
_project = None          # ghidra.framework.model.Project (or read-only shim)
_project_name: str = ""
_program = None          # ghidra.program.model.listing.Program (current)
_program_consumer = None # Java object used for program ref-counting
_program_path: str = ""
_decomp = None           # ghidra.app.decompiler.DecompInterface (cached)
_scripts_dir: Optional[str] = None
_READ_ONLY: bool = False # True when project was opened read-only because
                         # another process already holds the writer lock


# ── Helpers ───────────────────────────────────────────────────────────

def _ensure_program():
    """Raise a clear error if no program is currently selected."""
    if _program is None:
        raise RuntimeError(
            "No program selected. Call select_program(name) first "
            "or pass --program at startup."
        )


def _addr(s: str):
    """Parse an address string using the current program's address factory."""
    _ensure_program()
    if s is None:
        raise ValueError("address is required")
    s = str(s).strip()
    if s.lower().startswith("0x"):
        s = s[2:]
    af = _program.getAddressFactory()
    addr = af.getAddress(s)
    if addr is None:
        raise ValueError(f"could not parse address: {s}")
    return addr


def _get_decompiler():
    """Get a cached DecompInterface for the current program."""
    global _decomp
    _ensure_program()
    from ghidra.app.decompiler import DecompInterface, DecompileOptions
    if _decomp is None:
        _decomp = DecompInterface()
        opts = DecompileOptions()
        _decomp.setOptions(opts)
        _decomp.openProgram(_program)
    return _decomp


def _paginate(seq, offset: int, limit: int):
    """Apply offset/limit pagination to a Python sequence."""
    return list(seq)[offset : offset + limit]


def _fmt_func(func) -> str:
    """Format a function as 'address name signature'."""
    entry = func.getEntryPoint()
    sig = func.getSignature().getPrototypeString(True)
    return f"{entry} {func.getName()} {sig}"


def _release_program():
    """Release the current program if one is held."""
    global _program, _program_consumer, _decomp
    if _decomp is not None:
        try:
            _decomp.dispose()
        except Exception:
            pass
        _decomp = None
    if _program is not None and _program_consumer is not None:
        try:
            _program.release(_program_consumer)
        except Exception:
            pass
        _program = None
        _program_consumer = None


def _select_program(path: str):
    """Release the current program (if any) and open a new one by project path."""
    global _program, _program_consumer, _program_path
    _release_program()

    if not path.startswith("/"):
        path = "/" + path

    program, consumer = pyghidra.consume_program(_project, path)
    _program = program
    _program_consumer = consumer
    _program_path = path
    logger.info(f"Selected program: {path}")


# ── Multi-agent program isolation ──────────────────────
# The bridge keeps a single global "current program". When multiple clients
# (e.g. parallel sub-agents) drive the bridge concurrently, their select_program
# calls race and an operating tool can run against the wrong program. The
# @with_program decorator makes program selection per-call and atomic: it
# serializes program-bound tool calls on _program_lock and, when a caller passes
# program="/foo.dll", selects that program for the duration of the call.
# program=None preserves the legacy sticky-selection behavior exactly, so the
# change is fully backward compatible.
import threading as _threading
import functools as _functools
import inspect as _inspect

_program_lock = _threading.RLock()


def with_program(fn):
    """Serialize a program-bound tool call and optionally select its program.

    Adds an optional ``program`` keyword to the tool: when provided, the named
    program is selected and the whole call runs under _program_lock so a
    concurrent client cannot re-select mid-call. Without it, behavior is
    unchanged (operates on the current sticky selection)."""
    @_functools.wraps(fn)
    def wrapper(*args, program=None, **kwargs):
        with _program_lock:
            if program is not None:
                _select_program(program)
            return fn(*args, **kwargs)
    # Advertise `program` in the signature so FastMCP includes it in the schema.
    try:
        sig = _inspect.signature(fn)
        params = list(sig.parameters.values())
        if not any(p.name == "program" for p in params):
            params.append(_inspect.Parameter(
                "program", _inspect.Parameter.KEYWORD_ONLY,
                default=None, annotation=Optional[str]))
        wrapper.__signature__ = sig.replace(parameters=params)
    except (ValueError, TypeError):
        pass
    return wrapper


# ── Program management (new tools not in HTTP bridge) ─────────────────

@mcp.tool()
def list_programs() -> list:
    """
    List all programs in the currently open Ghidra project.
    """
    if _project is None:
        return ["Error: no project open"]
    results = []
    data = _project.getProjectData()
    root = data.getRootFolder()
    def walk(folder):
        for f in folder.getFiles():
            results.append(f.getPathname())
        for sub in folder.getFolders():
            walk(sub)
    walk(root)
    return results


@mcp.tool()
def select_program(path: str) -> str:
    """
    Select which program in the project to operate on. All subsequent tool calls
    (decompile, list_functions, xrefs, etc.) operate on this program.

    Args:
        path: Project path of the program (e.g. "/crypt32.dll" or "crypt32.dll").
    """
    try:
        with _program_lock:
            _select_program(path)
            return f"Selected: {_program_path} ({_program.getName()})"
    except Exception as e:
        return f"Error selecting program: {e}"


@mcp.tool()
def current_program() -> str:
    """
    Return the project path of the currently selected program.
    """
    if _program is None:
        return "(no program selected)"
    return _program_path


@mcp.tool()
def project_status() -> dict:
    """
    Return current project / mode info. Useful when multiple claude sessions
    are running — the second session's bridge falls back to read-only because
    the first holds the writer lock.
    """
    return {
        "project_name": _project_name,
        "projects_dir": _projects_dir,
        "read_only": _READ_ONLY,
        "current_program": _program_path if _program is not None else None,
    }


# ── Listing tools ─────────────────────────────────────────────────────

@mcp.tool()
@with_program
def list_methods(offset: int = 0, limit: int = 100) -> list:
    """
    List all function names in the program with pagination.
    """
    _ensure_program()
    fm = _program.getFunctionManager()
    names = [f.getName() for f in fm.getFunctions(True)]
    return _paginate(names, offset, limit)


@mcp.tool()
@with_program
def list_functions() -> list:
    """
    List all functions (address + name + signature) in the program.
    """
    _ensure_program()
    fm = _program.getFunctionManager()
    return [_fmt_func(f) for f in fm.getFunctions(True)]


@mcp.tool()
@with_program
def list_classes(offset: int = 0, limit: int = 100) -> list:
    """
    List all namespace/class names in the program with pagination.
    """
    _ensure_program()
    sym_tab = _program.getSymbolTable()
    ns_names = set()
    for sym in sym_tab.getSymbolIterator():
        ns = sym.getParentNamespace()
        while ns is not None and not ns.isGlobal():
            ns_names.add(ns.getName(True))
            ns = ns.getParentNamespace()
    return _paginate(sorted(ns_names), offset, limit)


@mcp.tool()
@with_program
def list_namespaces(offset: int = 0, limit: int = 100) -> list:
    """
    List all non-global namespaces in the program with pagination.
    """
    _ensure_program()
    sym_tab = _program.getSymbolTable()
    ns_set = set()
    for sym in sym_tab.getSymbolIterator():
        ns = sym.getParentNamespace()
        while ns is not None and not ns.isGlobal():
            ns_set.add(ns.getName(True))
            ns = ns.getParentNamespace()
    return _paginate(sorted(ns_set), offset, limit)


@mcp.tool()
@with_program
def list_segments(offset: int = 0, limit: int = 100) -> list:
    """
    List all memory segments in the program with pagination.
    """
    _ensure_program()
    mem = _program.getMemory()
    segs = []
    for block in mem.getBlocks():
        segs.append(
            f"{block.getStart()}-{block.getEnd()} {block.getName()} "
            f"({'R' if block.isRead() else '-'}"
            f"{'W' if block.isWrite() else '-'}"
            f"{'X' if block.isExecute() else '-'}) "
            f"size=0x{block.getSize():x}"
        )
    return _paginate(segs, offset, limit)


@mcp.tool()
@with_program
def list_imports(offset: int = 0, limit: int = 100) -> list:
    """
    List imported symbols in the program with pagination.
    """
    _ensure_program()
    sym_tab = _program.getSymbolTable()
    imports = []
    for sym in sym_tab.getExternalSymbols():
        lib = sym.getParentNamespace().getName() if sym.getParentNamespace() else ""
        imports.append(f"{lib}:{sym.getName()}")
    return _paginate(sorted(imports), offset, limit)


@mcp.tool()
@with_program
def list_exports(offset: int = 0, limit: int = 100) -> list:
    """
    List exported functions/symbols with pagination.
    """
    _ensure_program()
    sym_tab = _program.getSymbolTable()
    exports = []
    for sym in sym_tab.getSymbolIterator():
        if sym.isExternalEntryPoint():
            exports.append(f"{sym.getAddress()} {sym.getName()}")
    return _paginate(sorted(exports), offset, limit)


@mcp.tool()
@with_program
def list_data_items(offset: int = 0, limit: int = 100) -> list:
    """
    List defined data labels and their values with pagination.
    """
    _ensure_program()
    listing = _program.getListing()
    results = []
    for data in listing.getDefinedData(True):
        label = data.getLabel() or ""
        dt = data.getDataType().getName() if data.getDataType() else ""
        val_str = str(data.getDefaultValueRepresentation())[:120]
        results.append(f"{data.getAddress()} {label} ({dt}) = {val_str}")
    return _paginate(results, offset, limit)


@mcp.tool()
@with_program
def list_strings(offset: int = 0, limit: int = 2000, filter: str = None) -> list:
    """
    List all defined strings in the program with their addresses.
    """
    _ensure_program()
    listing = _program.getListing()
    results = []
    for data in listing.getDefinedData(True):
        if data.hasStringValue():
            s = str(data.getDefaultValueRepresentation())
            if filter and filter.lower() not in s.lower():
                continue
            results.append(f"{data.getAddress()} {s}")
    return _paginate(results, offset, limit)


# ── Search ────────────────────────────────────────────────────────────

@mcp.tool()
@with_program
def search_functions_by_name(query: str, offset: int = 0, limit: int = 100) -> list:
    """
    Search for functions whose name contains the given substring.
    """
    _ensure_program()
    if not query:
        return ["Error: query is required"]
    q = query.lower()
    fm = _program.getFunctionManager()
    matches = [_fmt_func(f) for f in fm.getFunctions(True) if q in f.getName().lower()]
    return _paginate(matches, offset, limit)


@mcp.tool()
@with_program
def search_memory(pattern: str, start: str = None, end: str = None, max_results: int = 100) -> str:
    """
    Search memory for a hex byte pattern. Supports wildcards with '??'.

    Args:
        pattern: Hex bytes, optionally space-separated, with '??' wildcards.
        start: Start address (omit for program start).
        end: End address (omit for program end).
    """
    _ensure_program()
    from ghidra.util.task import TaskMonitor

    # Parse pattern: hex bytes with '??' wildcards
    tokens = pattern.replace(" ", "").upper()
    if len(tokens) % 2 != 0:
        return f"Error: odd number of hex chars: {len(tokens)}"
    byte_vals = []
    byte_mask = []
    i = 0
    while i < len(tokens):
        pair = tokens[i:i+2]
        if pair == "??":
            byte_vals.append(0)
            byte_mask.append(0)
        else:
            try:
                byte_vals.append(int(pair, 16))
                byte_mask.append(0xFF)
            except ValueError:
                return f"Error: invalid hex pair: {pair}"
        i += 2

    mem = _program.getMemory()
    af = _program.getAddressFactory()
    start_addr = _addr(start) if start else mem.getMinAddress()
    end_addr = _addr(end) if end else mem.getMaxAddress()

    from jpype.types import JByte
    val_arr = [JByte(b if b < 128 else b - 256) for b in byte_vals]
    mask_arr = [JByte(m if m < 128 else m - 256) for m in byte_mask]

    results = []
    curr = start_addr
    while curr is not None and curr.compareTo(end_addr) <= 0 and len(results) < max_results:
        found = mem.findBytes(curr, end_addr, val_arr, mask_arr, True, TaskMonitor.DUMMY)
        if found is None:
            break
        results.append(str(found))
        curr = found.add(1)

    if not results:
        return "(no matches)"
    return "\n".join(results)


# ── Function resolution ───────────────────────────────────────────────

@mcp.tool()
@with_program
def get_function_by_address(address: str) -> str:
    """
    Get the function containing the given address.
    """
    _ensure_program()
    try:
        addr = _addr(address)
    except ValueError as e:
        return f"Error: {e}"
    fm = _program.getFunctionManager()
    func = fm.getFunctionContaining(addr)
    if func is None:
        return f"(no function at {addr})"
    return _fmt_func(func)


@mcp.tool()
@with_program
def get_current_address() -> str:
    """
    Headless mode: returns the program entry point (GUI cursor unavailable).
    """
    _ensure_program()
    ep = _program.getImageBase()
    return f"(headless: no cursor; entry approx {ep})"


@mcp.tool()
@with_program
def get_current_function() -> str:
    """
    Headless mode: returns the first function in the program.
    """
    _ensure_program()
    fm = _program.getFunctionManager()
    it = fm.getFunctions(True)
    if it.hasNext():
        return _fmt_func(it.next())
    return "(no functions)"


# ── Decompilation & disassembly ───────────────────────────────────────

@mcp.tool()
@with_program
def decompile_function(name: str) -> str:
    """
    Decompile a function by name. Returns C-like pseudocode.
    """
    _ensure_program()
    fm = _program.getFunctionManager()
    target = None
    for f in fm.getFunctions(True):
        if f.getName() == name:
            target = f
            break
    if target is None:
        return f"Function not found: {name}"
    return _decompile(target)


@mcp.tool()
@with_program
def decompile_function_by_address(address: str) -> str:
    """
    Decompile the function at or containing the given address.
    """
    _ensure_program()
    try:
        addr = _addr(address)
    except ValueError as e:
        return f"Error: {e}"
    fm = _program.getFunctionManager()
    func = fm.getFunctionContaining(addr)
    if func is None:
        return f"No function containing {addr}"
    return _decompile(func)


def _decompile(func) -> str:
    from ghidra.util.task import TaskMonitor
    decomp = _get_decompiler()
    result = decomp.decompileFunction(func, 60, TaskMonitor.DUMMY)
    if result is None or not result.decompileCompleted():
        err = result.getErrorMessage() if result else "no result"
        return f"Decompilation failed: {err}"
    return str(result.getDecompiledFunction().getC())


@mcp.tool()
@with_program
def disassemble_function(address: str) -> list:
    """
    Get assembly listing for the function at the given address.
    """
    _ensure_program()
    try:
        addr = _addr(address)
    except ValueError as e:
        return [f"Error: {e}"]
    fm = _program.getFunctionManager()
    func = fm.getFunctionContaining(addr)
    if func is None:
        return [f"No function containing {addr}"]
    listing = _program.getListing()
    body = func.getBody()
    results = []
    instrs = listing.getInstructions(body, True)
    for instr in instrs:
        comment = ""
        c = listing.getComment(0, instr.getAddress())  # EOL_COMMENT=0
        if c:
            comment = f"  ; {c}"
        results.append(f"{instr.getAddress()}: {instr}{comment}")
    return results


# ── Rename & annotate (write operations — need transactions) ──────────

@mcp.tool()
@with_program
def rename_function(old_name: str, new_name: str) -> str:
    """Rename a function by its current name."""
    _ensure_program()
    from ghidra.program.model.symbol import SourceType
    fm = _program.getFunctionManager()
    target = None
    for f in fm.getFunctions(True):
        if f.getName() == old_name:
            target = f
            break
    if target is None:
        return f"Function not found: {old_name}"
    with pyghidra.transaction(_program, f"Rename {old_name} -> {new_name}"):
        target.setName(new_name, SourceType.USER_DEFINED)
    return f"Renamed: {old_name} -> {new_name}"


@mcp.tool()
@with_program
def rename_function_by_address(function_address: str, new_name: str) -> str:
    """Rename a function by its entry address."""
    _ensure_program()
    from ghidra.program.model.symbol import SourceType
    try:
        addr = _addr(function_address)
    except ValueError as e:
        return f"Error: {e}"
    fm = _program.getFunctionManager()
    func = fm.getFunctionAt(addr)
    if func is None:
        return f"No function at {addr}"
    old = func.getName()
    with pyghidra.transaction(_program, f"Rename {old}"):
        func.setName(new_name, SourceType.USER_DEFINED)
    return f"Renamed: {old} -> {new_name}"


@mcp.tool()
@with_program
def rename_data(address: str, new_name: str) -> str:
    """Rename a data label at the specified address."""
    _ensure_program()
    from ghidra.program.model.symbol import SourceType
    try:
        addr = _addr(address)
    except ValueError as e:
        return f"Error: {e}"
    sym_tab = _program.getSymbolTable()
    sym = sym_tab.getPrimarySymbol(addr)
    with pyghidra.transaction(_program, f"Rename data at {addr}"):
        if sym is None:
            sym_tab.createLabel(addr, new_name, SourceType.USER_DEFINED)
        else:
            sym.setName(new_name, SourceType.USER_DEFINED)
    return f"Renamed data at {addr} -> {new_name}"


@mcp.tool()
@with_program
def rename_variable(function_name: str, old_name: str, new_name: str) -> str:
    """Rename a local variable within a function."""
    _ensure_program()
    from ghidra.program.model.symbol import SourceType
    fm = _program.getFunctionManager()
    target = None
    for f in fm.getFunctions(True):
        if f.getName() == function_name:
            target = f
            break
    if target is None:
        return f"Function not found: {function_name}"
    # Check local variables and parameters
    with pyghidra.transaction(_program, f"Rename var {old_name}"):
        for var in list(target.getLocalVariables()) + list(target.getParameters()):
            if var.getName() == old_name:
                var.setName(new_name, SourceType.USER_DEFINED)
                return f"Renamed: {old_name} -> {new_name} in {function_name}"
    return f"Variable not found: {old_name} in {function_name}"


@mcp.tool()
@with_program
def set_decompiler_comment(address: str, comment: str) -> str:
    """Set a pre-comment for the given address (appears in decompiler output)."""
    _ensure_program()
    from ghidra.program.model.listing import CodeUnit
    try:
        addr = _addr(address)
    except ValueError as e:
        return f"Error: {e}"
    cu = _program.getListing().getCodeUnitAt(addr)
    if cu is None:
        return f"No code unit at {addr}"
    with pyghidra.transaction(_program, f"Comment at {addr}"):
        cu.setComment(CodeUnit.PRE_COMMENT, comment)
    return f"Comment set at {addr}"


@mcp.tool()
@with_program
def set_disassembly_comment(address: str, comment: str) -> str:
    """Set an EOL comment for the given address (appears in disassembly listing)."""
    _ensure_program()
    from ghidra.program.model.listing import CodeUnit
    try:
        addr = _addr(address)
    except ValueError as e:
        return f"Error: {e}"
    cu = _program.getListing().getCodeUnitAt(addr)
    if cu is None:
        return f"No code unit at {addr}"
    with pyghidra.transaction(_program, f"Comment at {addr}"):
        cu.setComment(CodeUnit.EOL_COMMENT, comment)
    return f"Comment set at {addr}"


@mcp.tool()
@with_program
def set_function_prototype(function_address: str, prototype: str) -> str:
    """Set a function's prototype from a C-style declaration string."""
    _ensure_program()
    from ghidra.app.util.cparser.C import CParserUtils
    from ghidra.program.model.symbol import SourceType
    try:
        addr = _addr(function_address)
    except ValueError as e:
        return f"Error: {e}"
    func = _program.getFunctionManager().getFunctionAt(addr)
    if func is None:
        return f"No function at {addr}"
    dtm = _program.getDataTypeManager()
    with pyghidra.transaction(_program, f"Set prototype for {func.getName()}"):
        try:
            sig = CParserUtils.parseSignature(None, _program, prototype)
        except Exception as e:
            return f"Parse error: {e}"
        func.updateFunction(
            None, None, list(sig.getArguments()),
            func.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,
            True, SourceType.USER_DEFINED
        )
    return f"Prototype set for {func.getName()}"


@mcp.tool()
@with_program
def set_local_variable_type(function_address: str, variable_name: str, new_type: str) -> str:
    """Set a local variable's type by name."""
    _ensure_program()
    try:
        addr = _addr(function_address)
    except ValueError as e:
        return f"Error: {e}"
    func = _program.getFunctionManager().getFunctionAt(addr)
    if func is None:
        return f"No function at {addr}"
    dtm = _program.getDataTypeManager()
    # Look up the data type
    dt = dtm.getDataType("/" + new_type) or dtm.getDataType(new_type)
    if dt is None:
        # Try searching
        for category in [dtm.getRootCategory()]:
            d = category.getDataType(new_type)
            if d:
                dt = d
                break
    if dt is None:
        return f"Data type not found: {new_type}"
    with pyghidra.transaction(_program, f"Set type {new_type} on {variable_name}"):
        for var in list(func.getLocalVariables()) + list(func.getParameters()):
            if var.getName() == variable_name:
                var.setDataType(dt, True, True, var.getSource())
                return f"Set {variable_name} type -> {new_type}"
    return f"Variable not found: {variable_name}"


# ── Cross-references ──────────────────────────────────────────────────

@mcp.tool()
@with_program
def get_xrefs_to(address: str, offset: int = 0, limit: int = 100) -> list:
    """Get all references to the specified address."""
    _ensure_program()
    try:
        addr = _addr(address)
    except ValueError as e:
        return [f"Error: {e}"]
    ref_mgr = _program.getReferenceManager()
    refs = []
    for ref in ref_mgr.getReferencesTo(addr):
        refs.append(f"{ref.getFromAddress()} {ref.getReferenceType().getName()} -> {ref.getToAddress()}")
    return _paginate(refs, offset, limit)


@mcp.tool()
@with_program
def get_xrefs_from(address: str, offset: int = 0, limit: int = 100) -> list:
    """Get all references from the specified address."""
    _ensure_program()
    try:
        addr = _addr(address)
    except ValueError as e:
        return [f"Error: {e}"]
    ref_mgr = _program.getReferenceManager()
    refs = []
    for ref in ref_mgr.getReferencesFrom(addr):
        refs.append(f"{ref.getFromAddress()} {ref.getReferenceType().getName()} -> {ref.getToAddress()}")
    return _paginate(refs, offset, limit)


@mcp.tool()
@with_program
def get_function_xrefs(name: str, offset: int = 0, limit: int = 100) -> list:
    """Get all references to a function by name."""
    _ensure_program()
    fm = _program.getFunctionManager()
    target = None
    for f in fm.getFunctions(True):
        if f.getName() == name:
            target = f
            break
    if target is None:
        return [f"Function not found: {name}"]
    ref_mgr = _program.getReferenceManager()
    refs = []
    for ref in ref_mgr.getReferencesTo(target.getEntryPoint()):
        caller = fm.getFunctionContaining(ref.getFromAddress())
        caller_name = caller.getName() if caller else "?"
        refs.append(f"{ref.getFromAddress()} in {caller_name}")
    return _paginate(refs, offset, limit)


# ── Call graph ────────────────────────────────────────────────────────

def _walk_callers(func, depth: int, seen: set, results: list, level: int = 0):
    if depth < 0 or func is None:
        return
    name = func.getName()
    if name in seen:
        return
    seen.add(name)
    results.append(f"{'  '*level}{func.getEntryPoint()} {name}")
    if depth == 0:
        return
    ref_mgr = _program.getReferenceManager()
    fm = _program.getFunctionManager()
    for ref in ref_mgr.getReferencesTo(func.getEntryPoint()):
        caller = fm.getFunctionContaining(ref.getFromAddress())
        if caller:
            _walk_callers(caller, depth - 1, seen, results, level + 1)


def _walk_callees(func, depth: int, seen: set, results: list, level: int = 0):
    if depth < 0 or func is None:
        return
    name = func.getName()
    if name in seen:
        return
    seen.add(name)
    results.append(f"{'  '*level}{func.getEntryPoint()} {name}")
    if depth == 0:
        return
    for callee in func.getCalledFunctions(None):
        _walk_callees(callee, depth - 1, seen, results, level + 1)


@mcp.tool()
@with_program
def get_callers(name: str, depth: int = 1) -> str:
    """Get functions that call the named function."""
    _ensure_program()
    fm = _program.getFunctionManager()
    target = None
    for f in fm.getFunctions(True):
        if f.getName() == name:
            target = f
            break
    if target is None:
        return f"Function not found: {name}"
    results = []
    _walk_callers(target, depth, set(), results)
    return "\n".join(results)


@mcp.tool()
@with_program
def get_callees(name: str, depth: int = 1) -> str:
    """Get functions called by the named function."""
    _ensure_program()
    fm = _program.getFunctionManager()
    target = None
    for f in fm.getFunctions(True):
        if f.getName() == name:
            target = f
            break
    if target is None:
        return f"Function not found: {name}"
    results = []
    _walk_callees(target, depth, set(), results)
    return "\n".join(results)


@mcp.tool()
@with_program
def get_call_graph(name: str, depth: int = 3) -> str:
    """Get both callers and callees for a function."""
    _ensure_program()
    callers = get_callers(name, depth)
    callees = get_callees(name, depth)
    return f"=== Callers (up {depth}) ===\n{callers}\n\n=== Callees (down {depth}) ===\n{callees}"


# ── Data types ────────────────────────────────────────────────────────

@mcp.tool()
@with_program
def list_data_types(category: str = None, offset: int = 0, limit: int = 100) -> list:
    """List data types in the program, optionally filtered by category."""
    _ensure_program()
    dtm = _program.getDataTypeManager()
    results = []
    if category:
        from ghidra.program.model.data import CategoryPath
        cat = dtm.getCategory(CategoryPath(category))
        if cat is None:
            return [f"Category not found: {category}"]
        for dt in cat.getDataTypes():
            results.append(f"{dt.getCategoryPath()}/{dt.getName()}  ({dt.getLength()} bytes)")
    else:
        it = dtm.getAllDataTypes()
        while it.hasNext():
            dt = it.next()
            results.append(f"{dt.getCategoryPath()}/{dt.getName()}  ({dt.getLength()} bytes)")
    return _paginate(sorted(results), offset, limit)


@mcp.tool()
@with_program
def get_data_type(name: str) -> str:
    """Get detailed info about a data type."""
    _ensure_program()
    dtm = _program.getDataTypeManager()
    dt = dtm.getDataType(name) or dtm.getDataType("/" + name)
    if dt is None:
        # Search by name
        it = dtm.getAllDataTypes()
        while it.hasNext():
            d = it.next()
            if d.getName() == name:
                dt = d
                break
    if dt is None:
        return f"Data type not found: {name}"
    lines = [
        f"Name: {dt.getName()}",
        f"Category: {dt.getCategoryPath()}",
        f"Size: {dt.getLength()}",
        f"Description: {dt.getDescription() or '(none)'}",
    ]
    # Handle composites and enums
    from ghidra.program.model.data import Composite, Enum
    if isinstance(dt, Composite) or dt.getClass().getName().endswith("Composite"):
        try:
            for comp in dt.getComponents():
                lines.append(f"  +{comp.getOffset():#x} {comp.getFieldName() or '?'}: {comp.getDataType().getName()}")
        except Exception:
            pass
    elif isinstance(dt, Enum) or dt.getClass().getName().endswith("EnumDataType"):
        try:
            for n in dt.getNames():
                lines.append(f"  {n} = {dt.getValue(n)}")
        except Exception:
            pass
    return "\n".join(lines)


@mcp.tool()
@with_program
def apply_data_type(address: str, type_name: str) -> str:
    """Apply a data type at a given address."""
    _ensure_program()
    try:
        addr = _addr(address)
    except ValueError as e:
        return f"Error: {e}"
    dtm = _program.getDataTypeManager()
    dt = dtm.getDataType(type_name) or dtm.getDataType("/" + type_name)
    if dt is None:
        return f"Data type not found: {type_name}"
    listing = _program.getListing()
    with pyghidra.transaction(_program, f"Apply {type_name} at {addr}"):
        listing.clearCodeUnits(addr, addr.add(dt.getLength() - 1), False)
        listing.createData(addr, dt)
    return f"Applied {type_name} at {addr}"


# Struct/enum creation — less commonly used; provide basic implementations.
@mcp.tool()
@with_program
def create_struct(name: str, category: str = None, size: int = 0) -> str:
    """Create a new struct data type."""
    _ensure_program()
    from ghidra.program.model.data import StructureDataType, CategoryPath
    dtm = _program.getDataTypeManager()
    path = CategoryPath(category) if category else CategoryPath.ROOT
    with pyghidra.transaction(_program, f"Create struct {name}"):
        s = StructureDataType(path, name, size)
        dtm.addDataType(s, None)
    return f"Created struct {name} in {path}"


@mcp.tool()
@with_program
def add_struct_field(struct_name: str, field_name: str, field_type: str,
                     offset: int = -1, comment: str = None) -> str:
    """Add a field to an existing struct."""
    _ensure_program()
    dtm = _program.getDataTypeManager()
    struct = dtm.getDataType(struct_name) or dtm.getDataType("/" + struct_name)
    if struct is None:
        return f"Struct not found: {struct_name}"
    ft = dtm.getDataType(field_type) or dtm.getDataType("/" + field_type)
    if ft is None:
        return f"Field type not found: {field_type}"
    with pyghidra.transaction(_program, f"Add field {field_name} to {struct_name}"):
        if offset >= 0:
            struct.replaceAtOffset(offset, ft, ft.getLength(), field_name, comment)
        else:
            struct.add(ft, field_name, comment)
    return f"Added field {field_name}: {field_type} to {struct_name}"


@mcp.tool()
@with_program
def create_enum(name: str, category: str = None, size: int = 4) -> str:
    """Create a new enum data type."""
    _ensure_program()
    from ghidra.program.model.data import EnumDataType, CategoryPath
    dtm = _program.getDataTypeManager()
    path = CategoryPath(category) if category else CategoryPath.ROOT
    with pyghidra.transaction(_program, f"Create enum {name}"):
        e = EnumDataType(path, name, size)
        dtm.addDataType(e, None)
    return f"Created enum {name} in {path}"


@mcp.tool()
@with_program
def add_enum_member(enum_name: str, member_name: str, value: str) -> str:
    """Add a member to an existing enum."""
    _ensure_program()
    dtm = _program.getDataTypeManager()
    enum = dtm.getDataType(enum_name) or dtm.getDataType("/" + enum_name)
    if enum is None:
        return f"Enum not found: {enum_name}"
    val = int(value, 0) if isinstance(value, str) else int(value)
    with pyghidra.transaction(_program, f"Add enum member {member_name}"):
        enum.add(member_name, val)
    return f"Added {member_name}={val} to {enum_name}"


# ── Memory / patching ─────────────────────────────────────────────────

@mcp.tool()
@with_program
def read_bytes(address: str, length: int = 16) -> str:
    """Read bytes from program memory as a hex dump."""
    _ensure_program()
    try:
        addr = _addr(address)
    except ValueError as e:
        return f"Error: {e}"
    length = max(1, min(length, 4096))
    mem = _program.getMemory()
    from jpype.types import JArray, JByte
    buf = JArray(JByte)(length)
    try:
        mem.getBytes(addr, buf)
    except Exception as e:
        return f"Error reading memory: {e}"
    py_bytes = bytes((b & 0xFF) for b in buf)
    hex_str = py_bytes.hex(" ").upper()
    return f"{addr}: {hex_str}"


@mcp.tool()
@with_program
def patch_bytes(address: str, hex_bytes: str) -> str:
    """Write hex bytes at a given address."""
    _ensure_program()
    try:
        addr = _addr(address)
    except ValueError as e:
        return f"Error: {e}"
    hex_str = hex_bytes.replace(" ", "").replace("0x", "")
    if len(hex_str) % 2 != 0:
        return "Error: odd number of hex chars"
    try:
        data = bytes.fromhex(hex_str)
    except ValueError as e:
        return f"Error: {e}"
    mem = _program.getMemory()
    from jpype.types import JArray, JByte
    arr = JArray(JByte)([JByte(b if b < 128 else b - 256) for b in data])
    with pyghidra.transaction(_program, f"Patch at {addr}"):
        mem.setBytes(addr, arr)
    return f"Patched {len(data)} bytes at {addr}"


@mcp.tool()
@with_program
def assemble(address: str, instruction: str) -> str:
    """Assemble an instruction and write it at the given address."""
    _ensure_program()
    from ghidra.app.plugin.assembler import Assemblers
    try:
        addr = _addr(address)
    except ValueError as e:
        return f"Error: {e}"
    with pyghidra.transaction(_program, f"Assemble at {addr}"):
        asm = Assemblers.getAssembler(_program)
        try:
            asm.assemble(addr, instruction)
            return f"Assembled '{instruction}' at {addr}"
        except Exception as e:
            return f"Assembly error: {e}"


# ── Analysis control ──────────────────────────────────────────────────

@mcp.tool()
@with_program
def analysis_status() -> str:
    """Return analysis state and function count."""
    _ensure_program()
    fm = _program.getFunctionManager()
    count = fm.getFunctionCount()
    from ghidra.program.util import GhidraProgramUtilities
    analyzed = GhidraProgramUtilities.isAnalyzed(_program)
    return f"program={_program_path} analyzed={analyzed} function_count={count}"


@mcp.tool()
@with_program
def reanalyze(start: str = None, end: str = None) -> str:
    """Run auto-analysis on the current program (full program if no range)."""
    _ensure_program()
    try:
        log = pyghidra.analyze(_program)
    except Exception as e:
        return f"Analysis error: {e}"
    return log[-2000:] if log else "Analysis complete (no output)"


# ── Project management (cross-binary helpers) ─────────────────────────

@mcp.tool()
def list_projects(project_dir: str = None) -> str:
    """List existing Ghidra projects in the projects directory."""
    pd = project_dir or _projects_dir or os.path.expanduser("~/cerg/projects")
    if not os.path.isdir(pd):
        return f"Projects directory does not exist: {pd}"
    projects = []
    for f in sorted(os.listdir(pd)):
        if f.endswith(".gpr"):
            name = f[:-4]
            has_rep = os.path.isdir(os.path.join(pd, name + ".rep"))
            projects.append(f"{name}  {'(valid)' if has_rep else '(no .rep)'}")
    if not projects:
        return f"No Ghidra projects found in {pd}"
    return f"Projects in {pd}:\n" + "\n".join(projects)


@mcp.tool()
def import_into_master(
    binary_path: str,
    project_folder: str = "/",
    program_name: str = None,
    overwrite: bool = False,
    run_findcrypt: bool = True,
    analysis_timeout: int = 600,
) -> str:
    """
    Import a binary directly into the currently-open Ghidra project (the master
    project the bridge holds the writer lock on), running it through full auto-
    analysis in-process.

    This avoids the lock conflict that subprocess-based ``import_binary`` hits
    when targeting the bridge's project. After this call returns, the new
    program is selectable via ``select_program(/program_name)`` and appears
    in ``list_programs()``.

    Args:
        binary_path: Absolute path to the binary file on disk.
        project_folder: Destination folder within the project (default: "/").
        program_name: Name to store under (default: basename of binary_path).
        overwrite: If True, delete and re-create if a file with the same name exists.
        run_findcrypt: If True, run FindCryptConstants.java after analysis.
        analysis_timeout: Max seconds for auto-analysis (TaskMonitor timeout).

    Returns:
        Status message including the new program's project path.
    """
    if _project is None:
        return "Error: no project open"
    if _READ_ONLY:
        return ("Error: project is read-only (another claude session holds "
                "the writer lock). Exit that session first.")
    if not os.path.isfile(binary_path):
        return f"Error: binary not found: {binary_path}"

    if program_name is None:
        program_name = os.path.basename(binary_path)
    if not project_folder.startswith("/"):
        project_folder = "/" + project_folder
    project_path = (project_folder.rstrip("/") + "/" + program_name).replace("//", "/")

    # Check for existing file
    try:
        data = _project.getProjectData()
        folder = data.getFolder(project_folder)
        if folder is None:
            return f"Error: project folder not found: {project_folder}"
        existing = folder.getFile(program_name)
        if existing is not None:
            if not overwrite:
                return (f"Error: '{program_name}' already exists in {project_folder} "
                        f"(pass overwrite=True to replace)")
            try:
                existing.delete()
                logger.info(f"Deleted existing {project_path} for overwrite")
            except Exception as e:
                return f"Error deleting existing file: {e}"
    except Exception as e:
        return f"Error inspecting destination folder: {e}"

    # Import + analyze
    try:
        from java.io import File as JFile
        from java.lang import Object as JObject
    except Exception as e:
        return f"Error importing Java classes (pyghidra not initialized?): {e}"

    consumer = JObject()
    load_results = None
    program = None
    try:
        # Modern API: ProgramLoader builder
        from ghidra.app.util.importer import ProgramLoader
        from ghidra.util.task import TaskMonitor
        from ghidra.pyghidra import PyGhidraTaskMonitor
        from jpype.types import JInt

        monitor = (PyGhidraTaskMonitor(JInt(analysis_timeout), None)
                   if analysis_timeout and analysis_timeout > 0
                   else TaskMonitor.DUMMY)

        builder = (ProgramLoader.builder()
                   .source(JFile(binary_path))
                   .project(_project)
                   .projectFolderPath(project_folder)
                   .monitor(monitor))
        load_results = builder.load()

        if load_results is None:
            return "Error: ProgramLoader.load() returned null"

        # Save imported program(s) into the project
        load_results.save(monitor)

        # Get the primary loaded program for analysis.
        # Loaded<T>.getDomainObject(Object) takes just the consumer — it already
        # has the in-memory program; no DomainFile upgrade/recover dance.
        primary = load_results.getPrimary()
        if primary is None:
            return "Error: no primary program loaded"
        program = primary.getDomainObject(consumer)
    except Exception as e:
        if load_results is not None:
            try:
                load_results.release(consumer)
            except Exception:
                pass
        return f"Error during import: {e}"

    # Auto-analyze (matches pyghidra.analyze() pattern: transaction + bundle ref + listener)
    analysis_log = ""
    try:
        from ghidra.app.script import GhidraScriptUtil
        from ghidra.program.util import GhidraProgramUtilities
        from ghidra.app.plugin.core.analysis import AutoAnalysisManager

        tx_id = program.startTransaction("import_into_master:analyze")
        success = True
        try:
            GhidraScriptUtil.acquireBundleHostReference()
            try:
                mgr = AutoAnalysisManager.getAnalysisManager(program)
                mgr.initializeOptions()
                # Apply a cached PDB (MS symbol-server layout) BEFORE analysis so
                # PdbUniversalAnalyzer names functions. Ghidra's auto-discovery
                # does not search the fetch_pdbs.py cache, so point the analyzers
                # at the file explicitly (in-process port of SetPdbFromCache.java).
                pdb_note = ""
                try:
                    cache_root = os.path.expanduser(
                        "~/.config/ghidra/ghidra_12.0.4_PUBLIC/symbols")
                    _nm = program.getName()
                    if _nm.startswith("/"):
                        _nm = _nm[1:]
                    _stem = _nm.rsplit(".", 1)[0] if "." in _nm else _nm
                    _pdb_name = _stem + ".pdb"
                    _pdb_dir = None
                    if os.path.isdir(cache_root):
                        for _d in os.listdir(cache_root):
                            if (_d.lower() == _pdb_name.lower()
                                    and os.path.isdir(os.path.join(cache_root, _d))):
                                _pdb_dir = os.path.join(cache_root, _d)
                                _pdb_name = _d  # on-disk casing
                                break
                    _pdb_path = None
                    if _pdb_dir is not None:
                        for _key in os.listdir(_pdb_dir):
                            _cand = os.path.join(_pdb_dir, _key, _pdb_name)
                            if os.path.isfile(_cand):
                                _pdb_path = _cand
                                break
                    if _pdb_path is not None:
                        from java.io import File as JFile2
                        from ghidra.app.plugin.core.analysis import (
                            PdbUniversalAnalyzer, PdbAnalyzer)
                        _jf = JFile2(_pdb_path)
                        PdbUniversalAnalyzer.setPdbFileOption(program, _jf)
                        PdbAnalyzer.setPdbFileOption(program, _jf)
                        pdb_note = f" | pdb applied: {os.path.basename(_pdb_path)}"
                    else:
                        pdb_note = " | pdb: no cache hit"
                except Exception as _pe:
                    pdb_note = f" | pdb-apply error: {_pe}"
                mgr.reAnalyzeAll(None)
                # Note: yielding to analysis is synchronous here
                mgr.startAnalysis(monitor, True)
                if not monitor.isCancelled():
                    monitor.cancel()  # release timer
                GhidraProgramUtilities.markProgramAnalyzed(program)
                analysis_log = "auto-analysis complete" + pdb_note
            finally:
                GhidraScriptUtil.releaseBundleHostReference()
        except Exception as e:
            success = False
            analysis_log = f"auto-analysis failed: {e}"
        finally:
            program.endTransaction(tx_id, success)

        # Save analyzed state back to project.
        # Program/DomainObject has no save(String, monitor); must go through
        # the DomainFile to persist analyzed state to disk.
        # NB: use a fresh DUMMY monitor — `monitor` was cancelled above to stop
        # its timeout timer, and reusing a cancelled monitor makes save() throw
        # CancelledException (analyzed state then never reaches disk).
        try:
            from ghidra.util.task import TaskMonitor as _TaskMonitor
            program.getDomainFile().save(_TaskMonitor.DUMMY)
        except Exception as e:
            analysis_log += f" (save failed: {e})"
    except Exception as e:
        analysis_log = f"analysis phase exception: {e}"

    # Optional FindCryptConstants run (after analysis is committed)
    findcrypt_log = ""
    if run_findcrypt and _scripts_dir:
        script_path = os.path.join(_scripts_dir, "FindCryptConstants.java")
        if os.path.isfile(script_path):
            try:
                from pyghidra.api import ghidra_script
                stdout, stderr = ghidra_script(
                    script_path, _project, program,
                    echo_stdout=False, echo_stderr=False,
                )
                # Extract just the "X crypto constant(s) found" line
                for line in stdout.splitlines():
                    if "crypto constant" in line.lower() or "scan complete" in line.lower():
                        findcrypt_log = " | " + line.strip()
                        break
            except Exception as e:
                findcrypt_log = f" | findcrypt failed: {e}"

    # Release our consumer reference
    try:
        program.release(consumer)
    except Exception:
        pass
    try:
        if load_results is not None:
            load_results.release(consumer)
    except Exception:
        pass

    return f"Import SUCCESS: {project_path} | {analysis_log}{findcrypt_log}"


@mcp.tool()
def import_binary(binary_path: str, project_name: str = None, project_dir: str = None,
                  analysis_timeout: int = 600, run_findcrypt: bool = True) -> str:
    """
    Import a binary into a Ghidra project using headless analysis.
    Runs in a subprocess to avoid interfering with the current project.
    """
    if _ghidra_path is None:
        return "Error: --ghidra-path not set"
    headless = os.path.join(_ghidra_path, "support", "analyzeHeadless")
    if not os.path.isfile(headless):
        return f"Error: analyzeHeadless not found at {headless}"
    if not os.path.isfile(binary_path):
        return f"Error: Binary not found: {binary_path}"
    if project_dir is None:
        project_dir = _projects_dir or os.path.expanduser("~/cerg/projects")
    if project_name is None:
        project_name = os.path.basename(binary_path).split(".")[0].replace(" ", "_")
    os.makedirs(project_dir, exist_ok=True)

    cmd = [headless, project_dir, project_name,
           "-import", binary_path, "-overwrite",
           "-analysisTimeoutPerFile", str(analysis_timeout)]
    if run_findcrypt and _scripts_dir:
        findcrypt = os.path.join(_scripts_dir, "FindCryptConstants.java")
        if os.path.isfile(findcrypt):
            cmd.extend(["-scriptPath", _scripts_dir, "-postScript", "FindCryptConstants.java"])

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=analysis_timeout + 120)
        tail = "\n".join(result.stdout.splitlines()[-20:])
        status = "SUCCESS" if result.returncode == 0 else f"FAILED ({result.returncode})"
        return f"Import {status}\n{tail}"
    except subprocess.TimeoutExpired:
        return f"Timed out after {analysis_timeout + 120}s"


@mcp.tool()
def run_script(project_name: str, program_name: str, script_body: str,
               script_type: str = "java", project_dir: str = None,
               timeout: int = 300) -> str:
    """Execute a Ghidra script against a program via headless analyzer."""
    if _ghidra_path is None:
        return "Error: --ghidra-path not set"
    headless = os.path.join(_ghidra_path, "support", "analyzeHeadless")
    if project_dir is None:
        project_dir = _projects_dir or os.path.expanduser("~/cerg/projects")
    ext = ".java" if script_type == "java" else ".py"
    with tempfile.TemporaryDirectory() as td:
        sf = os.path.join(td, "MCPScript" + ext)
        with open(sf, "w") as f:
            f.write(script_body)
        cmd = [headless, project_dir, project_name,
               "-process", program_name, "-noanalysis", "-readOnly",
               "-scriptPath", td, "-postScript", "MCPScript" + ext]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            out = r.stdout + ("\n--- stderr ---\n" + r.stderr[-1500:] if r.stderr else "")
            return out[-3000:] if out else "(no output)"
        except subprocess.TimeoutExpired:
            return f"Script timed out after {timeout}s"


@mcp.tool()
def list_scripts(script_dirs: str = None) -> str:
    """List available Ghidra scripts in the default script directories."""
    if _ghidra_path is None:
        return "Error: --ghidra-path not set"
    dirs = [d.strip() for d in script_dirs.split(",")] if script_dirs else []
    if not dirs:
        gs = os.path.join(_ghidra_path, "Ghidra", "Features", "Base", "ghidra_scripts")
        if os.path.isdir(gs): dirs.append(gs)
        hs = os.path.expanduser("~/ghidra_scripts")
        if os.path.isdir(hs): dirs.append(hs)
    if not dirs:
        return "No script directories found."
    results = []
    for d in dirs:
        if not os.path.isdir(d): continue
        for f in sorted(os.listdir(d)):
            if f.endswith((".java", ".py")):
                results.append(f"{d}/{f}")
    return f"Found {len(results)} script(s):\n" + "\n".join(results[:200]) if results else "No scripts found."


# ── Project open w/ read-only fallback ────────────────────────────────

def _open_project_or_readonly(projects_dir: str, project_name: str,
                               force_read_only: bool = False):
    """Open the Ghidra project read-write. If another process already holds
    the writer lock (e.g. a second concurrent ``claude`` session), fall back
    to opening ``ProjectData`` directly via the URL constructor — which does
    not take the local lock — and wrap it in a Project-shaped shim that the
    rest of the bridge can use for read operations (decompile, list, xrefs,
    search). Mutating tools (rename/patch/assemble) will error naturally
    when the underlying transaction fails on a read-only data store.

    Sets the module-level ``_READ_ONLY`` flag accordingly.
    """
    global _READ_ONLY

    if not force_read_only:
        try:
            project = pyghidra.open_project(projects_dir, project_name)
            _READ_ONLY = False
            logger.info(f"Project '{project_name}' opened READ-WRITE")
            return project
        except Exception as e:
            logger.warning(
                f"Read-write open of '{project_name}' failed "
                f"(another claude session likely holds the writer lock): {e}"
            )
            logger.warning("Falling back to READ-ONLY mode...")

    # Read-only fallback via URL constructor — designed for read-only viewing
    # of shared/remote projects, but works for local file:// URLs too and
    # bypasses the local writer lock.
    from ghidra.framework.model import ProjectLocator
    from ghidra.framework.data import DefaultProjectData

    locator = ProjectLocator(projects_dir, project_name)
    try:
        # Ghidra 12 dropped DefaultProjectData(URL); (locator, isInWritableProject=False,
        # resetOwner=False) is the read-only form cli_helper.py already uses.
        data = DefaultProjectData(locator, False, False)
    except Exception as e:
        raise RuntimeError(
            f"Could not open project '{project_name}' in read-only mode either: {e}. "
            f"If another claude session holds the writer lock, exit that session "
            f"to free {project_name}.lock."
        ) from e

    class _ReadOnlyProjectShim:
        """Minimal Project-shaped wrapper. Only methods actually used by the
        bridge's tools — getProjectData(), close(), getName() — are exposed."""
        def getProjectData(self):
            return data
        def close(self):
            try:
                data.close()
            except Exception:
                pass
        def getName(self):
            return project_name

    _READ_ONLY = True
    logger.warning(
        f"⚠ Project '{project_name}' opened READ-ONLY: "
        f"another process holds the writer lock. "
        f"Read tools (decompile, list, xrefs, search) work; "
        f"write tools (rename, patch, assemble) will fail."
    )
    return _ReadOnlyProjectShim()


# ── Main ──────────────────────────────────────────────────────────────

def main():
    global _ghidra_path, _projects_dir, _project, _project_name, _scripts_dir

    parser = argparse.ArgumentParser(description="PyGhidra-based MCP bridge (headless, no GUI, no HTTP)")
    parser.add_argument("--ghidra-path", required=True, help="Ghidra installation dir")
    parser.add_argument("--projects-dir", required=True, help="Ghidra projects dir")
    parser.add_argument("--project-name", required=True, help="Project to open")
    parser.add_argument("--program", default=None, help="Optional program path to pre-select (e.g. /crypt32.dll)")
    parser.add_argument("--scripts-dir", default=None, help="Dir with FindCryptConstants.java and other scripts")
    parser.add_argument("--mcp-host", default="127.0.0.1")
    parser.add_argument("--mcp-port", type=int)
    parser.add_argument("--transport", default="stdio", choices=["stdio", "sse"])
    parser.add_argument("--read-only", action="store_true",
                        help="Force read-only project open (skip the read-write attempt)")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(message)s",
                        stream=sys.stderr)

    _ghidra_path = args.ghidra_path
    _projects_dir = args.projects_dir
    _project_name = args.project_name
    _scripts_dir = args.scripts_dir

    # PyGhidra's launcher reads GHIDRA_INSTALL_DIR from the env
    os.environ["GHIDRA_INSTALL_DIR"] = args.ghidra_path

    # Ensure cwd isn't a directory that contains a 'ghidra' subdirectory — that
    # shadows the JPype-provided 'ghidra' package and triggers import recursion
    # inside pyghidra 3.0.2's _GhidraBundleFinder. Chdir to /tmp to be safe.
    safe_cwd = os.environ.get("TMPDIR", "/tmp")
    logger.info(f"Chdir to {safe_cwd} to avoid cerg/ghidra package shadowing")
    os.chdir(safe_cwd)
    # Also strip cwd-like entries from sys.path that could contain a 'ghidra' dir
    sys.path[:] = [p for p in sys.path if p and not os.path.isdir(os.path.join(p, "ghidra"))]

    logger.info(f"Starting PyGhidra with install_dir={args.ghidra_path}")
    pyghidra.start(install_dir=Path(args.ghidra_path))

    logger.info(f"Opening project {args.project_name} in {args.projects_dir}")
    _project = _open_project_or_readonly(
        args.projects_dir, args.project_name,
        force_read_only=args.read_only,
    )

    # Pre-select a program if requested, otherwise leave unset for select_program()
    if args.program:
        try:
            _select_program(args.program)
        except Exception as e:
            logger.error(f"Failed to pre-select {args.program}: {e}")

    if args.transport == "sse":
        mcp.settings.host = args.mcp_host
        if args.mcp_port:
            mcp.settings.port = args.mcp_port
        else:
            mcp.settings.port = 8082
        mcp.run(transport="sse")
    else:
        mcp.run()


if __name__ == "__main__":
    try:
        main()
    finally:
        _release_program()
