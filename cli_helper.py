#!/usr/bin/env python3
"""
Minimal Ghidra CLI helper for use when the MCP bridge isn't available.

Usage:
  list_programs                              — list binaries in the master project
  list_exports <program>                     — list exports of a program
  list_functions <program> [pattern]         — list functions, optionally filtered
  decompile <program> <function_name>        — decompile a function by name
  decompile_addr <program> <hex_addr>        — decompile a function by entry address
  xrefs_to <program> <function_name>         — list callers of a function
  read_bytes <program> <hex_addr> <count>    — read raw bytes

Cold start of pyghidra is ~10s (JVM init). For batch work, run multiple
operations in one invocation by passing repeated CLI args separated by '+'.
"""

import sys
import os

PROJECT_DIR = os.environ.get("CERG_PROJECTS_DIR", os.path.expanduser("~/cerg/projects"))
PROJECT_NAME = "windows"

# pyghidra chdir trick — see CLAUDE.md note about `_GhidraBundleFinder` recursion
os.chdir("/tmp")
os.environ.setdefault("GHIDRA_INSTALL_DIR", os.path.expanduser("~/cerg/ghidra"))

import pyghidra
pyghidra.start()


def _get_project(read_only=False):
    """Open the master project. read_only=True uses DefaultProjectData (no
    write transactions but file-level lock still required); read_only=False
    opens via pyghidra (writer lock)."""
    from ghidra.framework.model import ProjectLocator
    locator = ProjectLocator(PROJECT_DIR, PROJECT_NAME)
    if read_only:
        from ghidra.framework.data import DefaultProjectData
        return DefaultProjectData(locator, False, False), None
    project = pyghidra.open_project(PROJECT_DIR, PROJECT_NAME)
    return project.getProjectData(), project


def cmd_import_program(binary_path, project_folder="/", program_name=None,
                       overwrite=False, analysis_timeout=600):
    """Import a binary into the master project with full auto-analysis.

    Mirrors the bridge's import_into_master function but runs standalone
    so it does not require a live MCP bridge. Opens the project with the
    writer lock (must not collide with any bridge that holds it).
    """
    import os
    if not os.path.isfile(binary_path):
        sys.stderr.write(f"ERROR: binary not found: {binary_path}\n")
        sys.exit(1)
    if program_name is None:
        program_name = os.path.basename(binary_path)
    if not project_folder.startswith("/"):
        project_folder = "/" + project_folder

    pd, project = _get_project(read_only=False)
    if project is None:
        sys.stderr.write("ERROR: could not open project for write\n")
        sys.exit(1)

    try:
        from java.io import File as JFile
        from java.lang import Object as JObject
        from ghidra.app.util.importer import ProgramLoader
        from ghidra.util.task import ConsoleTaskMonitor
        from ghidra.app.script import GhidraScriptUtil
        from ghidra.program.util import GhidraProgramUtilities
        from ghidra.app.plugin.core.analysis import AutoAnalysisManager

        # Pre-check: refuse if already exists and not overwriting
        folder = pd.getFolder(project_folder)
        if folder is None:
            sys.stderr.write(f"ERROR: project folder not found: {project_folder}\n")
            sys.exit(1)
        existing = folder.getFile(program_name)
        if existing is not None:
            if not overwrite:
                sys.stderr.write(f"ERROR: '{program_name}' already exists; pass --overwrite\n")
                sys.exit(2)
            existing.delete()
            print(f"deleted existing {project_folder}{program_name} (overwrite)")

        monitor = ConsoleTaskMonitor()
        consumer = JObject()

        # Import
        builder = (ProgramLoader.builder()
                   .source(JFile(binary_path))
                   .project(project)
                   .projectFolderPath(project_folder)
                   .monitor(monitor))
        load_results = builder.load()
        if load_results is None:
            sys.stderr.write("ERROR: ProgramLoader.load() returned null\n")
            sys.exit(1)
        load_results.save(monitor)
        primary = load_results.getPrimary()
        if primary is None:
            sys.stderr.write("ERROR: no primary program loaded\n")
            sys.exit(1)
        program = primary.getDomainObject(consumer)
        print(f"loaded {binary_path} -> {project_folder}{program_name}")

        # Analyze
        tx = program.startTransaction("cli_helper:analyze")
        success = True
        try:
            GhidraScriptUtil.acquireBundleHostReference()
            try:
                mgr = AutoAnalysisManager.getAnalysisManager(program)
                mgr.initializeOptions()
                mgr.reAnalyzeAll(None)
                mgr.startAnalysis(monitor, True)
                GhidraProgramUtilities.markProgramAnalyzed(program)
                print("auto-analysis complete")
            finally:
                GhidraScriptUtil.releaseBundleHostReference()
        except Exception as e:
            success = False
            print(f"auto-analysis failed: {e}")
        finally:
            program.endTransaction(tx, success)

        program.getDomainFile().save(monitor)
        print(f"saved {project_folder}{program_name}")

        try: program.release(consumer)
        except Exception: pass
        try: load_results.release(consumer)
        except Exception: pass
    finally:
        if project is not None:
            project.close()


def _get_program(project_data, program_path, read_only=False):
    """Look up a program by path (e.g. '/crypt32.dll')."""
    if not program_path.startswith("/"):
        program_path = "/" + program_path
    df = project_data.getFile(program_path)
    if df is None:
        sys.stderr.write(f"ERROR: program {program_path!r} not in project\n")
        sys.stderr.write("Available programs:\n")
        for f in _iter_programs(project_data.getRootFolder()):
            sys.stderr.write(f"  {f.getPathname()}\n")
        sys.exit(1)
    from ghidra.util.task import ConsoleTaskMonitor
    from java.lang import String
    consumer = String("cli_helper")
    return df.getDomainObject(consumer, False, False, ConsoleTaskMonitor()), consumer


def _iter_programs(folder):
    for f in folder.getFiles():
        yield f
    for sub in folder.getFolders():
        yield from _iter_programs(sub)


def cmd_list_programs():
    pd, p = _get_project(read_only=True)
    try:
        count = 0
        for f in _iter_programs(pd.getRootFolder()):
            print(f.getPathname())
            count += 1
        sys.stderr.write(f"\n{count} programs total\n")
    finally:
        if p:
            p.close()


def cmd_list_exports(program_path):
    pd, p = _get_project(read_only=True)
    try:
        prog, _ = _get_program(pd, program_path, read_only=True)
        st = prog.getSymbolTable()
        exports = []
        for sym in st.getExternalEntryPointIterator():
            s = st.getPrimarySymbol(sym)
            if s:
                exports.append(s.getName())
        for n in sorted(exports):
            print(n)
        sys.stderr.write(f"\n{len(exports)} exports\n")
    finally:
        if p:
            p.close()


def cmd_list_functions(program_path, pattern=None):
    pd, p = _get_project(read_only=True)
    try:
        prog, _ = _get_program(pd, program_path, read_only=True)
        fm = prog.getFunctionManager()
        count = 0
        for f in fm.getFunctions(True):
            n = f.getName()
            if pattern is None or pattern.lower() in n.lower():
                print(f"{f.getEntryPoint()}  {n}")
                count += 1
        sys.stderr.write(f"\n{count} functions matched\n")
    finally:
        if p:
            p.close()


def cmd_decompile(program_path, func_name_or_addr, by_addr=False):
    pd, p = _get_project(read_only=True)
    try:
        prog, _ = _get_program(pd, program_path, read_only=True)
        fm = prog.getFunctionManager()
        if by_addr:
            from ghidra.program.model.address import AddressFactory
            af = prog.getAddressFactory()
            addr = af.getAddress(func_name_or_addr)
            func = fm.getFunctionAt(addr)
            if func is None:
                func = fm.getFunctionContaining(addr)
        else:
            func = None
            for f in fm.getFunctions(True):
                if f.getName() == func_name_or_addr:
                    func = f
                    break
        if func is None:
            sys.stderr.write(f"ERROR: function {func_name_or_addr!r} not found\n")
            sys.exit(1)
        from ghidra.app.decompiler import DecompInterface
        from ghidra.util.task import ConsoleTaskMonitor
        dec = DecompInterface()
        dec.openProgram(prog)
        res = dec.decompileFunction(func, 60, ConsoleTaskMonitor())
        if res.decompileCompleted():
            print(res.getDecompiledFunction().getC())
        else:
            sys.stderr.write(f"ERROR: decompile failed: {res.getErrorMessage()}\n")
            sys.exit(1)
    finally:
        if p:
            p.close()


def cmd_xrefs_to(program_path, func_name):
    pd, p = _get_project(read_only=True)
    try:
        prog, _ = _get_program(pd, program_path, read_only=True)
        fm = prog.getFunctionManager()
        target = None
        # First try function name match
        for f in fm.getFunctions(True):
            if f.getName() == func_name:
                target = f
                break
        if target is None:
            # Try interpreting as a hex address
            try:
                af = prog.getAddressFactory()
                addr = af.getAddress(func_name)
                if addr is not None:
                    rm = prog.getReferenceManager()
                    refs = list(rm.getReferencesTo(addr))
                    sys.stderr.write(f"(xrefs to ADDR {func_name}, {len(refs)} refs)\n")
                    for ref in refs:
                        caller = fm.getFunctionContaining(ref.getFromAddress())
                        cname = caller.getName() if caller else "<no function>"
                        print(f"{ref.getFromAddress()}  {ref.getReferenceType()}  {cname}")
                    return
            except Exception as e:
                pass
            sys.stderr.write(f"ERROR: function {func_name!r} not found\n")
            sys.exit(1)
        rm = prog.getReferenceManager()
        # Use both getReferencesTo(entryPoint) AND getCallingFunctions which is more reliable
        callers = set()
        for ref in rm.getReferencesTo(target.getEntryPoint()):
            caller = fm.getFunctionContaining(ref.getFromAddress())
            cname = caller.getName() if caller else "<no function>"
            print(f"{ref.getFromAddress()}  {ref.getReferenceType()}  {cname}")
            if caller:
                callers.add(caller.getName())
        # Fallback: getCallingFunctions
        for caller in target.getCallingFunctions(None):
            if caller.getName() not in callers:
                print(f"(via getCallingFunctions)  CALL  {caller.getName()} @ {caller.getEntryPoint()}")
    finally:
        if p:
            p.close()


def cmd_disasm(program_path, func_name):
    pd, p = _get_project(read_only=True)
    try:
        prog, _ = _get_program(pd, program_path, read_only=True)
        fm = prog.getFunctionManager()
        target = None
        for f in fm.getFunctions(True):
            if f.getName() == func_name:
                target = f
                break
        if target is None:
            sys.stderr.write(f"ERROR: function {func_name!r} not found\n")
            sys.exit(1)
        body = target.getBody()
        listing = prog.getListing()
        it = listing.getInstructions(body, True)
        while it.hasNext():
            inst = it.next()
            print(f"{inst.getAddress()}  {inst}")
    finally:
        if p:
            p.close()


def cmd_read_bytes(program_path, addr_hex, count):
    pd, p = _get_project(read_only=True)
    try:
        prog, _ = _get_program(pd, program_path, read_only=True)
        af = prog.getAddressFactory()
        addr = af.getAddress(addr_hex)
        from jpype import JArray, JByte
        buf = JArray(JByte)(int(count))
        prog.getMemory().getBytes(addr, buf)
        out = bytes(b & 0xff for b in buf)
        print(out.hex())
    finally:
        if p:
            p.close()


COMMANDS = {
    "list_programs": (cmd_list_programs, 0),
    "list_exports": (cmd_list_exports, 1),
    "list_functions": (cmd_list_functions, (1, 2)),
    "decompile": (lambda a, b: cmd_decompile(a, b, by_addr=False), 2),
    "decompile_addr": (lambda a, b: cmd_decompile(a, b, by_addr=True), 2),
    "xrefs_to": (cmd_xrefs_to, 2),
    "disasm": (cmd_disasm, 2),
    "read_bytes": (cmd_read_bytes, 3),
    "import_program": (cmd_import_program, (1, 2)),
}


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        sys.stderr.write(__doc__)
        sys.exit(2)
    cmd, want_args = COMMANDS[sys.argv[1]]
    args = sys.argv[2:]
    if isinstance(want_args, tuple):
        if len(args) not in want_args:
            sys.stderr.write(f"ERROR: {sys.argv[1]} needs {want_args} args, got {len(args)}\n")
            sys.exit(2)
    elif len(args) != want_args:
        sys.stderr.write(f"ERROR: {sys.argv[1]} needs {want_args} args, got {len(args)}\n")
        sys.exit(2)
    cmd(*args)


if __name__ == "__main__":
    main()
