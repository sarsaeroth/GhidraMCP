#!/usr/bin/env python3
"""
Decompile every function in a Ghidra-imported binary, dump per-function .c files.

Standalone wrapper around pyghidra (the same library bridge_pyghidra.py uses), so
it works without the MCP bridge.

Usage:
    decompile_dll.py <binary_name> [out_dir]

Examples:
    decompile_dll.py dpapi.dll /tmp/decomp_out
"""
from __future__ import annotations
import os
import re
import sys
import time
from pathlib import Path

# Override with CERG_PROJECTS_DIR, CERG_PROJECT_NAME, GHIDRA_INSTALL_DIR, CERG_DECOMP_OUT.
PROJECTS_DIR = Path(os.environ.get("CERG_PROJECTS_DIR", Path.home() / "cerg" / "projects"))
PROJECT_NAME = os.environ.get("CERG_PROJECT_NAME", "windows")
GHIDRA_PATH = Path(os.environ.get("GHIDRA_INSTALL_DIR", Path.home() / "cerg" / "ghidra"))
DEFAULT_OUT = Path(os.environ.get("CERG_DECOMP_OUT", "/tmp/decomp_out"))

if len(sys.argv) < 2:
    print("usage: decompile_dll.py <binary_name> [out_dir]", file=sys.stderr)
    sys.exit(2)
binary = sys.argv[1]
out_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else DEFAULT_OUT
out_dir.mkdir(parents=True, exist_ok=True)

# chdir away from any directory with a `ghidra/` subdir before importing pyghidra: it shadows
# JPype's `ghidra` package and triggers import recursion.
os.chdir(os.environ.get("TMPDIR", "/tmp"))

import pyghidra
pyghidra.start(install_dir=str(GHIDRA_PATH))

from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
from ghidra.framework.model import ProjectLocator
from ghidra.framework.data import DefaultProjectData

t0 = time.time()

# Always go read-only via DefaultProjectData — bypasses the writer lock so this script can run
# alongside a ghidra-mcp headless session (same fallback as ghidra_mcp.headless).
locator = ProjectLocator(str(PROJECTS_DIR), PROJECT_NAME)
# DefaultProjectData(ProjectLocator, createIfDoesNotExist, isInWritableProject)
# Both False = open existing, NOT writable (= no writer lock needed)
data = DefaultProjectData(locator, False, False)

class _ReadOnlyProjectShim:
    def getProjectData(self):
        return data
    def close(self):
        try: data.close()
        except Exception: pass
    def getName(self):
        return PROJECT_NAME

project = _ReadOnlyProjectShim()

path = "/" + binary if not binary.startswith("/") else binary
try:
    program, consumer = pyghidra.consume_program(project, path)
except Exception as e:
    print(f"failed to open {binary}: {e}", file=sys.stderr)
    sys.exit(1)

prog_out = out_dir / re.sub(r"[^A-Za-z0-9._-]", "_", binary)
prog_out.mkdir(exist_ok=True)

iface = DecompInterface()
iface.openProgram(program)
monitor = ConsoleTaskMonitor()

fm = program.getFunctionManager()
funcs = [f for f in fm.getFunctions(True) if not f.isThunk() and not f.isExternal()]
print(f"[{binary}] {len(funcs)} functions; out → {prog_out}")

ok = 0
fail = 0
for i, f in enumerate(funcs):
    addr = f.getEntryPoint().toString()
    name = f.getName()
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:80]
    out = prog_out / f"{addr}_{safe}.c"
    try:
        res = iface.decompileFunction(f, 60, monitor)
        if res and res.decompileCompleted() and res.getDecompiledFunction():
            code = res.getDecompiledFunction().getC()
            sig = f.getSignature().getPrototypeString()
            out.write_text(f"// {binary} :: {name} @ {addr}\n// signature: {sig}\n{code}")
            ok += 1
        else:
            err = res.getErrorMessage() if res else "no result"
            out.with_suffix(".err").write_text(f"// {binary} :: {name} @ {addr}\n// FAILED: {err}\n")
            fail += 1
    except Exception as e:
        out.with_suffix(".exc").write_text(f"// {binary} :: {name} @ {addr}\n// EXCEPTION: {e}\n")
        fail += 1
    if (i + 1) % 50 == 0:
        elapsed = time.time() - t0
        rate = (i + 1) / elapsed
        eta = (len(funcs) - i - 1) / rate
        print(f"  {i+1}/{len(funcs)} ok={ok} fail={fail}  {rate:.1f}/s  eta={eta:.0f}s")

iface.dispose()
try: program.release(consumer)
except Exception: pass
project.close()

print(f"[{binary}] done. ok={ok} fail={fail}  total={time.time()-t0:.0f}s  → {prog_out}")
