# Decompile every function in the current program, dump per-function .c files.
# Run via: analyzeHeadless ~/cerg/projects windows -process <binary> \
#          -postScript decompile_all.py <out_dir> -noanalysis -readOnly
#@runtime PyGhidra
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
from java.io import File as JFile
import os
import re
import sys

args = list(getScriptArgs())
out_dir = args[0] if args else "/tmp/decomp_out"
binary_name = currentProgram.getName()
prog_dir = os.path.join(out_dir, re.sub(r"[^A-Za-z0-9._-]", "_", binary_name))
os.makedirs(prog_dir, exist_ok=True)

iface = DecompInterface()
iface.openProgram(currentProgram)
monitor = ConsoleTaskMonitor()

fm = currentProgram.getFunctionManager()
funcs = [f for f in fm.getFunctions(True) if not f.isThunk() and not f.isExternal()]
print("[decompile_all] %s: %d functions" % (binary_name, len(funcs)))

ok = 0
fail = 0
for i, f in enumerate(funcs):
    addr = f.getEntryPoint().toString()
    name = f.getName()
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:80]
    out_path = os.path.join(prog_dir, "%s_%s.c" % (addr, safe_name))
    try:
        res = iface.decompileFunction(f, 60, monitor)
        if res and res.decompileCompleted() and res.getDecompiledFunction():
            code = res.getDecompiledFunction().getC()
            with open(out_path, "w") as fh:
                fh.write("// %s :: %s @ %s\n" % (binary_name, name, addr))
                fh.write("// signature: %s\n" % f.getSignature().getPrototypeString())
                fh.write(code)
            ok += 1
        else:
            err = res.getErrorMessage() if res else "no result"
            with open(out_path + ".err", "w") as fh:
                fh.write("// %s :: %s @ %s\n// FAILED: %s\n" % (binary_name, name, addr, err))
            fail += 1
    except Exception as e:
        with open(out_path + ".exc", "w") as fh:
            fh.write("// %s :: %s @ %s\n// EXCEPTION: %s\n" % (binary_name, name, addr, e))
        fail += 1
    if (i + 1) % 50 == 0:
        print("[decompile_all]   %d/%d (ok=%d fail=%d)" % (i + 1, len(funcs), ok, fail))

print("[decompile_all] done. ok=%d fail=%d → %s" % (ok, fail, prog_dir))
