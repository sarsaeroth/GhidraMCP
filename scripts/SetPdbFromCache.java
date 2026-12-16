// Pre-analysis script: point the PDB analyzer at the cached PDB for this program.
// Cache layout (Microsoft symbol-server style, populated by fetch_pdbs.py):
//   ~/.config/ghidra/ghidra_12.0.4_PUBLIC/symbols/<pdb_name>/<GUID><age>/<pdb_name>
//
// Invoke via: analyzeHeadless ... -preScript SetPdbFromCache.java
//@category PDB

import ghidra.app.plugin.core.analysis.PdbAnalyzer;
import ghidra.app.plugin.core.analysis.PdbUniversalAnalyzer;
import ghidra.app.script.GhidraScript;

import java.io.File;

public class SetPdbFromCache extends GhidraScript {

    private static final String CACHE_ROOT =
        System.getProperty("user.home")
            + "/.config/ghidra/ghidra_12.0.4_PUBLIC/symbols";

    @Override
    public void run() throws Exception {
        String progName = currentProgram.getName();
        // Program names may carry a leading "/" from the project path
        if (progName.startsWith("/")) {
            progName = progName.substring(1);
        }
        int dot = progName.lastIndexOf('.');
        String stem = dot > 0 ? progName.substring(0, dot) : progName;
        String pdbFileName = stem + ".pdb";

        // Cache may use the original (mixed-case) PDB name from the PE (e.g.,
        // CertEnroll.pdb). Find the directory case-insensitively.
        File cacheRoot = new File(CACHE_ROOT);
        File[] dirs = cacheRoot.listFiles(File::isDirectory);
        File pdbDir = null;
        if (dirs != null) {
            for (File d : dirs) {
                if (d.getName().equalsIgnoreCase(pdbFileName)) {
                    pdbDir = d;
                    pdbFileName = d.getName();  // use the on-disk casing
                    break;
                }
            }
        }
        if (pdbDir == null) {
            println("[SetPdb] no cache dir for " + stem + ".pdb under " + CACHE_ROOT);
            return;
        }

        File[] keys = pdbDir.listFiles(File::isDirectory);
        if (keys == null || keys.length == 0) {
            println("[SetPdb] no GUID subdirs under: " + pdbDir);
            return;
        }

        File pdb = null;
        for (File k : keys) {
            File cand = new File(k, pdbFileName);
            if (cand.isFile()) {
                pdb = cand;
                break;
            }
        }
        if (pdb == null) {
            println("[SetPdb] no PDB file under any GUID dir in: " + pdbDir);
            return;
        }

        println("[SetPdb] " + progName + " -> " + pdb.getAbsolutePath());
        PdbUniversalAnalyzer.setPdbFileOption(currentProgram, pdb);
        PdbAnalyzer.setPdbFileOption(currentProgram, pdb);
    }
}
