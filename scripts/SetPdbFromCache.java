// Pre-analysis script: point the PDB analyzers at the cached PDB that matches this program.
// Cache layout (Microsoft symbol-server style, as populated by fetch_pdbs.py):
//   <cache>/<pdb_name>/<GUID><AGE>/<pdb_name>
// where GUID is the 32 hex digits from the binary's CodeView record and AGE is hex. Only the
// directory for the binary's exact GUID and age is used, so a cached PDB for a different build
// of the same DLL is never applied.
//
// The cache defaults to Ghidra's symbol storage (<user settings>/symbols); pass a directory as
// the first script argument to override it.
//
// Invoke via: analyzeHeadless ... -preScript SetPdbFromCache.java [cacheDir]
// (ghidra-mcp's import_program does the same thing in-process.)
//@category PDB

import java.io.File;
import java.util.Locale;

import ghidra.app.plugin.core.analysis.PdbAnalyzer;
import ghidra.app.plugin.core.analysis.PdbUniversalAnalyzer;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.pdb.PdbProgramAttributes;
import ghidra.framework.Application;

public class SetPdbFromCache extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		File cacheRoot = args.length > 0 ? new File(args[0])
				: new File(Application.getUserSettingsDirectory(), "symbols");

		PdbProgramAttributes attrs = new PdbProgramAttributes(currentProgram);
		String pdbPath = attrs.getPdbFile();
		String guid = attrs.getPdbGuid();
		if (pdbPath == null || guid == null || guid.isBlank()) {
			println("[SetPdb] " + currentProgram.getName() + " has no PDB GUID/name; skipping");
			return;
		}
		String pdbName = new File(pdbPath.replace('\\', '/')).getName();
		String key = guid.replace("-", "").replace("{", "").replace("}", "")
				.toUpperCase(Locale.ROOT) +
			Integer.toHexString(attrs.getPdbAgeAsInt()).toUpperCase(Locale.ROOT);

		File nameDir = childIgnoreCase(cacheRoot, pdbName);
		File keyDir = nameDir != null ? childIgnoreCase(nameDir, key) : null;
		File pdb = keyDir != null ? childIgnoreCase(keyDir, pdbName) : null;
		if (pdb == null || !pdb.isFile()) {
			println("[SetPdb] no cached " + pdbName + " for " + key + " under " + cacheRoot);
			return;
		}

		println("[SetPdb] " + currentProgram.getName() + " -> " + pdb.getAbsolutePath());
		PdbUniversalAnalyzer.setPdbFileOption(currentProgram, pdb);
		PdbAnalyzer.setPdbFileOption(currentProgram, pdb);
	}

	private static File childIgnoreCase(File dir, String name) {
		File[] children = dir.listFiles();
		if (children == null) {
			return null;
		}
		for (File c : children) {
			if (c.getName().equalsIgnoreCase(name)) {
				return c;
			}
		}
		return null;
	}
}
