package com.lauriewired.ghidramcp.headless;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

import com.lauriewired.ghidramcp.core.ExtModel.ImportRequest;
import com.lauriewired.ghidramcp.core.ExtendedAnalysisService;
import com.lauriewired.ghidramcp.core.ExtModel.ImportResult;
import com.lauriewired.ghidramcp.core.ExtModel.ScriptRun;
import com.lauriewired.ghidramcp.core.McpException;
import com.lauriewired.ghidramcp.core.ScriptRunner;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.app.util.opinion.LoadResults;
import ghidra.app.util.pdb.PdbProgramAttributes;
import ghidra.framework.Application;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.Project;
import ghidra.program.model.listing.Program;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TimeoutTaskMonitor;

/**
 * Imports a binary into a project, applies a matching PDB from a local symbol-server cache,
 * analyzes it, runs post-analysis scripts, and saves it.
 */
public final class ProjectImporter {

	private ProjectImporter() {
	}

	public static ImportResult importProgram(Project project, ProjectProgramProvider provider,
			ImportRequest req, File pdbCache) {
		File binary = new File(req.binaryPath());
		if (!binary.isFile()) {
			throw McpException.notFound("Binary not found: " + req.binaryPath());
		}
		String folderPath = req.folder() == null || req.folder().isBlank() ? "/"
				: req.folder().startsWith("/") ? req.folder() : "/" + req.folder();
		String name = req.name() == null || req.name().isBlank() ? binary.getName() : req.name();
		DomainFolder folder = ensureFolder(project, folderPath);
		DomainFile existing = folder.getFile(name);
		if (existing != null) {
			if (!req.overwrite()) {
				throw McpException.conflict(existing.getPathname() +
					" already exists (pass overwrite=true to replace it)");
			}
			provider.forget(existing.getPathname());
			try {
				existing.delete();
			}
			catch (Exception e) {
				throw McpException.failed("Could not delete " + existing.getPathname() + ": " +
					e.getMessage(), e);
			}
		}

		DomainFile file;
		try (LoadResults<Program> results = ProgramLoader.builder()
				.source(binary)
				.project(project)
				.projectFolderPath(folderPath)
				.name(name)
				.monitor(TaskMonitor.DUMMY)
				.load()) {
			file = results.getPrimary().save(TaskMonitor.DUMMY);
		}
		catch (McpException e) {
			throw e;
		}
		catch (Exception e) {
			throw McpException.failed("Import failed: " + e.getMessage(), e);
		}

		Program program = provider.getProgram(file.getPathname());
		String pdb = null;
		boolean analyzed = false;
		boolean timedOut = false;
		if (req.analyze()) {
			if (req.applyPdb()) {
				pdb = applyCachedPdb(program, pdbCache);
			}
			TaskMonitor monitor = req.analysisTimeoutSeconds() > 0
					? TimeoutTaskMonitor.timeoutIn(req.analysisTimeoutSeconds(), TimeUnit.SECONDS)
					: TaskMonitor.DUMMY;
			analyze(program, monitor);
			timedOut = monitor.isCancelled();
			analyzed = !timedOut;
		}

		List<ScriptRun> runs = new ArrayList<>();
		for (String script : req.postScripts()) {
			try {
				runs.add(ScriptRunner.run(null, project, program, script, null, null, List.of(),
					provider.scriptDirectories(), false, TaskMonitor.DUMMY));
			}
			catch (McpException e) {
				// The import itself succeeded; report the script failure alongside it.
				runs.add(new ScriptRun(script, false, "", e.getMessage(), false));
			}
		}
		provider.save(program);
		return new ImportResult(file.getPathname(), program.getLanguageID().toString(), analyzed,
			timedOut, program.getFunctionManager().getFunctionCount(), pdb, runs);
	}

	private static void analyze(Program program, TaskMonitor monitor) {
		int tx = program.startTransaction(ExtendedAnalysisService.TX_PREFIX + "analyze");
		boolean commit = false;
		GhidraScriptUtil.acquireBundleHostReference();
		try {
			AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
			mgr.initializeOptions();
			mgr.reAnalyzeAll(null);
			mgr.startAnalysis(monitor);
			GhidraProgramUtilities.markProgramAnalyzed(program);
			commit = true;
		}
		finally {
			GhidraScriptUtil.releaseBundleHostReference();
			program.endTransaction(tx, commit);
		}
	}

	private static DomainFolder ensureFolder(Project project, String path) {
		DomainFolder folder = project.getProjectData().getRootFolder();
		for (String part : path.split("/")) {
			if (part.isEmpty()) {
				continue;
			}
			DomainFolder child = folder.getFolder(part);
			try {
				folder = child != null ? child : folder.createFolder(part);
			}
			catch (Exception e) {
				throw McpException.failed("Could not create folder " + path + ": " +
					e.getMessage(), e);
			}
		}
		return folder;
	}

	/**
	 * Points the PDB analyzers at the cached PDB whose GUID and age match the program, if one
	 * exists. Returns the PDB path, or null.
	 */
	static String applyCachedPdb(Program program, File cacheRoot) {
		PdbProgramAttributes attrs = new PdbProgramAttributes(program);
		File pdb = findCachedPdb(cacheRoot, attrs.getPdbFile(), attrs.getPdbGuid(),
			attrs.getPdbAgeAsInt());
		if (pdb == null) {
			return null;
		}
		ghidra.app.plugin.core.analysis.PdbUniversalAnalyzer.setPdbFileOption(program, pdb);
		ghidra.app.plugin.core.analysis.PdbAnalyzer.setPdbFileOption(program, pdb);
		Msg.info(ProjectImporter.class, "Using cached PDB " + pdb);
		return pdb.getPath();
	}

	/**
	 * Looks up a PDB in a symbol-server style cache: root/NAME.pdb/GUIDAGE/NAME.pdb, where GUID
	 * is the 32 hex digits without dashes and AGE is hex. Directory names are matched
	 * case-insensitively.
	 */
	public static File findCachedPdb(File cacheRoot, String pdbFile, String guid, int age) {
		if (cacheRoot == null || pdbFile == null || guid == null || guid.isBlank()) {
			return null;
		}
		String pdbName = new File(pdbFile.replace('\\', '/')).getName();
		String key = guid.replace("-", "").replace("{", "").replace("}", "")
				.toUpperCase(Locale.ROOT) + Integer.toHexString(age).toUpperCase(Locale.ROOT);
		File nameDir = childIgnoreCase(cacheRoot, pdbName);
		File keyDir = nameDir != null ? childIgnoreCase(nameDir, key) : null;
		File pdb = keyDir != null ? childIgnoreCase(keyDir, pdbName) : null;
		return pdb != null && pdb.isFile() ? pdb : null;
	}

	/** Ghidra's default symbol storage: the user settings directory's "symbols" folder. */
	public static File defaultPdbCache() {
		return new File(Application.getUserSettingsDirectory(), "symbols");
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
