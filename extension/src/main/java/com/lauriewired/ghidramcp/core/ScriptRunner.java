package com.lauriewired.ghidramcp.core;

import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.lauriewired.ghidramcp.core.ExtModel.ScriptInfo;
import com.lauriewired.ghidramcp.core.ExtModel.ScriptRun;

import generic.jar.ResourceFile;
import ghidra.app.plugin.core.osgi.BundleHost;
import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraScript.AnalysisMode;
import ghidra.app.script.GhidraScriptProvider;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.app.script.GhidraState;
import ghidra.app.script.ScriptControls;
import ghidra.framework.model.Project;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;
import ghidra.util.SystemUtilities;
import ghidra.util.task.TaskMonitor;

/**
 * Runs Ghidra scripts (Java, or Python where PyGhidra provides a script provider) in-process
 * against a live program, as the Script Manager would. Works in the GUI and headless.
 */
public final class ScriptRunner {

	public static final int MAX_OUTPUT_CHARS = 200_000;

	private static final Pattern JAVA_CLASS =
		Pattern.compile("public\\s+class\\s+([A-Za-z_$][A-Za-z0-9_$]*)");

	/**
	 * Calls that open a modal dialog in the GUI. There, Ghidra ignores script arguments for
	 * ask* methods and always prompts, so an unattended agent's request would hang.
	 */
	private static final Pattern PROMPTS =
		Pattern.compile("\\b(ask[A-Z][A-Za-z]*|popup)\\s*\\(");

	private ScriptRunner() {
	}

	/**
	 * Runs a script given either by name/path or by source text.
	 *
	 * @param script a script file name (searched in the script directories) or absolute path;
	 *     ignored when body is given
	 * @param body script source to run instead of a file
	 * @param type "java" or "python", for body
	 * @param interactive in the GUI, run even if the script prompts the user (someone at the
	 *     screen will answer the dialogs); ignored headless, where prompts read script args
	 */
	public static ScriptRun run(PluginTool tool, Project project, Program program, String script,
			String body, String type, List<String> args, List<File> extraDirs, boolean interactive,
			TaskMonitor monitor) {
		Path tempDir = null;
		try {
			File file;
			if (body != null && !body.isBlank()) {
				tempDir = Files.createTempDirectory("ghidra-mcp-script");
				file = writeTemp(tempDir, body, type);
			}
			else {
				file = resolve(script, extraDirs);
			}
			if (!interactive && !SystemUtilities.isInHeadlessMode()) {
				List<String> prompts = promptingCalls(Files.readString(file.toPath()));
				if (!prompts.isEmpty()) {
					throw new McpException("PROMPTS_USER", 409, file.getName() +
						" calls " + String.join(", ", prompts) + ", which opens a dialog in " +
						"the Ghidra GUI (script args are only used headless). Pass " +
						"interactive=true if someone will answer it.");
				}
			}
			return execute(tool, project, program, file, tempDir != null, args, monitor);
		}
		catch (IOException e) {
			throw McpException.failed("Could not prepare script: " + e.getMessage(), e);
		}
		finally {
			if (tempDir != null) {
				deleteTree(tempDir.toFile());
			}
		}
	}

	private static ScriptRun execute(PluginTool tool, Project project, Program program, File file,
			boolean temporary, List<String> args, TaskMonitor monitor) {
		ResourceFile source = new ResourceFile(file);
		StringWriter buffer = new StringWriter();
		PrintWriter writer = new PrintWriter(buffer, true);
		BundleHost host = GhidraScriptUtil.acquireBundleHostReference();
		// Java scripts are compiled from a source bundle, so the script's directory must be
		// registered with the bundle host (as analyzeHeadless does for -scriptPath).
		ResourceFile dir = source.getParentFile();
		boolean added = host.getExistingGhidraBundle(dir) == null;
		if (added) {
			host.add(dir, true, false);
		}
		try {
			GhidraScriptProvider provider = GhidraScriptUtil.getProvider(source);
			if (provider == null) {
				throw McpException.unsupported("No script provider for " + file.getName() +
					" (Python scripts need PyGhidra)");
			}
			String error = null;
			try {
				GhidraScript script = provider.getScriptInstance(source, writer);
				script.setScriptArgs(args.toArray(String[]::new));
				ProgramLocation location = program != null
						? new ProgramLocation(program, program.getMinAddress()) : null;
				GhidraState state = new GhidraState(tool, project, program, location, null, null);
				// An outer transaction names the script's changes as MCP's in the undo list, so
				// undo can tell them from the user's. Analysis-worker scripts run their changes
				// on the analysis thread in their own transaction, so they are left alone.
				boolean wrap = program != null &&
					script.getScriptAnalysisMode() == AnalysisMode.ENABLED;
				int tx = wrap ? program.startTransaction(
					ExtendedAnalysisService.TX_PREFIX + "run_script " + file.getName()) : -1;
				try {
					script.execute(state, new ScriptControls(writer, writer, monitor));
				}
				finally {
					if (wrap) {
						program.endTransaction(tx, true);
					}
				}
			}
			catch (Exception e) {
				Throwable cause = e.getCause() != null && e.getMessage() == null ? e.getCause() : e;
				error = cause.getClass().getSimpleName() + ": " + cause.getMessage();
			}
			writer.flush();
			String output = buffer.toString();
			boolean truncated = output.length() > MAX_OUTPUT_CHARS;
			if (truncated) {
				output = output.substring(0, MAX_OUTPUT_CHARS);
			}
			return new ScriptRun(file.getName(), error == null, output, error, truncated);
		}
		finally {
			if (added && temporary) {
				host.remove(dir);
			}
			GhidraScriptUtil.releaseBundleHostReference();
		}
	}

	/** @return the distinct prompting calls (askString, popup, ...) in a script's source */
	public static List<String> promptingCalls(String source) {
		List<String> found = new ArrayList<>();
		Matcher m = PROMPTS.matcher(source);
		while (m.find()) {
			if (!found.contains(m.group(1))) {
				found.add(m.group(1));
			}
		}
		return found;
	}

	/** Lists scripts in Ghidra's script directories and the extra directories. */
	public static List<ScriptInfo> list(List<File> extraDirs, String filter) {
		String needle = filter == null || filter.isBlank() ? null
				: filter.toLowerCase(Locale.ROOT);
		Map<String, ScriptInfo> found = new LinkedHashMap<>();
		for (File dir : searchDirs(extraDirs)) {
			File[] files = dir.listFiles();
			if (files == null) {
				continue;
			}
			for (File f : files) {
				String name = f.getName();
				if (!f.isFile() || !(name.endsWith(".java") || name.endsWith(".py"))) {
					continue;
				}
				if (needle != null && !name.toLowerCase(Locale.ROOT).contains(needle)) {
					continue;
				}
				found.putIfAbsent(name, new ScriptInfo(name, f.getAbsolutePath()));
			}
		}
		return new ArrayList<>(found.values());
	}

	private static List<File> searchDirs(List<File> extraDirs) {
		List<File> dirs = new ArrayList<>(extraDirs);
		try {
			for (ResourceFile rf : GhidraScriptUtil.getScriptSourceDirectories()) {
				if (rf.getFile(false) != null) {
					dirs.add(rf.getFile(false));
				}
			}
		}
		catch (Exception e) {
			// No bundle host yet (headless before any script ran): extra dirs only.
		}
		return dirs;
	}

	private static File resolve(String script, List<File> extraDirs) {
		if (script == null || script.isBlank()) {
			throw McpException.missingParameter("script");
		}
		File direct = new File(script);
		if (direct.isAbsolute()) {
			if (!direct.isFile()) {
				throw McpException.notFound("Script not found: " + script);
			}
			return direct;
		}
		GhidraScriptUtil.acquireBundleHostReference();
		try {
			for (File dir : searchDirs(extraDirs)) {
				File candidate = new File(dir, script);
				if (candidate.isFile()) {
					return candidate;
				}
			}
		}
		finally {
			GhidraScriptUtil.releaseBundleHostReference();
		}
		throw McpException.notFound("Script not found in the script directories: " + script);
	}

	private static File writeTemp(Path dir, String body, String type) throws IOException {
		String t = type == null || type.isBlank() ? "java" : type.toLowerCase(Locale.ROOT);
		String name;
		if (t.equals("java")) {
			Matcher m = JAVA_CLASS.matcher(body);
			if (!m.find()) {
				throw McpException.invalidParameter(
					"Java script body must declare a public class extending GhidraScript");
			}
			name = m.group(1) + ".java";
		}
		else if (t.equals("python") || t.equals("py")) {
			name = "mcp_script.py";
		}
		else {
			throw McpException.invalidParameter("type must be java or python (got '" + type +
				"')");
		}
		File file = dir.resolve(name).toFile();
		Files.writeString(file.toPath(), body, StandardCharsets.UTF_8);
		return file;
	}

	private static void deleteTree(File f) {
		File[] children = f.listFiles();
		if (children != null) {
			for (File c : children) {
				deleteTree(c);
			}
		}
		f.delete();
	}
}
