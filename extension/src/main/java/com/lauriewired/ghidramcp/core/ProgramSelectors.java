package com.lauriewired.ghidramcp.core;

import java.util.ArrayList;
import java.util.List;

import com.lauriewired.ghidramcp.core.ExtModel.ProgramSummary;

import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.ProjectData;
import ghidra.program.model.listing.Program;

/**
 * Matching of program selectors (a program name or a project path) and walking of project data.
 */
public final class ProgramSelectors {

	private ProgramSelectors() {
	}

	/** Adds a leading '/' so "foo.dll" and "/foo.dll" name the same project path. */
	public static String normalizePath(String path) {
		String p = path.trim();
		return p.startsWith("/") ? p : "/" + p;
	}

	public static String pathOf(Program program) {
		DomainFile df = program.getDomainFile();
		return df != null ? df.getPathname() : null;
	}

	/** The project file name, which can differ from the program's own name after an import. */
	public static String nameOf(Program program) {
		DomainFile df = program.getDomainFile();
		return df != null ? df.getName() : program.getName();
	}

	public static boolean matches(Program program, String selector) {
		String sel = selector.trim();
		if (nameOf(program).equals(sel) || program.getName().equals(sel)) {
			return true;
		}
		String path = pathOf(program);
		return path != null && path.equals(normalizePath(sel));
	}

	public static ProgramSummary summary(Program program, boolean open, boolean current) {
		return new ProgramSummary(nameOf(program), pathOf(program), open, current,
			program.getLanguageID().toString());
	}

	/** Every program file in the project, depth first. */
	public static List<DomainFile> programFiles(ProjectData data) {
		List<DomainFile> out = new ArrayList<>();
		walk(data.getRootFolder(), out);
		return out;
	}

	private static void walk(DomainFolder folder, List<DomainFile> out) {
		for (DomainFile f : folder.getFiles()) {
			if (Program.class.isAssignableFrom(f.getDomainObjectClass())) {
				out.add(f);
			}
		}
		for (DomainFolder sub : folder.getFolders()) {
			walk(sub, out);
		}
	}

	/**
	 * Resolves a selector to a project file: an exact project path first, then a unique file
	 * name anywhere in the project.
	 */
	public static DomainFile resolveFile(ProjectData data, String selector) {
		if (selector == null || selector.isBlank()) {
			throw McpException.missingParameter("program");
		}
		DomainFile exact = data.getFile(normalizePath(selector));
		if (exact != null) {
			return exact;
		}
		String name = selector.trim();
		List<DomainFile> matches = new ArrayList<>();
		for (DomainFile f : programFiles(data)) {
			if (f.getName().equals(name)) {
				matches.add(f);
			}
		}
		if (matches.isEmpty()) {
			throw McpException.notFound("No program in the project matches '" + selector + "'");
		}
		if (matches.size() > 1) {
			List<String> paths = new ArrayList<>();
			for (DomainFile f : matches) {
				paths.add(f.getPathname());
			}
			throw McpException.ambiguous("'" + selector + "' matches " + matches.size() +
				" programs; use the project path: " + String.join(", ", paths));
		}
		return matches.get(0);
	}

	/** Lists project files, marking which are open and which is current. */
	public static List<ProgramSummary> summarize(ProjectData data, List<Program> open,
			Program current) {
		List<ProgramSummary> out = new ArrayList<>();
		List<String> seen = new ArrayList<>();
		for (Program p : open) {
			out.add(summary(p, true, p == current));
			seen.add(pathOf(p));
		}
		if (data != null) {
			for (DomainFile f : programFiles(data)) {
				if (!seen.contains(f.getPathname())) {
					out.add(new ProgramSummary(f.getName(), f.getPathname(), false, false, null));
				}
			}
		}
		return out;
	}
}
