package com.lauriewired.ghidramcp.core;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;

import com.lauriewired.ghidramcp.core.ExtModel.ImportRequest;
import com.lauriewired.ghidramcp.core.ExtModel.ImportResult;
import com.lauriewired.ghidramcp.core.ExtModel.ProgramSummary;
import com.lauriewired.ghidramcp.core.ExtModel.ProjectStatus;

import ghidra.app.services.DataTypeQueryService;
import ghidra.framework.model.Project;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;

/**
 * Supplies the program that backend requests operate on, and the execution-mode specific
 * pieces (GUI location, where writes must run).
 */
public interface ProgramProvider {

	/** Capability: the user's current location in the GUI is available. */
	String CAP_GUI_CONTEXT = "gui_context";

	/** @return the target program, or null if none is open */
	Program getProgram();

	/**
	 * Resolves the program a request targets. A null or blank selector means the current program
	 * (which may be null). Otherwise the selector is a program name or project path, and the
	 * current selection is left unchanged.
	 */
	default Program getProgram(String selector) {
		if (selector == null || selector.isBlank()) {
			return getProgram();
		}
		for (Program p : getOpenPrograms()) {
			if (ProgramSelectors.matches(p, selector)) {
				return p;
			}
		}
		throw McpException.notFound("No open program matches '" + selector + "'");
	}

	/** @return the programs this provider can serve without opening anything */
	default List<Program> getOpenPrograms() {
		Program p = getProgram();
		return p != null ? List.of(p) : List.of();
	}

	/** @return every program available, including project files that are not open */
	default List<ProgramSummary> listPrograms() {
		Program current = getProgram();
		List<ProgramSummary> out = new ArrayList<>();
		for (Program p : getOpenPrograms()) {
			out.add(ProgramSelectors.summary(p, true, p == current));
		}
		return out;
	}

	/** Makes the selected program the default for requests without a program parameter. */
	default Program selectProgram(String selector) {
		Program p = getProgram(selector);
		if (p != getProgram()) {
			throw McpException.unsupported("Switching programs is not supported in " + mode() +
				" mode");
		}
		return p;
	}

	/** Opens a program from the project by path, without changing the current selection. */
	default Program openProgram(String path) {
		return getProgram(path);
	}

	/** @return the GUI tool, or null in headless mode (scripts get it as state.getTool()) */
	default PluginTool getTool() {
		return null;
	}

	/** @return the project, or null if there is none or it is open read-only */
	default Project getProject() {
		return null;
	}

	/** @return directories searched for scripts besides Ghidra's own script directories */
	default List<File> scriptDirectories() {
		return List.of();
	}

	default ProjectStatus projectStatus() {
		Program current = getProgram();
		Project project = getProject();
		return new ProjectStatus(mode(), project != null ? project.getName() : null,
			project != null ? project.getProjectLocator().getProjectDir().getPath() : null,
			false, current != null ? ProgramSelectors.pathOf(current) : null,
			getOpenPrograms().size());
	}

	/** Imports a binary into the project and (optionally) analyzes it. */
	default ImportResult importProgram(ImportRequest request) {
		throw McpException.unsupported("Importing is only supported in headless project mode");
	}

	/**
	 * Runs an action that writes through its own transactions (a script, an import) so it does
	 * not interleave with other writes. In the GUI it runs directly on the calling thread, as
	 * the Script Manager does; headless it takes the write lock.
	 */
	default <T> T runExclusive(Supplier<T> action) {
		return action.get();
	}

	/** @return "gui" or "headless" */
	String mode();

	Set<String> capabilities();

	default Address getCurrentAddress() {
		throw McpException.unsupported("The current GUI location is not available in " + mode() + " mode");
	}

	/** @return the cursor's address, checking that the cursor is in the given program */
	default Address getCurrentAddress(Program program) {
		return getCurrentAddress();
	}

	/** @return a data type service for type lookups, or null if none is available */
	default DataTypeQueryService getDataTypeService() {
		return null;
	}

	/**
	 * Runs a program-modifying action on the thread that writes must use, and returns its result.
	 * Runtime exceptions thrown by the action propagate to the caller.
	 */
	<T> T runWrite(Supplier<T> action);
}
