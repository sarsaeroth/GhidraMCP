package com.lauriewired.ghidramcp.core;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;

import com.lauriewired.ghidramcp.core.ExtModel.ProgramSummary;

import ghidra.app.services.DataTypeQueryService;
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

	/** @return "gui" or "headless" */
	String mode();

	Set<String> capabilities();

	default Address getCurrentAddress() {
		throw McpException.unsupported("The current GUI location is not available in " + mode() + " mode");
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
