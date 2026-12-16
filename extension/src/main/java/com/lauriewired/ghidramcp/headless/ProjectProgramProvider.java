package com.lauriewired.ghidramcp.headless;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import com.lauriewired.ghidramcp.core.ExtModel.ProgramSummary;
import com.lauriewired.ghidramcp.core.McpException;
import com.lauriewired.ghidramcp.core.ProgramProvider;
import com.lauriewired.ghidramcp.core.ProgramSelectors;

import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainObject;
import ghidra.framework.model.ProjectData;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

/**
 * Serves every program in a Ghidra project. Programs are opened on first use and kept open, so a
 * request that names a program never disturbs the default selection used by other requests.
 * Changed programs are saved on {@link #close()} unless the project is read-only or saving is off.
 */
public class ProjectProgramProvider implements ProgramProvider {

	/** Capability: the backend serves a whole project (program selection, imports). */
	public static final String CAP_PROJECT = "project";

	private final ProjectData data;
	private final boolean readOnly;
	private final boolean save;
	private final Map<String, Program> open = new LinkedHashMap<>();
	private volatile String currentPath;

	public ProjectProgramProvider(ProjectData data, boolean readOnly, boolean save) {
		this.data = data;
		this.readOnly = readOnly;
		this.save = save && !readOnly;
	}

	public ProjectData getProjectData() {
		return data;
	}

	public boolean isReadOnly() {
		return readOnly;
	}

	@Override
	public Program getProgram() {
		String path = currentPath;
		return path != null ? open(data.getFile(path)) : null;
	}

	@Override
	public Program getProgram(String selector) {
		if (selector == null || selector.isBlank()) {
			return getProgram();
		}
		return open(ProgramSelectors.resolveFile(data, selector));
	}

	@Override
	public synchronized List<Program> getOpenPrograms() {
		return new ArrayList<>(open.values());
	}

	@Override
	public List<ProgramSummary> listPrograms() {
		return ProgramSelectors.summarize(data, getOpenPrograms(), getProgram());
	}

	@Override
	public Program selectProgram(String selector) {
		Program program = getProgram(selector);
		currentPath = ProgramSelectors.pathOf(program);
		return program;
	}

	@Override
	public String mode() {
		return "headless";
	}

	@Override
	public Set<String> capabilities() {
		return Set.of(CAP_PROJECT);
	}

	@Override
	public <T> T runWrite(Supplier<T> action) {
		if (readOnly) {
			throw new McpException("READ_ONLY", 409,
				"The project is open read-only (another process holds its lock)");
		}
		return action.get();
	}

	private synchronized Program open(DomainFile file) {
		if (file == null) {
			throw McpException.notFound("The selected program no longer exists in the project");
		}
		String path = file.getPathname();
		Program cached = open.get(path);
		if (cached != null && !cached.isClosed()) {
			return cached;
		}
		DomainObject obj;
		try {
			obj = readOnly
					? file.getReadOnlyDomainObject(this, DomainFile.DEFAULT_VERSION,
						TaskMonitor.DUMMY)
					: file.getDomainObject(this, false, false, TaskMonitor.DUMMY);
		}
		catch (Exception e) {
			throw McpException.failed("Could not open " + path + ": " + e.getMessage(), e);
		}
		if (!(obj instanceof Program program)) {
			obj.release(this);
			throw McpException.invalidParameter(path + " is not a program");
		}
		open.put(path, program);
		return program;
	}

	/** Saves a changed program, unless the project is read-only. */
	public void save(Program program) {
		if (readOnly) {
			throw new McpException("READ_ONLY", 409, "The project is open read-only");
		}
		try {
			program.save("ghidra-mcp", TaskMonitor.DUMMY);
		}
		catch (Exception e) {
			throw McpException.failed("Save failed: " + e.getMessage(), e);
		}
	}

	/** Saves changed programs (when enabled) and releases all of them. */
	public synchronized void close() {
		for (Program program : open.values()) {
			try {
				if (save && program.isChanged()) {
					Msg.info(this, "Saving " + program.getName());
					program.save("ghidra-mcp", TaskMonitor.DUMMY);
				}
			}
			catch (Exception e) {
				Msg.error(this, "Could not save " + program.getName(), e);
			}
			finally {
				program.release(this);
			}
		}
		open.clear();
	}
}
