package com.lauriewired.ghidramcp.headless;

import java.io.File;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import com.lauriewired.ghidramcp.core.ExtModel.ImportRequest;
import com.lauriewired.ghidramcp.core.ExtModel.ImportResult;
import com.lauriewired.ghidramcp.core.ExtModel.ProgramSummary;
import com.lauriewired.ghidramcp.core.ExtModel.ProjectStatus;
import com.lauriewired.ghidramcp.core.McpException;
import com.lauriewired.ghidramcp.core.ProgramProvider;
import com.lauriewired.ghidramcp.core.ProgramSelectors;

import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainObject;
import ghidra.framework.model.Project;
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
	private final Project project;
	private final String projectName;
	private final boolean readOnly;
	private final boolean save;
	private final List<File> scriptDirs;
	private final File pdbCache;
	private final Map<String, Program> open = new LinkedHashMap<>();
	private volatile String currentPath;
	private final java.util.concurrent.locks.ReentrantLock writeLock =
		new java.util.concurrent.locks.ReentrantLock();

	/**
	 * @param project the open project, or null when only read-only project data is available
	 * @param pdbCache symbol-server style PDB cache for imports, or null for Ghidra's default
	 */
	public ProjectProgramProvider(ProjectData data, Project project, String projectName,
			boolean readOnly, boolean save, List<File> scriptDirs, File pdbCache) {
		this.data = data;
		this.project = project;
		this.projectName = projectName;
		this.readOnly = readOnly || project == null;
		this.save = save && !this.readOnly;
		this.scriptDirs = List.copyOf(scriptDirs);
		this.pdbCache = pdbCache;
	}

	@Override
	public Project getProject() {
		return readOnly ? null : project;
	}

	@Override
	public List<File> scriptDirectories() {
		return scriptDirs;
	}

	@Override
	public ProjectStatus projectStatus() {
		Program current = getProgram();
		return new ProjectStatus(mode(), projectName,
			data.getProjectLocator().getProjectDir().getPath(), readOnly,
			current != null ? ProgramSelectors.pathOf(current) : null, getOpenPrograms().size());
	}

	@Override
	public ImportResult importProgram(ImportRequest request) {
		if (readOnly) {
			throw new McpException("READ_ONLY", 409,
				"Cannot import: the project is open read-only");
		}
		return runExclusive(() -> ProjectImporter.importProgram(project, this, request,
			pdbCache != null ? pdbCache : ProjectImporter.defaultPdbCache()));
	}

	/** Releases a cached program (before its file is deleted or replaced). */
	synchronized void forget(String path) {
		Program program = open.remove(path);
		if (program != null) {
			if (path.equals(currentPath)) {
				currentPath = null;
			}
			program.release(this);
		}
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

	/**
	 * Runs writes one at a time. Ghidra merges concurrent transactions on a program into one, so
	 * a failing write on one request thread would otherwise roll back another's changes.
	 */
	@Override
	public <T> T runWrite(Supplier<T> action) {
		if (readOnly) {
			throw new McpException("READ_ONLY", 409,
				"The project is open read-only (--read-only, or another process holds its " +
					"lock). If the Ghidra GUI has it open, use its GhidraMCP plugin " +
					"(--ghidra-server) to make changes.");
		}
		writeLock.lock();
		try {
			return action.get();
		}
		finally {
			writeLock.unlock();
		}
	}

	@Override
	public <T> T runExclusive(Supplier<T> action) {
		writeLock.lock();
		try {
			return action.get();
		}
		finally {
			writeLock.unlock();
		}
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
