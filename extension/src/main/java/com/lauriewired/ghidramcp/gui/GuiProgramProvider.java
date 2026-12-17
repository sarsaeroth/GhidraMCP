package com.lauriewired.ghidramcp.gui;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import javax.swing.SwingUtilities;

import com.lauriewired.ghidramcp.core.ExtModel.ProgramSummary;
import com.lauriewired.ghidramcp.core.McpException;
import com.lauriewired.ghidramcp.core.ProgramProvider;
import com.lauriewired.ghidramcp.core.ProgramSelectors;

import ghidra.app.services.CodeViewerService;
import ghidra.app.services.DataTypeManagerService;
import ghidra.app.services.DataTypeQueryService;
import ghidra.app.services.ProgramManager;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainObject;
import ghidra.framework.model.Project;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.VersionException;
import ghidra.util.task.TaskMonitor;

/**
 * Serves the programs open in the Ghidra tool, working alongside the user without taking over
 * the view: the default program follows the user's active tab unless an agent pins another with
 * select_program, and project programs an agent asks for are opened in the background (no tab)
 * rather than in the tool. Writes run on the Swing thread.
 */
public class GuiProgramProvider implements ProgramProvider {

	private final PluginTool tool;
	/** The agents' default program (select_program); null follows the user's active tab. */
	private volatile Program pinned;
	/** Project programs opened for agents, by project path; this provider is the consumer. */
	private final Map<String, Program> background = new LinkedHashMap<>();

	public GuiProgramProvider(PluginTool tool) {
		this.tool = tool;
	}

	@Override
	public Program getProgram() {
		Program p = pinned;
		if (p != null && !p.isClosed() && getOpenPrograms().contains(p)) {
			return p;
		}
		pinned = null;
		ProgramManager pm = tool.getService(ProgramManager.class);
		return pm != null ? pm.getCurrentProgram() : null;
	}

	@Override
	public List<Program> getOpenPrograms() {
		Set<Program> out = new LinkedHashSet<>();
		ProgramManager pm = tool.getService(ProgramManager.class);
		if (pm != null) {
			out.addAll(List.of(pm.getAllOpenPrograms()));
		}
		synchronized (background) {
			for (Program p : background.values()) {
				if (!p.isClosed()) {
					out.add(p);
				}
			}
		}
		return new ArrayList<>(out);
	}

	/** Resolves a program by name or path, opening a project file in the background if needed. */
	@Override
	public Program getProgram(String selector) {
		if (selector == null || selector.isBlank()) {
			return getProgram();
		}
		for (Program p : getOpenPrograms()) {
			if (ProgramSelectors.matches(p, selector)) {
				return p;
			}
		}
		Project project = tool.getProject();
		if (project == null) {
			throw McpException.notFound("No open program matches '" + selector + "'");
		}
		return openInBackground(ProgramSelectors.resolveFile(project.getProjectData(), selector));
	}

	private Program openInBackground(DomainFile file) {
		synchronized (background) {
			Program open = background.get(file.getPathname());
			if (open != null && !open.isClosed()) {
				return open;
			}
			DomainObject obj;
			try {
				// Shares the instance if the user has the file open; never prompts to upgrade.
				obj = file.getDomainObject(this, false, false, TaskMonitor.DUMMY);
			}
			catch (VersionException e) {
				throw McpException.failed(file.getPathname() + " needs upgrading; open it in " +
					"Ghidra once first", e);
			}
			catch (IOException | CancelledException e) {
				throw McpException.failed("Could not open " + file.getPathname() + ": " +
					e.getMessage(), e);
			}
			if (!(obj instanceof Program program)) {
				obj.release(this);
				throw McpException.invalidParameter(file.getPathname() + " is not a program");
			}
			background.put(file.getPathname(), program);
			return program;
		}
	}

	/**
	 * Releases the programs opened in the background. Changed ones are saved first, unless the
	 * user has them open too (then the tool asks the user about them as usual).
	 */
	public void close() {
		pinned = null;
		List<Program> programs;
		synchronized (background) {
			programs = new ArrayList<>(background.values());
			background.clear();
		}
		for (Program p : programs) {
			if (p.isClosed()) {
				continue;
			}
			boolean shared = p.getConsumerList().size() > 1;
			if (p.isChanged() && !shared) {
				try {
					if (p.getDomainFile().canSave()) {
						p.save("ghidra-mcp", TaskMonitor.DUMMY);
					}
					else {
						Msg.warn(this, "Discarding MCP changes to read-only " +
							p.getDomainFile().getPathname());
					}
				}
				catch (IOException | CancelledException e) {
					Msg.error(this, "Could not save " + p.getDomainFile().getPathname(), e);
				}
			}
			p.release(this);
		}
	}

	@Override
	public List<ProgramSummary> listPrograms() {
		Project project = tool.getProject();
		return ProgramSelectors.summarize(project != null ? project.getProjectData() : null,
			getOpenPrograms(), getProgram());
	}

	/** Pins the agents' default program. The user's view is left alone. */
	@Override
	public Program selectProgram(String selector) {
		Program program = getProgram(selector);
		pinned = program;
		return program;
	}

	/** Opens a project program in the background; it gets no tab in the tool. */
	@Override
	public Program openProgram(String path) {
		if (tool.getProject() == null) {
			for (Program p : getOpenPrograms()) {
				if (ProgramSelectors.matches(p, path)) {
					return p;
				}
			}
			throw McpException.unsupported("No project is open in Ghidra");
		}
		return getProgram(path);
	}

	@Override
	public PluginTool getTool() {
		return tool;
	}

	@Override
	public Project getProject() {
		return tool.getProject();
	}

	@Override
	public String mode() {
		return "gui";
	}

	@Override
	public Set<String> capabilities() {
		return Set.of(CAP_GUI_CONTEXT);
	}

	@Override
	public Address getCurrentAddress() {
		return currentLocation().getAddress();
	}

	/** The cursor's address, if the cursor is in the given program. */
	@Override
	public Address getCurrentAddress(Program program) {
		ProgramLocation location = currentLocation();
		Program at = location.getProgram();
		if (at != null && program != null && at != program) {
			throw McpException.conflict("The cursor is in " + ProgramSelectors.nameOf(at) +
				", not " + ProgramSelectors.nameOf(program) + "; pass program='" +
				ProgramSelectors.pathOf(at) + "'");
		}
		return location.getAddress();
	}

	private ProgramLocation currentLocation() {
		CodeViewerService service = tool.getService(CodeViewerService.class);
		if (service == null) {
			throw McpException.unsupported("Code viewer service not available");
		}
		ProgramLocation location = service.getCurrentLocation();
		if (location == null || location.getAddress() == null) {
			throw McpException.notFound("No current location in the listing");
		}
		return location;
	}

	@Override
	public DataTypeQueryService getDataTypeService() {
		return tool.getService(DataTypeManagerService.class);
	}

	@Override
	public <T> T runWrite(Supplier<T> action) {
		if (SwingUtilities.isEventDispatchThread()) {
			return action.get();
		}
		AtomicReference<T> result = new AtomicReference<>();
		AtomicReference<RuntimeException> failure = new AtomicReference<>();
		try {
			SwingUtilities.invokeAndWait(() -> {
				try {
					result.set(action.get());
				}
				catch (RuntimeException e) {
					failure.set(e);
				}
			});
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw McpException.failed("Interrupted while waiting for the Swing thread", e);
		}
		catch (InvocationTargetException e) {
			throw McpException.failed("Write failed on the Swing thread: " + e.getCause(), e);
		}
		if (failure.get() != null) {
			throw failure.get();
		}
		return result.get();
	}
}
