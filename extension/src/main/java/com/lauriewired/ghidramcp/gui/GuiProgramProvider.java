package com.lauriewired.ghidramcp.gui;

import java.lang.reflect.InvocationTargetException;
import java.util.Arrays;
import java.util.List;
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
import ghidra.framework.model.Project;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;

/**
 * Targets the program that is active in the Ghidra tool. Writes run on the Swing thread.
 */
public class GuiProgramProvider implements ProgramProvider {

	private final PluginTool tool;

	public GuiProgramProvider(PluginTool tool) {
		this.tool = tool;
	}

	@Override
	public Program getProgram() {
		ProgramManager pm = tool.getService(ProgramManager.class);
		return pm != null ? pm.getCurrentProgram() : null;
	}

	@Override
	public List<Program> getOpenPrograms() {
		ProgramManager pm = tool.getService(ProgramManager.class);
		return pm != null ? Arrays.asList(pm.getAllOpenPrograms()) : List.of();
	}

	@Override
	public List<ProgramSummary> listPrograms() {
		Project project = tool.getProject();
		return ProgramSelectors.summarize(project != null ? project.getProjectData() : null,
			getOpenPrograms(), getProgram());
	}

	@Override
	public Program selectProgram(String selector) {
		Program program = getProgram(selector);
		ProgramManager pm = requireProgramManager();
		runWrite(() -> {
			pm.setCurrentProgram(program);
			return null;
		});
		return program;
	}

	@Override
	public Program openProgram(String path) {
		for (Program p : getOpenPrograms()) {
			if (ProgramSelectors.matches(p, path)) {
				return p;
			}
		}
		Project project = tool.getProject();
		if (project == null) {
			throw McpException.unsupported("No project is open in Ghidra");
		}
		DomainFile file = ProgramSelectors.resolveFile(project.getProjectData(), path);
		ProgramManager pm = requireProgramManager();
		Program program = runWrite(() -> pm.openProgram(file, DomainFile.DEFAULT_VERSION,
			ProgramManager.OPEN_VISIBLE));
		if (program == null) {
			throw McpException.failed("Ghidra could not open " + file.getPathname());
		}
		return program;
	}

	@Override
	public PluginTool getTool() {
		return tool;
	}

	@Override
	public Project getProject() {
		return tool.getProject();
	}

	private ProgramManager requireProgramManager() {
		ProgramManager pm = tool.getService(ProgramManager.class);
		if (pm == null) {
			throw McpException.unsupported("Program manager service not available");
		}
		return pm;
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
		CodeViewerService service = tool.getService(CodeViewerService.class);
		if (service == null) {
			throw McpException.unsupported("Code viewer service not available");
		}
		ProgramLocation location = service.getCurrentLocation();
		if (location == null || location.getAddress() == null) {
			throw McpException.notFound("No current location in the listing");
		}
		return location.getAddress();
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
