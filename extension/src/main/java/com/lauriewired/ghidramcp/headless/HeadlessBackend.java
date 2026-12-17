package com.lauriewired.ghidramcp.headless;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import com.lauriewired.ghidramcp.http.BackendHttpServer;

import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectData;
import ghidra.program.model.listing.Program;

/**
 * Entry point used by the Python headless launcher (through PyGhidra/JPype).
 */
public final class HeadlessBackend {

	private HeadlessBackend() {
	}

	/**
	 * Serves the given program on 127.0.0.1. Pass port 0 to pick a free port, then read it back
	 * with {@link BackendHttpServer#getPort()}.
	 */
	public static BackendHttpServer start(Program program, int port) throws IOException {
		BackendHttpServer server = new BackendHttpServer(new HeadlessProgramProvider(program));
		server.start(port);
		return server;
	}

	/**
	 * Serves every program in a project. Pass the project path of a program to select it by
	 * default, or null to start with no selection. Stop it with {@link ProjectServer#stop()}
	 * before closing the project.
	 *
	 * @param project the open project, or null if only read-only project data is available
	 * @param scriptDirs extra script directories (may be empty)
	 * @param pdbCache symbol-server style PDB cache for imports, or null for Ghidra's default
	 */
	public static ProjectServer startProject(ProjectData data, Project project, String name,
			String defaultProgram, boolean readOnly, boolean save, List<String> scriptDirs,
			String pdbCache, int port) throws IOException {
		List<File> dirs = new ArrayList<>();
		for (String d : scriptDirs) {
			dirs.add(new File(d));
		}
		ProjectProgramProvider provider = new ProjectProgramProvider(data, project, name,
			readOnly, save, dirs, pdbCache != null ? new File(pdbCache) : null);
		if (defaultProgram != null && !defaultProgram.isBlank()) {
			provider.selectProgram(defaultProgram);
		}
		BackendHttpServer server = new BackendHttpServer(provider);
		server.start(port);
		return new ProjectServer(server, provider);
	}

	/** A running project backend and its provider. */
	public record ProjectServer(BackendHttpServer server, ProjectProgramProvider provider) {

		public int getPort() {
			return server.getPort();
		}

		/** Stops serving, then saves (if enabled) and releases every program it opened. */
		public void stop() {
			server.stop();
			provider.close();
		}
	}
}
