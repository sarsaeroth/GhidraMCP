package com.lauriewired.ghidramcp.headless;

import java.io.IOException;

import com.lauriewired.ghidramcp.http.BackendHttpServer;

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
	 * default, or null to start with no selection. The caller must call
	 * {@link ProjectProgramProvider#close()} (via the returned provider) before closing the
	 * project.
	 */
	public static ProjectServer startProject(ProjectData data, String defaultProgram,
			boolean readOnly, boolean save, int port) throws IOException {
		ProjectProgramProvider provider = new ProjectProgramProvider(data, readOnly, save);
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
