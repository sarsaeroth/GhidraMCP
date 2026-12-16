package com.lauriewired.ghidramcp.http;

import java.util.LinkedHashMap;
import java.util.Map;

import com.lauriewired.ghidramcp.core.GhidraAnalysisService;
import com.lauriewired.ghidramcp.core.ProgramProvider;
import com.lauriewired.ghidramcp.core.ProgramSelectors;

import ghidra.program.model.listing.Program;

/**
 * Routes for the fork's additional endpoints. Every route also accepts an optional
 * {@code program} parameter (a program name or project path), resolved by the dispatcher.
 */
final class ExtendedRoutes {

	private final ProgramProvider provider;
	@SuppressWarnings("unused")
	private final GhidraAnalysisService service;

	ExtendedRoutes(ProgramProvider provider, GhidraAnalysisService service) {
		this.provider = provider;
		this.service = service;
	}

	void register(BackendHttpServer server) {
		// ---- Programs ----------------------------------------------------------------------
		server.route("GET", "/programs", (q, p) -> provider.listPrograms());
		server.route("POST", "/select_program",
			(q, p) -> selected(provider.selectProgram(q.required("selector"))));
		server.route("POST", "/open_program",
			(q, p) -> selected(provider.openProgram(q.required("path"))));
	}

	private Map<String, Object> selected(Program program) {
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("name", program.getName());
		out.put("path", ProgramSelectors.pathOf(program));
		out.put("current", program == provider.getProgram());
		return out;
	}
}
