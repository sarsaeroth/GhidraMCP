package com.lauriewired.ghidramcp.http;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.lauriewired.ghidramcp.core.ExtModel.ImportRequest;
import com.lauriewired.ghidramcp.core.ExtendedAnalysisService;
import com.lauriewired.ghidramcp.core.GhidraAnalysisService;
import com.lauriewired.ghidramcp.core.ProgramProvider;
import com.lauriewired.ghidramcp.core.ProgramSelectors;
import com.lauriewired.ghidramcp.core.ScriptRunner;

import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

/**
 * Routes for the fork's additional endpoints. Every route also accepts an optional
 * {@code program} parameter (a program name or project path), resolved by the dispatcher.
 */
final class ExtendedRoutes {

	private final ProgramProvider provider;
	private final ExtendedAnalysisService ext;

	ExtendedRoutes(ProgramProvider provider, GhidraAnalysisService service) {
		this.provider = provider;
		this.ext = new ExtendedAnalysisService(provider::runWrite);
	}

	void register(BackendHttpServer s) {
		TaskMonitor monitor = TaskMonitor.DUMMY;

		// ---- Programs ----------------------------------------------------------------------
		s.route("GET", "/programs", (q, p) -> provider.listPrograms());
		s.route("POST", "/select_program",
			(q, p) -> selected(provider.selectProgram(q.required("selector"))));
		s.route("POST", "/open_program",
			(q, p) -> selected(provider.openProgram(q.required("path"))));
		s.post("/save_program", (q, p) -> ext.save(p, monitor));
		s.route("GET", "/project", (q, p) -> provider.projectStatus());
		s.route("POST", "/import_program", (q, p) -> provider.importProgram(new ImportRequest(
			q.required("binary_path"), q.optional("folder"), q.optional("name"),
			bool(q, "overwrite"), !bool(q, "no_analysis"), q.intParam("analysis_timeout", 600),
			!bool(q, "no_pdb"), lines(q.optional("post_scripts")))));

		// ---- Scripts -----------------------------------------------------------------------
		s.route("GET", "/scripts", (q, p) -> ScriptRunner.list(provider.scriptDirectories(),
			q.optional("filter")));
		// Program is optional: a script can work on the project alone (p may be null).
		s.route("POST", "/run_script", (q, p) -> provider.runExclusive(() -> ScriptRunner.run(
			provider.getTool(), provider.getProject(), p, q.optional("script"), q.optional("body"),
			q.optional("type"), lines(q.optional("args")), provider.scriptDirectories(),
			bool(q, "interactive"), monitor)));

		// ---- Search ------------------------------------------------------------------------
		s.get("/search_memory", (q, p) -> ext.searchMemory(p, q.required("pattern"),
			q.optional("start"), q.optional("end"), q.offset(), q.limit(100), monitor));
		s.get("/search_instructions", (q, p) -> ext.searchInstructions(p, q.required("pattern"),
			bool(q, "case_sensitive"), q.offset(), q.limit(100)));
		s.get("/search_scalars", (q, p) -> ext.searchScalars(p, q.required("value"),
			q.offset(), q.limit(100)));
		s.get("/search_decompiled", (q, p) -> ext.searchDecompiled(p, q.required("pattern"),
			bool(q, "case_sensitive"), Math.max(0, q.intParam("function_offset", 0)),
			q.intParam("max_functions", 200), q.intParam("max_results", 50), monitor));

		// ---- Data types --------------------------------------------------------------------
		s.get("/data_types", (q, p) -> ext.listDataTypes(p, q.optional("category"),
			q.optional("filter"), q.offset(), q.limit(100)));
		s.get("/data_type", (q, p) -> ext.getDataType(p, q.required("name")));
		s.post("/create_struct", (q, p) -> ext.createStruct(p, q.required("name"),
			q.optional("category"), q.intParam("size", 0)));
		s.post("/add_struct_field", (q, p) -> ext.addStructField(p, q.required("struct_name"),
			q.optional("field_name"), q.required("field_type"), q.intParam("offset", -1),
			q.optional("comment")));
		s.post("/create_enum", (q, p) -> ext.createEnum(p, q.required("name"),
			q.optional("category"), q.intParam("size", 4)));
		s.post("/add_enum_member", (q, p) -> ext.addEnumMember(p, q.required("enum_name"),
			q.required("member_name"), q.required("value")));
		s.post("/apply_data_type", (q, p) -> ext.applyDataType(p, q.required("address"),
			q.required("type_name")));

		// ---- Call graph --------------------------------------------------------------------
		s.get("/call_graph", (q, p) -> ext.getCallGraph(p, q.optional("name"),
			q.optional("address"), q.optional("direction"), q.intParam("depth", 2), monitor));

		// ---- Patching and code units -------------------------------------------------------
		s.post("/patch_bytes", (q, p) -> ext.patchBytes(p, q.required("address"),
			q.required("bytes")));
		s.post("/assemble", (q, p) -> ext.assemble(p, q.required("address"),
			q.required("instruction")));
		s.post("/create_function", (q, p) -> ext.createFunction(p, q.required("address"),
			q.optional("name")));
		s.post("/delete_function", (q, p) -> ext.deleteFunction(p, q.required("address")));
		s.post("/create_label", (q, p) -> ext.createLabel(p, q.required("address"),
			q.required("name")));
		s.post("/undefine", (q, p) -> ext.undefine(p, q.required("address"),
			q.intParam("length", 1)));
		s.post("/disassemble_at", (q, p) -> ext.disassembleAt(p, q.required("address")));
		s.post("/undo", (q, p) -> ext.undo(p, q.intParam("steps", 1), bool(q, "force")));
		s.post("/redo", (q, p) -> ext.redo(p, q.intParam("steps", 1), bool(q, "force")));

		// ---- Analysis ----------------------------------------------------------------------
		s.get("/analysis_status", (q, p) -> ext.analysisStatus(p));
		s.post("/reanalyze", (q, p) -> ext.reanalyze(p, q.optional("start"), q.optional("end"),
			!provider.capabilities().contains(ProgramProvider.CAP_GUI_CONTEXT), monitor));
	}

	private static boolean bool(Request q, String name) {
		String v = q.optional(name);
		return v != null && (v.equalsIgnoreCase("true") || v.equals("1"));
	}

	/** Splits a newline-separated parameter into its non-empty lines. */
	private static List<String> lines(String value) {
		List<String> out = new ArrayList<>();
		if (value != null) {
			for (String line : value.split("\n")) {
				if (!line.isBlank()) {
					out.add(line.strip());
				}
			}
		}
		return out;
	}

	private Map<String, Object> selected(Program program) {
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("name", ProgramSelectors.nameOf(program));
		out.put("path", ProgramSelectors.pathOf(program));
		out.put("current", program == provider.getProgram());
		return out;
	}
}
