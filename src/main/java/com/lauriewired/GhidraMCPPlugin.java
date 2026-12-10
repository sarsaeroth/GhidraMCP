package com.lauriewired;

import ghidra.framework.plugintool.Plugin;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.GlobalNamespace;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.LocalSymbolMap;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighFunctionDBUtil.ReturnCommitOption;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.services.CodeViewerService;
import ghidra.app.services.ProgramManager;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.cmd.function.SetVariableNameCmd;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.util.ProgramLocation;
import ghidra.util.Msg;
import ghidra.util.task.ConsoleTaskMonitor;
import ghidra.util.task.TaskMonitor;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Undefined1DataType;
import ghidra.program.model.listing.Variable;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.app.decompiler.ClangToken;
import ghidra.framework.options.Options;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import javax.swing.SwingUtilities;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.InvocationTargetException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.EnumDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.Category;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;

@PluginInfo(
    status = PluginStatus.RELEASED,
    packageName = ghidra.app.DeveloperPluginPackage.NAME,
    category = PluginCategoryNames.ANALYSIS,
    shortDescription = "HTTP server plugin",
    description = "Starts an embedded HTTP server to expose program data. Port configurable via Tool Options."
)
public class GhidraMCPPlugin extends Plugin {

    private HttpServer server;
    private static final String OPTION_CATEGORY_NAME = "GhidraMCP HTTP Server";
    private static final String PORT_OPTION_NAME = "Server Port";
    private static final int DEFAULT_PORT = 8080;

    public GhidraMCPPlugin(PluginTool tool) {
        super(tool);
        Msg.info(this, "GhidraMCPPlugin loading...");

        // Register the configuration option
        Options options = tool.getOptions(OPTION_CATEGORY_NAME);
        options.registerOption(PORT_OPTION_NAME, DEFAULT_PORT,
            null, // No help location for now
            "The network port number the embedded HTTP server will listen on. " +
            "Requires Ghidra restart or plugin reload to take effect after changing.");

        try {
            startServer();
        }
        catch (IOException e) {
            Msg.error(this, "Failed to start HTTP server", e);
        }
        Msg.info(this, "GhidraMCPPlugin loaded!");
    }

    private void startServer() throws IOException {
        // Read the configured port
        Options options = tool.getOptions(OPTION_CATEGORY_NAME);
        int port = options.getInt(PORT_OPTION_NAME, DEFAULT_PORT);

        // Stop existing server if running (e.g., if plugin is reloaded)
        if (server != null) {
            Msg.info(this, "Stopping existing HTTP server before starting new one.");
            server.stop(0);
            server = null;
        }

        server = HttpServer.create(new InetSocketAddress(port), 0);

        // Each listing endpoint uses offset & limit from query params:
        server.createContext("/methods", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit  = parseIntOrDefault(qparams.get("limit"),  100);
            sendResponse(exchange, getAllFunctionNames(offset, limit));
        });

        server.createContext("/classes", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit  = parseIntOrDefault(qparams.get("limit"),  100);
            sendResponse(exchange, getAllClassNames(offset, limit));
        });

        server.createContext("/decompile", exchange -> {
            String name = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            sendResponse(exchange, decompileFunctionByName(name));
        });

        server.createContext("/renameFunction", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String response = renameFunction(params.get("oldName"), params.get("newName"))
                    ? "Renamed successfully" : "Rename failed";
            sendResponse(exchange, response);
        });

        server.createContext("/renameData", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            renameDataAtAddress(params.get("address"), params.get("newName"));
            sendResponse(exchange, "Rename data attempted");
        });

        server.createContext("/renameVariable", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String functionName = params.get("functionName");
            String oldName = params.get("oldName");
            String newName = params.get("newName");
            String result = renameVariableInFunction(functionName, oldName, newName);
            sendResponse(exchange, result);
        });

        server.createContext("/segments", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit  = parseIntOrDefault(qparams.get("limit"),  100);
            sendResponse(exchange, listSegments(offset, limit));
        });

        server.createContext("/imports", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit  = parseIntOrDefault(qparams.get("limit"),  100);
            sendResponse(exchange, listImports(offset, limit));
        });

        server.createContext("/exports", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit  = parseIntOrDefault(qparams.get("limit"),  100);
            sendResponse(exchange, listExports(offset, limit));
        });

        server.createContext("/namespaces", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit  = parseIntOrDefault(qparams.get("limit"),  100);
            sendResponse(exchange, listNamespaces(offset, limit));
        });

        server.createContext("/data", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit  = parseIntOrDefault(qparams.get("limit"),  100);
            sendResponse(exchange, listDefinedData(offset, limit));
        });

        server.createContext("/searchFunctions", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String searchTerm = qparams.get("query");
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit = parseIntOrDefault(qparams.get("limit"), 100);
            sendResponse(exchange, searchFunctionsByName(searchTerm, offset, limit));
        });

        // New API endpoints based on requirements
        
        server.createContext("/get_function_by_address", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            sendResponse(exchange, getFunctionByAddress(address));
        });

        server.createContext("/get_current_address", exchange -> {
            sendResponse(exchange, getCurrentAddress());
        });

        server.createContext("/get_current_function", exchange -> {
            sendResponse(exchange, getCurrentFunction());
        });

        server.createContext("/list_functions", exchange -> {
            sendResponse(exchange, listFunctions());
        });

        server.createContext("/decompile_function", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            sendResponse(exchange, decompileFunctionByAddress(address));
        });

        server.createContext("/disassemble_function", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            sendResponse(exchange, disassembleFunction(address));
        });

        server.createContext("/set_decompiler_comment", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String address = params.get("address");
            String comment = params.get("comment");
            boolean success = setDecompilerComment(address, comment);
            sendResponse(exchange, success ? "Comment set successfully" : "Failed to set comment");
        });

        server.createContext("/set_disassembly_comment", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String address = params.get("address");
            String comment = params.get("comment");
            boolean success = setDisassemblyComment(address, comment);
            sendResponse(exchange, success ? "Comment set successfully" : "Failed to set comment");
        });

        server.createContext("/rename_function_by_address", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String functionAddress = params.get("function_address");
            String newName = params.get("new_name");
            boolean success = renameFunctionByAddress(functionAddress, newName);
            sendResponse(exchange, success ? "Function renamed successfully" : "Failed to rename function");
        });

        server.createContext("/set_function_prototype", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String functionAddress = params.get("function_address");
            String prototype = params.get("prototype");

            // Call the set prototype function and get detailed result
            PrototypeResult result = setFunctionPrototype(functionAddress, prototype);

            if (result.isSuccess()) {
                // Even with successful operations, include any warning messages for debugging
                String successMsg = "Function prototype set successfully";
                if (!result.getErrorMessage().isEmpty()) {
                    successMsg += "\n\nWarnings/Debug Info:\n" + result.getErrorMessage();
                }
                sendResponse(exchange, successMsg);
            } else {
                // Return the detailed error message to the client
                sendResponse(exchange, "Failed to set function prototype: " + result.getErrorMessage());
            }
        });

        server.createContext("/set_local_variable_type", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String functionAddress = params.get("function_address");
            String variableName = params.get("variable_name");
            String newType = params.get("new_type");

            // Capture detailed information about setting the type
            StringBuilder responseMsg = new StringBuilder();
            responseMsg.append("Setting variable type: ").append(variableName)
                      .append(" to ").append(newType)
                      .append(" in function at ").append(functionAddress).append("\n\n");

            // Attempt to find the data type in various categories
            Program program = getCurrentProgram();
            if (program != null) {
                DataTypeManager dtm = program.getDataTypeManager();
                DataType directType = findDataTypeByNameInAllCategories(dtm, newType);
                if (directType != null) {
                    responseMsg.append("Found type: ").append(directType.getPathName()).append("\n");
                } else if (newType.startsWith("P") && newType.length() > 1) {
                    String baseTypeName = newType.substring(1);
                    DataType baseType = findDataTypeByNameInAllCategories(dtm, baseTypeName);
                    if (baseType != null) {
                        responseMsg.append("Found base type for pointer: ").append(baseType.getPathName()).append("\n");
                    } else {
                        responseMsg.append("Base type not found for pointer: ").append(baseTypeName).append("\n");
                    }
                } else {
                    responseMsg.append("Type not found directly: ").append(newType).append("\n");
                }
            }

            // Try to set the type
            boolean success = setLocalVariableType(functionAddress, variableName, newType);

            String successMsg = success ? "Variable type set successfully" : "Failed to set variable type";
            responseMsg.append("\nResult: ").append(successMsg);

            sendResponse(exchange, responseMsg.toString());
        });

        server.createContext("/xrefs_to", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit = parseIntOrDefault(qparams.get("limit"), 100);
            sendResponse(exchange, getXrefsTo(address, offset, limit));
        });

        server.createContext("/xrefs_from", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit = parseIntOrDefault(qparams.get("limit"), 100);
            sendResponse(exchange, getXrefsFrom(address, offset, limit));
        });

        server.createContext("/function_xrefs", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String name = qparams.get("name");
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit = parseIntOrDefault(qparams.get("limit"), 100);
            sendResponse(exchange, getFunctionXrefs(name, offset, limit));
        });

        server.createContext("/strings", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit = parseIntOrDefault(qparams.get("limit"), 100);
            String filter = qparams.get("filter");
            sendResponse(exchange, listDefinedStrings(offset, limit, filter));
        });

        // ── Memory search ────────────────────────────────────────────────
        server.createContext("/search_memory", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String pattern = qparams.get("pattern");
            String startAddr = qparams.get("start");
            String endAddr = qparams.get("end");
            int maxResults = parseIntOrDefault(qparams.get("max"), 100);
            sendResponse(exchange, searchMemory(pattern, startAddr, endAddr, maxResults));
        });

        // ── Data type management ─────────────────────────────────────────
        server.createContext("/list_data_types", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String category = qparams.get("category");
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit = parseIntOrDefault(qparams.get("limit"), 100);
            sendResponse(exchange, listDataTypes(category, offset, limit));
        });

        server.createContext("/get_data_type", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String name = qparams.get("name");
            sendResponse(exchange, getDataTypeInfo(name));
        });

        server.createContext("/create_struct", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String name = params.get("name");
            String category = params.get("category");
            int size = parseIntOrDefault(params.get("size"), 0);
            sendResponse(exchange, createStruct(name, category, size));
        });

        server.createContext("/add_struct_field", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String structName = params.get("struct_name");
            String fieldName = params.get("field_name");
            String fieldType = params.get("field_type");
            int fieldOffset = parseIntOrDefault(params.get("offset"), -1);
            String comment = params.get("comment");
            sendResponse(exchange, addStructField(structName, fieldName, fieldType, fieldOffset, comment));
        });

        server.createContext("/create_enum", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String name = params.get("name");
            String category = params.get("category");
            int size = parseIntOrDefault(params.get("size"), 4);
            sendResponse(exchange, createEnum(name, category, size));
        });

        server.createContext("/add_enum_member", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String enumName = params.get("enum_name");
            String memberName = params.get("member_name");
            String valueStr = params.get("value");
            sendResponse(exchange, addEnumMember(enumName, memberName, valueStr));
        });

        server.createContext("/apply_data_type", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String address = params.get("address");
            String typeName = params.get("type_name");
            sendResponse(exchange, applyDataTypeAtAddress(address, typeName));
        });

        // ── Call graph / CFG ─────────────────────────────────────────────
        server.createContext("/get_call_graph", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String name = qparams.get("name");
            int depth = parseIntOrDefault(qparams.get("depth"), 3);
            sendResponse(exchange, getCallGraph(name, depth));
        });

        server.createContext("/get_callers", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String name = qparams.get("name");
            int depth = parseIntOrDefault(qparams.get("depth"), 1);
            sendResponse(exchange, getCallers(name, depth));
        });

        server.createContext("/get_callees", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String name = qparams.get("name");
            int depth = parseIntOrDefault(qparams.get("depth"), 1);
            sendResponse(exchange, getCallees(name, depth));
        });

        // ── Patch / binary editing ───────────────────────────────────────
        server.createContext("/patch_bytes", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String address = params.get("address");
            String hexBytes = params.get("bytes");
            sendResponse(exchange, patchBytes(address, hexBytes));
        });

        server.createContext("/read_bytes", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            int length = parseIntOrDefault(qparams.get("length"), 16);
            sendResponse(exchange, readBytes(address, length));
        });

        server.createContext("/assemble", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String address = params.get("address");
            String instruction = params.get("instruction");
            sendResponse(exchange, assembleInstruction(address, instruction));
        });

        // ── Reanalysis ───────────────────────────────────────────────────
        server.createContext("/reanalyze", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String startAddr = qparams.get("start");
            String endAddr = qparams.get("end");
            sendResponse(exchange, triggerReanalysis(startAddr, endAddr));
        });

        server.createContext("/analysis_status", exchange -> {
            sendResponse(exchange, getAnalysisStatus());
        });

        // ── Symbol / function creation ───────────────────────────────────
        server.createContext("/create_function", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            sendResponse(exchange, createFunctionAt(params.get("address"), params.get("name")));
        });

        server.createContext("/delete_function", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            sendResponse(exchange, deleteFunctionAt(params.get("address")));
        });

        server.createContext("/create_label", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            sendResponse(exchange, createLabelAt(params.get("address"), params.get("name")));
        });

        server.createContext("/undefine", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            int length = parseIntOrDefault(params.get("length"), 1);
            sendResponse(exchange, undefineRange(params.get("address"), length));
        });

        server.createContext("/disassemble_at", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            sendResponse(exchange, disassembleAt(params.get("address")));
        });

        // ── Persistence / undo ───────────────────────────────────────────
        server.createContext("/save_program", exchange -> {
            sendResponse(exchange, saveProgram());
        });

        server.createContext("/undo", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            sendResponse(exchange, undoChanges(parseIntOrDefault(params.get("steps"), 1)));
        });

        server.createContext("/redo", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            sendResponse(exchange, redoChanges(parseIntOrDefault(params.get("steps"), 1)));
        });

        // ── Deep search: decompiled text, disassembly, scalars ───────────
        server.createContext("/search_decompiled", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String pattern = qparams.get("pattern");
            int maxFunctions = parseIntOrDefault(qparams.get("max_functions"), 200);
            int maxResults = parseIntOrDefault(qparams.get("max_results"), 50);
            boolean caseSensitive = "true".equalsIgnoreCase(qparams.get("case_sensitive"));
            sendResponse(exchange, searchDecompiled(pattern, maxFunctions, maxResults, caseSensitive));
        });

        server.createContext("/search_instructions", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String pattern = qparams.get("pattern");
            int maxResults = parseIntOrDefault(qparams.get("max_results"), 100);
            boolean caseSensitive = "true".equalsIgnoreCase(qparams.get("case_sensitive"));
            sendResponse(exchange, searchInstructions(pattern, maxResults, caseSensitive));
        });

        server.createContext("/search_scalars", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String value = qparams.get("value");
            int maxResults = parseIntOrDefault(qparams.get("max_results"), 100);
            sendResponse(exchange, searchScalars(value, maxResults));
        });

        // ── Program selection ────────────────────────────────────────────
        server.createContext("/list_open_programs", exchange -> {
            sendResponse(exchange, listOpenPrograms());
        });

        server.createContext("/select_program", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            sendResponse(exchange, selectProgram(params.get("name")));
        });

        server.createContext("/open_program", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            sendResponse(exchange, openProgram(params.get("path")));
        });

        server.setExecutor(null);
        new Thread(() -> {
            try {
                server.start();
                Msg.info(this, "GhidraMCP HTTP server started on port " + port);
            } catch (Exception e) {
                Msg.error(this, "Failed to start HTTP server on port " + port + ". Port might be in use.", e);
                server = null; // Ensure server isn't considered running
            }
        }, "GhidraMCP-HTTP-Server").start();
    }

    // ----------------------------------------------------------------------------------
    // Pagination-aware listing methods
    // ----------------------------------------------------------------------------------

    private String getAllFunctionNames(int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        List<String> names = new ArrayList<>();
        for (Function f : program.getFunctionManager().getFunctions(true)) {
            names.add(f.getName());
        }
        return paginateList(names, offset, limit);
    }

    private String getAllClassNames(int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        Set<String> classNames = new HashSet<>();
        for (Symbol symbol : program.getSymbolTable().getAllSymbols(true)) {
            Namespace ns = symbol.getParentNamespace();
            if (ns != null && !ns.isGlobal()) {
                classNames.add(ns.getName());
            }
        }
        // Convert set to list for pagination
        List<String> sorted = new ArrayList<>(classNames);
        Collections.sort(sorted);
        return paginateList(sorted, offset, limit);
    }

    private String listSegments(int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        List<String> lines = new ArrayList<>();
        for (MemoryBlock block : program.getMemory().getBlocks()) {
            lines.add(String.format("%s: %s - %s", block.getName(), block.getStart(), block.getEnd()));
        }
        return paginateList(lines, offset, limit);
    }

    private String listImports(int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        List<String> lines = new ArrayList<>();
        for (Symbol symbol : program.getSymbolTable().getExternalSymbols()) {
            lines.add(symbol.getName() + " -> " + symbol.getAddress());
        }
        return paginateList(lines, offset, limit);
    }

    private String listExports(int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        SymbolTable table = program.getSymbolTable();
        SymbolIterator it = table.getAllSymbols(true);

        List<String> lines = new ArrayList<>();
        while (it.hasNext()) {
            Symbol s = it.next();
            // On older Ghidra, "export" is recognized via isExternalEntryPoint()
            if (s.isExternalEntryPoint()) {
                lines.add(s.getName() + " -> " + s.getAddress());
            }
        }
        return paginateList(lines, offset, limit);
    }

    private String listNamespaces(int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        Set<String> namespaces = new HashSet<>();
        for (Symbol symbol : program.getSymbolTable().getAllSymbols(true)) {
            Namespace ns = symbol.getParentNamespace();
            if (ns != null && !(ns instanceof GlobalNamespace)) {
                namespaces.add(ns.getName());
            }
        }
        List<String> sorted = new ArrayList<>(namespaces);
        Collections.sort(sorted);
        return paginateList(sorted, offset, limit);
    }

    private String listDefinedData(int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        List<String> lines = new ArrayList<>();
        for (MemoryBlock block : program.getMemory().getBlocks()) {
            DataIterator it = program.getListing().getDefinedData(block.getStart(), true);
            while (it.hasNext()) {
                Data data = it.next();
                if (block.contains(data.getAddress())) {
                    String label   = data.getLabel() != null ? data.getLabel() : "(unnamed)";
                    String valRepr = data.getDefaultValueRepresentation();
                    lines.add(String.format("%s: %s = %s",
                        data.getAddress(),
                        escapeNonAscii(label),
                        escapeNonAscii(valRepr)
                    ));
                }
            }
        }
        return paginateList(lines, offset, limit);
    }

    private String searchFunctionsByName(String searchTerm, int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (searchTerm == null || searchTerm.isEmpty()) return "Search term is required";
    
        List<String> matches = new ArrayList<>();
        for (Function func : program.getFunctionManager().getFunctions(true)) {
            String name = func.getName();
            // simple substring match
            if (name.toLowerCase().contains(searchTerm.toLowerCase())) {
                matches.add(String.format("%s @ %s", name, func.getEntryPoint()));
            }
        }
    
        Collections.sort(matches);
    
        if (matches.isEmpty()) {
            return "No functions matching '" + searchTerm + "'";
        }
        return paginateList(matches, offset, limit);
    }    

    // ----------------------------------------------------------------------------------
    // Logic for rename, decompile, etc.
    // ----------------------------------------------------------------------------------

    private String decompileFunctionByName(String name) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(program);
        for (Function func : program.getFunctionManager().getFunctions(true)) {
            if (func.getName().equals(name)) {
                DecompileResults result =
                    decomp.decompileFunction(func, 30, new ConsoleTaskMonitor());
                if (result != null && result.decompileCompleted()) {
                    return result.getDecompiledFunction().getC();
                } else {
                    return "Decompilation failed";
                }
            }
        }
        return "Function not found";
    }

    private boolean renameFunction(String oldName, String newName) {
        Program program = getCurrentProgram();
        if (program == null) return false;

        AtomicBoolean successFlag = new AtomicBoolean(false);
        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Rename function via HTTP");
                try {
                    for (Function func : program.getFunctionManager().getFunctions(true)) {
                        if (func.getName().equals(oldName)) {
                            func.setName(newName, SourceType.USER_DEFINED);
                            successFlag.set(true);
                            break;
                        }
                    }
                }
                catch (Exception e) {
                    Msg.error(this, "Error renaming function", e);
                }
                finally {
                    successFlag.set(program.endTransaction(tx, successFlag.get()));
                }
            });
        }
        catch (InterruptedException | InvocationTargetException e) {
            Msg.error(this, "Failed to execute rename on Swing thread", e);
        }
        return successFlag.get();
    }

    private void renameDataAtAddress(String addressStr, String newName) {
        Program program = getCurrentProgram();
        if (program == null) return;

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Rename data");
                try {
                    Address addr = program.getAddressFactory().getAddress(addressStr);
                    Listing listing = program.getListing();
                    Data data = listing.getDefinedDataAt(addr);
                    if (data != null) {
                        SymbolTable symTable = program.getSymbolTable();
                        Symbol symbol = symTable.getPrimarySymbol(addr);
                        if (symbol != null) {
                            symbol.setName(newName, SourceType.USER_DEFINED);
                        } else {
                            symTable.createLabel(addr, newName, SourceType.USER_DEFINED);
                        }
                    }
                }
                catch (Exception e) {
                    Msg.error(this, "Rename data error", e);
                }
                finally {
                    program.endTransaction(tx, true);
                }
            });
        }
        catch (InterruptedException | InvocationTargetException e) {
            Msg.error(this, "Failed to execute rename data on Swing thread", e);
        }
    }

    private String renameVariableInFunction(String functionName, String oldVarName, String newVarName) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(program);

        Function func = null;
        for (Function f : program.getFunctionManager().getFunctions(true)) {
            if (f.getName().equals(functionName)) {
                func = f;
                break;
            }
        }

        if (func == null) {
            return "Function not found";
        }

        DecompileResults result = decomp.decompileFunction(func, 30, new ConsoleTaskMonitor());
        if (result == null || !result.decompileCompleted()) {
            return "Decompilation failed";
        }

        HighFunction highFunction = result.getHighFunction();
        if (highFunction == null) {
            return "Decompilation failed (no high function)";
        }

        LocalSymbolMap localSymbolMap = highFunction.getLocalSymbolMap();
        if (localSymbolMap == null) {
            return "Decompilation failed (no local symbol map)";
        }

        HighSymbol highSymbol = null;
        Iterator<HighSymbol> symbols = localSymbolMap.getSymbols();
        while (symbols.hasNext()) {
            HighSymbol symbol = symbols.next();
            String symbolName = symbol.getName();
            
            if (symbolName.equals(oldVarName)) {
                highSymbol = symbol;
            }
            if (symbolName.equals(newVarName)) {
                return "Error: A variable with name '" + newVarName + "' already exists in this function";
            }
        }

        if (highSymbol == null) {
            return "Variable not found";
        }

        boolean commitRequired = checkFullCommit(highSymbol, highFunction);

        final HighSymbol finalHighSymbol = highSymbol;
        final Function finalFunction = func;
        AtomicBoolean successFlag = new AtomicBoolean(false);

        try {
            SwingUtilities.invokeAndWait(() -> {           
                int tx = program.startTransaction("Rename variable");
                try {
                    if (commitRequired) {
                        HighFunctionDBUtil.commitParamsToDatabase(highFunction, false,
                            ReturnCommitOption.NO_COMMIT, finalFunction.getSignatureSource());
                    }
                    HighFunctionDBUtil.updateDBVariable(
                        finalHighSymbol,
                        newVarName,
                        null,
                        SourceType.USER_DEFINED
                    );
                    successFlag.set(true);
                }
                catch (Exception e) {
                    Msg.error(this, "Failed to rename variable", e);
                }
                finally {
                    successFlag.set(program.endTransaction(tx, true));
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            String errorMsg = "Failed to execute rename on Swing thread: " + e.getMessage();
            Msg.error(this, errorMsg, e);
            return errorMsg;
        }
        return successFlag.get() ? "Variable renamed" : "Failed to rename variable";
    }

    /**
     * Copied from AbstractDecompilerAction.checkFullCommit, it's protected.
	 * Compare the given HighFunction's idea of the prototype with the Function's idea.
	 * Return true if there is a difference. If a specific symbol is being changed,
	 * it can be passed in to check whether or not the prototype is being affected.
	 * @param highSymbol (if not null) is the symbol being modified
	 * @param hfunction is the given HighFunction
	 * @return true if there is a difference (and a full commit is required)
	 */
	protected static boolean checkFullCommit(HighSymbol highSymbol, HighFunction hfunction) {
		if (highSymbol != null && !highSymbol.isParameter()) {
			return false;
		}
		Function function = hfunction.getFunction();
		Parameter[] parameters = function.getParameters();
		LocalSymbolMap localSymbolMap = hfunction.getLocalSymbolMap();
		int numParams = localSymbolMap.getNumParams();
		if (numParams != parameters.length) {
			return true;
		}

		for (int i = 0; i < numParams; i++) {
			HighSymbol param = localSymbolMap.getParamSymbol(i);
			if (param.getCategoryIndex() != i) {
				return true;
			}
			VariableStorage storage = param.getStorage();
			// Don't compare using the equals method so that DynamicVariableStorage can match
			if (0 != storage.compareTo(parameters[i].getVariableStorage())) {
				return true;
			}
		}

		return false;
	}

    // ----------------------------------------------------------------------------------
    // New methods to implement the new functionalities
    // ----------------------------------------------------------------------------------

    /**
     * Get function by address
     */
    private String getFunctionByAddress(String addressStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            Function func = program.getFunctionManager().getFunctionAt(addr);

            if (func == null) return "No function found at address " + addressStr;

            return String.format("Function: %s at %s\nSignature: %s\nEntry: %s\nBody: %s - %s",
                func.getName(),
                func.getEntryPoint(),
                func.getSignature(),
                func.getEntryPoint(),
                func.getBody().getMinAddress(),
                func.getBody().getMaxAddress());
        } catch (Exception e) {
            return "Error getting function: " + e.getMessage();
        }
    }

    /**
     * Get current address selected in Ghidra GUI
     */
    private String getCurrentAddress() {
        CodeViewerService service = tool.getService(CodeViewerService.class);
        if (service == null) return "Code viewer service not available";

        ProgramLocation location = service.getCurrentLocation();
        return (location != null) ? location.getAddress().toString() : "No current location";
    }

    /**
     * Get current function selected in Ghidra GUI
     */
    private String getCurrentFunction() {
        CodeViewerService service = tool.getService(CodeViewerService.class);
        if (service == null) return "Code viewer service not available";

        ProgramLocation location = service.getCurrentLocation();
        if (location == null) return "No current location";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        Function func = program.getFunctionManager().getFunctionContaining(location.getAddress());
        if (func == null) return "No function at current location: " + location.getAddress();

        return String.format("Function: %s at %s\nSignature: %s",
            func.getName(),
            func.getEntryPoint(),
            func.getSignature());
    }

    /**
     * List all functions in the database
     */
    private String listFunctions() {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        StringBuilder result = new StringBuilder();
        for (Function func : program.getFunctionManager().getFunctions(true)) {
            result.append(String.format("%s at %s\n", 
                func.getName(), 
                func.getEntryPoint()));
        }

        return result.toString();
    }

    /**
     * Gets a function at the given address or containing the address
     * @return the function or null if not found
     */
    private Function getFunctionForAddress(Program program, Address addr) {
        Function func = program.getFunctionManager().getFunctionAt(addr);
        if (func == null) {
            func = program.getFunctionManager().getFunctionContaining(addr);
        }
        return func;
    }

    /**
     * Decompile a function at the given address
     */
    private String decompileFunctionByAddress(String addressStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            Function func = getFunctionForAddress(program, addr);
            if (func == null) return "No function found at or containing address " + addressStr;

            DecompInterface decomp = new DecompInterface();
            decomp.openProgram(program);
            DecompileResults result = decomp.decompileFunction(func, 30, new ConsoleTaskMonitor());

            return (result != null && result.decompileCompleted()) 
                ? result.getDecompiledFunction().getC() 
                : "Decompilation failed";
        } catch (Exception e) {
            return "Error decompiling function: " + e.getMessage();
        }
    }

    /**
     * Get assembly code for a function
     */
    private String disassembleFunction(String addressStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            Function func = getFunctionForAddress(program, addr);
            if (func == null) return "No function found at or containing address " + addressStr;

            StringBuilder result = new StringBuilder();
            Listing listing = program.getListing();
            Address start = func.getEntryPoint();
            Address end = func.getBody().getMaxAddress();

            InstructionIterator instructions = listing.getInstructions(start, true);
            while (instructions.hasNext()) {
                Instruction instr = instructions.next();
                if (instr.getAddress().compareTo(end) > 0) {
                    break; // Stop if we've gone past the end of the function
                }
                String comment = listing.getComment(CodeUnit.EOL_COMMENT, instr.getAddress());
                comment = (comment != null) ? "; " + comment : "";

                result.append(String.format("%s: %s %s\n", 
                    instr.getAddress(), 
                    instr.toString(),
                    comment));
            }

            return result.toString();
        } catch (Exception e) {
            return "Error disassembling function: " + e.getMessage();
        }
    }    

    /**
     * Set a comment using the specified comment type (PRE_COMMENT or EOL_COMMENT)
     */
    private boolean setCommentAtAddress(String addressStr, String comment, int commentType, String transactionName) {
        Program program = getCurrentProgram();
        if (program == null) return false;
        if (addressStr == null || addressStr.isEmpty() || comment == null) return false;

        AtomicBoolean success = new AtomicBoolean(false);

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction(transactionName);
                try {
                    Address addr = program.getAddressFactory().getAddress(addressStr);
                    program.getListing().setComment(addr, commentType, comment);
                    success.set(true);
                } catch (Exception e) {
                    Msg.error(this, "Error setting " + transactionName.toLowerCase(), e);
                } finally {
                    success.set(program.endTransaction(tx, success.get()));
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            Msg.error(this, "Failed to execute " + transactionName.toLowerCase() + " on Swing thread", e);
        }

        return success.get();
    }

    /**
     * Set a comment for a given address in the function pseudocode
     */
    private boolean setDecompilerComment(String addressStr, String comment) {
        return setCommentAtAddress(addressStr, comment, CodeUnit.PRE_COMMENT, "Set decompiler comment");
    }

    /**
     * Set a comment for a given address in the function disassembly
     */
    private boolean setDisassemblyComment(String addressStr, String comment) {
        return setCommentAtAddress(addressStr, comment, CodeUnit.EOL_COMMENT, "Set disassembly comment");
    }

    /**
     * Class to hold the result of a prototype setting operation
     */
    private static class PrototypeResult {
        private final boolean success;
        private final String errorMessage;

        public PrototypeResult(boolean success, String errorMessage) {
            this.success = success;
            this.errorMessage = errorMessage;
        }

        public boolean isSuccess() {
            return success;
        }

        public String getErrorMessage() {
            return errorMessage;
        }
    }

    /**
     * Rename a function by its address
     */
    private boolean renameFunctionByAddress(String functionAddrStr, String newName) {
        Program program = getCurrentProgram();
        if (program == null) return false;
        if (functionAddrStr == null || functionAddrStr.isEmpty() || 
            newName == null || newName.isEmpty()) {
            return false;
        }

        AtomicBoolean success = new AtomicBoolean(false);

        try {
            SwingUtilities.invokeAndWait(() -> {
                performFunctionRename(program, functionAddrStr, newName, success);
            });
        } catch (InterruptedException | InvocationTargetException e) {
            Msg.error(this, "Failed to execute rename function on Swing thread", e);
        }

        return success.get();
    }

    /**
     * Helper method to perform the actual function rename within a transaction
     */
    private void performFunctionRename(Program program, String functionAddrStr, String newName, AtomicBoolean success) {
        int tx = program.startTransaction("Rename function by address");
        try {
            Address addr = program.getAddressFactory().getAddress(functionAddrStr);
            Function func = getFunctionForAddress(program, addr);

            if (func == null) {
                Msg.error(this, "Could not find function at address: " + functionAddrStr);
                return;
            }

            func.setName(newName, SourceType.USER_DEFINED);
            success.set(true);
        } catch (Exception e) {
            Msg.error(this, "Error renaming function by address", e);
        } finally {
            program.endTransaction(tx, success.get());
        }
    }

    /**
     * Set a function's prototype with proper error handling using ApplyFunctionSignatureCmd
     */
    private PrototypeResult setFunctionPrototype(String functionAddrStr, String prototype) {
        // Input validation
        Program program = getCurrentProgram();
        if (program == null) return new PrototypeResult(false, "No program loaded");
        if (functionAddrStr == null || functionAddrStr.isEmpty()) {
            return new PrototypeResult(false, "Function address is required");
        }
        if (prototype == null || prototype.isEmpty()) {
            return new PrototypeResult(false, "Function prototype is required");
        }

        final StringBuilder errorMessage = new StringBuilder();
        final AtomicBoolean success = new AtomicBoolean(false);

        try {
            SwingUtilities.invokeAndWait(() -> 
                applyFunctionPrototype(program, functionAddrStr, prototype, success, errorMessage));
        } catch (InterruptedException | InvocationTargetException e) {
            String msg = "Failed to set function prototype on Swing thread: " + e.getMessage();
            errorMessage.append(msg);
            Msg.error(this, msg, e);
        }

        return new PrototypeResult(success.get(), errorMessage.toString());
    }

    /**
     * Helper method that applies the function prototype within a transaction
     */
    private void applyFunctionPrototype(Program program, String functionAddrStr, String prototype, 
                                       AtomicBoolean success, StringBuilder errorMessage) {
        try {
            // Get the address and function
            Address addr = program.getAddressFactory().getAddress(functionAddrStr);
            Function func = getFunctionForAddress(program, addr);

            if (func == null) {
                String msg = "Could not find function at address: " + functionAddrStr;
                errorMessage.append(msg);
                Msg.error(this, msg);
                return;
            }

            Msg.info(this, "Setting prototype for function " + func.getName() + ": " + prototype);

            // Store original prototype as a comment for reference
            addPrototypeComment(program, func, prototype);

            // Use ApplyFunctionSignatureCmd to parse and apply the signature
            parseFunctionSignatureAndApply(program, addr, prototype, success, errorMessage);

        } catch (Exception e) {
            String msg = "Error setting function prototype: " + e.getMessage();
            errorMessage.append(msg);
            Msg.error(this, msg, e);
        }
    }

    /**
     * Add a comment showing the prototype being set
     */
    private void addPrototypeComment(Program program, Function func, String prototype) {
        int txComment = program.startTransaction("Add prototype comment");
        try {
            program.getListing().setComment(
                func.getEntryPoint(), 
                CodeUnit.PLATE_COMMENT, 
                "Setting prototype: " + prototype
            );
        } finally {
            program.endTransaction(txComment, true);
        }
    }

    /**
     * Parse and apply the function signature with error handling
     */
    private void parseFunctionSignatureAndApply(Program program, Address addr, String prototype,
                                              AtomicBoolean success, StringBuilder errorMessage) {
        // Use ApplyFunctionSignatureCmd to parse and apply the signature
        int txProto = program.startTransaction("Set function prototype");
        try {
            // Get data type manager
            DataTypeManager dtm = program.getDataTypeManager();

            // Get data type manager service
            ghidra.app.services.DataTypeManagerService dtms = 
                tool.getService(ghidra.app.services.DataTypeManagerService.class);

            // Create function signature parser
            ghidra.app.util.parser.FunctionSignatureParser parser = 
                new ghidra.app.util.parser.FunctionSignatureParser(dtm, dtms);

            // Parse the prototype into a function signature
            ghidra.program.model.data.FunctionDefinitionDataType sig = parser.parse(null, prototype);

            if (sig == null) {
                String msg = "Failed to parse function prototype";
                errorMessage.append(msg);
                Msg.error(this, msg);
                return;
            }

            // Create and apply the command
            ghidra.app.cmd.function.ApplyFunctionSignatureCmd cmd = 
                new ghidra.app.cmd.function.ApplyFunctionSignatureCmd(
                    addr, sig, SourceType.USER_DEFINED);

            // Apply the command to the program
            boolean cmdResult = cmd.applyTo(program, new ConsoleTaskMonitor());

            if (cmdResult) {
                success.set(true);
                Msg.info(this, "Successfully applied function signature");
            } else {
                String msg = "Command failed: " + cmd.getStatusMsg();
                errorMessage.append(msg);
                Msg.error(this, msg);
            }
        } catch (Exception e) {
            String msg = "Error applying function signature: " + e.getMessage();
            errorMessage.append(msg);
            Msg.error(this, msg, e);
        } finally {
            program.endTransaction(txProto, success.get());
        }
    }

    /**
     * Set a local variable's type using HighFunctionDBUtil.updateDBVariable
     */
    private boolean setLocalVariableType(String functionAddrStr, String variableName, String newType) {
        // Input validation
        Program program = getCurrentProgram();
        if (program == null) return false;
        if (functionAddrStr == null || functionAddrStr.isEmpty() || 
            variableName == null || variableName.isEmpty() ||
            newType == null || newType.isEmpty()) {
            return false;
        }

        AtomicBoolean success = new AtomicBoolean(false);

        try {
            SwingUtilities.invokeAndWait(() -> 
                applyVariableType(program, functionAddrStr, variableName, newType, success));
        } catch (InterruptedException | InvocationTargetException e) {
            Msg.error(this, "Failed to execute set variable type on Swing thread", e);
        }

        return success.get();
    }

    /**
     * Helper method that performs the actual variable type change
     */
    private void applyVariableType(Program program, String functionAddrStr, 
                                  String variableName, String newType, AtomicBoolean success) {
        try {
            // Find the function
            Address addr = program.getAddressFactory().getAddress(functionAddrStr);
            Function func = getFunctionForAddress(program, addr);

            if (func == null) {
                Msg.error(this, "Could not find function at address: " + functionAddrStr);
                return;
            }

            DecompileResults results = decompileFunction(func, program);
            if (results == null || !results.decompileCompleted()) {
                return;
            }

            ghidra.program.model.pcode.HighFunction highFunction = results.getHighFunction();
            if (highFunction == null) {
                Msg.error(this, "No high function available");
                return;
            }

            // Find the symbol by name
            HighSymbol symbol = findSymbolByName(highFunction, variableName);
            if (symbol == null) {
                Msg.error(this, "Could not find variable '" + variableName + "' in decompiled function");
                return;
            }

            // Get high variable
            HighVariable highVar = symbol.getHighVariable();
            if (highVar == null) {
                Msg.error(this, "No HighVariable found for symbol: " + variableName);
                return;
            }

            Msg.info(this, "Found high variable for: " + variableName + 
                     " with current type " + highVar.getDataType().getName());

            // Find the data type
            DataTypeManager dtm = program.getDataTypeManager();
            DataType dataType = resolveDataType(dtm, newType);

            if (dataType == null) {
                Msg.error(this, "Could not resolve data type: " + newType);
                return;
            }

            Msg.info(this, "Using data type: " + dataType.getName() + " for variable " + variableName);

            // Apply the type change in a transaction
            updateVariableType(program, symbol, dataType, success);

        } catch (Exception e) {
            Msg.error(this, "Error setting variable type: " + e.getMessage());
        }
    }

    /**
     * Find a high symbol by name in the given high function
     */
    private HighSymbol findSymbolByName(ghidra.program.model.pcode.HighFunction highFunction, String variableName) {
        Iterator<HighSymbol> symbols = highFunction.getLocalSymbolMap().getSymbols();
        while (symbols.hasNext()) {
            HighSymbol s = symbols.next();
            if (s.getName().equals(variableName)) {
                return s;
            }
        }
        return null;
    }

    /**
     * Decompile a function and return the results
     */
    private DecompileResults decompileFunction(Function func, Program program) {
        // Set up decompiler for accessing the decompiled function
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(program);
        decomp.setSimplificationStyle("decompile"); // Full decompilation

        // Decompile the function
        DecompileResults results = decomp.decompileFunction(func, 60, new ConsoleTaskMonitor());

        if (!results.decompileCompleted()) {
            Msg.error(this, "Could not decompile function: " + results.getErrorMessage());
            return null;
        }

        return results;
    }

    /**
     * Apply the type update in a transaction
     */
    private void updateVariableType(Program program, HighSymbol symbol, DataType dataType, AtomicBoolean success) {
        int tx = program.startTransaction("Set variable type");
        try {
            // Use HighFunctionDBUtil to update the variable with the new type
            HighFunctionDBUtil.updateDBVariable(
                symbol,                // The high symbol to modify
                symbol.getName(),      // Keep original name
                dataType,              // The new data type
                SourceType.USER_DEFINED // Mark as user-defined
            );

            success.set(true);
            Msg.info(this, "Successfully set variable type using HighFunctionDBUtil");
        } catch (Exception e) {
            Msg.error(this, "Error setting variable type: " + e.getMessage());
        } finally {
            program.endTransaction(tx, success.get());
        }
    }

    /**
     * Get all references to a specific address (xref to)
     */
    private String getXrefsTo(String addressStr, int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            ReferenceManager refManager = program.getReferenceManager();
            
            ReferenceIterator refIter = refManager.getReferencesTo(addr);
            
            List<String> refs = new ArrayList<>();
            while (refIter.hasNext()) {
                Reference ref = refIter.next();
                Address fromAddr = ref.getFromAddress();
                RefType refType = ref.getReferenceType();
                
                Function fromFunc = program.getFunctionManager().getFunctionContaining(fromAddr);
                String funcInfo = (fromFunc != null) ? " in " + fromFunc.getName() : "";
                
                refs.add(String.format("From %s%s [%s]", fromAddr, funcInfo, refType.getName()));
            }
            
            return paginateList(refs, offset, limit);
        } catch (Exception e) {
            return "Error getting references to address: " + e.getMessage();
        }
    }

    /**
     * Get all references from a specific address (xref from)
     */
    private String getXrefsFrom(String addressStr, int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            ReferenceManager refManager = program.getReferenceManager();
            
            Reference[] references = refManager.getReferencesFrom(addr);
            
            List<String> refs = new ArrayList<>();
            for (Reference ref : references) {
                Address toAddr = ref.getToAddress();
                RefType refType = ref.getReferenceType();
                
                String targetInfo = "";
                Function toFunc = program.getFunctionManager().getFunctionAt(toAddr);
                if (toFunc != null) {
                    targetInfo = " to function " + toFunc.getName();
                } else {
                    Data data = program.getListing().getDataAt(toAddr);
                    if (data != null) {
                        targetInfo = " to data " + (data.getLabel() != null ? data.getLabel() : data.getPathName());
                    }
                }
                
                refs.add(String.format("To %s%s [%s]", toAddr, targetInfo, refType.getName()));
            }
            
            return paginateList(refs, offset, limit);
        } catch (Exception e) {
            return "Error getting references from address: " + e.getMessage();
        }
    }

    /**
     * Get all references to a specific function by name
     */
    private String getFunctionXrefs(String functionName, int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (functionName == null || functionName.isEmpty()) return "Function name is required";

        try {
            List<String> refs = new ArrayList<>();
            FunctionManager funcManager = program.getFunctionManager();
            for (Function function : funcManager.getFunctions(true)) {
                if (function.getName().equals(functionName)) {
                    Address entryPoint = function.getEntryPoint();
                    ReferenceIterator refIter = program.getReferenceManager().getReferencesTo(entryPoint);
                    
                    while (refIter.hasNext()) {
                        Reference ref = refIter.next();
                        Address fromAddr = ref.getFromAddress();
                        RefType refType = ref.getReferenceType();
                        
                        Function fromFunc = funcManager.getFunctionContaining(fromAddr);
                        String funcInfo = (fromFunc != null) ? " in " + fromFunc.getName() : "";
                        
                        refs.add(String.format("From %s%s [%s]", fromAddr, funcInfo, refType.getName()));
                    }
                }
            }
            
            if (refs.isEmpty()) {
                return "No references found to function: " + functionName;
            }
            
            return paginateList(refs, offset, limit);
        } catch (Exception e) {
            return "Error getting function references: " + e.getMessage();
        }
    }

/**
 * List all defined strings in the program with their addresses
 */
    private String listDefinedStrings(int offset, int limit, String filter) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        List<String> lines = new ArrayList<>();
        DataIterator dataIt = program.getListing().getDefinedData(true);
        
        while (dataIt.hasNext()) {
            Data data = dataIt.next();
            
            if (data != null && isStringData(data)) {
                String value = data.getValue() != null ? data.getValue().toString() : "";
                
                if (filter == null || value.toLowerCase().contains(filter.toLowerCase())) {
                    String escapedValue = escapeString(value);
                    lines.add(String.format("%s: \"%s\"", data.getAddress(), escapedValue));
                }
            }
        }
        
        return paginateList(lines, offset, limit);
    }

    /**
     * Check if the given data is a string type
     */
    private boolean isStringData(Data data) {
        if (data == null) return false;
        
        DataType dt = data.getDataType();
        String typeName = dt.getName().toLowerCase();
        return typeName.contains("string") || typeName.contains("char") || typeName.equals("unicode");
    }

    /**
     * Escape special characters in a string for display
     */
    private String escapeString(String input) {
        if (input == null) return "";
        
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c >= 32 && c < 127) {
                sb.append(c);
            } else if (c == '\n') {
                sb.append("\\n");
            } else if (c == '\r') {
                sb.append("\\r");
            } else if (c == '\t') {
                sb.append("\\t");
            } else {
                sb.append(String.format("\\x%02x", (int)c & 0xFF));
            }
        }
        return sb.toString();
    }

    /**
     * Resolves a data type by name, handling common types and pointer types
     * @param dtm The data type manager
     * @param typeName The type name to resolve
     * @return The resolved DataType, or null if not found
     */
    private DataType resolveDataType(DataTypeManager dtm, String typeName) {
        // First try to find exact match in all categories
        DataType dataType = findDataTypeByNameInAllCategories(dtm, typeName);
        if (dataType != null) {
            Msg.info(this, "Found exact data type match: " + dataType.getPathName());
            return dataType;
        }

        // Check for Windows-style pointer types (PXXX)
        if (typeName.startsWith("P") && typeName.length() > 1) {
            String baseTypeName = typeName.substring(1);

            // Special case for PVOID
            if (baseTypeName.equals("VOID")) {
                return new PointerDataType(dtm.getDataType("/void"));
            }

            // Try to find the base type
            DataType baseType = findDataTypeByNameInAllCategories(dtm, baseTypeName);
            if (baseType != null) {
                return new PointerDataType(baseType);
            }

            Msg.warn(this, "Base type not found for " + typeName + ", defaulting to void*");
            return new PointerDataType(dtm.getDataType("/void"));
        }

        // Handle common built-in types
        switch (typeName.toLowerCase()) {
            case "int":
            case "long":
                return dtm.getDataType("/int");
            case "uint":
            case "unsigned int":
            case "unsigned long":
            case "dword":
                return dtm.getDataType("/uint");
            case "short":
                return dtm.getDataType("/short");
            case "ushort":
            case "unsigned short":
            case "word":
                return dtm.getDataType("/ushort");
            case "char":
            case "byte":
                return dtm.getDataType("/char");
            case "uchar":
            case "unsigned char":
                return dtm.getDataType("/uchar");
            case "longlong":
            case "__int64":
                return dtm.getDataType("/longlong");
            case "ulonglong":
            case "unsigned __int64":
                return dtm.getDataType("/ulonglong");
            case "bool":
            case "boolean":
                return dtm.getDataType("/bool");
            case "void":
                return dtm.getDataType("/void");
            default:
                // Try as a direct path
                DataType directType = dtm.getDataType("/" + typeName);
                if (directType != null) {
                    return directType;
                }

                // Fallback to int if we couldn't find it
                Msg.warn(this, "Unknown type: " + typeName + ", defaulting to int");
                return dtm.getDataType("/int");
        }
    }
    
    /**
     * Find a data type by name in all categories/folders of the data type manager
     * This searches through all categories rather than just the root
     */
    private DataType findDataTypeByNameInAllCategories(DataTypeManager dtm, String typeName) {
        // Try exact match first
        DataType result = searchByNameInAllCategories(dtm, typeName);
        if (result != null) {
            return result;
        }

        // Try lowercase
        return searchByNameInAllCategories(dtm, typeName.toLowerCase());
    }

    /**
     * Helper method to search for a data type by name in all categories
     */
    private DataType searchByNameInAllCategories(DataTypeManager dtm, String name) {
        // Get all data types from the manager
        Iterator<DataType> allTypes = dtm.getAllDataTypes();
        while (allTypes.hasNext()) {
            DataType dt = allTypes.next();
            // Check if the name matches exactly (case-sensitive) 
            if (dt.getName().equals(name)) {
                return dt;
            }
            // For case-insensitive, we want an exact match except for case
            if (dt.getName().equalsIgnoreCase(name)) {
                return dt;
            }
        }
        return null;
    }

    // ----------------------------------------------------------------------------------
    // Memory search
    // ----------------------------------------------------------------------------------

    /** Search memory for a hex byte pattern; '??' is a wildcard nibble-pair. */
    private String searchMemory(String pattern, String startAddrStr, String endAddrStr, int maxResults) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (pattern == null || pattern.isEmpty()) return "Pattern is required";

        try {
            // parse hex pattern into bytes + wildcard mask
            String cleaned = pattern.replaceAll("\\s+", "").toUpperCase();
            if (cleaned.length() % 2 != 0) return "Invalid hex pattern: odd number of characters";

            int len = cleaned.length() / 2;
            byte[] bytes = new byte[len];
            byte[] mask = new byte[len];

            for (int i = 0; i < len; i++) {
                String byteStr = cleaned.substring(i * 2, i * 2 + 2);
                if (byteStr.equals("??")) {
                    bytes[i] = 0;
                    mask[i] = 0;
                } else {
                    bytes[i] = (byte) Integer.parseInt(byteStr, 16);
                    mask[i] = (byte) 0xFF;
                }
            }

            // determine search range
            Address start;
            if (startAddrStr != null && !startAddrStr.isEmpty()) {
                start = program.getAddressFactory().getAddress(startAddrStr);
            } else {
                start = program.getMinAddress();
            }
            Address end;
            if (endAddrStr != null && !endAddrStr.isEmpty()) {
                end = program.getAddressFactory().getAddress(endAddrStr);
            } else {
                end = program.getMaxAddress();
            }
            if (start == null || end == null) return "Invalid address range";

            // scan
            ghidra.program.model.mem.Memory memory = program.getMemory();
            List<String> results = new ArrayList<>();
            Address current = start;

            while (current != null && current.compareTo(end) <= 0 && results.size() < maxResults) {
                Address found = memory.findBytes(current, end, bytes, mask, true, new ConsoleTaskMonitor());
                if (found == null) break;

                Function func = program.getFunctionManager().getFunctionContaining(found);
                String funcInfo;
                if (func != null) {
                    funcInfo = " in " + func.getName();
                } else {
                    funcInfo = "";
                }

                byte[] actualBytes = new byte[len];
                memory.getBytes(found, actualBytes);
                StringBuilder hexDisplay = new StringBuilder();
                for (byte b : actualBytes) {
                    hexDisplay.append(String.format("%02X ", b & 0xFF));
                }

                results.add(String.format("%s: %s%s", found, hexDisplay.toString().trim(), funcInfo));
                current = found.add(1);
            }

            if (results.isEmpty()) {
                return "No matches found for pattern: " + pattern;
            }
            return String.format("Found %d match(es):\n%s", results.size(), String.join("\n", results));

        } catch (Exception e) {
            return "Error searching memory: " + e.getMessage();
        }
    }

    // ----------------------------------------------------------------------------------
    // Utility: parse query params, parse post params, pagination, etc.
    // ----------------------------------------------------------------------------------

    /**
     * Parse query parameters from the URL, e.g. ?offset=10&limit=100
     */
    private Map<String, String> parseQueryParams(HttpExchange exchange) {
        Map<String, String> result = new HashMap<>();
        String query = exchange.getRequestURI().getQuery(); // e.g. offset=10&limit=100
        if (query != null) {
            String[] pairs = query.split("&");
            for (String p : pairs) {
                String[] kv = p.split("=");
                if (kv.length == 2) {
                    // URL decode parameter values
                    try {
                        String key = URLDecoder.decode(kv[0], StandardCharsets.UTF_8);
                        String value = URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
                        result.put(key, value);
                    } catch (Exception e) {
                        Msg.error(this, "Error decoding URL parameter", e);
                    }
                }
            }
        }
        return result;
    }

    /**
     * Parse post body form params, e.g. oldName=foo&newName=bar
     */
    private Map<String, String> parsePostParams(HttpExchange exchange) throws IOException {
        byte[] body = exchange.getRequestBody().readAllBytes();
        String bodyStr = new String(body, StandardCharsets.UTF_8);
        Map<String, String> params = new HashMap<>();
        for (String pair : bodyStr.split("&")) {
            String[] kv = pair.split("=");
            if (kv.length == 2) {
                // URL decode parameter values
                try {
                    String key = URLDecoder.decode(kv[0], StandardCharsets.UTF_8);
                    String value = URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
                    params.put(key, value);
                } catch (Exception e) {
                    Msg.error(this, "Error decoding URL parameter", e);
                }
            }
        }
        return params;
    }

    /**
     * Convert a list of strings into one big newline-delimited string, applying offset & limit.
     */
    private String paginateList(List<String> items, int offset, int limit) {
        int start = Math.max(0, offset);
        int end   = Math.min(items.size(), offset + limit);

        if (start >= items.size()) {
            return ""; // no items in range
        }
        List<String> sub = items.subList(start, end);
        return String.join("\n", sub);
    }

    /**
     * Parse an integer from a string, or return defaultValue if null/invalid.
     */
    private int parseIntOrDefault(String val, int defaultValue) {
        if (val == null) return defaultValue;
        try {
            return Integer.parseInt(val);
        }
        catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    /**
     * Escape non-ASCII chars to avoid potential decode issues.
     */
    private String escapeNonAscii(String input) {
        if (input == null) return "";
        StringBuilder sb = new StringBuilder();
        for (char c : input.toCharArray()) {
            if (c >= 32 && c < 127) {
                sb.append(c);
            }
            else {
                sb.append("\\x");
                sb.append(Integer.toHexString(c & 0xFF));
            }
        }
        return sb.toString();
    }

    public Program getCurrentProgram() {
        ProgramManager pm = tool.getService(ProgramManager.class);
        return pm != null ? pm.getCurrentProgram() : null;
    }

    private void sendResponse(HttpExchange exchange, String response) throws IOException {
        byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    // ----------------------------------------------------------------------------------
    // Data type management: structs, enums, listing, applying
    // ----------------------------------------------------------------------------------

    private String listDataTypes(String category, int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        DataTypeManager dtm = program.getDataTypeManager();
        List<String> lines = new ArrayList<>();

        if (category != null && !category.isEmpty()) {
            CategoryPath catPath = new CategoryPath(category);
            Category cat = dtm.getCategory(catPath);
            if (cat == null) return "Category not found: " + category;
            for (DataType dt : cat.getDataTypes()) {
                lines.add(String.format("%s  [%s]  (%d bytes)", dt.getPathName(), dt.getClass().getSimpleName(), dt.getLength()));
            }
            for (Category sub : cat.getCategories()) {
                lines.add(String.format("[category] %s", sub.getCategoryPath()));
            }
        } else {
            // root-level: subcategories + root types
            Category root = dtm.getRootCategory();
            for (Category sub : root.getCategories()) {
                lines.add(String.format("[category] %s", sub.getCategoryPath()));
            }
            for (DataType dt : root.getDataTypes()) {
                lines.add(String.format("%s  [%s]  (%d bytes)", dt.getPathName(), dt.getClass().getSimpleName(), dt.getLength()));
            }
        }

        Collections.sort(lines);
        return paginateList(lines, offset, limit);
    }

    private String getDataTypeInfo(String typeName) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (typeName == null || typeName.isEmpty()) return "Type name is required";

        DataTypeManager dtm = program.getDataTypeManager();
        DataType dt = findDataTypeByNameInAllCategories(dtm, typeName);
        if (dt == null) return "Data type not found: " + typeName;

        StringBuilder sb = new StringBuilder();
        sb.append(String.format("Name: %s\nPath: %s\nSize: %d bytes\nType: %s\n",
            dt.getName(), dt.getPathName(), dt.getLength(), dt.getClass().getSimpleName()));

        if (dt instanceof ghidra.program.model.data.Structure) {
            ghidra.program.model.data.Structure struct = (ghidra.program.model.data.Structure) dt;
            sb.append(String.format("Alignment: %d\nNum fields: %d\n\nFields:\n",
                struct.getAlignment(), struct.getNumComponents()));
            for (ghidra.program.model.data.DataTypeComponent comp : struct.getComponents()) {
                String fname;
                if (comp.getFieldName() != null) {
                    fname = comp.getFieldName();
                } else {
                    fname = "(unnamed)";
                }
                String commentSuffix;
                if (comp.getComment() != null) {
                    commentSuffix = "  // " + comp.getComment();
                } else {
                    commentSuffix = "";
                }
                sb.append(String.format("  +0x%X  %s  %s%s\n",
                    comp.getOffset(), comp.getDataType().getName(), fname, commentSuffix));
            }
        } else if (dt instanceof ghidra.program.model.data.Enum) {
            ghidra.program.model.data.Enum enumDt = (ghidra.program.model.data.Enum) dt;
            sb.append(String.format("Num members: %d\n\nMembers:\n", enumDt.getCount()));
            for (String memberName : enumDt.getNames()) {
                sb.append(String.format("  %s = 0x%X\n", memberName, enumDt.getValue(memberName)));
            }
        }

        return sb.toString();
    }

    private String createStruct(String name, String categoryStr, int size) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (name == null || name.isEmpty()) return "Struct name is required";

        AtomicBoolean success = new AtomicBoolean(false);
        StringBuilder result = new StringBuilder();

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Create struct " + name);
                try {
                    DataTypeManager dtm = program.getDataTypeManager();
                    CategoryPath catPath;
                    if (categoryStr != null && !categoryStr.isEmpty()) {
                        catPath = new CategoryPath(categoryStr);
                    } else {
                        catPath = CategoryPath.ROOT;
                    }

                    StructureDataType struct = new StructureDataType(catPath, name, size, dtm);
                    DataType resolved = dtm.addDataType(struct, ghidra.program.model.data.DataTypeConflictHandler.REPLACE_HANDLER);
                    result.append("Created struct: ").append(resolved.getPathName());
                    success.set(true);
                } catch (Exception e) {
                    result.append("Error creating struct: ").append(e.getMessage());
                    Msg.error(this, "Error creating struct", e);
                } finally {
                    program.endTransaction(tx, success.get());
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed on Swing thread: " + e.getMessage();
        }
        return result.toString();
    }

    private String addStructField(String structName, String fieldName, String fieldType, int fieldOffset, String comment) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (structName == null || fieldType == null) return "struct_name and field_type are required";

        AtomicBoolean success = new AtomicBoolean(false);
        StringBuilder result = new StringBuilder();

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Add field to struct " + structName);
                try {
                    DataTypeManager dtm = program.getDataTypeManager();
                    DataType dt = findDataTypeByNameInAllCategories(dtm, structName);
                    if (dt == null || !(dt instanceof ghidra.program.model.data.Structure)) {
                        result.append("Struct not found: ").append(structName);
                        return;
                    }
                    ghidra.program.model.data.Structure struct = (ghidra.program.model.data.Structure) dt;
                    DataType fType = resolveDataType(dtm, fieldType);
                    if (fType == null) {
                        result.append("Field type not found: ").append(fieldType);
                        return;
                    }

                    String effectiveName;
                    if (fieldName != null) {
                        effectiveName = fieldName;
                    } else {
                        effectiveName = "";
                    }

                    if (fieldOffset >= 0) {
                        struct.replaceAtOffset(fieldOffset, fType, fType.getLength(), effectiveName, comment);
                    } else {
                        struct.add(fType, effectiveName, comment);
                    }
                    result.append("Added field ").append(fieldName).append(" (").append(fieldType)
                          .append(") to ").append(structName);
                    success.set(true);
                } catch (Exception e) {
                    result.append("Error adding field: ").append(e.getMessage());
                    Msg.error(this, "Error adding struct field", e);
                } finally {
                    program.endTransaction(tx, success.get());
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed on Swing thread: " + e.getMessage();
        }
        return result.toString();
    }

    private String createEnum(String name, String categoryStr, int size) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (name == null || name.isEmpty()) return "Enum name is required";

        AtomicBoolean success = new AtomicBoolean(false);
        StringBuilder result = new StringBuilder();

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Create enum " + name);
                try {
                    DataTypeManager dtm = program.getDataTypeManager();
                    CategoryPath catPath;
                    if (categoryStr != null && !categoryStr.isEmpty()) {
                        catPath = new CategoryPath(categoryStr);
                    } else {
                        catPath = CategoryPath.ROOT;
                    }

                    EnumDataType enumDt = new EnumDataType(catPath, name, size, dtm);
                    DataType resolved = dtm.addDataType(enumDt, ghidra.program.model.data.DataTypeConflictHandler.REPLACE_HANDLER);
                    result.append("Created enum: ").append(resolved.getPathName());
                    success.set(true);
                } catch (Exception e) {
                    result.append("Error creating enum: ").append(e.getMessage());
                    Msg.error(this, "Error creating enum", e);
                } finally {
                    program.endTransaction(tx, success.get());
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed on Swing thread: " + e.getMessage();
        }
        return result.toString();
    }

    private String addEnumMember(String enumName, String memberName, String valueStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (enumName == null || memberName == null || valueStr == null)
            return "enum_name, member_name, and value are required";

        AtomicBoolean success = new AtomicBoolean(false);
        StringBuilder result = new StringBuilder();

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Add member to enum " + enumName);
                try {
                    DataTypeManager dtm = program.getDataTypeManager();
                    DataType dt = findDataTypeByNameInAllCategories(dtm, enumName);
                    if (dt == null || !(dt instanceof ghidra.program.model.data.Enum)) {
                        result.append("Enum not found: ").append(enumName);
                        return;
                    }
                    ghidra.program.model.data.Enum enumDt = (ghidra.program.model.data.Enum) dt;
                    long value = Long.decode(valueStr);
                    enumDt.add(memberName, value);
                    result.append("Added ").append(memberName).append(" = ").append(valueStr)
                          .append(" to ").append(enumName);
                    success.set(true);
                } catch (Exception e) {
                    result.append("Error adding enum member: ").append(e.getMessage());
                    Msg.error(this, "Error adding enum member", e);
                } finally {
                    program.endTransaction(tx, success.get());
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed on Swing thread: " + e.getMessage();
        }
        return result.toString();
    }

    private String applyDataTypeAtAddress(String addressStr, String typeName) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || typeName == null) return "address and type_name are required";

        AtomicBoolean success = new AtomicBoolean(false);
        StringBuilder result = new StringBuilder();

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Apply data type at " + addressStr);
                try {
                    DataTypeManager dtm = program.getDataTypeManager();
                    Address addr = program.getAddressFactory().getAddress(addressStr);
                    DataType dt = findDataTypeByNameInAllCategories(dtm, typeName);
                    if (dt == null) {
                        dt = resolveDataType(dtm, typeName);
                    }
                    if (dt == null) {
                        result.append("Data type not found: ").append(typeName);
                        return;
                    }
                    program.getListing().clearCodeUnits(addr, addr.add(dt.getLength() - 1), false);
                    program.getListing().createData(addr, dt);
                    result.append("Applied ").append(dt.getPathName()).append(" at ").append(addressStr);
                    success.set(true);
                } catch (Exception e) {
                    result.append("Error applying data type: ").append(e.getMessage());
                    Msg.error(this, "Error applying data type", e);
                } finally {
                    program.endTransaction(tx, success.get());
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed on Swing thread: " + e.getMessage();
        }
        return result.toString();
    }

    // ----------------------------------------------------------------------------------
    // Call graph: callers, callees, and combined call graph
    // ----------------------------------------------------------------------------------

    private String getCallGraph(String functionName, int maxDepth) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (functionName == null || functionName.isEmpty()) return "Function name is required";

        Function root = findFunctionByName(program, functionName);
        if (root == null) return "Function not found: " + functionName;

        StringBuilder sb = new StringBuilder();
        sb.append("Call graph for: ").append(functionName).append(" @ ").append(root.getEntryPoint()).append("\n\n");

        sb.append("=== CALLERS (who calls this) ===\n");
        Set<String> visited = new HashSet<>();
        buildCallerTree(program, root, 0, maxDepth, sb, visited);

        sb.append("\n=== CALLEES (what this calls) ===\n");
        visited.clear();
        buildCalleeTree(program, root, 0, maxDepth, sb, visited);

        return sb.toString();
    }

    private String getCallers(String functionName, int maxDepth) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (functionName == null || functionName.isEmpty()) return "Function name is required";

        Function root = findFunctionByName(program, functionName);
        if (root == null) return "Function not found: " + functionName;

        StringBuilder sb = new StringBuilder();
        sb.append("Callers of: ").append(functionName).append("\n");
        Set<String> visited = new HashSet<>();
        buildCallerTree(program, root, 0, maxDepth, sb, visited);
        return sb.toString();
    }

    private String getCallees(String functionName, int maxDepth) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (functionName == null || functionName.isEmpty()) return "Function name is required";

        Function root = findFunctionByName(program, functionName);
        if (root == null) return "Function not found: " + functionName;

        StringBuilder sb = new StringBuilder();
        sb.append("Callees of: ").append(functionName).append("\n");
        Set<String> visited = new HashSet<>();
        buildCalleeTree(program, root, 0, maxDepth, sb, visited);
        return sb.toString();
    }

    private void buildCallerTree(Program program, Function func, int depth, int maxDepth,
                                  StringBuilder sb, Set<String> visited) {
        if (depth >= maxDepth) return;
        String key = func.getEntryPoint().toString();
        if (visited.contains(key)) {
            sb.append("  ".repeat(depth + 1)).append("(recursive: ").append(func.getName()).append(")\n");
            return;
        }
        visited.add(key);

        ReferenceManager refMgr = program.getReferenceManager();
        ReferenceIterator refs = refMgr.getReferencesTo(func.getEntryPoint());
        Set<Function> callers = new LinkedHashSet<>();
        while (refs.hasNext()) {
            Reference ref = refs.next();
            if (ref.getReferenceType().isCall()) {
                Function caller = program.getFunctionManager().getFunctionContaining(ref.getFromAddress());
                if (caller != null && !caller.equals(func)) {
                    callers.add(caller);
                }
            }
        }

        for (Function caller : callers) {
            sb.append("  ".repeat(depth + 1)).append(caller.getName())
              .append(" @ ").append(caller.getEntryPoint()).append("\n");
            buildCallerTree(program, caller, depth + 1, maxDepth, sb, visited);
        }
    }

    private void buildCalleeTree(Program program, Function func, int depth, int maxDepth,
                                  StringBuilder sb, Set<String> visited) {
        if (depth >= maxDepth) return;
        String key = func.getEntryPoint().toString();
        if (visited.contains(key)) {
            sb.append("  ".repeat(depth + 1)).append("(recursive: ").append(func.getName()).append(")\n");
            return;
        }
        visited.add(key);

        Set<Function> callees = func.getCalledFunctions(new ConsoleTaskMonitor());
        for (Function callee : callees) {
            sb.append("  ".repeat(depth + 1)).append(callee.getName())
              .append(" @ ").append(callee.getEntryPoint()).append("\n");
            buildCalleeTree(program, callee, depth + 1, maxDepth, sb, visited);
        }
    }

    private Function findFunctionByName(Program program, String name) {
        for (Function f : program.getFunctionManager().getFunctions(true)) {
            if (f.getName().equals(name)) return f;
        }
        return null;
    }

    // ----------------------------------------------------------------------------------
    // Patch / binary editing
    // ----------------------------------------------------------------------------------

    private String patchBytes(String addressStr, String hexBytes) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || hexBytes == null) return "address and bytes are required";

        AtomicBoolean success = new AtomicBoolean(false);
        StringBuilder result = new StringBuilder();

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Patch bytes at " + addressStr);
                try {
                    Address addr = program.getAddressFactory().getAddress(addressStr);
                    String cleaned = hexBytes.replaceAll("\\s+", "");
                    if (cleaned.length() % 2 != 0) {
                        result.append("Error: odd number of hex characters");
                        return;
                    }
                    byte[] bytes = new byte[cleaned.length() / 2];
                    for (int i = 0; i < bytes.length; i++) {
                        bytes[i] = (byte) Integer.parseInt(cleaned.substring(i * 2, i * 2 + 2), 16);
                    }

                    // Read original bytes for display
                    byte[] original = new byte[bytes.length];
                    program.getMemory().getBytes(addr, original);

                    program.getMemory().setBytes(addr, bytes);

                    StringBuilder origHex = new StringBuilder();
                    StringBuilder newHex = new StringBuilder();
                    for (int i = 0; i < bytes.length; i++) {
                        origHex.append(String.format("%02X ", original[i] & 0xFF));
                        newHex.append(String.format("%02X ", bytes[i] & 0xFF));
                    }
                    result.append(String.format("Patched %d byte(s) at %s\nOriginal: %s\nNew:      %s",
                        bytes.length, addr, origHex.toString().trim(), newHex.toString().trim()));
                    success.set(true);
                } catch (Exception e) {
                    result.append("Error patching bytes: ").append(e.getMessage());
                    Msg.error(this, "Error patching bytes", e);
                } finally {
                    program.endTransaction(tx, success.get());
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed on Swing thread: " + e.getMessage();
        }
        return result.toString();
    }

    private String readBytes(String addressStr, int length) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null) return "Address is required";
        if (length <= 0 || length > 4096) return "Length must be between 1 and 4096";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            byte[] bytes = new byte[length];
            int read = program.getMemory().getBytes(addr, bytes);

            StringBuilder hexLine = new StringBuilder();
            StringBuilder asciiLine = new StringBuilder();
            StringBuilder result = new StringBuilder();
            result.append(String.format("Reading %d bytes at %s:\n\n", read, addr));

            for (int i = 0; i < read; i++) {
                if (i > 0 && i % 16 == 0) {
                    result.append(String.format("  %s  |%s|\n", hexLine, asciiLine));
                    hexLine.setLength(0);
                    asciiLine.setLength(0);
                }
                if (i % 16 == 0) {
                    result.append(String.format("%s: ", addr.add(i)));
                }
                hexLine.append(String.format("%02X ", bytes[i] & 0xFF));
                char c = (char)(bytes[i] & 0xFF);
                char display;
                if (c >= 32 && c < 127) {
                    display = c;
                } else {
                    display = '.';
                }
                asciiLine.append(display);
            }
            // flush last line; pad hex to 48 chars (16 * 3)
            if (hexLine.length() > 0) {
                while (hexLine.length() < 48) {
                    hexLine.append(' ');
                }
                result.append(String.format("  %s  |%s|\n", hexLine, asciiLine));
            }

            return result.toString();
        } catch (Exception e) {
            return "Error reading bytes: " + e.getMessage();
        }
    }

    private String assembleInstruction(String addressStr, String instruction) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || instruction == null) return "address and instruction are required";

        AtomicBoolean success = new AtomicBoolean(false);
        StringBuilder result = new StringBuilder();

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Assemble instruction at " + addressStr);
                try {
                    Address addr = program.getAddressFactory().getAddress(addressStr);
                    ghidra.app.plugin.assembler.Assembler assembler =
                        ghidra.app.plugin.assembler.Assemblers.getAssembler(program);

                    byte[] assembled = assembler.assembleLine(addr, instruction);
                    if (assembled == null || assembled.length == 0) {
                        result.append("Error: assembler returned no bytes for: ").append(instruction);
                        return;
                    }

                    // capture old instruction for display
                    Instruction oldInstr = program.getListing().getInstructionAt(addr);
                    String oldMnemonic;
                    if (oldInstr != null) {
                        oldMnemonic = oldInstr.toString();
                    } else {
                        oldMnemonic = "(no instruction)";
                    }

                    program.getMemory().setBytes(addr, assembled);

                    // clear and re-disassemble at the patch site
                    program.getListing().clearCodeUnits(addr, addr.add(assembled.length - 1), false);
                    ghidra.app.cmd.disassemble.DisassembleCommand cmd =
                        new ghidra.app.cmd.disassemble.DisassembleCommand(addr, null, true);
                    cmd.applyTo(program, new ConsoleTaskMonitor());

                    StringBuilder hexStr = new StringBuilder();
                    for (byte b : assembled) {
                        hexStr.append(String.format("%02X ", b & 0xFF));
                    }

                    result.append(String.format("Assembled at %s:\n  Old: %s\n  New: %s\n  Bytes: %s",
                        addr, oldMnemonic, instruction, hexStr.toString().trim()));
                    success.set(true);
                } catch (Exception e) {
                    result.append("Error assembling: ").append(e.getMessage());
                    Msg.error(this, "Error assembling instruction", e);
                } finally {
                    program.endTransaction(tx, success.get());
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed on Swing thread: " + e.getMessage();
        }
        return result.toString();
    }

    // ----------------------------------------------------------------------------------
    // Reanalysis
    // ----------------------------------------------------------------------------------

    private String triggerReanalysis(String startAddrStr, String endAddrStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);

            if (startAddrStr != null && !startAddrStr.isEmpty() &&
                endAddrStr != null && !endAddrStr.isEmpty()) {
                Address start = program.getAddressFactory().getAddress(startAddrStr);
                Address end = program.getAddressFactory().getAddress(endAddrStr);
                ghidra.program.model.address.AddressSet addrSet =
                    new ghidra.program.model.address.AddressSet(start, end);
                mgr.reAnalyzeAll(addrSet);
                return String.format("Reanalysis triggered for range %s - %s", start, end);
            } else {
                mgr.reAnalyzeAll(program.getMemory());
                return "Full reanalysis triggered for entire program";
            }
        } catch (Exception e) {
            return "Error triggering reanalysis: " + e.getMessage();
        }
    }

    private String getAnalysisStatus() {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
            boolean analyzing = mgr.isAnalyzing();

            String analyzingStr;
            if (analyzing) {
                analyzingStr = "YES (in progress)";
            } else {
                analyzingStr = "NO (idle)";
            }

            StringBuilder sb = new StringBuilder();
            sb.append("Program: ").append(program.getName()).append("\n");
            sb.append("Analyzing: ").append(analyzingStr).append("\n");
            sb.append("Functions: ").append(program.getFunctionManager().getFunctionCount()).append("\n");
            sb.append("Symbols: ").append(program.getSymbolTable().getNumSymbols()).append("\n");

            long totalBytes = 0;
            int blocks = 0;
            for (MemoryBlock block : program.getMemory().getBlocks()) {
                totalBytes += block.getSize();
                blocks++;
            }
            sb.append("Memory blocks: ").append(blocks).append("\n");
            sb.append("Total memory: ").append(totalBytes).append(" bytes\n");

            return sb.toString();
        } catch (Exception e) {
            return "Error getting analysis status: " + e.getMessage();
        }
    }

    // Symbol and function creation: recover from missed or wrong analysis

    private String createFunctionAt(String addressStr, String name) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || addressStr.isEmpty()) return "address is required";

        AtomicBoolean success = new AtomicBoolean(false);
        StringBuilder result = new StringBuilder();

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Create function at " + addressStr);
                try {
                    Address addr = program.getAddressFactory().getAddress(addressStr);
                    Function existing = program.getFunctionManager().getFunctionAt(addr);
                    if (existing != null) {
                        result.append("Function already exists at ").append(addr)
                              .append(": ").append(existing.getName());
                        return;
                    }

                    ghidra.app.cmd.function.CreateFunctionCmd cmd =
                        new ghidra.app.cmd.function.CreateFunctionCmd(name, addr, null,
                            SourceType.USER_DEFINED);
                    if (cmd.applyTo(program)) {
                        Function created = program.getFunctionManager().getFunctionAt(addr);
                        result.append("Created function ")
                              .append(created != null ? created.getName() : "(unknown)")
                              .append(" at ").append(addr);
                        success.set(true);
                    } else {
                        result.append("Failed to create function: ").append(cmd.getStatusMsg());
                    }
                } catch (Exception e) {
                    result.append("Error creating function: ").append(e.getMessage());
                    Msg.error(this, "Error creating function", e);
                } finally {
                    program.endTransaction(tx, success.get());
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed on Swing thread: " + e.getMessage();
        }
        return result.toString();
    }

    private String deleteFunctionAt(String addressStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || addressStr.isEmpty()) return "address is required";

        AtomicBoolean success = new AtomicBoolean(false);
        StringBuilder result = new StringBuilder();

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Delete function at " + addressStr);
                try {
                    Address addr = program.getAddressFactory().getAddress(addressStr);
                    Function func = program.getFunctionManager().getFunctionAt(addr);
                    if (func == null) {
                        result.append("No function at ").append(addr);
                        return;
                    }
                    String funcName = func.getName();
                    ghidra.app.cmd.function.DeleteFunctionCmd cmd =
                        new ghidra.app.cmd.function.DeleteFunctionCmd(addr);
                    if (cmd.applyTo(program)) {
                        result.append("Deleted function ").append(funcName).append(" at ").append(addr);
                        success.set(true);
                    } else {
                        result.append("Failed to delete function: ").append(cmd.getStatusMsg());
                    }
                } catch (Exception e) {
                    result.append("Error deleting function: ").append(e.getMessage());
                    Msg.error(this, "Error deleting function", e);
                } finally {
                    program.endTransaction(tx, success.get());
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed on Swing thread: " + e.getMessage();
        }
        return result.toString();
    }

    private String createLabelAt(String addressStr, String name) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || addressStr.isEmpty()) return "address is required";
        if (name == null || name.isEmpty()) return "name is required";

        AtomicBoolean success = new AtomicBoolean(false);
        StringBuilder result = new StringBuilder();

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Create label " + name);
                try {
                    Address addr = program.getAddressFactory().getAddress(addressStr);
                    program.getSymbolTable().createLabel(addr, name, SourceType.USER_DEFINED);
                    result.append("Created label ").append(name).append(" at ").append(addr);
                    success.set(true);
                } catch (Exception e) {
                    result.append("Error creating label: ").append(e.getMessage());
                    Msg.error(this, "Error creating label", e);
                } finally {
                    program.endTransaction(tx, success.get());
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed on Swing thread: " + e.getMessage();
        }
        return result.toString();
    }

    private String undefineRange(String addressStr, int length) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || addressStr.isEmpty()) return "address is required";
        if (length < 1) return "length must be at least 1";

        AtomicBoolean success = new AtomicBoolean(false);
        StringBuilder result = new StringBuilder();

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Undefine at " + addressStr);
                try {
                    Address start = program.getAddressFactory().getAddress(addressStr);
                    Address end = start.add(length - 1);
                    program.getListing().clearCodeUnits(start, end, false);
                    result.append(String.format("Cleared %d byte(s) from %s to %s", length, start, end));
                    success.set(true);
                } catch (Exception e) {
                    result.append("Error undefining range: ").append(e.getMessage());
                    Msg.error(this, "Error undefining range", e);
                } finally {
                    program.endTransaction(tx, success.get());
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed on Swing thread: " + e.getMessage();
        }
        return result.toString();
    }

    private String disassembleAt(String addressStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || addressStr.isEmpty()) return "address is required";

        AtomicBoolean success = new AtomicBoolean(false);
        StringBuilder result = new StringBuilder();

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Disassemble at " + addressStr);
                try {
                    Address addr = program.getAddressFactory().getAddress(addressStr);
                    ghidra.app.cmd.disassemble.DisassembleCommand cmd =
                        new ghidra.app.cmd.disassemble.DisassembleCommand(addr, null, true);
                    if (cmd.applyTo(program, TaskMonitor.DUMMY)) {
                        long count = cmd.getDisassembledAddressSet() != null
                            ? cmd.getDisassembledAddressSet().getNumAddresses() : 0;
                        result.append(String.format("Disassembled %d byte(s) starting at %s", count, addr));
                        success.set(true);
                    } else {
                        result.append("Disassembly failed: ").append(cmd.getStatusMsg());
                    }
                } catch (Exception e) {
                    result.append("Error disassembling: ").append(e.getMessage());
                    Msg.error(this, "Error disassembling", e);
                } finally {
                    program.endTransaction(tx, success.get());
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed on Swing thread: " + e.getMessage();
        }
        return result.toString();
    }

    // Persistence: without saveProgram() every edit is lost when Ghidra exits

    private String saveProgram() {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        StringBuilder result = new StringBuilder();
        try {
            SwingUtilities.invokeAndWait(() -> {
                try {
                    ghidra.framework.model.DomainFile df = program.getDomainFile();
                    if (df == null) {
                        result.append("Program has no associated project file");
                        return;
                    }
                    if (!program.isChanged()) {
                        result.append("No unsaved changes in ").append(program.getName());
                        return;
                    }
                    df.save(TaskMonitor.DUMMY);
                    result.append("Saved ").append(program.getName()).append(" to ").append(df.getPathname());
                } catch (Exception e) {
                    result.append("Error saving program: ").append(e.getMessage());
                    Msg.error(this, "Error saving program", e);
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed on Swing thread: " + e.getMessage();
        }
        return result.toString();
    }

    private String undoChanges(int steps) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (steps < 1) return "steps must be at least 1";

        StringBuilder result = new StringBuilder();
        try {
            SwingUtilities.invokeAndWait(() -> {
                try {
                    int done = 0;
                    for (int i = 0; i < steps; i++) {
                        if (!program.canUndo()) break;
                        String name = program.getUndoName();
                        program.undo();
                        result.append("Undid: ").append(name).append("\n");
                        done++;
                    }
                    if (done == 0) {
                        result.append("Nothing to undo");
                    }
                } catch (Exception e) {
                    result.append("Error undoing: ").append(e.getMessage());
                    Msg.error(this, "Error undoing", e);
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed on Swing thread: " + e.getMessage();
        }
        return result.toString().trim();
    }

    private String redoChanges(int steps) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (steps < 1) return "steps must be at least 1";

        StringBuilder result = new StringBuilder();
        try {
            SwingUtilities.invokeAndWait(() -> {
                try {
                    int done = 0;
                    for (int i = 0; i < steps; i++) {
                        if (!program.canRedo()) break;
                        String name = program.getRedoName();
                        program.redo();
                        result.append("Redid: ").append(name).append("\n");
                        done++;
                    }
                    if (done == 0) {
                        result.append("Nothing to redo");
                    }
                } catch (Exception e) {
                    result.append("Error redoing: ").append(e.getMessage());
                    Msg.error(this, "Error redoing", e);
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed on Swing thread: " + e.getMessage();
        }
        return result.toString().trim();
    }

    // Deep search: reaches past function names into code and operands

    private String searchDecompiled(String pattern, int maxFunctions, int maxResults,
                                    boolean caseSensitive) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (pattern == null || pattern.isEmpty()) return "pattern is required";

        java.util.regex.Pattern regex;
        try {
            regex = caseSensitive
                ? java.util.regex.Pattern.compile(pattern)
                : java.util.regex.Pattern.compile(pattern, java.util.regex.Pattern.CASE_INSENSITIVE);
        } catch (Exception e) {
            return "Invalid pattern: " + e.getMessage();
        }

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(program);

        List<String> results = new ArrayList<>();
        int decompiled = 0;
        try {
            for (Function func : program.getFunctionManager().getFunctions(true)) {
                if (decompiled >= maxFunctions || results.size() >= maxResults) break;
                decompiled++;
                try {
                    DecompileResults dr = decomp.decompileFunction(func, 30, new ConsoleTaskMonitor());
                    if (dr == null || !dr.decompileCompleted()) continue;
                    String code = dr.getDecompiledFunction().getC();
                    for (String line : code.split("\n")) {
                        if (regex.matcher(line).find()) {
                            results.add(String.format("%s @ %s: %s",
                                func.getName(), func.getEntryPoint(), line.trim()));
                            if (results.size() >= maxResults) break;
                        }
                    }
                } catch (Exception e) {
                    // skip functions that fail to decompile
                }
            }
        } finally {
            decomp.dispose();
        }

        if (results.isEmpty()) {
            return String.format("No matches for '%s' in %d decompiled function(s)", pattern, decompiled);
        }
        results.add(0, String.format("%d match(es) across %d decompiled function(s):",
            results.size(), decompiled));
        return String.join("\n", results);
    }

    private String searchInstructions(String pattern, int maxResults, boolean caseSensitive) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (pattern == null || pattern.isEmpty()) return "pattern is required";

        java.util.regex.Pattern regex;
        try {
            regex = caseSensitive
                ? java.util.regex.Pattern.compile(pattern)
                : java.util.regex.Pattern.compile(pattern, java.util.regex.Pattern.CASE_INSENSITIVE);
        } catch (Exception e) {
            return "Invalid pattern: " + e.getMessage();
        }

        List<String> results = new ArrayList<>();
        for (Instruction instr : program.getListing().getInstructions(true)) {
            if (results.size() >= maxResults) break;
            String text = instr.toString();
            if (regex.matcher(text).find()) {
                Function func = program.getFunctionManager().getFunctionContaining(instr.getAddress());
                results.add(String.format("%s: %s%s", instr.getAddress(), text,
                    func != null ? "  [" + func.getName() + "]" : ""));
            }
        }

        if (results.isEmpty()) return "No instructions matching '" + pattern + "'";
        results.add(0, String.format("%d matching instruction(s):", results.size()));
        return String.join("\n", results);
    }

    private String searchScalars(String valueStr, int maxResults) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (valueStr == null || valueStr.isEmpty()) return "value is required";

        long target;
        try {
            String cleaned = valueStr.trim();
            target = cleaned.toLowerCase().startsWith("0x")
                ? Long.parseLong(cleaned.substring(2), 16)
                : Long.parseLong(cleaned);
        } catch (NumberFormatException e) {
            return "Invalid value: " + valueStr;
        }

        List<String> results = new ArrayList<>();
        for (Instruction instr : program.getListing().getInstructions(true)) {
            if (results.size() >= maxResults) break;
            for (int i = 0; i < instr.getNumOperands(); i++) {
                ghidra.program.model.scalar.Scalar scalar = instr.getScalar(i);
                if (scalar != null && scalar.getUnsignedValue() == target) {
                    Function func = program.getFunctionManager().getFunctionContaining(instr.getAddress());
                    results.add(String.format("%s: %s  (operand %d)%s",
                        instr.getAddress(), instr.toString(), i,
                        func != null ? "  [" + func.getName() + "]" : ""));
                    break;
                }
            }
        }

        if (results.isEmpty()) return String.format("No instructions using scalar %s", valueStr);
        results.add(0, String.format("%d instruction(s) using %s:", results.size(), valueStr));
        return String.join("\n", results);
    }

    // Program selection: every endpoint acts on ProgramManager's current program

    private String listOpenPrograms() {
        ProgramManager pm = tool.getService(ProgramManager.class);
        if (pm == null) return "ProgramManager service not available";

        Program[] open = pm.getAllOpenPrograms();
        if (open == null || open.length == 0) return "No programs open";

        Program current = pm.getCurrentProgram();
        List<String> lines = new ArrayList<>();
        for (Program p : open) {
            ghidra.framework.model.DomainFile df = p.getDomainFile();
            lines.add(String.format("%s%s%s",
                p == current ? "* " : "  ",
                p.getName(),
                df != null ? "  (" + df.getPathname() + ")" : ""));
        }
        lines.add(0, "Open programs (* = active):");
        return String.join("\n", lines);
    }

    private String selectProgram(String name) {
        if (name == null || name.isEmpty()) return "name is required";
        ProgramManager pm = tool.getService(ProgramManager.class);
        if (pm == null) return "ProgramManager service not available";

        Program[] open = pm.getAllOpenPrograms();
        if (open == null || open.length == 0) return "No programs open";

        Program match = null;
        for (Program p : open) {
            ghidra.framework.model.DomainFile df = p.getDomainFile();
            if (name.equals(p.getName()) || (df != null && name.equals(df.getPathname()))) {
                match = p;
                break;
            }
        }
        if (match == null) return "No open program named " + name;

        final Program target = match;
        StringBuilder result = new StringBuilder();
        try {
            SwingUtilities.invokeAndWait(() -> {
                pm.setCurrentProgram(target);
                result.append("Active program is now ").append(target.getName());
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed on Swing thread: " + e.getMessage();
        }
        return result.toString();
    }

    private String openProgram(String path) {
        if (path == null || path.isEmpty()) return "path is required";
        ProgramManager pm = tool.getService(ProgramManager.class);
        if (pm == null) return "ProgramManager service not available";

        StringBuilder result = new StringBuilder();
        try {
            SwingUtilities.invokeAndWait(() -> {
                try {
                    ghidra.framework.model.Project project = tool.getProject();
                    if (project == null) {
                        result.append("No active project");
                        return;
                    }
                    ghidra.framework.model.DomainFile df =
                        project.getProjectData().getFile(path);
                    if (df == null) {
                        result.append("No file at project path ").append(path);
                        return;
                    }
                    Program opened = pm.openProgram(df);
                    if (opened == null) {
                        result.append("Failed to open ").append(path);
                        return;
                    }
                    pm.setCurrentProgram(opened);
                    result.append("Opened and activated ").append(opened.getName());
                } catch (Exception e) {
                    result.append("Error opening program: ").append(e.getMessage());
                    Msg.error(this, "Error opening program", e);
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed on Swing thread: " + e.getMessage();
        }
        return result.toString();
    }

    @Override
    public void dispose() {
        if (server != null) {
            Msg.info(this, "Stopping GhidraMCP HTTP server...");
            server.stop(1); // Stop with a small delay (e.g., 1 second) for connections to finish
            server = null; // Nullify the reference
            Msg.info(this, "GhidraMCP HTTP server stopped.");
        }
        super.dispose();
    }
}
