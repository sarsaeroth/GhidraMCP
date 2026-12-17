package com.lauriewired.ghidramcp.core;

import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.functionAt;
import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.functionByName;
import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.parseAddress;
import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.ref;
import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.resolveDataType;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import com.lauriewired.ghidramcp.core.ExtModel.*;
import com.lauriewired.ghidramcp.core.GhidraAnalysisService.WriteExecutor;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.plugin.assembler.Assembler;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.EnumDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Union;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/**
 * The fork's operations beyond {@link GhidraAnalysisService}: search, data types, call graphs,
 * patching, code-unit edits, analysis control and undo history. Like that class it works on an
 * explicitly supplied program and has no GUI dependency.
 */
public class ExtendedAnalysisService {

	/** Prefix of every transaction MCP makes; the undo list shows it, and undo scopes by it. */
	public static final String TX_PREFIX = "MCP: ";

	public static final int MAX_PATCH_LENGTH = 4096;
	public static final int MAX_CALL_GRAPH_DEPTH = 6;
	public static final int MAX_CALL_GRAPH_EDGES = 2000;
	public static final int MAX_DECOMPILE_SEARCH_FUNCTIONS = 1000;
	public static final int SEARCH_DECOMPILE_TIMEOUT_SECONDS = 30;

	@FunctionalInterface
	private interface WriteAction<T> {
		T run() throws Exception;
	}

	private final WriteExecutor writeExecutor;

	public ExtendedAnalysisService(WriteExecutor writeExecutor) {
		this.writeExecutor = writeExecutor;
	}

	// ------------------------------------------------------------------------------------------
	// Search
	// ------------------------------------------------------------------------------------------

	/**
	 * Finds a byte pattern such as "48 8b 05 ?? ?? ?? ??" ('??' or '?' matches any byte).
	 */
	public Matches<MemoryMatch> searchMemory(Program program, String pattern, String start,
			String end, int offset, int limit, TaskMonitor monitor) {
		byte[][] parsed = parseBytePattern(pattern);
		byte[] bytes = parsed[0];
		byte[] mask = parsed[1];
		Address from = start == null || start.isBlank() ? program.getMinAddress()
				: parseAddress(program, start);
		Address to = end == null || end.isBlank() ? program.getMaxAddress()
				: parseAddress(program, end);
		Memory memory = program.getMemory();
		Window<MemoryMatch> window = new Window<>(offset, limit);
		Address cursor = from;
		while (cursor != null && cursor.compareTo(to) <= 0 && !window.full()) {
			Address found = memory.findBytes(cursor, to, bytes, mask, true, monitor);
			if (found == null) {
				break;
			}
			window.offer(() -> new MemoryMatch(found.toString(), readHex(memory, found,
				bytes.length), refOrNull(program.getFunctionManager().getFunctionContaining(found))));
			cursor = next(found);
		}
		return window.build();
	}

	/** Searches the text of disassembled instructions, e.g. "CALL.*Crypt". */
	public Matches<InstructionMatch> searchInstructions(Program program, String regex,
			boolean caseSensitive, int offset, int limit) {
		Pattern p = compile(regex, caseSensitive);
		Window<InstructionMatch> window = new Window<>(offset, limit);
		FunctionManager fm = program.getFunctionManager();
		InstructionIterator it = program.getListing().getInstructions(true);
		while (it.hasNext() && !window.full()) {
			Instruction ins = it.next();
			String text = ins.toString();
			if (p.matcher(text).find()) {
				window.offer(() -> new InstructionMatch(ins.getAddress().toString(), text,
					refOrNull(fm.getFunctionContaining(ins.getAddress()))));
			}
		}
		return window.build();
	}

	/** Finds instructions with a scalar operand equal to value (decimal or 0x hex). */
	public Matches<InstructionMatch> searchScalars(Program program, String value, int offset,
			int limit) {
		long target = parseLong(value, "value");
		Window<InstructionMatch> window = new Window<>(offset, limit);
		FunctionManager fm = program.getFunctionManager();
		InstructionIterator it = program.getListing().getInstructions(true);
		while (it.hasNext() && !window.full()) {
			Instruction ins = it.next();
			if (hasScalar(ins, target)) {
				window.offer(() -> new InstructionMatch(ins.getAddress().toString(),
					ins.toString(), refOrNull(fm.getFunctionContaining(ins.getAddress()))));
			}
		}
		return window.build();
	}

	/**
	 * Decompiles functions in address order, starting at the function_offset'th function, and
	 * returns lines matching a regex. Decompiling is slow, so each call covers at most
	 * maxFunctions functions; continue with nextFunctionOffset.
	 */
	public DecompiledSearch searchDecompiled(Program program, String regex, boolean caseSensitive,
			int functionOffset, int maxFunctions, int maxResults, TaskMonitor monitor) {
		Pattern p = compile(regex, caseSensitive);
		int budget = Math.max(1, Math.min(maxFunctions, MAX_DECOMPILE_SEARCH_FUNCTIONS));
		int resultCap = Page.clampLimit(maxResults);
		List<DecompiledMatch> matches = new ArrayList<>();
		List<String> failures = new ArrayList<>();
		int index = 0;
		int searched = 0;
		boolean truncated = false;
		Integer next = null;
		DecompInterface decomp = new DecompInterface();
		try {
			if (!decomp.openProgram(program)) {
				throw McpException.decompileFailed(
					"Decompiler could not open program: " + decomp.getLastMessage());
			}
			for (Function f : program.getFunctionManager().getFunctions(true)) {
				if (f.isExternal() || f.isThunk()) {
					continue;
				}
				if (index++ < functionOffset) {
					continue;
				}
				if (searched == budget || truncated) {
					next = index - 1;
					break;
				}
				searched++;
				DecompileResults results =
					decomp.decompileFunction(f, SEARCH_DECOMPILE_TIMEOUT_SECONDS, monitor);
				if (results == null || !results.decompileCompleted() ||
					results.getDecompiledFunction() == null) {
					failures.add(f.getName(true) + " @ " + f.getEntryPoint());
					continue;
				}
				String[] lines = results.getDecompiledFunction().getC().split("\n");
				for (int i = 0; i < lines.length; i++) {
					if (p.matcher(lines[i]).find()) {
						if (matches.size() == resultCap) {
							truncated = true;
							break;
						}
						matches.add(new DecompiledMatch(ref(f), i + 1, lines[i].strip()));
					}
				}
			}
		}
		finally {
			decomp.dispose();
		}
		return new DecompiledSearch(matches, searched, next, truncated, failures);
	}

	// ------------------------------------------------------------------------------------------
	// Data types
	// ------------------------------------------------------------------------------------------

	public Page<DataTypeRef> listDataTypes(Program program, String category, String filter,
			int offset, int limit) {
		String prefix = category == null || category.isBlank() ? null : categoryPath(category)
				.getPath();
		String needle = filter == null || filter.isBlank() ? null
				: filter.toLowerCase(Locale.ROOT);
		Page.Builder<DataTypeRef> page = new Page.Builder<>(offset, limit);
		Iterator<DataType> it = program.getDataTypeManager().getAllDataTypes();
		while (it.hasNext()) {
			DataType dt = it.next();
			if (prefix != null && !dt.getCategoryPath().getPath().startsWith(prefix)) {
				continue;
			}
			if (needle != null && !dt.getName().toLowerCase(Locale.ROOT).contains(needle)) {
				continue;
			}
			page.offer(() -> typeRef(dt));
		}
		return page.build();
	}

	public DataTypeInfo getDataType(Program program, String name) {
		return typeInfo(resolveDataType(program, name));
	}

	public DataTypeRef createStruct(Program program, String name, String category, int size) {
		requireName(name, "name");
		if (size < 0) {
			throw McpException.invalidParameter("size must be >= 0");
		}
		DataTypeManager dtm = program.getDataTypeManager();
		CategoryPath path = categoryPath(category);
		requireAbsent(dtm, path, name);
		return write(program, "Create struct " + name, () -> typeRef(dtm.addDataType(
			new StructureDataType(path, name, size, dtm), DataTypeConflictHandler.DEFAULT_HANDLER)));
	}

	public DataTypeRef createEnum(Program program, String name, String category, int size) {
		requireName(name, "name");
		if (size != 1 && size != 2 && size != 4 && size != 8) {
			throw McpException.invalidParameter("size must be 1, 2, 4 or 8 (got " + size + ")");
		}
		DataTypeManager dtm = program.getDataTypeManager();
		CategoryPath path = categoryPath(category);
		requireAbsent(dtm, path, name);
		return write(program, "Create enum " + name, () -> typeRef(dtm.addDataType(
			new EnumDataType(path, name, size, dtm), DataTypeConflictHandler.DEFAULT_HANDLER)));
	}

	/**
	 * Adds a field to a struct. With offset < 0 the field is appended; otherwise it replaces
	 * whatever is at that offset, growing the struct if the field extends past its end.
	 */
	public DataTypeInfo addStructField(Program program, String structName, String fieldName,
			String fieldType, int offset, String comment) {
		DataType target = resolveDataType(program, structName);
		if (!(target instanceof Structure struct)) {
			throw McpException.invalidParameter(structName + " is a " + kind(target) +
				", not a struct");
		}
		DataType type = resolveDataType(program, fieldType);
		int length = type.getLength();
		if (length <= 0) {
			throw McpException.invalidParameter(
				fieldType + " has no fixed size and cannot be a struct field");
		}
		String name = fieldName == null || fieldName.isBlank() ? null : fieldName;
		String note = comment == null || comment.isBlank() ? null : comment;
		return write(program, "Add field to " + struct.getName(), () -> {
			if (offset < 0) {
				struct.add(type, length, name, note);
			}
			else {
				int overflow = offset + length - struct.getLength();
				if (overflow > 0) {
					struct.growStructure(overflow);
				}
				struct.replaceAtOffset(offset, type, length, name, note);
			}
			return typeInfo(struct);
		});
	}

	public DataTypeInfo addEnumMember(Program program, String enumName, String memberName,
			String value) {
		requireName(memberName, "member_name");
		long parsed = parseLong(value, "value");
		DataType target = resolveDataType(program, enumName);
		if (!(target instanceof ghidra.program.model.data.Enum en)) {
			throw McpException.invalidParameter(enumName + " is a " + kind(target) +
				", not an enum");
		}
		if (en.contains(memberName)) {
			throw McpException.conflict(enumName + " already has a member named " + memberName);
		}
		return write(program, "Add member to " + en.getName(), () -> {
			en.add(memberName, parsed);
			return typeInfo(en);
		});
	}

	/** Defines data of the given type at an address, clearing conflicting data. */
	public AppliedType applyDataType(Program program, String address, String typeName) {
		Address addr = parseAddress(program, address);
		DataType type = resolveDataType(program, typeName);
		return write(program, "Apply " + type.getName(), () -> {
			Data data = DataUtilities.createData(program, addr, type, -1,
				ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
			return new AppliedType(addr.toString(), data.getDataType().getDisplayName(),
				data.getLength());
		});
	}

	// ------------------------------------------------------------------------------------------
	// Call graph
	// ------------------------------------------------------------------------------------------

	/**
	 * Breadth-first call graph around a function. direction is "callers", "callees" or "both";
	 * each edge records how many hops it is from the root.
	 */
	public CallGraph getCallGraph(Program program, String name, String address,
			String direction, int depth, TaskMonitor monitor) {
		Function root = address != null && !address.isBlank() ? functionAt(program, address)
				: functionByName(program, name);
		String dir = direction == null || direction.isBlank() ? "both"
				: direction.toLowerCase(Locale.ROOT);
		if (!dir.equals("both") && !dir.equals("callers") && !dir.equals("callees")) {
			throw McpException.invalidParameter(
				"direction must be callers, callees or both (got '" + direction + "')");
		}
		int maxDepth = Math.max(1, Math.min(depth, MAX_CALL_GRAPH_DEPTH));
		List<CallEdge> edges = new ArrayList<>();
		boolean truncated = false;
		if (!dir.equals("callees")) {
			truncated |= walk(program, root, maxDepth, false, edges, monitor);
		}
		if (!dir.equals("callers")) {
			truncated |= walk(program, root, maxDepth, true, edges, monitor);
		}
		return new CallGraph(ref(root), dir, maxDepth, edges, truncated);
	}

	private static boolean walk(Program program, Function root, int maxDepth, boolean callees,
			List<CallEdge> edges, TaskMonitor monitor) {
		Set<Function> seen = new HashSet<>();
		seen.add(root);
		Deque<Function> frontier = new ArrayDeque<>();
		frontier.add(root);
		for (int level = 1; level <= maxDepth && !frontier.isEmpty(); level++) {
			Deque<Function> nextFrontier = new ArrayDeque<>();
			for (Function f : frontier) {
				Set<Function> neighbours = callees ? f.getCalledFunctions(monitor)
						: f.getCallingFunctions(monitor);
				for (Function n : neighbours) {
					if (edges.size() >= MAX_CALL_GRAPH_EDGES) {
						return true;
					}
					edges.add(callees ? new CallEdge(ref(f), ref(n), level)
							: new CallEdge(ref(n), ref(f), level));
					if (seen.add(n)) {
						nextFrontier.add(n);
					}
				}
			}
			frontier = nextFrontier;
		}
		return false;
	}

	// ------------------------------------------------------------------------------------------
	// Patching and code-unit edits
	// ------------------------------------------------------------------------------------------

	/**
	 * Writes bytes. Instructions overlapping the range are cleared first (Ghidra refuses to
	 * change bytes under an instruction) and the range is disassembled again afterwards.
	 */
	public Patched patchBytes(Program program, String address, String hex) {
		Address addr = parseAddress(program, address);
		byte[][] parsed = parseBytePattern(hex);
		for (byte m : parsed[1]) {
			if (m == 0) {
				throw McpException.invalidParameter("Wildcards are not allowed in patch bytes");
			}
		}
		byte[] bytes = parsed[0];
		if (bytes.length > MAX_PATCH_LENGTH) {
			throw McpException.invalidParameter(
				"At most " + MAX_PATCH_LENGTH + " bytes can be patched at once");
		}
		Address last = offsetAddress(addr, bytes.length - 1);
		Memory memory = program.getMemory();
		String old = readHex(memory, addr, bytes.length);
		return write(program, "Patch bytes at " + addr, () -> {
			Listing listing = program.getListing();
			Instruction first = listing.getInstructionContaining(addr);
			Address clearStart = first != null ? first.getAddress() : addr;
			boolean hadCode = listing.getInstructions(new AddressSet(clearStart, last), true)
					.hasNext();
			if (hadCode) {
				Instruction lastIns = listing.getInstructionContaining(last);
				Address clearEnd = lastIns != null ? lastIns.getMaxAddress() : last;
				listing.clearCodeUnits(clearStart, clearEnd, false);
			}
			memory.setBytes(addr, bytes);
			if (hadCode) {
				new DisassembleCommand(clearStart, null, true).applyTo(program);
			}
			return new Patched(addr.toString(), bytes.length, old, readHex(memory, addr,
				bytes.length));
		});
	}

	/** Assembles one or more instructions (separated by ';' or newlines) at an address. */
	public Assembled assemble(Program program, String address, String instructions) {
		Address addr = parseAddress(program, address);
		if (instructions == null || instructions.isBlank()) {
			throw McpException.missingParameter("instruction");
		}
		String[] lines = instructions.split("[;\n]");
		List<String> listing = new ArrayList<>();
		for (String line : lines) {
			if (!line.isBlank()) {
				listing.add(line.strip());
			}
		}
		return write(program, "Assemble at " + addr, () -> {
			Assembler assembler = Assemblers.getAssembler(program);
			InstructionIterator it;
			try {
				it = assembler.assemble(addr, listing.toArray(String[]::new));
			}
			catch (ghidra.app.plugin.assembler.AssemblySyntaxException |
					ghidra.app.plugin.assembler.AssemblySemanticException e) {
				throw McpException.invalidParameter("Could not assemble: " + e.getMessage());
			}
			List<String> result = new ArrayList<>();
			Address end = addr;
			while (it.hasNext()) {
				Instruction ins = it.next();
				result.add(ins.getAddress() + ": " + ins);
				end = ins.getMaxAddress();
			}
			int length = (int) (end.subtract(addr) + 1);
			return new Assembled(addr.toString(), readHex(program.getMemory(), addr, length),
				result);
		});
	}

	public Model.FunctionRef createFunction(Program program, String address, String name) {
		Address addr = parseAddress(program, address);
		Function existing = program.getFunctionManager().getFunctionAt(addr);
		if (existing != null) {
			throw McpException.conflict("A function already exists at " + addr + ": " +
				existing.getName(true));
		}
		String fname = name == null || name.isBlank() ? null : name;
		return write(program, "Create function at " + addr, () -> {
			CreateFunctionCmd cmd = new CreateFunctionCmd(fname, addr, null,
				fname != null ? SourceType.USER_DEFINED : SourceType.DEFAULT);
			if (!cmd.applyTo(program)) {
				throw McpException.failed("Could not create function: " + cmd.getStatusMsg());
			}
			return ref(cmd.getFunction());
		});
	}

	public Removed deleteFunction(Program program, String address) {
		Address addr = parseAddress(program, address);
		Function f = program.getFunctionManager().getFunctionAt(addr);
		if (f == null) {
			throw McpException.functionNotFound("starting at " + addr);
		}
		String name = f.getName(true);
		return write(program, "Delete function " + name, () -> {
			program.getFunctionManager().removeFunction(addr);
			return new Removed(addr.toString(), name);
		});
	}

	public LabelCreated createLabel(Program program, String address, String name) {
		requireName(name, "name");
		Address addr = parseAddress(program, address);
		return write(program, "Create label " + name, () -> {
			Symbol s = program.getSymbolTable().createLabel(addr, name, SourceType.USER_DEFINED);
			return new LabelCreated(addr.toString(), s.getName(true));
		});
	}

	/** Clears instructions and data over [address, address + length). */
	public Cleared undefine(Program program, String address, int length) {
		if (length < 1 || length > 0x100000) {
			throw McpException.invalidParameter("length must be between 1 and 1048576");
		}
		Address addr = parseAddress(program, address);
		Address end = offsetAddress(addr, length - 1);
		return write(program, "Undefine " + addr, () -> {
			program.getListing().clearCodeUnits(addr, end, false);
			return new Cleared(addr.toString(), end.toString());
		});
	}

	/** Disassembles at an address, following flow. */
	public Disassembled disassembleAt(Program program, String address) {
		Address addr = parseAddress(program, address);
		return write(program, "Disassemble at " + addr, () -> {
			DisassembleCommand cmd = new DisassembleCommand(addr, null, true);
			if (!cmd.applyTo(program) && cmd.getDisassembledAddressSet() == null) {
				throw McpException.failed("Disassembly failed: " + cmd.getStatusMsg());
			}
			long count = cmd.getDisassembledAddressSet() != null
					? cmd.getDisassembledAddressSet().getNumAddresses() : 0;
			return new Disassembled(addr.toString(), count);
		});
	}

	/**
	 * Undoes MCP's own changes. Stops at a change that was not made through MCP (the user's, in
	 * the GUI) unless force is set: the undo stack is shared with the user.
	 */
	public History undo(Program program, int steps, boolean force) {
		return history(program, steps, true, force);
	}

	public History redo(Program program, int steps, boolean force) {
		return history(program, steps, false, force);
	}

	/** @return whether a transaction (undo list entry) was made through MCP */
	public static boolean isMcpChange(String transactionName) {
		return transactionName != null && transactionName.startsWith(TX_PREFIX);
	}

	private History history(Program program, int steps, boolean undo, boolean force) {
		if (steps < 1 || steps > 100) {
			throw McpException.invalidParameter("steps must be between 1 and 100");
		}
		return writeExecutor.execute(() -> {
			int done = 0;
			String stoppedAt = null;
			try {
				while (done < steps && (undo ? program.canUndo() : program.canRedo())) {
					String next = undo ? program.getUndoName() : program.getRedoName();
					if (!force && !isMcpChange(next)) {
						stoppedAt = next;
						break;
					}
					if (undo) {
						program.undo();
					}
					else {
						program.redo();
					}
					done++;
				}
			}
			catch (java.io.IOException e) {
				throw McpException.failed((undo ? "Undo" : "Redo") + " failed: " + e.getMessage(),
					e);
			}
			if (done == 0 && stoppedAt != null) {
				throw McpException.conflict("The next change to " + (undo ? "undo" : "redo") +
					" ('" + stoppedAt + "') was not made through MCP. Pass force=true to " +
					(undo ? "undo" : "redo") + " it anyway.");
			}
			if (done == 0) {
				throw McpException.notFound("Nothing to " + (undo ? "undo" : "redo"));
			}
			return new History(done, program.canUndo(), program.canRedo(),
				program.canUndo() ? program.getUndoName() : null,
				program.canRedo() ? program.getRedoName() : null, stoppedAt);
		});
	}

	/**
	 * Saves the program to its project file. Runs on the calling thread, not the writer thread:
	 * a save does not need the Swing thread and can take a while on large programs.
	 */
	public Saved save(Program program, TaskMonitor monitor) {
		if (program.getDomainFile() == null || !program.getDomainFile().canSave()) {
			throw new McpException("READ_ONLY", 409,
				program.getName() + " cannot be saved (read-only or not in a project)");
		}
		try {
			program.save("ghidra-mcp", monitor);
		}
		catch (Exception e) {
			throw McpException.failed("Save failed: " + e.getMessage(), e);
		}
		return new Saved(program.getName(), program.getDomainFile().getPathname());
	}

	// ------------------------------------------------------------------------------------------
	// Analysis
	// ------------------------------------------------------------------------------------------

	public AnalysisStatus analysisStatus(Program program) {
		AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
		int blocks = 0;
		for (MemoryBlock ignored : program.getMemory().getBlocks()) {
			blocks++;
		}
		return new AnalysisStatus(program.getName(), mgr.isAnalyzing(),
			GhidraProgramUtilities.isAnalyzed(program),
			program.getFunctionManager().getFunctionCount(),
			program.getSymbolTable().getNumSymbols(), blocks, program.getMemory().getSize());
	}

	/**
	 * Schedules auto-analysis of a range (or the whole program). With runNow (headless, where no
	 * background analysis thread exists) the analysis runs before this returns; in the GUI the
	 * tool runs it in the background.
	 */
	public Reanalysis reanalyze(Program program, String start, String end, boolean runNow,
			TaskMonitor monitor) {
		AddressSet set;
		if (start != null && !start.isBlank()) {
			Address from = parseAddress(program, start);
			Address to = end != null && !end.isBlank() ? parseAddress(program, end) : from;
			set = new AddressSet(from, to);
		}
		else {
			set = new AddressSet(program.getMemory());
		}
		AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
		write(program, "Reanalyze", () -> {
			mgr.reAnalyzeAll(set);
			if (runNow) {
				mgr.startAnalysis(monitor);
			}
			return null;
		});
		return new Reanalysis(set.getMinAddress().toString(), set.getMaxAddress().toString(),
			runNow);
	}

	// ------------------------------------------------------------------------------------------
	// Helpers
	// ------------------------------------------------------------------------------------------

	private <T> T write(Program program, String transactionName, WriteAction<T> action) {
		return writeExecutor.execute(() -> {
			int tx = program.startTransaction(TX_PREFIX + transactionName);
			boolean commit = false;
			try {
				T result = action.run();
				commit = true;
				return result;
			}
			catch (McpException e) {
				throw e;
			}
			catch (DuplicateNameException e) {
				throw McpException.conflict(e.getMessage());
			}
			catch (InvalidInputException | IllegalArgumentException e) {
				throw McpException.invalidParameter(e.getMessage());
			}
			catch (MemoryAccessException e) {
				throw McpException.failed("Memory not writable: " + e.getMessage(), e);
			}
			catch (Exception e) {
				throw McpException.failed(transactionName + " failed: " + e.getMessage(), e);
			}
			finally {
				program.endTransaction(tx, commit);
			}
		});
	}

	/** Parses hex bytes ("4889e5", "48 89 e5", "48 ?? e5") into {bytes, mask}. */
	static byte[][] parseBytePattern(String pattern) {
		if (pattern == null || pattern.isBlank()) {
			throw McpException.missingParameter("pattern");
		}
		List<String> tokens = new ArrayList<>();
		for (String part : pattern.trim().split("\\s+")) {
			if (part.equals("?") || part.equals("??")) {
				tokens.add("??");
			}
			else if (part.length() % 2 == 0) {
				for (int i = 0; i < part.length(); i += 2) {
					tokens.add(part.substring(i, i + 2));
				}
			}
			else {
				throw McpException.invalidParameter("Odd number of hex digits in '" + part + "'");
			}
		}
		byte[] bytes = new byte[tokens.size()];
		byte[] mask = new byte[tokens.size()];
		for (int i = 0; i < tokens.size(); i++) {
			String t = tokens.get(i);
			if (t.equals("??")) {
				continue;
			}
			try {
				bytes[i] = (byte) Integer.parseInt(t, 16);
			}
			catch (NumberFormatException e) {
				throw McpException.invalidParameter("Invalid hex byte '" + t + "'");
			}
			mask[i] = (byte) 0xff;
		}
		return new byte[][] { bytes, mask };
	}

	static long parseLong(String value, String name) {
		if (value == null || value.isBlank()) {
			throw McpException.missingParameter(name);
		}
		String v = value.trim().toLowerCase(Locale.ROOT);
		boolean negative = v.startsWith("-");
		if (negative) {
			v = v.substring(1);
		}
		try {
			long parsed = v.startsWith("0x") ? Long.parseUnsignedLong(v.substring(2), 16)
					: Long.parseLong(v);
			return negative ? -parsed : parsed;
		}
		catch (NumberFormatException e) {
			throw McpException.invalidParameter(name + " must be a decimal or 0x hex integer (got '" +
				value + "')");
		}
	}

	private static Pattern compile(String regex, boolean caseSensitive) {
		if (regex == null || regex.isEmpty()) {
			throw McpException.missingParameter("pattern");
		}
		try {
			return Pattern.compile(regex, caseSensitive ? 0 : Pattern.CASE_INSENSITIVE);
		}
		catch (PatternSyntaxException e) {
			throw McpException.invalidParameter("Invalid regex: " + e.getDescription());
		}
	}

	private static boolean hasScalar(Instruction ins, long target) {
		for (int i = 0; i < ins.getNumOperands(); i++) {
			for (Object o : ins.getOpObjects(i)) {
				if (o instanceof Scalar s &&
					(s.getValue() == target || s.getUnsignedValue() == target)) {
					return true;
				}
			}
		}
		return false;
	}

	private static String readHex(Memory memory, Address addr, int length) {
		byte[] buf = new byte[length];
		int read;
		try {
			read = memory.getBytes(addr, buf);
		}
		catch (MemoryAccessException e) {
			read = 0;
		}
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < length; i++) {
			if (i > 0) {
				sb.append(' ');
			}
			sb.append(i < read ? String.format("%02x", buf[i] & 0xff) : "??");
		}
		return sb.toString();
	}

	private static Address next(Address addr) {
		try {
			return addr.addNoWrap(1);
		}
		catch (Exception e) {
			return null;
		}
	}

	private static Address offsetAddress(Address addr, long delta) {
		try {
			return addr.addNoWrap(delta);
		}
		catch (Exception e) {
			throw McpException.invalidParameter("Range runs past the end of the address space");
		}
	}

	private static CategoryPath categoryPath(String category) {
		if (category == null || category.isBlank()) {
			return CategoryPath.ROOT;
		}
		String c = category.trim();
		return new CategoryPath(c.startsWith("/") ? c : "/" + c);
	}

	private static void requireAbsent(DataTypeManager dtm, CategoryPath path, String name) {
		if (dtm.getDataType(path, name) != null) {
			throw McpException.conflict("A data type named " + name + " already exists in " +
				path);
		}
	}

	private static void requireName(String value, String param) {
		if (value == null || value.isBlank()) {
			throw McpException.missingParameter(param);
		}
	}

	private static Model.FunctionRef refOrNull(Function f) {
		return f != null ? ref(f) : null;
	}

	private static String kind(DataType dt) {
		if (dt instanceof Structure) {
			return "struct";
		}
		if (dt instanceof Union) {
			return "union";
		}
		if (dt instanceof ghidra.program.model.data.Enum) {
			return "enum";
		}
		if (dt instanceof TypeDef) {
			return "typedef";
		}
		if (dt instanceof ghidra.program.model.data.Pointer) {
			return "pointer";
		}
		if (dt instanceof ghidra.program.model.data.Array) {
			return "array";
		}
		if (dt instanceof ghidra.program.model.data.FunctionDefinition) {
			return "function";
		}
		return "builtin";
	}

	/** Ghidra reports an empty struct as length 1; report 0 instead. */
	private static int length(DataType dt) {
		return dt.isZeroLength() ? 0 : dt.getLength();
	}

	private static DataTypeRef typeRef(DataType dt) {
		return new DataTypeRef(dt.getName(), dt.getPathName(), kind(dt), length(dt));
	}

	private static DataTypeInfo typeInfo(DataType dt) {
		List<StructField> fields = null;
		List<EnumMember> members = null;
		if (dt instanceof ghidra.program.model.data.Composite composite) {
			fields = new ArrayList<>();
			for (DataTypeComponent c : composite.getDefinedComponents()) {
				fields.add(new StructField(c.getOffset(), c.getFieldName(),
					c.getDataType().getDisplayName(), c.getLength(), c.getComment()));
			}
		}
		else if (dt instanceof ghidra.program.model.data.Enum en) {
			members = new ArrayList<>();
			for (String n : en.getNames()) {
				members.add(new EnumMember(n, en.getValue(n)));
			}
		}
		String description = dt.getDescription();
		return new DataTypeInfo(dt.getName(), dt.getPathName(), kind(dt), length(dt),
			description == null || description.isEmpty() ? null : description, fields, members);
	}

	/** Collects the [offset, offset + limit) window of results and notes whether more exist. */
	private static final class Window<T> {
		private final int offset;
		private final int limit;
		private final List<T> items = new ArrayList<>();
		private int seen;
		private boolean more;

		Window(int offset, int limit) {
			this.offset = Math.max(0, offset);
			this.limit = Page.clampLimit(limit);
		}

		boolean full() {
			return more;
		}

		void offer(java.util.function.Supplier<T> item) {
			if (seen >= offset) {
				if (items.size() < limit) {
					items.add(item.get());
				}
				else {
					more = true;
				}
			}
			seen++;
		}

		Matches<T> build() {
			return new Matches<>(items, offset, limit, more);
		}
	}
}
