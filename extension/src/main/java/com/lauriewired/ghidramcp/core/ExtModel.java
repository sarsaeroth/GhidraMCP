package com.lauriewired.ghidramcp.core;

import java.util.List;

import com.lauriewired.ghidramcp.core.Model.FunctionRef;

/**
 * Result types for the fork's additional endpoints. Kept apart from {@link Model} so upstream
 * changes to that file merge cleanly. Serialized to JSON with snake_case names.
 */
public final class ExtModel {

	private ExtModel() {
	}

	// ---- Programs ------------------------------------------------------------------------------

	public record ProgramSummary(String name, String path, boolean open, boolean current,
			String languageId) {
	}

	public record Saved(String name, String path) {
	}

	// ---- Search --------------------------------------------------------------------------------

	/** A window of search results. Searches stop early, so there is no total. */
	public record Matches<T>(List<T> items, int offset, int limit, boolean hasMore) {
	}

	public record MemoryMatch(String address, String bytes, FunctionRef function) {
	}

	public record InstructionMatch(String address, String instruction, FunctionRef function) {
	}

	public record DecompiledMatch(FunctionRef function, int line, String text) {
	}

	/**
	 * Matches from decompiling up to max_functions functions. Pass next_function_offset as
	 * function_offset to continue; it is null when every function has been searched.
	 */
	public record DecompiledSearch(List<DecompiledMatch> matches, int functionsSearched,
			Integer nextFunctionOffset, boolean truncated, List<String> failures) {
	}

	// ---- Data types ----------------------------------------------------------------------------

	public record DataTypeRef(String name, String path, String kind, int length) {
	}

	public record StructField(int offset, String name, String type, int length, String comment) {
	}

	public record EnumMember(String name, long value) {
	}

	public record DataTypeInfo(String name, String path, String kind, int length,
			String description, List<StructField> fields, List<EnumMember> members) {
	}

	public record AppliedType(String address, String type, int length) {
	}

	// ---- Call graph ----------------------------------------------------------------------------

	public record CallEdge(FunctionRef caller, FunctionRef callee, int depth) {
	}

	public record CallGraph(FunctionRef root, String direction, int depth, List<CallEdge> edges,
			boolean truncated) {
	}

	// ---- Edits ---------------------------------------------------------------------------------

	public record Patched(String address, int length, String oldBytes, String newBytes) {
	}

	public record Assembled(String address, String bytes, List<String> instructions) {
	}

	public record LabelCreated(String address, String name) {
	}

	public record Removed(String address, String name) {
	}

	public record Cleared(String start, String end) {
	}

	public record Disassembled(String address, long bytes) {
	}

	public record History(int steps, boolean canUndo, boolean canRedo, String nextUndo,
			String nextRedo) {
	}

	// ---- Analysis ------------------------------------------------------------------------------

	public record AnalysisStatus(String program, boolean analyzing, boolean analyzed,
			int functionCount, int symbolCount, int memoryBlocks, long memorySize) {
	}

	public record Reanalysis(String start, String end, boolean completed) {
	}
}
