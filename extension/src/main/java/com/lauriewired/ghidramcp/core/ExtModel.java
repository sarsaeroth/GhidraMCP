package com.lauriewired.ghidramcp.core;

/**
 * Result types for the fork's additional endpoints. Kept apart from {@link Model} so upstream
 * changes to that file merge cleanly. Serialized to JSON with snake_case names.
 */
public final class ExtModel {

	private ExtModel() {
	}

	public record ProgramSummary(String name, String path, boolean open, boolean current,
			String languageId) {
	}
}
