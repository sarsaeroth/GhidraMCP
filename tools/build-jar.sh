#!/usr/bin/env bash
# Build extension/build/libs/GhidraMCP.jar with plain javac, for machines without Gradle.
# This is enough for headless mode and the integration tests (--extension-jar). Use
# `gradle buildExtension` in extension/ to produce the installable extension zip.
#
# Usage: GHIDRA_INSTALL_DIR=/path/to/ghidra tools/build-jar.sh
set -euo pipefail

if [[ -z "${GHIDRA_INSTALL_DIR:-}" ]]; then
    echo "GHIDRA_INSTALL_DIR is not set" >&2
    exit 1
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
build_dir="$repo_root/extension/build"
classes_dir="$build_dir/javac-classes"
jar_path="$build_dir/libs/GhidraMCP.jar"

classpath="$(find "$GHIDRA_INSTALL_DIR/Ghidra" -path '*/lib/*.jar' | paste -sd: -)"
if [[ -z "$classpath" ]]; then
    echo "No Ghidra jars found under $GHIDRA_INSTALL_DIR/Ghidra" >&2
    exit 1
fi

rm -rf "$classes_dir"
mkdir -p "$classes_dir" "$build_dir/libs"

mapfile -t sources < <(find "$repo_root/extension/src/main/java" -name '*.java')
javac --release 21 -nowarn -d "$classes_dir" -cp "$classpath" "${sources[@]}"
jar cf "$jar_path" -C "$classes_dir" .

echo "Built $jar_path"
