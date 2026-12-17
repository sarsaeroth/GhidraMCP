"""ghidra-mcp-call: run MCP tools once from the shell, without an MCP client.

Examples:
  ghidra-mcp-call --project ~/projects --project-name win list_programs
  ghidra-mcp-call --project ~/projects --project-name win \\
      decompile_function name=CryptUnprotectData program=crypt32.dll \\
      + get_xrefs_to address=0x180001000 program=crypt32.dll
  ghidra-mcp-call --ghidra-server http://127.0.0.1:8080/ get_program_info

Tool arguments are key=value. A value is passed as a string when the tool expects one, and
otherwise parsed as JSON (numbers, true/false, null, lists) when possible. Separate several calls with '+' to pay the
Ghidra start-up cost once. Results are printed as JSON, one per call.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

from mcp.server.fastmcp.exceptions import ToolError

from ghidra_mcp.backend import (
    DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_READ_TIMEOUT,
    DeferredBackend,
    GhidraBackend,
)
from ghidra_mcp.server import CAP_PROJECT, create_server

logger = logging.getLogger("ghidra_mcp.call")


def parse_calls(tokens: list[str]) -> list[tuple[str, dict[str, str]]]:
    """Splits `tool k=v ... + tool k=v ...` into (tool, raw string arguments) pairs."""
    calls: list[tuple[str, dict[str, str]]] = []
    current: list[str] = []
    for token in [*tokens, "+"]:
        if token != "+":
            current.append(token)
            continue
        if not current:
            continue
        tool, *pairs = current
        args: dict[str, str] = {}
        for pair in pairs:
            key, sep, value = pair.partition("=")
            if not sep or not key:
                raise ValueError(f"Expected key=value, got '{pair}' (tool {tool})")
            args[key] = value
        calls.append((tool, args))
        current = []
    return calls


def accepts_only_strings(schema: dict) -> bool:
    types = {schema.get("type")} | {opt.get("type") for opt in schema.get("anyOf", [])}
    types.discard(None)
    types.discard("null")
    return types == {"string"}


def coerce(value: str, schema: dict | None) -> Any:
    """Keeps strings for string parameters (so "401000" stays an address); parses JSON for
    everything else when it can."""
    if schema is not None and accepts_only_strings(schema):
        return value
    try:
        return json.loads(value)
    except ValueError:
        return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ghidra-mcp-call",
        description="Run ghidra-mcp tools once and print JSON results.",
        epilog="Calls: TOOL [key=value ...] [+ TOOL [key=value ...] ...]",
    )
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--ghidra-server", help="Use a running Ghidra GUI backend at this URL")
    target.add_argument("--project", type=Path, help="Ghidra project directory (headless)")
    parser.add_argument("--project-name", help="Ghidra project name (headless)")
    parser.add_argument("--program", help="Default program for calls without program=")
    parser.add_argument("--read-only", action="store_true", help="Open the project read-only")
    parser.add_argument(
        "--ghidra-install-dir", type=Path, help="Ghidra installation (default: $GHIDRA_INSTALL_DIR)"
    )
    parser.add_argument("--extension-jar", type=Path, help="GhidraMCP.jar to use")
    parser.add_argument("--scripts-dir", type=Path, action="append", help="Extra script dir")
    parser.add_argument("--timeout", type=float, default=DEFAULT_READ_TIMEOUT)
    parser.add_argument("--list-tools", action="store_true", help="List tool names and exit")
    parser.add_argument("-v", "--verbose", action="store_true", help="Log Ghidra start-up")
    parser.add_argument("calls", nargs=argparse.REMAINDER)
    return parser


def run_calls(mcp, calls: list[tuple[str, dict[str, str]]]) -> int:
    schemas = {t.name: t.inputSchema for t in asyncio.run(mcp.list_tools())}
    failures = 0
    for tool, raw in calls:
        props = schemas.get(tool, {}).get("properties", {})
        args = {k: coerce(v, props.get(k)) for k, v in raw.items()}
        try:
            result = asyncio.run(mcp.call_tool(tool, args))
        except ToolError as e:
            failures += 1
            print(json.dumps({"tool": tool, "error": str(e)}))
            continue
        if isinstance(result, tuple):
            data = result[1]
            data = data.get("result", data) if isinstance(data, dict) else data
        else:
            data = [json.loads(c.text) if c.text[:1] in "[{" else c.text for c in result]
            data = data[0] if len(data) == 1 else data
        print(json.dumps({"tool": tool, "result": data}, indent=2))
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        stream=sys.stderr,
        format="%(levelname)s:%(name)s:%(message)s",
    )
    try:
        calls = parse_calls(args.calls)
    except ValueError as e:
        parser.error(str(e))
    if not calls and not args.list_tools:
        parser.error("no tool to call")

    if args.project is None:
        backend = GhidraBackend(
            args.ghidra_server or "http://127.0.0.1:8080/", DEFAULT_CONNECT_TIMEOUT, args.timeout
        )
        mcp = create_server(backend)
        sys.exit(list_tools(mcp) if args.list_tools else run_calls(mcp, calls))

    if not args.project_name:
        parser.error("--project requires --project-name")
    from ghidra_mcp.headless import HeadlessError, HeadlessOptions, HeadlessSession

    backend = DeferredBackend(DEFAULT_CONNECT_TIMEOUT, args.timeout, wait_timeout=1)
    session = HeadlessSession(
        HeadlessOptions(
            project_dir=args.project,
            project_name=args.project_name,
            program=args.program,
            read_only=args.read_only,
            ghidra_install_dir=args.ghidra_install_dir,
            extension_jar=args.extension_jar,
            scripts_dirs=args.scripts_dir or [],
        ),
        backend,
    )
    code = 1
    try:
        session.start()
        session.load()
        mcp = create_server(backend, capabilities={CAP_PROJECT})
        code = list_tools(mcp) if args.list_tools else run_calls(mcp, calls)
    except HeadlessError as e:
        print(f"error: {e}", file=sys.stderr)
    finally:
        try:
            session.close()
        finally:
            sys.stdout.flush()
            # Lingering JVM threads can block interpreter shutdown (see cli.run_headless).
            os._exit(code)


def list_tools(mcp) -> int:
    for tool in sorted(asyncio.run(mcp.list_tools()), key=lambda t: t.name):
        print(f"{tool.name}: {(tool.description or '').splitlines()[0]}")
    return 0


if __name__ == "__main__":
    main()
