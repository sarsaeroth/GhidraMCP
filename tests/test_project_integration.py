"""Headless project mode: several programs served at once, per-call `program`, saving, and the
read-only fallback. Skipped unless GHIDRA_INSTALL_DIR is set and the extension jar is built."""

import asyncio
import json
import os
from pathlib import Path

import pytest
from mcp.server.fastmcp.exceptions import ToolError

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"
GHIDRA = os.environ.get("GHIDRA_INSTALL_DIR")
JAR = Path(os.environ.get("GHIDRA_MCP_EXTENSION_JAR", ROOT / "extension/build/libs/GhidraMCP.jar"))

pytestmark = [
    pytest.mark.ghidra,
    pytest.mark.skipif(not GHIDRA, reason="GHIDRA_INSTALL_DIR not set"),
    pytest.mark.skipif(not JAR.is_file(), reason=f"extension jar not built: {JAR}"),
]

ELF = "sample_x86_64.elf"
PE = "sample_x86_64.exe"
PROJECT = "multi"


def open_session(project_dir: Path, **options):
    from ghidra_mcp.backend import DeferredBackend
    from ghidra_mcp.headless import HeadlessOptions, HeadlessSession
    from ghidra_mcp.server import CAP_PROJECT, create_server

    backend = DeferredBackend(5, 120, wait_timeout=1)
    session = HeadlessSession(
        HeadlessOptions(
            project_dir=project_dir,
            project_name=PROJECT,
            ghidra_install_dir=Path(GHIDRA),
            extension_jar=JAR,
            **options,
        ),
        backend,
    )
    session.start()
    session.load()
    return session, create_server(backend, capabilities={CAP_PROJECT})


def call(mcp, tool, **args):
    result = asyncio.run(mcp.call_tool(tool, args))
    if isinstance(result, tuple):
        return result[1]
    return json.loads(result[0].text)


def call_list(mcp, tool, **args):
    result = asyncio.run(mcp.call_tool(tool, args))
    if isinstance(result, tuple):
        return result[1]["result"]
    return [json.loads(c.text) for c in result]


@pytest.fixture(scope="module")
def project_dir(tmp_path_factory):
    """A project holding both fixture binaries, imported and analyzed."""
    pytest.importorskip("pyghidra")
    path = tmp_path_factory.mktemp("project")
    for name in (ELF, PE):
        session, _ = open_session(path, binary=FIXTURES / name)
        session.close()
    return path


def test_edits_are_saved_on_close(project_dir):
    """Runs before the module-wide session exists, so it can take the project lock itself."""
    session, mcp = open_session(project_dir, program=PE)
    try:
        fns = call(mcp, "list_functions", filter="mul_numbers")["items"]
        address = next(f["address"] for f in fns if f["name"] == "mul_numbers")
        call(mcp, "rename_function_by_address", function_address=address, new_name="saved_mul")
    finally:
        session.close()

    session, mcp = open_session(project_dir)
    try:
        got = call(mcp, "get_function_by_address", program=PE, address=address)
        assert got["name"] == "saved_mul"
        call(
            mcp,
            "rename_function_by_address",
            program=PE,
            function_address=address,
            new_name="mul_numbers",
        )
    finally:
        session.close()


@pytest.fixture(scope="module")
def project(project_dir):
    session, mcp = open_session(project_dir)
    try:
        yield mcp
    finally:
        session.close()


def test_lists_every_program_with_no_default(project):
    programs = {p["path"]: p for p in call_list(project, "list_programs")}
    assert set(programs) >= {"/" + ELF, "/" + PE}
    assert not any(p["current"] for p in programs.values())
    with pytest.raises(ToolError, match="NO_PROGRAM"):
        asyncio.run(project.call_tool("get_program_info", {}))


def test_program_parameter_does_not_change_selection(project):
    call(project, "select_program", program=ELF)
    assert call(project, "get_program_info", program=PE)["name"] == PE
    assert call(project, "get_program_info")["name"] == ELF
    by_path = call(project, "get_program_info", program="/" + PE)
    assert by_path["executable_format"] == "Portable Executable (PE)"
    current = [p for p in call_list(project, "list_programs") if p["current"]]
    assert [p["name"] for p in current] == [ELF]


def test_unknown_program_is_not_found(project):
    with pytest.raises(ToolError, match="NOT_FOUND"):
        asyncio.run(project.call_tool("get_program_info", {"program": "nope.dll"}))


def test_locked_project_falls_back_to_read_only(project_dir, project):
    """`project` holds the lock, so a second session must open read-only."""
    session, mcp = open_session(project_dir)
    try:
        assert session.read_only
        assert call(mcp, "get_program_info", program=ELF)["name"] == ELF
        fns = call(mcp, "list_functions", program=ELF, filter="compute")["items"]
        with pytest.raises(ToolError, match="READ_ONLY"):
            asyncio.run(
                mcp.call_tool(
                    "rename_function_by_address",
                    {"program": ELF, "function_address": fns[0]["address"], "new_name": "x"},
                )
            )
    finally:
        session.close()
