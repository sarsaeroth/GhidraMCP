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
def project_session(project_dir):
    session, mcp = open_session(project_dir)
    try:
        yield session, mcp
    finally:
        session.close()


@pytest.fixture(scope="module")
def project(project_session):
    return project_session[1]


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


def test_project_status_and_list_projects(project):
    status = call(project, "project_status")
    assert status["mode"] == "headless" and status["project"] == PROJECT
    assert not status["read_only"]
    projects = call_list(project, "list_projects")
    assert any(p["name"] == PROJECT and p["locked"] for p in projects), projects


def test_import_program_with_findcrypt(project):
    result = call(
        project,
        "import_program",
        binary_path=str(FIXTURES / ELF),
        folder="/imported",
        name="again.elf",
    )
    assert result["path"] == "/imported/again.elf"
    assert result["analyzed"] and result["function_count"] > 0
    assert result["pdb"] is None  # ELF: no PDB
    findcrypt = result["post_scripts"][0]
    assert findcrypt["script"] == "FindCryptConstants.java"
    assert findcrypt["succeeded"], findcrypt["error"]
    assert "FindCryptConstants" in findcrypt["output"]
    info = call(project, "get_program_info", program="/imported/again.elf")
    assert info["project_path"] == "/imported/again.elf"
    assert "again.elf" in {p["name"] for p in call_list(project, "list_programs")}
    with pytest.raises(ToolError, match="NAME_CONFLICT"):
        asyncio.run(
            project.call_tool(
                "import_program",
                {"binary_path": str(FIXTURES / ELF), "folder": "/imported", "name": "again.elf"},
            )
        )
    redone = call(
        project,
        "import_program",
        binary_path=str(FIXTURES / ELF),
        folder="/imported",
        name="again.elf",
        overwrite=True,
        analyze=False,
        run_findcrypt=False,
    )
    assert not redone["analyzed"] and redone["post_scripts"] == []


def test_missing_post_script_is_reported(project):
    result = call(
        project,
        "import_program",
        binary_path=str(FIXTURES / ELF),
        name="noscript.elf",
        analyze=False,
        run_findcrypt=False,
        post_scripts=["NoSuchScript.java"],
    )
    run = result["post_scripts"][0]
    assert not run["succeeded"] and "not found" in run["error"].lower()


JAVA_SCRIPT = """
import ghidra.app.script.GhidraScript;

public class McpProbe extends GhidraScript {
    @Override
    protected void run() throws Exception {
        println("program=" + currentProgram.getName());
        println("args=" + String.join(",", getScriptArgs()));
        createLabel(currentProgram.getMinAddress(), "probe_label", true);
    }
}
"""


def test_run_java_script_body(project):
    run = call(project, "run_script", body=JAVA_SCRIPT, args=["a", "b"], program=ELF)
    assert run["succeeded"], run["error"]
    assert f"program={ELF}" in run["output"] and "args=a,b" in run["output"]
    found = call(project, "search_memory", pattern="00", program=ELF, limit=1)["items"]
    assert found  # the program is still usable after the script ran


def test_run_script_errors(project):
    bad = call(project, "run_script", body=JAVA_SCRIPT.replace("println(", "nope("), program=ELF)
    assert not bad["succeeded"] and bad["error"]
    with pytest.raises(ToolError, match="NOT_FOUND"):
        asyncio.run(project.call_tool("run_script", {"script": "NoSuchScript.java"}))
    with pytest.raises(ToolError, match="MISSING_PARAMETER"):
        asyncio.run(project.call_tool("run_script", {}))


def test_list_scripts_includes_checkout_scripts(project):
    names = {s["name"] for s in call_list(project, "list_scripts", filter="findcrypt")}
    assert "FindCryptConstants.java" in names


def test_find_cached_pdb_matches_guid_and_age(project, tmp_path):
    import jpype

    importer = jpype.JClass("com.lauriewired.ghidramcp.headless.ProjectImporter")
    guid = "1A2B3C4D-0000-1111-2222-333344445555"
    good = tmp_path / "foo.pdb" / "1A2B3C4D00001111222233334444555511" / "foo.pdb"
    other = tmp_path / "foo.pdb" / "FFFFFFFF00001111222233334444555511" / "foo.pdb"
    for p in (good, other):
        p.parent.mkdir(parents=True)
        p.write_bytes(b"pdb")
    found = importer.findCachedPdb(
        jpype.JClass("java.io.File")(str(tmp_path)), "C:\\build\\Foo.PDB", guid, 0x11
    )
    assert found is not None and str(found.getPath()) == str(good)
    assert (
        importer.findCachedPdb(jpype.JClass("java.io.File")(str(tmp_path)), "foo.pdb", guid, 0x12)
        is None
    )


def test_run_python_script_body(project):
    try:
        run = call(
            project,
            "run_script",
            type="python",
            program=ELF,
            body="print('py=' + currentProgram.getName())",
        )
    except ToolError as e:
        if "No script provider" in str(e):
            pytest.skip("PyGhidra script provider not available")
        raise
    assert run["succeeded"], run["error"]
    assert f"py={ELF}" in run["output"]


def java_program(session, name):
    return session._server.provider().getProgram(name)


def user_label(program, name):
    """Makes a change the way the Ghidra user would: its own transaction, not MCP's."""
    import jpype

    source = jpype.JClass("ghidra.program.model.symbol.SourceType").USER_DEFINED
    tx = program.startTransaction(f"User label {name}")
    try:
        program.getSymbolTable().createLabel(program.getMinAddress(), name, source)
    finally:
        program.endTransaction(tx, True)


def test_undo_stops_at_changes_mcp_did_not_make(project_session):
    session, mcp = project_session
    program = java_program(session, ELF)
    start = str(program.getMinAddress().add(1))
    user_label(program, "users_label")
    made = call(mcp, "create_label", address=start, name="agents_label", program=ELF)
    assert made

    undone = call(mcp, "undo", steps=5, program=ELF)
    assert undone["steps"] == 1
    assert undone["stopped_at"] == "User label users_label"
    with pytest.raises(ToolError, match="CONFLICT.*User label users_label.*force=true"):
        asyncio.run(mcp.call_tool("undo", {"program": ELF}))
    assert call(mcp, "undo", force=True, program=ELF)["steps"] == 1

    with pytest.raises(ToolError, match="CONFLICT"):
        asyncio.run(mcp.call_tool("redo", {"program": ELF}))
    redone = call(mcp, "redo", steps=2, force=True, program=ELF)
    assert redone["steps"] == 2 and redone["next_undo"].startswith("MCP: ")


def test_script_changes_are_one_mcp_undo_step(project_session):
    session, mcp = project_session
    program = java_program(session, ELF)
    body = JAVA_SCRIPT.replace(
        'createLabel(currentProgram.getMinAddress(), "probe_label", true);',
        'createLabel(currentProgram.getMinAddress().add(2), "script_a", true);\n'
        '        createLabel(currentProgram.getMinAddress().add(3), "script_b", true);',
    )
    assert body != JAVA_SCRIPT
    run = call(mcp, "run_script", body=body, program=ELF)
    assert run["succeeded"], run["error"]

    def labels():
        table = program.getSymbolTable()
        return {n for n in ("script_a", "script_b") if list(table.getSymbols(n))}

    assert labels() == {"script_a", "script_b"}
    undone = call(mcp, "undo", program=ELF)
    assert undone["steps"] == 1 and undone["next_redo"].startswith("MCP: run_script ")
    assert labels() == set()
    call(mcp, "redo", program=ELF)
    assert labels() == {"script_a", "script_b"}


def test_prompting_calls_are_detected():
    import jpype

    runner = jpype.JClass("com.lauriewired.ghidramcp.core.ScriptRunner")
    source = 'a = askString("t", "m")\npopup ("hi")\nb = askString("x", "y")\nmy_ask(1)\n'
    assert list(runner.promptingCalls(source)) == ["askString", "popup"]
    assert list(runner.promptingCalls("println(getScriptArgs()[0]);")) == []
