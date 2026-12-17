"""End-to-end tests of the fork's extended tools against a real headless Ghidra. Skipped unless
GHIDRA_INSTALL_DIR is set and the extension jar is built (tools/build-jar.sh or gradle)."""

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

BINARIES = {"elf": "sample_x86_64.elf", "pe": "sample_x86_64.exe"}
MAGIC = "de ad be ef 13 37 ca fe"


@pytest.fixture(scope="module", params=sorted(BINARIES))
def mcp(request):
    pytest.importorskip("pyghidra")
    from ghidra_mcp.backend import DeferredBackend
    from ghidra_mcp.headless import HeadlessOptions, HeadlessSession
    from ghidra_mcp.server import create_server

    backend = DeferredBackend(5, 300, wait_timeout=1)
    session = HeadlessSession(
        HeadlessOptions(
            binary=FIXTURES / BINARIES[request.param],
            ghidra_install_dir=Path(GHIDRA),
            extension_jar=JAR,
        ),
        backend,
    )
    session.start()
    session.load()
    try:
        yield create_server(backend, capabilities={"project"})
    finally:
        session.close()


def call(mcp, tool, **args):
    result = asyncio.run(mcp.call_tool(tool, args))
    if isinstance(result, tuple):
        return result[1]
    return json.loads(result[0].text)


def fails(mcp, tool, match, **args):
    with pytest.raises(ToolError, match=match):
        asyncio.run(mcp.call_tool(tool, args))


def functions(mcp) -> dict[str, str]:
    page = call(mcp, "list_functions", limit=2000)
    return {f["name"]: f["address"] for f in page["items"]}


def magic_address(mcp) -> str:
    return call(mcp, "search_memory", pattern=MAGIC)["items"][0]["address"]


# ---- Search ----------------------------------------------------------------------------------


def test_search_memory_with_wildcards(mcp):
    exact = call(mcp, "search_memory", pattern=MAGIC)
    assert len(exact["items"]) == 1 and not exact["has_more"]
    assert exact["items"][0]["bytes"] == MAGIC
    wild = call(mcp, "search_memory", pattern="dead????1337")
    assert wild["items"][0]["address"] == exact["items"][0]["address"]
    fails(mcp, "search_memory", "INVALID_PARAMETER", pattern="abc")
    fails(mcp, "search_memory", "INVALID_PARAMETER", pattern="zz")


def test_search_instructions_pages(mcp):
    first = call(mcp, "search_instructions", pattern="^RET", limit=2)
    assert len(first["items"]) == 2 and first["has_more"]
    second = call(mcp, "search_instructions", pattern="^ret", offset=2, limit=2)
    assert second["items"][0]["address"] != first["items"][0]["address"]
    assert call(mcp, "search_instructions", pattern="^ret", case_sensitive=True)["items"] == []
    fails(mcp, "search_instructions", "Invalid regex", pattern="(")


def test_search_scalars(mcp):
    hits = call(mcp, "search_scalars", value="3", limit=500)["items"]
    assert "compute" in {h["function"]["name"] for h in hits if h["function"]}
    fails(mcp, "search_scalars", "INVALID_PARAMETER", value="three")


def test_search_decompiled_continues(mcp):
    found = call(mcp, "search_decompiled", pattern=r"add_numbers\(", max_functions=1000)
    assert "compute" in {m["function"]["name"] for m in found["matches"]}
    assert found["next_function_offset"] is None
    first = call(mcp, "search_decompiled", pattern="x", max_functions=1)
    assert first["functions_searched"] == 1 and first["next_function_offset"] == 1
    second = call(mcp, "search_decompiled", pattern="x", max_functions=1, function_offset=1)
    assert second["functions_searched"] == 1


# ---- Data types ------------------------------------------------------------------------------


def test_struct_and_enum_round_trip(mcp):
    created = call(mcp, "create_struct", name="Packet", category="/mcp")
    assert created == {"name": "Packet", "path": "/mcp/Packet", "kind": "struct", "length": 0}
    fails(mcp, "create_struct", "NAME_CONFLICT", name="Packet", category="mcp")

    call(mcp, "add_struct_field", struct_name="Packet", field_name="len", field_type="uint")
    s = call(
        mcp,
        "add_struct_field",
        struct_name="Packet",
        field_name="data",
        field_type="uchar *",
        offset=8,
        comment="payload",
    )
    fields = {f["name"]: f for f in s["fields"]}
    assert fields["len"]["offset"] == 0 and fields["data"]["offset"] == 8
    assert fields["data"]["comment"] == "payload" and s["length"] == 16
    assert call(mcp, "get_data_type", name="Packet")["fields"] == s["fields"]

    call(mcp, "create_enum", name="Mode", category="/mcp", size=2)
    call(mcp, "add_enum_member", enum_name="Mode", member_name="READ", value="1")
    e = call(mcp, "add_enum_member", enum_name="Mode", member_name="WRITE", value="0x10")
    assert {m["name"]: m["value"] for m in e["members"]} == {"READ": 1, "WRITE": 16}
    fails(mcp, "add_enum_member", "NAME_CONFLICT", enum_name="Mode", member_name="READ", value="2")
    fails(
        mcp, "add_enum_member", "INVALID_PARAMETER", enum_name="Mode", member_name="X", value="nope"
    )
    fails(mcp, "add_enum_member", "not an enum", enum_name="Packet", member_name="X", value="1")
    fails(mcp, "create_enum", "INVALID_PARAMETER", name="Bad", size=3)

    listed = call(mcp, "list_data_types", category="/mcp")["items"]
    assert {t["name"] for t in listed} == {"Packet", "Mode"}


def test_apply_data_type(mcp):
    addr = magic_address(mcp)
    applied = call(mcp, "apply_data_type", address=addr, type_name="uchar[8]")
    assert applied == {"address": addr, "type": "uchar[8]", "length": 8}


# ---- Call graph ------------------------------------------------------------------------------


def test_call_graph(mcp):
    fns = functions(mcp)
    callees = call(mcp, "get_call_graph", address=fns["compute"], direction="callees", depth=1)
    assert {e["callee"]["name"] for e in callees["edges"]} >= {"add_numbers", "mul_numbers"}
    callers = call(mcp, "get_call_graph", name="add_numbers", direction="callers", depth=3)
    by_depth = {(e["caller"]["name"], e["depth"]) for e in callers["edges"]}
    assert ("compute", 1) in by_depth, by_depth
    # main calls compute; it is unnamed (FUN_...) in the PE, which only exports the helpers.
    assert any(depth == 2 for _, depth in by_depth), by_depth
    fails(mcp, "get_call_graph", "callees", address=fns["compute"], direction="up")


# ---- Patching and code units -----------------------------------------------------------------


def test_patch_bytes_and_undo(mcp):
    fns = functions(mcp)
    addr = fns["mul_numbers"]
    before = call(mcp, "disassemble_function", address=addr)["items"][0]["instruction"]
    patched = call(mcp, "patch_bytes", address=addr, bytes="c3")
    assert patched["new_bytes"] == "c3" and patched["old_bytes"] != "c3"
    assert call(mcp, "disassemble_function", address=addr)["items"][0]["instruction"] == "RET"
    undone = call(mcp, "undo")
    assert undone["steps"] == 1 and undone["can_redo"]
    assert call(mcp, "disassemble_function", address=addr)["items"][0]["instruction"] == before
    call(mcp, "redo")
    call(mcp, "undo")
    fails(mcp, "patch_bytes", "Wildcards", address=addr, bytes="c3 ??")


def test_assemble(mcp):
    fns = functions(mcp)
    addr = fns["add_numbers"]
    result = call(mcp, "assemble", address=addr, instruction="XOR EAX,EAX; RET")
    assert result["bytes"] in ("31 c0 c3", "33 c0 c3")
    assert len(result["instructions"]) == 2
    call(mcp, "undo")
    fails(mcp, "assemble", "INVALID_PARAMETER", address=addr, instruction="NOT AN OPCODE")


def test_function_label_and_code_unit_edits(mcp):
    fns = functions(mcp)
    addr = fns["checksum"]
    removed = call(mcp, "delete_function", address=addr)
    assert removed["name"] == "checksum"
    assert "checksum" not in functions(mcp)
    created = call(mcp, "create_function", address=addr, name="checksum")
    assert created == {"name": "checksum", "address": addr}
    fails(mcp, "create_function", "NAME_CONFLICT", address=addr)

    label = call(mcp, "create_label", address=magic_address(mcp), name="MAGIC_BYTES")
    assert label["name"] == "MAGIC_BYTES"

    cleared = call(mcp, "undefine", address=fns["mul_numbers"], length=4)
    assert cleared["start"] == fns["mul_numbers"]
    assert call(mcp, "disassemble_at", address=fns["mul_numbers"])["bytes"] > 0
    assert call(mcp, "disassemble_function", address=fns["mul_numbers"])["items"]


# ---- Analysis and saving ---------------------------------------------------------------------


def test_analysis_status_and_reanalyze(mcp):
    status = call(mcp, "analysis_status")
    assert status["analyzed"] and not status["analyzing"] and status["function_count"] > 0
    fns = functions(mcp)
    done = call(mcp, "reanalyze", start=fns["compute"])
    assert done["completed"] and done["start"] == fns["compute"]


def test_save_program(mcp):
    saved = call(mcp, "save_program")
    assert saved["path"].startswith("/")


def test_concurrent_reads_and_writes(mcp):
    fns = functions(mcp)
    renames = {"add_numbers": "c_add", "mul_numbers": "c_mul", "checksum": "c_sum"}

    async def burst():
        calls = [
            mcp.call_tool(
                "rename_function_by_address", {"function_address": fns[old], "new_name": new}
            )
            for old, new in renames.items()
        ]
        calls += [
            mcp.call_tool("decompile_function_by_address", {"address": fns["compute"]})
            for _ in range(4)
        ]
        calls.append(mcp.call_tool("search_decompiled", {"pattern": "return"}))
        return await asyncio.gather(*calls)

    asyncio.run(burst())
    names = functions(mcp)
    assert {new for new in renames.values()} <= set(names)
    for old, new in renames.items():
        call(mcp, "rename_function_by_address", function_address=fns[old], new_name=old)
