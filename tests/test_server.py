import asyncio
import json

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from ghidra_mcp.backend import GhidraBackend
from ghidra_mcp.server import GUI_ONLY_TOOLS, create_server


def tool_names(mcp) -> set[str]:
    return {t.name for t in asyncio.run(mcp.list_tools())}


def call(mcp, tool, **args):
    result = asyncio.run(mcp.call_tool(tool, args))
    if isinstance(result, tuple):
        return result[1]
    return json.loads(result[0].text)


@pytest.mark.parametrize("capabilities", [None, {"gui_context"}])
def test_gui_tools_registered_when_available_or_unknown(capabilities):
    names = tool_names(create_server(GhidraBackend(), capabilities=capabilities))
    assert set(GUI_ONLY_TOOLS) <= names


def test_gui_tools_hidden_in_headless():
    names = tool_names(create_server(GhidraBackend(), capabilities=set()))
    assert not set(GUI_ONLY_TOOLS) & names
    assert {"get_program_info", "read_memory", "get_function_calls", "list_functions"} <= names


def test_backend_error_becomes_tool_error(fake_backend):
    fake_backend.fail("/decompile", 409, "AMBIGUOUS_NAME", "'f' matches 2 functions")
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="AMBIGUOUS_NAME"):
        asyncio.run(mcp.call_tool("decompile_function", {"name": "f"}))


def test_structured_result_is_passed_through(fake_backend):
    page = {
        "items": [{"name": "main", "address": "00401000"}],
        "offset": 0,
        "limit": 100,
        "total": 1,
        "has_more": False,
    }
    fake_backend.ok("/functions", page)
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "list_functions", filter="ma") == page
    assert fake_backend.requests[-1][2]["filter"] == "ma"


def test_list_methods_is_alias_returning_names(fake_backend):
    fake_backend.ok(
        "/functions",
        {
            "items": [{"name": "a", "address": "1"}, {"name": "b", "address": "2"}],
            "offset": 0,
            "limit": 100,
            "total": 2,
            "has_more": False,
        },
    )
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "list_methods") == {"result": ["a", "b"]}


def test_rename_variable_requires_function_identity():
    mcp = create_server(GhidraBackend("http://127.0.0.1:1/"))
    with pytest.raises(ToolError, match="MISSING_PARAMETER"):
        asyncio.run(mcp.call_tool("rename_variable", {"old_name": "a", "new_name": "b"}))


GLOBAL_TOOLS = {
    "list_programs",
    "select_program",
    "open_program",
    "project_status",
    "list_scripts",
    "import_program",
    "list_projects",
}


def tool_schemas(mcp) -> dict[str, dict]:
    return {t.name: t.inputSchema for t in asyncio.run(mcp.list_tools())}


def test_every_program_tool_accepts_program():
    schemas = tool_schemas(create_server(GhidraBackend()))
    missing = [
        n for n, s in schemas.items() if n not in GLOBAL_TOOLS and "program" not in s["properties"]
    ]
    assert not missing


def test_program_is_forwarded_only_when_given(fake_backend):
    fake_backend.ok("/decompile", {"code": ""})
    mcp = create_server(GhidraBackend(fake_backend.url))
    call(mcp, "decompile_function", name="f", program="/a.dll")
    assert fake_backend.requests[-1][2] == {"name": "f", "program": "/a.dll"}
    call(mcp, "decompile_function", name="f")
    assert "program" not in fake_backend.requests[-1][2]


def test_select_program_sends_selector(fake_backend):
    fake_backend.ok("/select_program", {"name": "a.dll", "path": "/a.dll", "current": True})
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "select_program", program="a.dll")["current"] is True
    assert fake_backend.requests[-1][:2] == ("POST", "/select_program")
    assert fake_backend.requests[-1][2] == {"selector": "a.dll"}


def test_project_tools_only_with_project_capability():
    gui = tool_names(create_server(GhidraBackend(), capabilities={"gui_context"}))
    assert "import_program" not in gui and "run_script" in gui
    headless = tool_names(create_server(GhidraBackend(), capabilities={"project"}))
    assert {"import_program", "list_projects"} <= headless


def test_run_script_sends_args_as_lines(fake_backend):
    fake_backend.ok("/run_script", {"succeeded": True})
    mcp = create_server(GhidraBackend(fake_backend.url))
    call(mcp, "run_script", script="X.java", args=["a b", "c"])
    params = fake_backend.requests[-1][2]
    assert params["args"] == "a b\nc" and params["type"] == "java"


def test_slow_calls_run_concurrently(fake_backend):
    import time

    def slow(params):
        time.sleep(1.0)
        return {"success": True, "data": {"ok": True}}

    fake_backend.routes["/program_info"] = (200, slow)
    mcp = create_server(GhidraBackend(fake_backend.url))

    async def four_calls():
        import asyncio as aio

        return await aio.gather(*(mcp.call_tool("get_program_info", {}) for _ in range(4)))

    start = time.monotonic()
    asyncio.run(four_calls())
    assert time.monotonic() - start < 2.5


def test_undo_redo_and_scripts_forward_gui_safety_flags(fake_backend):
    for route in ("/undo", "/redo", "/run_script"):
        fake_backend.ok(route, {"steps": 1, "succeeded": True})
    mcp = create_server(GhidraBackend(fake_backend.url))
    call(mcp, "undo")
    assert fake_backend.requests[-1][2]["force"] in ("false", "False")
    call(mcp, "redo", force=True, steps=2)
    assert fake_backend.requests[-1][2]["force"] in ("true", "True")
    call(mcp, "run_script", script="X.java", interactive=True)
    assert fake_backend.requests[-1][2]["interactive"] in ("true", "True")


def test_gui_cursor_tools_forward_program(fake_backend):
    fake_backend.ok("/current_function", {"name": "main"})
    mcp = create_server(GhidraBackend(fake_backend.url), capabilities={"gui_context"})
    call(mcp, "get_current_function", program="/a.exe")
    assert fake_backend.requests[-1][2] == {"program": "/a.exe"}
