import pytest

from ghidra_mcp.backend import GhidraBackend
from ghidra_mcp.call import coerce, parse_calls, run_calls
from ghidra_mcp.server import create_server


def test_parse_calls_splits_on_plus():
    calls = parse_calls(["list_programs", "+", "decompile_function", "name=f", "program=a.dll"])
    assert calls == [("list_programs", {}), ("decompile_function", {"name": "f", "program": "a.dll"})]


def test_parse_calls_rejects_bare_words():
    with pytest.raises(ValueError, match="key=value"):
        parse_calls(["decompile_function", "f"])


def test_coerce_respects_string_parameters():
    assert coerce("401000", {"type": "string"}) == "401000"
    assert coerce("401000", {"anyOf": [{"type": "string"}, {"type": "null"}]}) == "401000"
    assert coerce("20", {"type": "integer"}) == 20
    assert coerce('["a", "b"]', {"anyOf": [{"type": "array"}, {"type": "null"}]}) == ["a", "b"]
    assert coerce("true", {"type": "boolean"}) is True
    assert coerce("plain", {"type": "integer"}) == "plain"


def test_run_calls_prints_results_and_errors(fake_backend, capsys):
    fake_backend.ok("/function", {"name": "main"})
    fake_backend.fail("/decompile", 404, "FUNCTION_NOT_FOUND", "nope")
    mcp = create_server(GhidraBackend(fake_backend.url))
    code = run_calls(mcp, [("get_function_by_address", {"address": "401000"}),
                           ("decompile_function", {"name": "x"})])
    out = capsys.readouterr().out
    assert code == 1 and '"main"' in out and "FUNCTION_NOT_FOUND" in out
    assert fake_backend.requests[0][2] == {"address": "401000"}
