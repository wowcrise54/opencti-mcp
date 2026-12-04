from types import SimpleNamespace
from unittest.mock import Mock

from opencti_mcp.tools.platform import register_platform_tools


def test_failed_work_page_keeps_cursor_when_no_failures_match():
    api = Mock()
    api.query.return_value = {"data": {"works": {
        "edges": [{"node": {"id": "ok", "status": "complete", "errors": []}}],
        "pageInfo": {"hasNextPage": True, "endCursor": "next", "globalCount": 2},
    }}}
    tools = {}
    mcp = SimpleNamespace(tool=lambda: lambda fn: tools.setdefault(fn.__name__, fn))
    register_platform_tools(mcp, SimpleNamespace(create=lambda: api))
    result = tools["get_failed_works"]("connector")
    assert result["data"]["items"] == []
    assert result["pagination"]["next_cursor"] == "next"
    assert api.query.call_args.args[1]["filters"]["filters"][0]["values"] == ["connector"]

def test_playbook_status_uses_recent_execution_steps():
    api = Mock()
    api.query.return_value = {"data": {"playbook": {
        "id": "playbook", "playbook_running": True, "queue_messages": 1,
        "last_executions": [
            {"id": "other", "steps": []},
            {"id": "wanted", "steps": [{"id": "step", "status": "error"}]},
        ],
    }}}
    tools = {}
    mcp = SimpleNamespace(tool=lambda: lambda fn: tools.setdefault(fn.__name__, fn))
    register_platform_tools(mcp, SimpleNamespace(create=lambda: api))
    result = tools["get_playbook_status"]("playbook", "wanted")
    assert result["data"]["last_executions"] == [
        {"id": "wanted", "steps": [{"id": "step", "status": "error"}]},
    ]
    assert "bundle_or_patch" not in api.query.call_args.args[0]

def test_works_rejects_non_advancing_cursor():
    api = Mock()
    api.query.return_value = {"data": {"works": {
        "edges": [], "pageInfo": {"hasNextPage": True, "endCursor": "same"},
    }}}
    tools = {}
    mcp = SimpleNamespace(tool=lambda: lambda fn: tools.setdefault(fn.__name__, fn))
    register_platform_tools(mcp, SimpleNamespace(create=lambda: api))
    result = tools["list_works"](cursor="same")
    assert result["error"]["code"] == "INVALID_PAGINATION"
