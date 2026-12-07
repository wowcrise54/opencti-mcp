import pytest

from opencti_mcp.server import http_clients
from opencti_mcp.config import Settings


def test_http_clients_have_separate_profiles_and_upstream_credentials(monkeypatch):
    monkeypatch.setenv("OPENCTI_MCP_HTTP_CLIENTS", '{"reader":{"token_env":"READER","upstream_token_env":"READER_CT","profile":"read"}}')
    monkeypatch.setenv("READER", "a" * 32)
    monkeypatch.setenv("READER_CT", "restricted")
    clients = http_clients(Settings("https://opencti.example", "admin"))
    assert clients == [(b"Bearer " + b"a" * 32, Settings("https://opencti.example", "restricted"), "read")]

    monkeypatch.delenv("READER_CT")
    with pytest.raises(ValueError, match="upstream"):
        http_clients(Settings("https://opencti.example", "admin"))

def test_http_clients_dispatch_to_distinct_tool_lists(monkeypatch):
    from starlette.testclient import TestClient

    from opencti_mcp.server import create_http_app

    monkeypatch.setenv("OPENCTI_MCP_PROFILE", "full")
    monkeypatch.setenv("OPENCTI_MCP_TOOL_GROUPS", "containers")
    monkeypatch.setenv("OPENCTI_MCP_HTTP_HOST", "testserver")
    monkeypatch.setenv("OPENCTI_MCP_HTTP_CLIENTS", """{
        "reader":{"token_env":"TOKEN_READ","upstream_token_env":"UPSTREAM_READ","profile":"read"},
        "writer":{"token_env":"TOKEN_WRITE","upstream_token_env":"UPSTREAM_WRITE","profile":"write"}
    }""")
    monkeypatch.setenv("TOKEN_READ", "r" * 32)
    monkeypatch.setenv("TOKEN_WRITE", "w" * 32)
    monkeypatch.setenv("UPSTREAM_READ", "upstream-reader")
    monkeypatch.setenv("UPSTREAM_WRITE", "upstream-writer")
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    with TestClient(create_http_app(Settings("https://opencti.example", "unused"))) as client:
        assert client.post("/mcp", json=message).status_code == 401
        for token, can_write in [("r" * 32, False), ("w" * 32, True)]:
            response = client.post("/mcp", json=message, headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json, text/event-stream",
            })
            assert response.status_code == 200
            names = {tool["name"] for tool in response.json()["result"]["tools"]}
            assert "get_report" in names
            assert ("create_report" in names) == can_write
            assert "remove_objects_from_container" not in names

def test_async_handler_shares_limit_with_threaded_handler():
    import asyncio
    from threading import Event

    from opencti_mcp.infrastructure.concurrency import RequestConcurrency

    async def run():
        limiter = RequestConcurrency(1)
        entered = asyncio.Event()
        release = asyncio.Event()
        called = Event()

        async def hold():
            entered.set()
            await release.wait()

        def threaded():
            called.set()

        holder = asyncio.create_task(limiter.wrap(hold)())
        await entered.wait()
        worker = asyncio.create_task(limiter.wrap(threaded)())
        try:
            await asyncio.sleep(0)
            assert limiter.limiter.borrowed_tokens == 1
            assert not called.is_set()
        finally:
            release.set()
            await asyncio.gather(holder, worker)
        assert called.is_set()

    asyncio.run(run())
