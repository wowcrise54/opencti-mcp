import asyncio
import os
from uuid import uuid4

import pytest

from opencti_mcp.config import Settings
from opencti_mcp.server import create_server


pytestmark = pytest.mark.skipif(
    os.getenv("OPENCTI_MCP_LIVE_TEST") != "1",
    reason="Set OPENCTI_MCP_LIVE_TEST=1 with credentials for a test OpenCTI instance",
)


def live_server(monkeypatch, *, writes=False):
    settings = Settings.from_env()
    monkeypatch.setenv("OPENCTI_MCP_PROFILE", "full")
    monkeypatch.delenv("OPENCTI_MCP_TOOL_GROUPS", raising=False)
    monkeypatch.setenv("OPENCTI_MCP_WRITE_ENABLED", "true" if writes else "false")
    return create_server(settings)


async def call(server, name, arguments, *, require_success=True):
    result = await server.call_tool(name, arguments)
    payload = result.structured_content
    assert payload is not None, f"{name} returned no structured response"
    if require_success:
        assert payload["success"], f"{name}: {payload['error']['code']}"
        assert payload["data"] is not None
    return payload


@pytest.mark.parametrize(("name", "arguments"), [
    ("get_platform_version", {}),
    ("advanced_search_entities", {"query": "MCP smoke", "limit": 1}),
    ("advanced_search_indicators", {"pattern_types": ["stix"], "limit": 1}),
    ("search_by_external_id", {"external_id": "MCP-SMOKE-REFERENCE", "limit": 1}),
    ("search_by_alias", {"alias": "MCP smoke", "limit": 1}),
    ("search_relationships", {"limit": 1}),
    ("search_observables", {"limit": 1}),
    ("search_groupings", {"limit": 1}),
    ("search_vulnerabilities", {"limit": 1}),
    ("get_recent_vulnerabilities", {"limit": 1}),
    ("search_detection_rules", {"limit": 1}),
    ("export_detection_rules", {"limit": 1}),
    ("list_draft_workspaces", {"limit": 1}),
    ("search_incidents", {"limit": 1}),
    ("list_cases", {"limit": 1}),
    ("count_entities", {"types": ["Indicator"]}),
    ("get_entity_distribution", {"limit": 1}),
    ("get_intelligence_delta", {
        "since": "2025-01-01T00:00:00Z", "until": "2025-01-02T00:00:00Z", "limit": 1,
    }),
    ("list_taxii_collections", {"limit": 1}),
    ("list_live_streams", {"limit": 1}),
    ("list_feeds", {"limit": 1}),
    ("list_works", {"limit": 1}),
    ("list_playbooks", {"limit": 1}),
])
def test_read_tool_against_opencti(name, arguments, monkeypatch):
    asyncio.run(call(live_server(monkeypatch), name, arguments))


@pytest.mark.skipif(
    os.getenv("OPENCTI_MCP_LIVE_WRITE_TEST") != "1",
    reason="Enable only against a test tenant with draft create and discard permissions",
)
def test_draft_create_replay_update_and_discard(monkeypatch):
    server = live_server(monkeypatch, writes=True)
    unique = str(uuid4())
    title = f"MCP integration {unique}"
    confirmed = {"dry_run": False, "confirm": True}

    async def workflow():
        arguments = {"name": title, "idempotency_key": unique, **confirmed}
        created = await call(server, "create_draft_workspace", arguments)
        draft_id = created["data"]["draft_id"]
        read_arguments = {"draft_id": draft_id}
        try:
            replay = await call(server, "create_draft_workspace", arguments)
            assert replay["data"]["draft_id"] == draft_id
            await call(server, "update_draft_workspace", {
                **read_arguments, **confirmed, "description": "OpenCTI MCP integration test",
            })
            draft = await call(server, "get_draft_workspaces", read_arguments)
            assert draft["data"]["id"] == draft_id
            assert draft["data"]["name"] == title
            assert draft["data"]["description"] == "OpenCTI MCP integration test"
            validation = await call(server, "validate_draft", read_arguments)
            assert "NO_CHANGES" in validation["data"]["blockers"]
        finally:
            removed = await call(server, "discard_draft", {**read_arguments, **confirmed})
            assert removed["data"]["draft_id"] == draft_id
        missing = await call(server, "get_draft_workspaces", read_arguments, require_success=False)
        assert not missing["success"] and missing["error"]["code"] == "NOT_FOUND"

    asyncio.run(workflow())

def test_report_reads_against_opencti(monkeypatch):
    async def workflow():
        server = live_server(monkeypatch)
        search = await call(server, "search_reports", {"limit": 1})
        reports = search["data"]["items"]
        if not reports:
            pytest.skip("Test instance needs at least one accessible report")
        report_id = reports[0]["id"]
        report = await call(server, "get_report", {"report_id": report_id})
        assert report["data"]["id"] == report_id
        for name in ("get_report_objects", "get_report_iocs", "get_report_ttps"):
            await call(server, name, {"report_id": report_id, "limit": 1})
        for name in ("get_entity_notes", "get_entity_opinions", "get_entity_files"):
            await call(server, name, {"entity_id": report_id, "limit": 1})

    asyncio.run(workflow())


def test_vulnerability_reads_against_opencti(monkeypatch):
    async def workflow():
        server = live_server(monkeypatch)
        results = await call(server, "search_vulnerabilities", {"limit": 1})
        vulnerabilities = results["data"]["items"]
        if not vulnerabilities:
            pytest.skip("Test instance needs at least one accessible vulnerability")
        vulnerability_id = vulnerabilities[0]["id"]
        for name in ("get_vulnerability_profile", "get_vulnerability_priority"):
            await call(server, name, {"vulnerability_id": vulnerability_id})
        for category in ("threat_actors", "malware", "iocs", "ttps", "mitigations"):
            await call(server, f"get_vulnerability_{category}",
                       {"vulnerability_id": vulnerability_id, "limit": 1})

    asyncio.run(workflow())
