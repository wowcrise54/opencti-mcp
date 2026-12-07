import asyncio
from types import SimpleNamespace
from unittest.mock import Mock

from opencti_mcp.config import Settings
from opencti_mcp.server import create_server
from opencti_mcp.services.write import WritePolicy, WriteService
from opencti_mcp.tools.ioc_enrichment import register_ioc_enrichment_tools


def setup_tools(evidence=None, sightings=(), enabled=False):
    api = Mock()
    factory = SimpleNamespace(create=lambda: api)
    intelligence = Mock()
    intelligence.get_ioc_evidence.return_value = {"data": evidence or {
        "value": "192.0.2.45", "matched": False, "items": [], "indicators": [],
        "reports": [], "truncated": False,
    }}
    intelligence.get_entity_sightings.side_effect = sightings if callable(sightings) else None
    intelligence.get_entity_sightings.return_value = {
        "data": {"items": [] if callable(sightings) else list(sightings)}, "pagination": {"has_next_page": False},
    }
    tools = {}
    mcp = SimpleNamespace(tool=lambda: lambda fn: tools.setdefault(fn.__name__, fn))
    register_ioc_enrichment_tools(mcp, factory, intelligence, WriteService(factory, WritePolicy(enabled)))
    return tools, api


def test_all_tools_are_registered():
    server = create_server(Settings("https://opencti.example", "test-token"))
    names = {tool.name for tool in asyncio.run(server.list_tools())}
    assert {
        "enrich_observable", "bulk_enrich_observables", "get_available_enrichers",
        "get_enrichment_results", "get_ioc_verdict", "bulk_ioc_verdict",
        "get_indicator_lifecycle", "promote_observable_to_indicator", "create_sighting",
        "update_sighting", "mark_false_positive", "get_ioc_provenance",
        "get_indicator_decay_history",
    } <= names


def test_absent_and_high_score_alone_are_unknown():
    tools, _ = setup_tools()
    assert tools["get_ioc_verdict"]("192.0.2.45", "IPv4-Addr")["data"]["verdict"] == "unknown"
    tools, _ = setup_tools({
        "matched": True, "items": [{"id": "obs", "x_opencti_score": 99}],
        "indicators": [], "reports": [], "truncated": False,
    })
    assert tools["get_ioc_verdict"]("192.0.2.45", "IPv4-Addr")["data"]["verdict"] == "unknown"


def test_conflicting_sightings_do_not_hide_false_positive():
    tools, _ = setup_tools({
        "matched": True, "items": [{"id": "obs"}],
        "indicators": [{"id": "ind", "active": True, "confidence": 95, "x_opencti_score": 99}],
        "reports": [], "truncated": False,
    }, [{"id": "positive", "x_opencti_negative": False}, {"id": "negative", "x_opencti_negative": True}])
    result = tools["get_ioc_verdict"]("192.0.2.45", "IPv4-Addr")["data"]
    assert result["verdict"] == "suspicious"
    assert result["sightings"]["false_positive_count"] == 1


def test_all_write_tools_check_policy_before_network():
    tools, api = setup_tools()
    for name, args in [
        ("enrich_observable", ("obs", "connector")),
        ("bulk_enrich_observables", (["obs"], "connector")),
        ("promote_observable_to_indicator", ("obs",)),
        ("create_sighting", ("obs", "where")),
        ("update_sighting", ("sighting",)),
        ("mark_false_positive", ("sighting", "Analyst confirmed benign activity")),
    ]:
        result = tools[name](*args, dry_run=False, confirm=True)
        assert result["error"]["code"] == "WRITE_DISABLED"
    assert not api.mock_calls


def test_bulk_enrichment_caches_connector_selection_and_submits_once_per_object():
    tools, api = setup_tools(enabled=True)
    mutations = []

    def query(document, variables):
        if "query EnrichmentTarget" in document:
            key = variables["id"]
            return {"data": {"stixCyberObservable": {
                "id": "obs" if key == "alias" else key, "standard_id": "ipv4-addr--test",
                "entity_type": "IPv4-Addr",
            }}}
        if "query AvailableEnrichers" in document:
            return {"data": {"enrichmentConnectors": [
                {"id": "enricher", "name": "Hygiene", "active": True},
                {"id": "inactive", "name": "Hygiene", "active": False},
            ]}}
        mutations.append(variables)
        return {"data": {"stixCoreObjectEdit": {"askEnrichment": {"id": "work"}}}}

    api.query.side_effect = query
    tool = tools["bulk_enrich_observables"]
    preview = tool(["obs", "alias", "other"], "Hygiene")["data"]["items"]
    assert [row["result"]["status"] for row in preview] == ["planned", "duplicate", "planned"]
    assert not mutations
    actual = tool(["obs", "alias", "other"], "Hygiene", dry_run=False, confirm=True)["data"]["items"]
    assert actual[0]["result"]["work_id"] == "work"
    assert mutations == [{"id": "obs", "connector": "enricher"}, {"id": "other", "connector": "enricher"}]


def test_false_positive_patches_only_the_sighting_with_an_audit_reason():
    tools, api = setup_tools(enabled=True)
    api.query.return_value = {"data": {"stixSightingRelationshipEdit": {
        "fieldPatch": {"id": "sid", "x_opencti_negative": True, "description": "Original description"},
    }}}
    mark = tools["mark_false_positive"]
    assert mark("sid", "Benign lab traffic")["data"]["status"] == "dry_run"
    api.query.assert_not_called()
    actual = mark("sid", "Benign lab traffic", dry_run=False, confirm=True)
    assert actual["data"]["description"] == "Original description"
    assert api.query.call_args.args[1] == {
        "id": "sid", "input": [{"key": "x_opencti_negative", "value": [True]}],
        "reason": "Benign lab traffic",
    }


def test_one_sided_date_update_validates_against_existing_sighting():
    tools, api = setup_tools(enabled=True)
    api.query.return_value = {"data": {"stixSightingRelationship": {
        "id": "sid", "first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-01-02T00:00:00Z",
    }}}
    result = tools["update_sighting"]("sid", first_seen="2026-01-03", dry_run=False, confirm=True)
    assert result["error"]["code"] == "INVALID_ARGUMENT"
    assert api.query.call_count == 1


def test_lifecycle_and_decay_use_platform_data_without_fabricating_points():
    tools, api = setup_tools()
    api.query.side_effect = [
        {"data": {"indicator": {
            "id": "ind", "revoked": False, "valid_until": "2000-01-01T00:00:00Z",
        }}},
        {"data": {"indicator": {"id": "ind", "x_opencti_score": 23, "decay_history": None}}},
    ]
    assert tools["get_indicator_lifecycle"]("ind")["data"]["lifecycle_state"] == "expired"
    data = tools["get_indicator_decay_history"]("ind")["data"]
    assert data["history_available"] is False
    assert data["x_opencti_score"] == 23

def test_ioc_verdict_reads_second_page_before_asserting_malicious():
    def sightings(entity_id, since, until, limit, cursor):
        return {
            "data": {"items": [{"id": cursor or "first", "x_opencti_negative": cursor is not None}]},
            "pagination": {"has_next_page": cursor is None, "next_cursor": "next" if cursor is None else None},
        }

    tools, _ = setup_tools({
        "matched": True, "items": [],
        "indicators": [{"id": "ind", "active": True, "confidence": 95}],
        "reports": [], "truncated": False,
    }, sightings=sightings)
    result = tools["get_ioc_verdict"]("192.0.2.45", "IPv4-Addr")["data"]
    assert result["reasons"] == ["conflicting_sightings"]
    assert result["evidence_incomplete"] is False
