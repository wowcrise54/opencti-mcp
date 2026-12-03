import xml.etree.ElementTree as ET

from opencti_mcp.services.graph import GraphService


def test_path_is_directional_and_keeps_relationship_ids(monkeypatch):
    graph = GraphService(None, None)
    monkeypatch.setattr(graph, "traverse_threat_graph", lambda *args, **kwargs: {
        "data": {"edges": [
            {"id": "r1", "source_id": "a", "target_id": "b"},
            {"id": "r2", "source_id": "c", "target_id": "b"},
        ], "truncated": False, "truncation_reason": None},
    })
    monkeypatch.setattr(graph, "_resolve_id", lambda value: value)
    assert graph.find_relationship_path("a", "c")["data"]["node_ids"] == ["a", "b", "c"]
    assert graph.find_relationship_path("a", "c", "outgoing")["data"]["found"] is False


def test_graphml_preserves_direction_and_escapes_text(monkeypatch):
    graph = GraphService(None, None)
    monkeypatch.setattr(graph, "_resolve_id", lambda value: value)
    monkeypatch.setattr(graph, "traverse_threat_graph", lambda *args, **kwargs: {
        "data": {"nodes": [{"id": "a"}, {"id": "b"}], "edges": [
            {"id": "r", "source_id": "a", "target_id": "b", "description": "x<&"},
        ], "truncated": False, "truncation_reason": None},
    })
    doc = ET.fromstring(graph.export_threat_graph("a", "graphml")["data"]["content"])
    edge = doc.find(".//{*}edge")
    assert edge.get("source") == "n0"
    assert edge.get("target") == "n1"
    assert "x<&" in edge.find("{*}data").text


def test_correlation_counts_distinct_inputs():
    from types import SimpleNamespace

    intel = SimpleNamespace(get_ioc_evidence=lambda value, kind: {"data": {
        "items": [{"id": value}], "indicators": [{"id": "shared"}],
        "reports": [{"id": "shared"}] if value == "one.example" else [],
        "truncated": value == "two.example",
    }})
    result = GraphService(None, intel).correlate_iocs([
        {"value": value, "observable_type": "Domain-Name"}
        for value in ("one.example", "two.example")
    ])["data"]
    assert result["shared"] == [{
        "kind": "indicator", "object": {"id": "shared"}, "ioc_indexes": [0, 1],
    }]
    assert result["truncated"]


def test_native_inference_returns_rule_and_premises():
    from types import SimpleNamespace

    premises = [{"id": "r1", "fromId": "a", "toId": "b"}]
    expected = {"id": "r2", "is_inferred": True, "x_opencti_inferences": [
        {"rule": {"id": "rule"}, "explanation": premises},
    ]}

    def query(document, variables):
        assert "$id: ID!" in document
        assert "x_opencti_inferences" in document
        assert variables == {"id": "r2"}
        return {"data": {"stixCoreRelationship": expected}}

    graph = GraphService(SimpleNamespace(create=lambda: SimpleNamespace(query=query)), None)
    assert graph.explain_inferred_relationship("r2")["data"] == expected


def test_stix_bundle_uses_opencti_objects():
    import json
    from types import SimpleNamespace

    a = {"id": "domain-name--f3ed133a-dc6b-5239-9908-ed1aa36fec9a",
         "type": "domain-name", "value": "a.example"}

    def query(document, variables):
        assert "toStix(version: stix_2_1)" in document
        assert variables == {"id0": "internal"}
        return {"data": {"id0": {"toStix": json.dumps(a)}}}

    graph = GraphService(SimpleNamespace(create=lambda: SimpleNamespace(query=query)), None)
    bundle = graph._export_stix({"nodes": [{"id": "internal"}], "edges": []})
    assert bundle["type"] == "bundle"
    assert bundle["objects"] == [a]


def test_mcp_registers_extended_graph_tools():
    from opencti_mcp.config import Settings
    from opencti_mcp.server import create_server

    server = create_server(Settings("https://opencti.example", "test-token"))
    names = {tool.name for tool in server._tool_manager.list_tools()}
    assert {
        "find_relationship_path", "find_common_neighbors", "correlate_iocs",
        "find_shared_infrastructure", "get_entity_timeline", "get_relationship_evidence",
        "explain_inferred_relationship", "get_container_correlations", "export_threat_graph",
    } <= names



def test_shared_infrastructure_keeps_evidence_and_truncation(monkeypatch):
    from types import SimpleNamespace

    graph = GraphService(SimpleNamespace(create=lambda: None), None)
    monkeypatch.setattr(graph, "_resolve_id", lambda value: value)

    def page(client, root, **kwargs):
        return {"items": [
            {"id": root + neighbor, "source_id": root, "source_type": "Malware",
             "target_id": neighbor, "target_type": kind}
            for neighbor, kind in (("domain", "Domain-Name"), ("actor", "Intrusion-Set"))
        ], "pagination": {"has_next_page": root == "b"}}

    monkeypatch.setattr(graph, "_page", page)
    result = graph.find_shared_infrastructure(["a", "b"])["data"]
    assert [item["id"] for item in result["items"]] == ["domain"]
    assert set(result["items"][0]["relationships_by_entity"]) == {"a", "b"}
    assert result["truncated"]


def test_container_correlation_uses_native_via_types_and_cursor():
    from types import SimpleNamespace

    def query(document, variables):
        assert 'viaTypes: ["Indicator", "Stix-Cyber-Observable"]' in document
        assert variables == {"id": "report", "first": 5, "after": "cursor"}
        return {"data": {"container": {"id": "report", "relatedContainers": {
            "edges": [{"node": {"id": "report"}}, {"node": {"id": "case"}}],
            "pageInfo": {"hasNextPage": True, "endCursor": "next"},
        }}}}

    graph = GraphService(SimpleNamespace(create=lambda: SimpleNamespace(query=query)), None)
    result = graph.get_container_correlations("report", 5, "cursor")
    assert result["data"]["items"] == [{"id": "case"}]
    assert result["pagination"]["next_cursor"] == "next"


def test_timeline_merges_entity_relationship_and_sighting_dates(monkeypatch):
    from types import SimpleNamespace

    intel = SimpleNamespace(
        get_entity=lambda *args, **kwargs: {"data": {
            "id": "entity", "first_seen": "2026-01-01T04:30:00+05:00",
        }},
        get_entity_sightings=lambda *args: {
            "data": {"items": [{"id": "sighting", "last_seen": "2026-01-02T00:00:00Z"}]},
            "pagination": {"has_next_page": True},
        },
    )
    graph = GraphService(SimpleNamespace(create=lambda: None), intel)
    monkeypatch.setattr(graph, "_page", lambda *args, **kwargs: {
        "items": [{"id": "relationship", "start_time": "2026-01-01T00:00:00Z"}],
        "pagination": {"has_next_page": False},
    })
    result = graph.get_entity_timeline("entity")["data"]
    assert [event["kind"] for event in result["events"]] == ["sighting", "relationship", "entity"]
    assert result["events"][-1]["date"] == "2025-12-31T23:30:00+00:00"
    assert result["truncated"]
