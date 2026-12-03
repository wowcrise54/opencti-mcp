from types import SimpleNamespace
from unittest.mock import Mock

from opencti_mcp.server import create_server
from opencti_mcp.config import Settings
from opencti_mcp.services.cti import CTIService
from opencti_mcp.services.intelligence import IntelligenceService


def endpoint(id, entity_type):
    return {"id": id, "entity_type": entity_type, "name": id}


def relationship(id, kind, source, target):
    return {"id": id, "relationship_type": kind, "from": source, "to": target}


def page(*edges, more=False):
    return {"entities": list(edges), "pagination": {"hasNextPage": more, "endCursor": "next"}}


def service(root):
    api = Mock()
    api.stix_core_object.read.return_value = root
    factory = SimpleNamespace(create=lambda: api)
    return CTIService(factory, IntelligenceService(factory)), api


def test_actor_iocs_keep_direct_and_intermediate_evidence_in_two_relation_queries():
    actor = endpoint("actor", "Intrusion-Set")
    malware = endpoint("malware", "Malware")
    indicator = {**endpoint("indicator", "Indicator"), "pattern": "[domain-name:value = 'example.test']"}
    cti, api = service(actor)
    api.stix_core_relationship.list.side_effect = [
        page(relationship("direct", "indicates", indicator, actor),
             relationship("uses", "uses", actor, malware)),
        page(relationship("indirect", "indicates", indicator, malware), more=True),
    ]
    data = cti.iocs("actor", actor=True, limit=10)["data"]
    assert data["indicators"][0]["pattern"] == indicator["pattern"]
    assert data["indicators"][0]["paths"] == [["direct"], ["uses", "indirect"]]
    assert data["truncated"]
    assert api.stix_core_relationship.list.call_count == 2


def test_diamond_respects_direction():
    actor = endpoint("actor", "Threat-Actor-Group")
    country = endpoint("country", "Country")
    malware = endpoint("malware", "Malware")
    cti, api = service(actor)
    api.stix_core_relationship.list.return_value = page(
        relationship("targets", "targets", actor, country),
        relationship("uses", "uses", actor, malware),
        relationship("incoming", "targets", malware, actor),
    )
    data = cti.diamond("actor", 20)["data"]
    assert [item["id"] for item in data["victim"]] == ["country"]
    assert [item["id"] for item in data["capability"]] == ["malware"]
    assert data["infrastructure"] == []


def test_landscape_applies_filters_upstream_and_counts_unique_sources():
    actor = endpoint("actor", "Intrusion-Set")
    country = endpoint("country", "Country")
    cti, api = service(actor)
    api.stix_core_relationship.list.return_value = page(
        relationship("first", "targets", actor, country),
        relationship("second", "targets", actor, country),
    )
    data = cti.landscape("2025-01-01", None, ["country"], None, 10, None)["data"]
    args = api.stix_core_relationship.list.call_args.kwargs
    assert args["toId"] == ["country"]
    assert args["startTimeStart"] == "2025-01-01T00:00:00+00:00"
    assert data["countries"][0]["source_count"] == 1
    assert data["countries"][0]["relationship_ids"] == ["first", "second"]


def test_profile_preserves_type_specific_fields_and_pagination():
    malware = {**endpoint("family", "Malware"), "is_family": True, "aliases": ["Family"]}
    cti, api = service(malware)
    api.stix_core_relationship.list.return_value = page(more=True)
    result = cti.profile("family", ("Malware",), 5, "previous")
    assert result["data"]["entity"]["is_family"] is True
    assert result["data"]["entity"]["aliases"] == ["Family"]
    assert result["pagination"]["next_cursor"] == "next"
    assert api.stix_core_relationship.list.call_args.kwargs["after"] == "previous"


def test_comparison_matches_targets_by_id_and_preserves_evidence_per_actor():
    first = endpoint("a", "Intrusion-Set")
    second = endpoint("b", "Threat-Actor-Group")
    country = endpoint("country", "Country")
    tool = endpoint("tool", "Tool")
    cti, api = service(first)
    api.stix_core_object.read.side_effect = [first, second]
    api.stix_core_relationship.list.return_value = page(
        relationship("a-targets", "targets", first, country),
        relationship("b-targets", "targets", second, country),
        relationship("a-uses", "uses", first, tool),
        more=True,
    )
    data = cti.compare("a", "b", 20)["data"]
    assert data["shared"][0]["actor_a"]["relationship_ids"] == ["a-targets"]
    assert data["shared"][0]["actor_b"]["relationship_ids"] == ["b-targets"]
    assert [item["id"] for item in data["actor_a_only"]] == ["tool"]
    assert data["actor_b_only"] == []
    assert data["truncated"]


def test_all_specialized_cti_tools_are_registered():
    import asyncio

    server = create_server(Settings("https://opencti.example", "test-token"))
    names = {tool.name for tool in asyncio.run(server.list_tools())}
    assert {
        "get_threat_actor_profile", "get_intrusion_set_profile", "get_malware_profile",
        "get_campaign_profile", "get_infrastructure_profile", "get_threat_actor_iocs",
        "get_malware_iocs", "get_targeted_sectors", "get_targeted_countries",
        "get_threat_landscape", "compare_threat_actors", "get_diamond_model",
    } <= names
