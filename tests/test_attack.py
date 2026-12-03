import asyncio
from types import SimpleNamespace
from unittest.mock import Mock

from opencti_mcp.config import Settings
from opencti_mcp.server import create_server
from opencti_mcp.services.attack import AttackService
from opencti_mcp.services.intelligence import IntelligenceService


def fixture():
    api = Mock()
    factory = SimpleNamespace(create=lambda: api)
    return AttackService(factory, IntelligenceService(factory)), api


def technique(id="tech", mitre_id="T1059.001", chain="mitre-attack"):
    return {"id": id, "entity_type": "Attack-Pattern", "x_mitre_id": mitre_id, "name": id,
            "killChainPhases": [{"kill_chain_name": chain, "phase_name": "execution"}]}


def edge(id, kind, source, target):
    return {"id": id, "relationship_type": kind, "from": source, "to": target}


def page(*items, more=False):
    return {"entities": list(items), "pagination": {"hasNextPage": more, "endCursor": "next"}}


def test_exact_lookup_filters_by_mitre_id_and_resolves_parent():
    service, api = fixture()
    api.attack_pattern.list.return_value = page(technique())
    data = service.technique(" t1059.001 ")["data"]
    assert data["parent_technique_id"] == "T1059"
    assert api.attack_pattern.list.call_args.kwargs["filters"]["filters"][0]["values"] == ["T1059.001"]


def test_entity_ttps_batches_defenses_and_keeps_rule_types_and_evidence():
    service, api = fixture()
    actor = {"id": "actor", "entity_type": "Intrusion-Set"}
    attack = technique()
    mitigation = {"id": "mitigation", "entity_type": "Course-Of-Action"}
    rule = {"id": "rule", "entity_type": "Indicator", "pattern_type": "sigma", "pattern": "title: Test"}
    api.stix_core_object.read.return_value = actor
    api.stix_core_relationship.list.side_effect = [
        page(edge("use", "uses", actor, attack)),
        page(edge("mitigate", "mitigates", mitigation, attack),
             edge("detect", "indicates", rule, attack), more=True),
    ]
    data = service.entity_ttps("actor", 25, None, include_defenses=True)["data"]
    item = data["techniques"][0]
    assert item["relationship_ids"] == ["use"]
    assert item["mitigations"][0]["relationship_id"] == "mitigate"
    assert item["detection_rules"][0]["pattern"] == "title: Test"
    assert data["defenses_truncated"]
    assert api.stix_core_relationship.list.call_count == 2


def test_navigator_filters_domain_and_counts_distinct_sources():
    service, api = fixture()
    actor = {"id": "actor", "entity_type": "Intrusion-Set"}
    second = {"id": "malware", "entity_type": "Malware"}
    attack = technique()
    mobile = technique("mobile", "T1404", "mitre-mobile-attack")
    api.stix_core_relationship.list.return_value = page(
        edge("first", "uses", actor, attack), edge("duplicate", "uses", actor, attack),
        edge("second", "uses", second, attack), edge("other", "uses", actor, mobile),
    )
    layer = service.navigator(["actor", "malware"], "Layer", "enterprise-attack", 25)["data"]
    assert layer["versions"]["layer"] == "4.5"
    assert layer["techniques"] == [{"techniqueID": "T1059.001", "tactic": "execution", "score": 2}]


def test_detection_rules_keep_cursor_when_first_page_contains_only_stix_iocs():
    service, api = fixture()
    attack = technique()
    ioc = {"id": "ioc", "entity_type": "Indicator", "pattern_type": "stix", "pattern": "test"}
    api.attack_pattern.list.return_value = page(attack)
    api.stix_core_relationship.list.return_value = page(edge("link", "indicates", ioc, attack), more=True)
    result = service.related("T1059.001", "detection_rules", 1, None)
    assert result["data"]["detection_rules"] == []
    assert result["data"]["truncated"]
    assert result["pagination"]["next_cursor"] == "next"
    assert api.stix_core_relationship.list.call_args.kwargs["fromTypes"] == ["Indicator"]


def test_compare_matches_mitre_ids_across_opencti_records():
    service, api = fixture()
    left = {"id": "left", "entity_type": "Intrusion-Set"}
    right = {"id": "right", "entity_type": "Malware"}
    api.stix_core_object.read.side_effect = [left, right]
    api.stix_core_relationship.list.side_effect = [
        page(edge("left-use", "uses", left, technique("left-tech")), more=True),
        page(edge("right-use", "uses", right, technique("right-tech"))),
    ]
    data = service.compare("left", "right", 25)["data"]
    assert data["shared"][0]["technique_id"] == "T1059.001"
    assert data["shared"][0]["entity_a"][0]["relationship_ids"] == ["left-use"]
    assert data["shared"][0]["entity_b"][0]["relationship_ids"] == ["right-use"]
    assert data["entity_a_truncated"] and not data["entity_b_truncated"]


def test_attack_tools_registered():
    server = create_server(Settings("https://opencti.example", "test-token"))
    names = {tool.name for tool in asyncio.run(server.list_tools())}
    assert {
        "get_attack_technique", "search_attack_techniques", "get_entity_ttps",
        "get_actors_by_technique", "get_malware_by_technique", "get_technique_mitigations",
        "get_attack_matrix", "export_attack_navigator", "compare_ttp_profiles",
        "get_detection_rules_by_technique",
    } <= names
