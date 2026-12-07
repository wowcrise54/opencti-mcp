from types import SimpleNamespace
from unittest.mock import Mock

from opencti_mcp.services.cases import CaseService


def test_incident_search_preserves_cursor_and_filters():
    client = Mock()
    client.incident.list.return_value = {
        "entities": [{"id": "incident"}],
        "pagination": {"hasNextPage": True, "endCursor": "next"},
    }
    service = CaseService(SimpleNamespace(create=lambda: client))
    result = service.search_incidents(" phishing ", 10, "previous")
    assert result["data"]["items"] == [{"id": "incident"}]
    assert result["pagination"]["next_cursor"] == "next"
    assert client.incident.list.call_args.kwargs["search"] == "phishing"
    assert client.incident.list.call_args.kwargs["after"] == "previous"


def test_case_list_limits_scope_to_case_types():
    client = Mock()
    client.stix_domain_object.list.return_value = []
    service = CaseService(SimpleNamespace(create=lambda: client))
    service.list_cases(None, None, 25, None)
    assert client.stix_domain_object.list.call_args.kwargs["types"] == [
        "Case-Incident", "Case-Rfi", "Case-Rft",
    ]

def test_case_iocs_are_filtered_upstream_and_keep_the_cursor():
    client = Mock()
    client.query.return_value = {"data": {"container": {
        "id": "case", "entity_type": "Case-Incident",
        "objects": {
            "edges": [{"node": {"id": "observable"}}],
            "pageInfo": {"hasNextPage": True, "endCursor": "next", "globalCount": 2},
        },
    }}}
    service = CaseService(SimpleNamespace(create=lambda: client))
    result = service.get_case_iocs("case", 1, None)
    assert 'types: ["Indicator", "Stix-Cyber-Observable"]' in client.query.call_args.args[0]
    assert result["data"]["items"] == [{"id": "observable"}]
    assert result["pagination"]["next_cursor"] == "next"


def test_case_tasks_accept_each_supported_case_type():
    client = Mock()
    client.query.return_value = {"data": {"container": {
        "id": "case", "entity_type": "Case-Rfi",
        "tasks": {"edges": [{"node": {"id": "task"}}],
                  "pageInfo": {"hasNextPage": False, "globalCount": 1}},
    }}}
    service = CaseService(SimpleNamespace(create=lambda: client))
    result = service.get_case_tasks("case")
    assert result["data"]["items"] == [{"id": "task"}]
    assert "... on CaseRfi" in client.query.call_args.args[0]

def test_case_creation_requires_confirmation_and_preserves_markings():
    import pytest
    from opencti_mcp.core.common import ToolError
    from opencti_mcp.services.cases import CaseWriteService
    from opencti_mcp.services.write import WritePolicy, WriteService

    factory = Mock()
    policy = WriteService(factory, WritePolicy(enabled=True))
    service = CaseWriteService(policy)
    preview = service.create("Case-Rfi", " Request ", "", ["marking"], True, False)
    assert preview["name"] == "Request"
    with pytest.raises(ToolError, match="confirm=true"):
        service.create("Case-Rfi", "Request", "", ["marking"], False, False)
    factory.create.assert_not_called()

    api = factory.create.return_value
    api.marking_definition.read.return_value = {"id": "marking"}
    api.case_rfi.create.return_value = {"id": "rfi"}
    assert service.create("Case-Rfi", "Request", "", ["marking"], False, True)["id"] == "rfi"
    assert api.case_rfi.create.call_args.kwargs["objectMarking"] == ["marking"]
    assert api.case_rfi.create.call_args.kwargs["update"] is False

def test_assignment_adds_reference_without_replacing_assignees():
    from opencti_mcp.services.cases import CaseWriteService
    from opencti_mcp.services.write import WritePolicy, WriteService

    client = Mock()
    client.stix_domain_object.read.return_value = {"id": "case", "entity_type": "Case-Rfi"}
    client.query.return_value = {"data": {"stixCoreObjectEdit": {
        "relationAdd": {"id": "relation"},
    }}}
    service = CaseWriteService(WriteService(SimpleNamespace(create=lambda: client), WritePolicy(enabled=True)))
    assert service.assign_case("case", "user", False, True)["relationship_id"] == "relation"
    assert client.query.call_args.args[1] == {
        "id": "case", "input": {"toId": "user", "relationship_type": "object-assignee"},
    }

def test_incident_correlation_returns_direct_and_shared_ioc_evidence():
    client = Mock()
    client.incident.read.return_value = {"id": "root"}

    def edge(edge_id, source, target, source_type, target_type):
        return {"id": edge_id, "fromId": source, "toId": target,
                "from": {"id": source, "entity_type": source_type},
                "to": {"id": target, "entity_type": target_type}}

    client.stix_core_relationship.list.side_effect = [
        [edge("direct", "root", "other", "Incident", "Incident"),
         edge("root-ioc", "ioc", "root", "Indicator", "Incident")],
        [edge("other-ioc", "other", "ioc", "Incident", "Indicator")],
    ]
    service = CaseService(SimpleNamespace(create=lambda: client))
    result = service.find_related_incidents("root", 25)["data"]
    assert result["items"] == [{
        "incident": {"id": "other", "entity_type": "Incident"},
        "direct_relationship_ids": ["direct"],
        "shared_iocs": [{"id": "ioc", "relationship_ids": ["other-ioc", "root-ioc"]}],
    }]

def test_case_task_creation_supplies_case_in_native_task_payload():
    from opencti_mcp.services.cases import CaseWriteService
    from opencti_mcp.services.write import WritePolicy, WriteService

    client = Mock()
    client.stix_domain_object.read.return_value = {"id": "case", "entity_type": "Case-Incident"}
    client.marking_definition.read.return_value = {"id": "marking"}
    client.task.create.return_value = {"id": "task"}
    service = CaseWriteService(WriteService(SimpleNamespace(create=lambda: client), WritePolicy(enabled=True)))

    args = ("case", "Review evidence", "", ["marking"], None, False, True)
    result = service.create_case_task(*args, idempotency_key="test-key")
    assert service.create_case_task(*args, idempotency_key="test-key") == result
    client.task.create.assert_called_once()
    client.stix_domain_object.read.assert_called_once()
    assert result["task_id"] == "task"
    assert client.task.create.call_args.kwargs["objects"] == ["case"]
    client.query.assert_not_called()

def test_incident_context_paginates_relationships_and_sightings_independently():
    client = Mock()
    client.incident.read.return_value = {"id": "incident"}
    client.stix_core_relationship.list.return_value = {
        "entities": [{"id": "relationship"}],
        "pagination": {"hasNextPage": True, "endCursor": "relationships-next"},
    }
    client.stix_sighting_relationship.list.return_value = {
        "entities": [{"id": "sighting"}],
        "pagination": {"hasNextPage": True, "endCursor": "sightings-next"},
    }
    service = CaseService(SimpleNamespace(create=lambda: client))
    result = service.get_incident_context("incident", 5, "old-rel", "old-sighting")
    assert result["pagination"]["next_cursor"] == "relationships-next"
    assert result["data"]["sighting_pagination"]["next_cursor"] == "sightings-next"
    assert client.stix_core_relationship.list.call_args.kwargs["fromOrToId"] == ["incident"]
    assert client.stix_sighting_relationship.list.call_args.kwargs["fromOrToId"] == "incident"
    assert client.stix_sighting_relationship.list.call_args.kwargs["after"] == "old-sighting"
