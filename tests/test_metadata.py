from types import SimpleNamespace
from unittest.mock import Mock

from opencti_mcp.config import Settings
from opencti_mcp.server import create_server
from opencti_mcp.services.write import WritePolicy, WriteService
from opencti_mcp.tools.metadata import register_metadata_tools


def metadata_tools(api, enabled=False):
    tools = {}
    mcp = SimpleNamespace(tool=lambda: lambda fn: tools.setdefault(fn.__name__, fn))
    factory = SimpleNamespace(create=lambda: api)
    register_metadata_tools(mcp, factory, WriteService(factory, WritePolicy(enabled)))
    return tools


def test_marking_ids_and_cursor_are_returned_to_mcp_callers():
    marking = {"id": "marking-id", "definition": "TLP:AMBER"}
    api = Mock()
    api.query.return_value = {"data": {"me": {"allowed_marking": [
        {"id": "red-id", "definition": "TLP:RED"}, marking,
        {"id": "green-id", "definition": "TLP:GREEN"},
        {"id": "other-id", "definition": "Other"},
    ]}}}
    tool = metadata_tools(api)["list_marking_definitions"]
    result = tool(search="TLP", limit=1)
    assert result["data"] == [marking]
    next_page = tool(search="TLP", limit=1, cursor=result["pagination"]["next_cursor"])
    assert next_page["data"][0]["id"] == "green-id"
    assert "allowed_marking" in api.query.call_args.args[0]


def test_metadata_writes_require_write_policy_and_default_to_preview():
    api = Mock()
    tools = metadata_tools(api)
    for name, args in [
        ("create_label", ("reviewed",)),
        ("set_entity_status", ("object-id", "status-id")),
        ("add_external_reference", ("object-id", "Source", "https://example.org/report")),
    ]:
        assert tools[name](*args)["data"]["status"] == "dry_run"
        result = tools[name](*args, dry_run=False, confirm=True)
        assert result["error"]["code"] == "WRITE_DISABLED"
    assert not api.mock_calls


def test_status_is_validated_against_the_target_workflow():
    api = Mock()
    api.stix_core_object.read.return_value = {
        "id": "object-id", "entity_type": "Incident", "parent_types": ["Stix-Domain-Object"],
    }
    api.query.return_value = {"data": {"subType": {
        "workflowEnabled": True, "statuses": [{"id": "other-status", "disabled": False}],
    }}}
    result = metadata_tools(api, enabled=True)["set_entity_status"](
        "object-id", "status-id", dry_run=False, confirm=True,
    )
    assert result["error"]["code"] == "INVALID_STATUS"
    api.stix_domain_object.update_field.assert_not_called()

def test_metadata_tools_are_exposed_by_the_server():
    import asyncio

    server = create_server(Settings("https://opencti.example", "test-token"))
    names = {tool.name for tool in asyncio.run(server.list_tools())}
    assert {
        "list_labels", "create_label", "list_marking_definitions", "list_identities",
        "list_entity_types", "get_entity_schema", "list_relationship_types",
        "list_workflow_statuses", "set_entity_status", "get_external_references",
        "add_external_reference", "get_current_user", "get_server_capabilities",
    } <= names


def test_catalog_includes_observables_and_paginates_deduplicated_types():
    api = Mock()

    def group(*types):
        return {"edges": [{"node": {"id": kind, "label": kind}} for kind in types]}

    api.query.return_value = {"data": {
        "defaults": group("Indicator", "External-Reference"),
        "observables": group("IPv4-Addr"),
        "metadata": group("External-Reference", "Marking-Definition"),
    }}
    tool = metadata_tools(api)["list_entity_types"]
    first = tool(limit=2)
    second = tool(limit=2, cursor=first["pagination"]["next_cursor"])
    assert [item["id"] for item in first["data"] + second["data"]] == [
        "External-Reference", "Indicator", "IPv4-Addr", "Marking-Definition",
    ]


def test_attach_external_reference_returns_reference_and_relationship_ids():
    api = Mock()
    api.stix_core_object.read.return_value = {
        "id": "canonical-id", "entity_type": "Incident", "parent_types": ["Stix-Domain-Object"],
    }
    api.external_reference.create.return_value = {"id": "reference-id"}
    api.query.return_value = {"data": {"stixCoreObjectEdit": {"relationAdd": {"id": "link-id"}}}}
    result = metadata_tools(api, enabled=True)["add_external_reference"](
        "object-id", "Source", external_id="article-1", dry_run=False, confirm=True,
    )
    assert result["data"] == {
        "status": "attached", "id": "canonical-id", "reference_id": "reference-id",
        "relationship_id": "link-id",
    }
    assert api.query.call_args.args[1] == {
        "id": "canonical-id", "input": {"toId": "reference-id", "relationship_type": "external-reference"},
    }

def test_schema_catalog_is_reused_between_type_reads():
    api = Mock()
    api.query.return_value = {"data": {"schemaAttributes": [
        {"type": "Indicator", "attributes": []},
        {"type": "Malware", "attributes": []},
    ]}}
    tools = {}
    mcp = SimpleNamespace(tool=lambda: lambda fn: tools.setdefault(fn.__name__, fn))
    register_metadata_tools(mcp, SimpleNamespace(create=lambda: api), None)
    assert tools["get_entity_schema"]("Indicator")["success"]
    assert tools["get_entity_schema"]("Malware")["success"]
    assert api.query.call_count == 1
