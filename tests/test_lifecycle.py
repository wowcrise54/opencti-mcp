from unittest.mock import Mock

import pytest

from opencti_mcp.core.common import ToolError
from opencti_mcp.services.write import WritePolicy, WriteService


def test_lifecycle_patch_validates_fields_and_preserves_zero():
    factory = Mock()
    service = WriteService(factory, WritePolicy(True))
    preview = service.update_fields("obj-123", {"confidence": 0}, "update_entity", True, False)
    assert preview["changes"] == {"confidence": 0}
    with pytest.raises(ToolError):
        service.update_fields("obj-123", {"objectMarking": []}, "update_entity", False, True)
    factory.create.assert_not_called()


def test_relationship_type_cannot_be_patched_as_entity():
    factory = Mock()
    service = WriteService(factory, WritePolicy(True))
    service._read_target = Mock(return_value=({"id": "rel-123"}, "relationship"))
    with pytest.raises(ToolError, match="type"):
        service.update_fields("rel-123", {"description": "new"}, "update_entity", False, True)
    factory.create.return_value.query.assert_not_called()


def test_indicator_sends_one_patch_for_all_changes():
    factory = Mock()
    api = factory.create.return_value
    service = WriteService(factory, WritePolicy(True))
    service._read_target = Mock(return_value=({"id": "canonical", "entity_type": "Indicator"}, "domain"))
    api.indicator.read.return_value = {"pattern_type": "stix", "valid_from": "2025-01-01T00:00:00Z"}
    api.stix_domain_object.update_field.return_value = {"id": "canonical"}
    result = service.update_fields(
        "indicator--123",
        {"pattern": "[ipv4-addr:value = '192.0.2.1']", "x_opencti_score": 0,
         "valid_until": "2026-01-01T00:00:00Z"},
        "update_indicator", False, True,
    )
    assert result["status"] == "updated"
    api.stix_domain_object.update_field.assert_called_once_with(id="canonical", input=[
        {"key": "pattern", "value": ["[ipv4-addr:value = '192.0.2.1']"]},
        {"key": "x_opencti_score", "value": ["0"]},
        {"key": "valid_until", "value": ["2026-01-01T00:00:00+00:00"]},
    ])


def test_merge_refuses_source_alias_of_target():
    factory = Mock()
    service = WriteService(factory, WritePolicy(True))
    service._read_target = Mock(return_value=({"id": "canonical", "entity_type": "Malware"}, "domain"))
    with pytest.raises(ToolError, match="resolves to the target"):
        service.merge_entities("obj-123", ["malware--123"], False, True)
    factory.create.return_value.stix.merge.assert_not_called()


def test_bulk_removal_reports_partial_confirmation():
    factory = Mock()
    api = factory.create.return_value
    api.label.read.return_value = {"id": "label-123"}
    api.query.return_value = {"data": {"stixDomainObjectEdit": {"relationDelete": {"id": "obj-123"}}}}
    service = WriteService(factory, WritePolicy(True))
    service._read_target = Mock(side_effect=[
        ({"id": "obj-123", "objectLabel": [{"id": "label-123"}]}, "domain"),
        ToolError("ENTITY_NOT_FOUND", "Missing"),
    ])
    result = service.bulk_remove_labels(["obj-123", "obj-456"], ["test"], False, True)
    assert not result["complete"]
    assert [item["status"] for item in result["items"]] == ["removed", "unconfirmed"]
    assert api.query.call_count == 1


def test_lifecycle_tools_are_registered_and_preview_uses_mcp_defaults():
    import asyncio

    from opencti_mcp.config import Settings
    from opencti_mcp.server import create_server

    server = create_server(Settings("https://opencti.example", "token"))
    tools = {tool.name: tool for tool in server._tool_manager.list_tools()}
    assert {
        "update_entity", "update_indicator", "update_observable", "update_relationship",
        "delete_relationship", "remove_label", "bulk_remove_labels", "set_entity_score",
        "set_entity_confidence", "revoke_indicator", "find_duplicate_entities",
        "merge_entities", "get_entity_history",
    } <= tools.keys()
    tool = tools["update_indicator"]
    args = tool.fn_metadata.arg_model.model_validate({"indicator_id": "obj-123", "score": 0})
    result = asyncio.run(tool.fn(**args.model_dump()))
    assert result["data"]["changes"] == {"x_opencti_score": 0}
