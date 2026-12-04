import json
from types import SimpleNamespace
from unittest.mock import Mock

from opencti_mcp.services.stix import StixService


def test_entity_export_preserves_missing_ids_and_deduplicates_stix():
    api = Mock()
    api.query.side_effect = [{"data": {
        "id0": {"toStix": json.dumps({"id": "indicator--one", "type": "indicator"})},
        "id1": None,
        "id2": {"toStix": json.dumps({"id": "indicator--one", "type": "indicator"})},
    }}, {"data": {"id1": None}}]
    result = StixService(SimpleNamespace(create=lambda: api)).export_entities(["one", "missing", "alias"])
    assert result["data"]["missing_ids"] == ["missing"]
    assert len(result["data"]["bundle"]["objects"]) == 1
    assert api.query.call_args_list[0].args[1] == {"id0": "one", "id1": "missing", "id2": "alias"}
    assert api.query.call_args_list[1].args[1] == {"id1": "missing"}

def test_bundle_validation_rejects_duplicate_and_invalid_indicators():
    import uuid

    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": [
        {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}",
         "pattern": "invalid", "pattern_type": "stix"},
    ]}
    bundle["objects"].append(bundle["objects"][0])
    report = StixService(None).validate_bundle(bundle)["data"]
    assert report["valid"] is False
    assert {issue["code"] for issue in report["issues"]} == {"INVALID_OBJECT", "DUPLICATE_ID"}

def test_delta_uses_fixed_half_open_window_and_keeps_cursor():
    api = Mock()
    api.stix_core_object.list.return_value = {
        "entities": [{"id": "changed"}],
        "pagination": {"hasNextPage": True, "endCursor": "next"},
    }
    service = StixService(SimpleNamespace(create=lambda: api))
    result = service.delta("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z", 5, "old")
    filters = api.stix_core_object.list.call_args.kwargs["filters"]["filters"]
    assert [(item["key"], item["operator"]) for item in filters] == [
        (["updated_at"], "gte"), (["updated_at"], "lt"),
    ]
    assert result["pagination"]["next_cursor"] == "next"
    assert result["data"]["next_since"] is None

def test_export_resolves_sighting_through_generic_stix_lookup():
    api = Mock()
    api.query.side_effect = [
        {"data": {"id0": None}},
        {"data": {"id0": json.dumps({"id": "sighting--one", "type": "sighting"})}},
    ]
    service = StixService(SimpleNamespace(create=lambda: api))
    result = service.export_entities(["sighting"])
    assert result["data"]["missing_ids"] == []
    assert result["data"]["bundle"]["objects"][0]["type"] == "sighting"
    assert "stix(id:" in api.query.call_args.args[0]

def test_validate_exported_standard_objects_with_opencti_extensions():
    import uuid

    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": [{
        "type": "domain-name", "id": f"domain-name--{uuid.uuid4()}",
        "value": "example.test", "x_opencti_score": 50,
    }]}
    service = StixService(None)
    assert not service.validate_bundle(bundle)["data"]["valid"]
    assert service.validate_bundle(bundle, allow_opencti_extensions=True)["data"]["valid"]
    bundle["objects"][0] = {"type": "unknown-type", "id": f"unknown-type--{uuid.uuid4()}"}
    assert not service.validate_bundle(bundle, allow_opencti_extensions=True)["data"]["valid"]

def test_ioc_import_checks_shared_markings_once_and_reports_partial_items():
    from opencti_mcp.services.write import WritePolicy, WriteService

    api = Mock()
    api.marking_definition.read.return_value = {"id": "marking"}
    api.stix_cyber_observable.create.side_effect = [{"id": "one"}, RuntimeError("private")]
    factory = Mock()
    factory.create.return_value = api
    service = StixService(factory)
    write = WriteService(factory, WritePolicy(enabled=True))

    result = service.import_iocs(write, [
        {"observable_type": "Domain-Name", "value": "a.example"},
        {"observable_type": "Domain-Name", "value": "A.example"},
        {"observable_type": "Domain-Name", "value": "b.example"},
    ], ["marking"], False, True)["data"]
    assert result["status"] == "partial"
    assert len(result["items"]) == 2
    assert result["items"][1]["error"]["code"] == "OPENCTI_ERROR"
    factory.create.assert_called_once()
    api.marking_definition.read.assert_called_once()

def test_sighting_delta_uses_sighting_collection_and_window():
    api = Mock()
    api.stix_sighting_relationship.list.return_value = [{"id": "sighting"}]
    service = StixService(SimpleNamespace(create=lambda: api))
    result = service.delta("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z", 5, None, "sightings")
    assert result["data"]["section"] == "sightings"
    assert result["data"]["next_since"] == result["data"]["until"]
    assert result["data"]["items"] == [{"id": "sighting"}]
    assert api.stix_sighting_relationship.list.call_args.kwargs["orderBy"] == "created_at"
    api.stix_core_object.list.assert_not_called()
