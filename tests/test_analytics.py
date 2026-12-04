from types import SimpleNamespace
from unittest.mock import Mock

from opencti_mcp.services.analytics import AnalyticsService


def test_native_count_passes_type_label_and_search_filters():
    api = Mock()
    api.query.return_value = {"data": {"stixCoreObjectsNumber": {"count": 2, "total": 7}}}
    service = AnalyticsService(SimpleNamespace(create=lambda: api))
    result = service.count(["Indicator"], ["label"], " sample ")
    assert result["data"] == {"count": 2, "total": 7}
    variables = api.query.call_args.args[1]
    assert variables["types"] == ["Indicator"]
    assert variables["search"] == "sample"
    assert variables["filters"]["filters"][0]["values"] == ["label"]

def test_quality_report_marks_partial_scan_and_counts_missing_metadata():
    api = Mock()
    api.stix_core_object.list.return_value = {"entities": [{
        "id": "indicator", "entity_type": "Indicator",
        "numberOfConnectedElement": 0, "objectMarking": [], "createdBy": None,
        "valid_until": "2025-01-01T00:00:00Z",
    }], "pagination": {"hasNextPage": True, "endCursor": "next"}}
    service = AnalyticsService(SimpleNamespace(create=lambda: api))
    result = service.quality_report(None, 1, None)
    assert result["data"]["counts"] == {
        "no_connected_objects": 1, "missing_markings": 1,
        "missing_source": 1, "expired_indicators": 1,
    }
    assert result["data"]["sampled_count"] == 1
    assert result["pagination"]["next_cursor"] == "next"

def test_technique_ranking_aggregates_incoming_uses_connections():
    api = Mock()
    api.query.return_value = {"data": {"stixCoreRelationshipsDistribution": [
        {"label": "Technique", "value": 7, "entity": {"id": "technique"}},
    ]}}
    service = AnalyticsService(SimpleNamespace(create=lambda: api))
    result = service.top(["Attack-Pattern"], "uses_count", 10)
    assert result["data"]["items"][0]["value"] == 7
    document, variables = api.query.call_args.args
    assert 'field: "internal_id"' in document
    assert 'relationship_type: ["uses"]' in document
    assert "isTo: true" in document
    assert variables["types"] == ["Attack-Pattern"]
