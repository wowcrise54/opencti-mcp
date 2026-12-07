from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from opencti_mcp.core.common import ToolError
from opencti_mcp.services.search import SearchService


def service():
    api = Mock()
    return SearchService(SimpleNamespace(create=lambda: api)), api


def test_search_uses_native_filters_and_checks_cursor():
    search, api = service()
    api.stix_core_object.list.return_value = {
        "entities": [], "pagination": {"hasNextPage": True, "endCursor": "current"},
    }
    with pytest.raises(ToolError, match="advance"):
        search.list("stix_core_object", 25, "current", equal={"aliases": ["Sample"]})
    kwargs = api.stix_core_object.list.call_args.kwargs
    assert kwargs["after"] == "current"
    assert kwargs["filters"]["filters"][0]["key"] == ["aliases"]


def test_bulk_reads_preserve_order_missing_and_duplicates():
    search, api = service()
    api.stix_core_object.read.side_effect = lambda id: {"id": id} if id == "entity" else None
    api.stix_cyber_observable.read.return_value = None
    items = search.bulk(["entity", "missing", "entity"])["data"]["items"]
    assert [item["requested_id"] for item in items] == ["entity", "missing", "entity"]
    assert items[1]["entity"] is None
    assert api.stix_core_object.read.call_count == 2

def test_intelligence_search_checks_cursor():
    from opencti_mcp.services.intelligence import IntelligenceService

    api = Mock()
    api.stix_core_object.list.return_value = {
        "entities": [], "pagination": {"hasNextPage": True, "endCursor": "current"},
    }
    intelligence = IntelligenceService(SimpleNamespace(create=lambda: api))
    with pytest.raises(ToolError, match="advance"):
        intelligence.search_entities("test", None, 25, "current")
