from typing import Literal

from opencti_mcp.core.common import execute
from opencti_mcp.core.types import EntityCount, ToolResponse
from opencti_mcp.services.analytics import AnalyticsService


def register_analytics_tools(mcp, service: AnalyticsService):
    @mcp.tool()
    def get_top_threat_actors(
        metric: Literal["record_count", "confidence"] = "record_count", limit: int = 25,
    ) -> dict:
        """Rank actor names by record count or actor records by confidence."""
        return execute(lambda: service.top(["Threat-Actor-Group", "Threat-Actor-Individual"], metric, limit))

    @mcp.tool()
    def get_top_malware(
        metric: Literal["record_count", "confidence"] = "record_count", limit: int = 25,
    ) -> dict:
        """Rank malware names by record count or malware records by confidence."""
        return execute(lambda: service.top(["Malware"], metric, limit))

    @mcp.tool()
    def get_top_attack_techniques(
        metric: Literal["uses_count", "record_count", "confidence"] = "uses_count", limit: int = 25,
    ) -> dict:
        """Rank techniques by incoming uses relationships, record count, or confidence."""
        return execute(lambda: service.top(["Attack-Pattern"], metric, limit))

    @mcp.tool()
    def get_expired_indicators(limit: int = 25, cursor: str | None = None) -> dict:
        """Find indicators whose valid_until is earlier than the current time."""
        return execute(lambda: service.expired_indicators(limit, cursor))

    @mcp.tool()
    def get_orphan_entities(
        types: list[str] | None = None, limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """Find zero-connection objects within a page of accessible entities."""
        return execute(lambda: service.orphan_entities(types, limit, cursor))

    @mcp.tool()
    def get_data_quality_report(
        types: list[str] | None = None, limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """Report quality issues for an explicitly bounded page of accessible entities."""
        return execute(lambda: service.quality_report(types, limit, cursor))

    @mcp.tool()
    def count_entities(
        types: list[str] | None = None, label_ids: list[str] | None = None,
        search: str | None = None,
    ) -> ToolResponse[EntityCount]:
        """Return OpenCTI's STIX core object count and total."""
        return execute(lambda: service.count(types, label_ids, search))

    @mcp.tool()
    def get_entity_distribution(
        field: Literal["entity_type", "objectLabel", "createdBy", "objectMarking", "confidence"] = "entity_type",
        limit: int = 25, types: list[str] | None = None,
        label_ids: list[str] | None = None, search: str | None = None,
    ) -> dict:
        """Group accessible STIX core objects by supported fields."""
        return execute(lambda: service.distribution(field, limit, types, label_ids, search))

    @mcp.tool()
    def get_intelligence_statistics(
        types: list[str] | None = None, label_ids: list[str] | None = None,
        search: str | None = None,
    ) -> dict:
        """Return counts and the distribution by entity type."""
        return execute(lambda: service.statistics(types, label_ids, search))

    @mcp.tool()
    def get_intelligence_trends(
        start: str, end: str, interval: Literal["day", "week", "month", "year"] = "day",
        types: list[str] | None = None, label_ids: list[str] | None = None,
        search: str | None = None,
    ) -> dict:
        """Count object ingestion over time by OpenCTI creation date."""
        return execute(lambda: service.trends(start, end, interval, types, label_ids, search))

    @mcp.tool()
    def get_label_statistics(limit: int = 25, types: list[str] | None = None) -> dict:
        """Rank labels by the number of accessible objects carrying each label."""
        return execute(lambda: service.distribution("objectLabel", limit, types))

    @mcp.tool()
    def get_source_statistics(limit: int = 25, types: list[str] | None = None) -> dict:
        """Rank source identities by the STIX createdBy reference."""
        return execute(lambda: service.distribution("createdBy", limit, types))
