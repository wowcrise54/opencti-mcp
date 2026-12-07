from datetime import datetime, timezone

from opencti_mcp.core.common import ToolError, eq, filter_group, text_arg, unpack_page, validate_page
from opencti_mcp.services.intelligence import parse_date


_REFERENCE_AGGREGATIONS = {
    "objectLabel": "object-label.internal_id",
    "createdBy": "created-by.internal_id",
    "objectMarking": "object-marking.internal_id",
}


class AnalyticsService:
    def __init__(self, factory):
        self.factory = factory

    @staticmethod
    def _scope(types, label_ids, search):
        if len(types or []) > 50 or len(label_ids or []) > 50:
            raise ToolError("INVALID_ARGUMENT", "Expected at most 50 types and labels")
        return {
            "types": list(dict.fromkeys(text_arg(value, "type", 128) for value in types or [])) or None,
            "filters": filter_group(eq("objectLabel", [
                text_arg(value, "label_id", 200) for value in label_ids
            ])) if label_ids else None,
            "search": text_arg(search, "search", 256) if search is not None else None,
        }

    def _query(self, query, field, variables):
        result = self.factory.create().query(query, variables)["data"][field]
        if result is None:
            raise ToolError("UPSTREAM_BAD_RESPONSE", "OpenCTI returned no aggregation")
        return result

    def count(self, types=None, label_ids=None, search=None):
        return {"data": self._query("""
            query CountEntities($types: [String], $filters: FilterGroup, $search: String) {
                stixCoreObjectsNumber(types: $types, filters: $filters, search: $search) {
                    count total
                }
            }
        """, "stixCoreObjectsNumber", self._scope(types, label_ids, search))}

    def distribution(self, field, limit, types=None, label_ids=None, search=None):
        validate_page(limit, None)
        if field not in {"entity_type", "objectLabel", "createdBy", "objectMarking", "confidence", "name"}:
            raise ToolError("INVALID_ARGUMENT", "Unsupported distribution field")
        rows = self._query("""
            query EntityDistribution($types: [String], $filters: FilterGroup, $search: String,
                    $field: String!, $limit: Int!) {
                stixCoreObjectsDistribution(types: $types, filters: $filters, search: $search,
                        field: $field, operation: count, limit: $limit, order: "desc") {
                    label value
                    entity { ... on BasicObject { id entity_type } }
                }
            }
        """, "stixCoreObjectsDistribution", {
            **self._scope(types, label_ids, search),
            "field": _REFERENCE_AGGREGATIONS.get(field, field), "limit": limit,
        })
        return {"data": {"field": field, "items": rows, "limit": limit}}

    def statistics(self, types=None, label_ids=None, search=None):
        return {"data": {
            "counts": self.count(types, label_ids, search)["data"],
            "by_type": self.distribution("entity_type", 100, types, label_ids, search)["data"]["items"],
        }}

    def trends(self, start, end, interval, types=None, label_ids=None, search=None):
        try:
            start_date = datetime.fromisoformat(start)
            end_date = datetime.fromisoformat(end)
            if start_date.utcoffset() is None or end_date.utcoffset() is None:
                raise ValueError
            days = (end_date - start_date).total_seconds() / 86400
            if not 0 < days <= 3660:
                raise ValueError
        except ValueError:
            raise ToolError("INVALID_ARGUMENT", "Provide a positive ISO 8601 range with offsets up to 3660 days")
        if interval not in {"day", "week", "month", "year"}:
            raise ToolError("INVALID_ARGUMENT", "Unsupported interval")
        rows = self._query("""
            query IntelligenceTrends($types: [String], $filters: FilterGroup, $search: String,
                    $start: DateTime!, $end: DateTime!, $interval: String!) {
                stixCoreObjectsTimeSeries(types: $types, filters: $filters, search: $search,
                        field: "created_at", operation: count, startDate: $start, endDate: $end,
                        interval: $interval) { date value }
            }
        """, "stixCoreObjectsTimeSeries", {
            **self._scope(types, label_ids, search), "start": start_date.isoformat(),
            "end": end_date.isoformat(), "interval": interval,
        })
        return {"data": {"date_field": "created_at", "interval": interval, "items": rows}}

    def top(self, types, metric, limit):
        validate_page(limit, None)
        if metric == "uses_count" and types == ["Attack-Pattern"]:
            rows = self._query("""
                query TechniqueUsage($types: [String], $limit: Int!) {
                    stixCoreRelationshipsDistribution(field: "internal_id", operation: count,
                            toTypes: $types, isTo: true, relationship_type: ["uses"],
                            limit: $limit, order: "desc") {
                        label value
                        entity {
                            ... on AttackPattern { id standard_id name x_mitre_id }
                        }
                    }
                }
            """, "stixCoreRelationshipsDistribution", {"types": types, "limit": limit})
            return {"data": {"metric": metric, "items": rows, "limit": limit}}
        if metric == "record_count":
            result = self.distribution("name", limit, types)
            return {"data": {**result["data"], "metric": metric}}
        if metric != "confidence":
            raise ToolError("INVALID_ARGUMENT", "Unsupported ranking metric")
        raw = self.factory.create().stix_domain_object.list(
            types=types, first=limit, orderBy="confidence", orderMode="desc", withPagination=True,
            customAttributes="id standard_id entity_type representative { main } confidence",
        )
        rows, page = unpack_page(raw)
        return {"data": {"metric": metric, "items": rows, "limit": limit,
                         "additional_results": page["has_next_page"]}}

    def expired_indicators(self, limit, cursor):
        validate_page(limit, cursor)
        now = datetime.now(timezone.utc).isoformat()
        expired = {"key": ["valid_until"], "values": [now], "operator": "lt", "mode": "and"}
        raw = self.factory.create().indicator.list(
            filters=filter_group(expired), first=limit, after=cursor, withPagination=True,
            orderBy="valid_until", orderMode="asc",
            customAttributes="id standard_id name pattern valid_until revoked",
        )
        rows, page = unpack_page(raw, cursor)
        return {"data": {"items": rows, "as_of": now}, "pagination": page}

    def _quality_page(self, types, limit, cursor):
        validate_page(limit, cursor)
        scope = self._scope(types, None, None)
        return unpack_page(self.factory.create().stix_core_object.list(
            types=scope["types"], first=limit, after=cursor, withPagination=True,
            orderBy="created_at", orderMode="desc",
            customAttributes="""id standard_id entity_type representative { main }
                numberOfConnectedElement objectMarking { id } createdBy { id }
                ... on Indicator { valid_until }""",
        ), cursor)

    def orphan_entities(self, types, limit, cursor):
        rows, page = self._quality_page(types, limit, cursor)
        return {"data": {"items": [row for row in rows if row.get("numberOfConnectedElement") == 0],
                         "sampled_count": len(rows)}, "pagination": page}

    def quality_report(self, types, limit, cursor):
        rows, page = self._quality_page(types, limit, cursor)
        now = datetime.now(timezone.utc)
        checks = {
            "no_connected_objects": lambda row: row.get("numberOfConnectedElement") == 0,
            "missing_markings": lambda row: not row.get("objectMarking"),
            "missing_source": lambda row: not row.get("createdBy"),
            "expired_indicators": lambda row: (
                row["entity_type"] == "Indicator"
                and (parse_date(row.get("valid_until")) or now) < now
            ),
        }
        examples = {name: [row["id"] for row in rows if check(row)] for name, check in checks.items()}
        return {"data": {
            "sampled_count": len(rows), "as_of": now.isoformat(),
            "counts": {name: len(ids) for name, ids in examples.items()}, "object_ids": examples,
        }, "pagination": page}
