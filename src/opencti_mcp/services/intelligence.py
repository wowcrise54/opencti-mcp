from datetime import UTC, datetime, timedelta

from opencti_mcp.core.common import (
    ToolError,
    eq,
    filter_group,
    gte,
    summary,
    text_arg,
    unpack_page,
    validate_page,
)

ALLOWED_TYPES = {
    "Indicator",
    "Report",
    "Malware",
    "Campaign",
    "Intrusion-Set",
    "Threat-Actor-Group",
    "Threat-Actor-Individual",
    "Attack-Pattern",
    "Infrastructure",
    "Tool",
    "Vulnerability",
    "Incident",
    "Course-Of-Action",
    "Observed-Data",
    "Identity",
    "Note",
}

OBSERVABLE_TYPES = {
    "IPv4-Addr",
    "IPv6-Addr",
    "Domain-Name",
    "Url",
    "Email-Addr",
    "Hostname",
    "StixFile",
}

REPORT_FIELDS = """
    id standard_id entity_type name published confidence
    createdBy { ... on Identity { id name } }
    objectMarking { id definition }
    externalReferences(first: 10) { edges { node { source_name url external_id } } }
"""


def parse_date(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        date = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ToolError("INVALID_ARGUMENT", "Expected an ISO 8601 date or timestamp") from exc
    return date.replace(tzinfo=UTC) if date.tzinfo is None else date.astimezone(UTC)


class IntelligenceService:
    def __init__(self, factory):
        self.factory = factory

    def search_entities(
        self,
        query: str,
        entity_types: list[str] | None,
        limit: int,
        cursor: str | None,
    ) -> dict:
        validate_page(limit, cursor)

        query = text_arg(query, "query", 256)

        if entity_types and (
            len(entity_types) > 20
            or set(entity_types) - ALLOWED_TYPES
        ):
            raise ToolError(
                "INVALID_ARGUMENT",
                "Неизвестный или недопустимый entity_type",
            )

        c = self.factory.create()

        raw = c.stix_core_object.list(
            types=entity_types or None,
            search=query,
            first=limit,
            after=cursor,
            withPagination=True,
            getAll=False,
        )

        items, page = unpack_page(raw, cursor)

        return {
            "data": {
                "items": [summary(x) for x in items],
            },
            "pagination": page,
        }

    def get_entity(self, entity_id: str, *, extra_fields: tuple[str, ...] = ()) -> dict:
        entity_id = text_arg(
            entity_id,
            "entity_id",
            200,
        )

        c = self.factory.create()

        entity = c.stix_core_object.read(
            id=entity_id,
        )

        if entity is None:
            entity = c.stix_cyber_observable.read(
                id=entity_id,
            )

        if entity is None:
            raise ToolError(
                "NOT_FOUND",
                "Сущность не найдена или недоступна",
            )

        return {
            "data": {
                **summary(entity),
                **{field: entity[field] for field in extra_fields if field in entity},
            },
        }

    def _find_observable(
        self,
        c,
        value: str,
        observable_type: str,
    ) -> dict:
        if observable_type not in OBSERVABLE_TYPES:
            raise ToolError(
                "INVALID_ARGUMENT",
                "Неподдерживаемый тип Observable",
            )

        value = text_arg(value, "value", 2048)
        is_file = observable_type == "StixFile"
        if is_file and (len(value) != 64 or any(c not in "0123456789abcdefABCDEF" for c in value)):
            raise ToolError("INVALID_ARGUMENT", "Expected a SHA-256 hash")

        raw = c.stix_cyber_observable.list(
            types=[observable_type],
            filters=filter_group(
                eq("hashes.SHA-256" if is_file else "value", [value.lower() if is_file else value]),
            ),
            first=20,
            withPagination=True,
            getAll=False,
        )

        items, pagination = unpack_page(raw)

        exact = []
        for item in items:
            found = str(item.get("observable_value") or item.get("value") or "")
            if is_file or found.casefold() == value.casefold():
                exact.append(summary(item))

        return {
            "value": value,
            "observable_type": observable_type,
            "matched": bool(exact),
            "items": exact,
            "has_more_matches": pagination[
                "has_next_page"
            ],
        }

    def lookup_observable(
        self,
        value: str,
        observable_type: str,
    ) -> dict:
        c = self.factory.create()

        return {
            "data": self._find_observable(
                c,
                value,
                observable_type,
            ),
        }

    def search_reports(self, query, since, limit, cursor) -> dict:
        validate_page(limit, cursor)
        published = parse_date(since)
        client = self.factory.create()
        items, page = unpack_page(client.report.list(
            search=text_arg(query, "query", 256) if query is not None else None,
            filters=filter_group(gte("published", published.isoformat())) if published else None,
            orderBy="published", orderMode="desc", customAttributes=REPORT_FIELDS,
            first=limit, after=cursor, withPagination=True,
        ), cursor)
        return {"data": {"items": items}, "pagination": page}

    def get_entity_sightings(self, entity_id, since, until, limit, cursor) -> dict:
        validate_page(limit, cursor)
        entity_id = text_arg(entity_id, "entity_id", 200)
        start, end = parse_date(since), parse_date(until)
        if start and end and start > end:
            raise ToolError("INVALID_ARGUMENT", "since must be at or before until")
        items, page = unpack_page(self.factory.create().stix_sighting_relationship.list(
            fromId=entity_id, lastSeenStart=start.isoformat() if start else None,
            firstSeenStop=end.isoformat() if end else None,
            orderBy="last_seen", orderMode="desc", first=limit, after=cursor,
            withPagination=True,
            customAttributes="""id first_seen last_seen attribute_count x_opencti_negative description
                to { ... on BasicObject { id entity_type representative { main } } }
                createdBy { ... on Identity { id name } }""",
        ), cursor)
        return {"data": {"entity_id": entity_id, "items": items}, "pagination": page}

    def get_ioc_evidence(self, value: str, observable_type: str, *, include_jobs: bool = False) -> dict:
        client = self.factory.create()
        matches = self._find_observable(client, value, observable_type)
        report_ids = set()
        indicators = {}
        truncated = matches["has_more_matches"]
        for observable in matches["items"]:
            report_ids.add(observable["id"])
            result = client.query("""
                query ObservableEvidence($id: String!, $jobs: Boolean!) {
                    stixCyberObservable(id: $id) {
                        x_opencti_score x_opencti_stix_ids
                        createdBy { id name }
                        creators { id name entity_type }
                        jobs(first: 10) @include(if: $jobs) {
                            id status draft_context connector { id name connector_type }
                        }
                        externalReferences(first: 10) {
                            edges { node { source_name url external_id } }
                            pageInfo { hasNextPage }
                        }
                        indicators(first: 10) {
                            edges { node {
                                id name pattern valid_from valid_until revoked confidence x_opencti_score
                                standard_id x_opencti_stix_ids
                                createdBy { id name }
                                creators { id name entity_type }
                                objectMarking { id definition }
                                externalReferences(first: 10) {
                                    edges { node { source_name url external_id } }
                                    pageInfo { hasNextPage }
                                }
                            } }
                            pageInfo { hasNextPage }
                        }
                    }
                }
            """, {"id": observable["id"], "jobs": include_jobs})
            evidence = result["data"]["stixCyberObservable"]
            if evidence is None:
                truncated = True
                continue
            for key in ("x_opencti_score", "x_opencti_stix_ids", "createdBy", "creators"):
                observable[key] = evidence.get(key)
            if include_jobs:
                jobs = evidence.get("jobs")
                observable["enrichment_jobs"] = None if jobs is None else [
                    job for job in jobs if job and not job.get("draft_context")
                    and (job.get("connector") or {}).get("connector_type") == "INTERNAL_ENRICHMENT"
                ]
                observable["job_history_may_be_truncated"] = len(jobs or []) >= 10
            refs = evidence["externalReferences"]
            observable["external_references"] = refs["edges"] if refs else []
            observable["external_references_truncated"] = refs["pageInfo"]["hasNextPage"] if refs else None
            linked = evidence["indicators"]
            truncated |= linked["pageInfo"]["hasNextPage"]
            observable["indicator_ids"] = []
            for edge in linked["edges"]:
                indicator = edge["node"]
                refs = indicator["externalReferences"]
                indicator["external_references_truncated"] = refs["pageInfo"]["hasNextPage"] if refs else None
                indicator_id = indicator["id"]
                report_ids.add(indicator_id)
                indicators[indicator_id] = indicator
                observable["indicator_ids"].append(indicator_id)

        now = datetime.now(UTC)
        for indicator in indicators.values():
            start = parse_date(indicator["valid_from"])
            end = parse_date(indicator["valid_until"])
            indicator["active"] = (
                indicator["revoked"] is False
                and (start is None or start <= now)
                and (end is None or now < end)
            )

        reports = []
        if report_ids:
            reports, page = unpack_page(client.report.list(
                filters=filter_group(eq("objects", sorted(report_ids))),
                customAttributes=REPORT_FIELDS, first=20, withPagination=True,
            ))
            truncated |= page["has_next_page"]
        return {"data": {**matches, "indicators": list(indicators.values()),
                         "reports": reports, "truncated": truncated}}

    def bulk_lookup_iocs(
        self,
        items: list[dict],
    ) -> dict:
        if not 1 <= len(items) <= 100:
            raise ToolError(
                "INVALID_ARGUMENT",
                "Количество IoC должно быть от 1 до 100",
            )

        c = self.factory.create()
        results = []

        for i, item in enumerate(items):
            if not isinstance(item, dict):
                raise ToolError(
                    "INVALID_ARGUMENT",
                    f"Некорректный элемент #{i}",
                )

            try:
                results.append(
                    self._find_observable(
                        c,
                        item["value"],
                        item["observable_type"],
                    )
                )

            except (KeyError, TypeError, ToolError):
                results.append({
                    "value": item.get("value"),
                    "observable_type": item.get(
                        "observable_type"
                    ),
                    "matched": None,
                    "error": "INVALID_ITEM",
                })

        return {
            "data": {
                "items": results,
            },
        }

    def search_indicators(
        self,
        query: str,
        limit: int,
        cursor: str | None,
    ) -> dict:
        validate_page(limit, cursor)

        c = self.factory.create()

        raw = c.indicator.list(
            search=text_arg(
                query,
                "query",
                256,
            ),
            first=limit,
            after=cursor,
            withPagination=True,
            getAll=False,
        )

        items, page = unpack_page(raw, cursor)

        return {
            "data": {
                "items": [summary(x) for x in items],
            },
            "pagination": page,
        }

    def get_recent_intelligence(
        self,
        hours: int,
        limit: int,
        cursor: str | None,
    ) -> dict:
        validate_page(limit, cursor)

        if not 1 <= hours <= 720:
            raise ToolError(
                "INVALID_ARGUMENT",
                "hours должен быть от 1 до 720",
            )

        since = (
            datetime.now(UTC)
            - timedelta(hours=hours)
        ).isoformat().replace("+00:00", "Z")

        c = self.factory.create()

        raw = c.stix_core_object.list(
            types=[
                "Report",
                "Indicator",
                "Malware",
                "Campaign",
                "Intrusion-Set",
                "Threat-Actor-Group",
            ],
            filters=filter_group(
                gte("created_at", since),
            ),
            orderBy="created_at",
            orderMode="desc",
            first=limit,
            after=cursor,
            withPagination=True,
            getAll=False,
        )

        items, page = unpack_page(raw, cursor)

        return {
            "data": {
                "since": since,
                "items": [
                    summary(x) for x in items
                ],
            },
            "pagination": page,
        }
