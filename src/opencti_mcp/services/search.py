from opencti_mcp.core.common import ToolError, eq, filter_group, gte, summary, text_arg, unpack_page, validate_page
from opencti_mcp.services.intelligence import parse_date


class SearchService:
    def __init__(self, factory):
        self.factory = factory

    def list(self, collection, limit, cursor, *, query=None, equal=None, since=None, **options):
        validate_page(limit, cursor)
        filters = []
        for field, values in (equal or {}).items():
            if values is not None:
                filters.append(eq(field, self.values(values, field)))
        updated = parse_date(since)
        if updated:
            filters.append(gte("updated_at", updated.isoformat()))
        api = self.factory.create()
        raw = getattr(api, collection).list(
            first=limit, after=cursor, withPagination=True,
            filters=filter_group(*filters) if filters else None,
            search=text_arg(query, "query", 256) if query is not None else None,
            **options,
        )
        items, page = unpack_page(raw, cursor)
        return {"data": {"items": items}, "pagination": page}

    @staticmethod
    def values(values, name):
        if not 1 <= len(values) <= 100:
            raise ToolError("INVALID_ARGUMENT", f"{name} must contain between 1 and 100 values")
        return list(dict.fromkeys(text_arg(value, name, 256) for value in values))

    def bulk(self, entity_ids):
        ids = self.values(entity_ids, "entity_ids")
        api = self.factory.create()
        found = {}
        for entity_id in ids:
            entity = api.stix_core_object.read(id=entity_id)
            if entity is None:
                entity = api.stix_cyber_observable.read(id=entity_id)
            found[entity_id] = summary(entity) if entity is not None else None
        return {"data": {"items": [
            {"requested_id": entity_id.strip(), "entity": found[entity_id.strip()]}
            for entity_id in entity_ids
        ]}}

    def stix_id(self, stix_id):
        stix_id = text_arg(stix_id, "stix_id", 256)
        if "--" not in stix_id:
            raise ToolError("INVALID_ARGUMENT", "Expected a STIX identifier")
        return self.bulk([stix_id])
