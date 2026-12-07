from opencti_mcp.core.common import execute


def register_search_tools(mcp, search):
    @mcp.tool()
    def advanced_search_entities(
        query: str | None = None, entity_types: list[str] | None = None,
        label_ids: list[str] | None = None, marking_ids: list[str] | None = None,
        updated_since: str | None = None, limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """Search STIX core objects with native type, label, marking and update-time filters."""
        return execute(lambda: search.list(
            "stix_core_object", limit, cursor, query=query, since=updated_since,
            types=search.values(entity_types, "entity_types") if entity_types is not None else None,
            equal={"objectLabel": label_ids, "objectMarking": marking_ids},
        ))

    @mcp.tool()
    def advanced_search_indicators(
        query: str | None = None, pattern_types: list[str] | None = None,
        label_ids: list[str] | None = None, revoked: bool | None = None,
        updated_since: str | None = None, limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """Search indicators by pattern type, labels, revoked state and update time."""
        return execute(lambda: search.list(
            "indicator", limit, cursor, query=query, since=updated_since,
            equal={"pattern_type": pattern_types, "objectLabel": label_ids,
                   "revoked": [str(revoked).lower()] if revoked is not None else None},
        ))

    @mcp.tool()
    def search_by_external_id(external_id: str, limit: int = 25, cursor: str | None = None) -> dict:
        """Find external references with an exact external identifier."""
        return execute(lambda: search.list(
            "external_reference", limit, cursor, equal={"external_id": [external_id]},
        ))

    @mcp.tool()
    def search_by_stix_id(stix_id: str) -> dict:
        """Resolve a STIX identifier through OpenCTI and return its matching object."""
        return execute(lambda: search.stix_id(stix_id))

    @mcp.tool()
    def search_by_alias(alias: str, limit: int = 25, cursor: str | None = None) -> dict:
        """Find STIX core objects with an exact alias."""
        return execute(lambda: search.list(
            "stix_core_object", limit, cursor, equal={"alias": [alias]},
        ))

    @mcp.tool()
    def bulk_get_entities(entity_ids: list[str]) -> dict:
        """Resolve up to 100 entity IDs in input order, including missing entries."""
        return execute(lambda: search.bulk(entity_ids))

    @mcp.tool()
    def search_relationships(
        from_ids: list[str] | None = None, to_ids: list[str] | None = None,
        relationship_types: list[str] | None = None, query: str | None = None,
        limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """Search core relationships by directional endpoints, type and text."""
        return execute(lambda: search.list(
            "stix_core_relationship", limit, cursor, query=query,
            fromId=search.values(from_ids, "from_ids") if from_ids is not None else None,
            toId=search.values(to_ids, "to_ids") if to_ids is not None else None,
            relationship_type=search.values(relationship_types, "relationship_types")
            if relationship_types is not None else None,
        ))

    @mcp.tool()
    def search_observables(
        query: str | None = None, observable_types: list[str] | None = None,
        values: list[str] | None = None, limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """Search observables by text, OpenCTI types and exact values."""
        return execute(lambda: search.list(
            "stix_cyber_observable", limit, cursor, query=query,
            types=search.values(observable_types, "observable_types") if observable_types is not None else None,
            equal={"value": values},
        ))
