"""OpenCTI dictionaries and metadata exposed through MCP."""

from opencti_mcp.core.common import ToolError, execute, text_arg, validate_page
from opencti_mcp.infrastructure.cache import ReferenceCache
from opencti_mcp.services.write import workflow_statuses


PAGE_FIELDS = "pageInfo { hasNextPage endCursor }"
REFERENCE_FIELDS = "id source_name url external_id description"
MARKING_FIELDS = "id definition definition_type"


def connection_page(connection: dict | None) -> dict:
    connection = connection or {}
    page = connection.get("pageInfo") or {}
    more = page.get("hasNextPage", False)
    return {
        "data": [edge["node"] for edge in connection.get("edges") or [] if edge and edge.get("node")],
        "pagination": {"has_next_page": more, "next_cursor": page.get("endCursor") if more else None},
    }


def catalog_page(items, search, limit, cursor, fields):
    validate_page(limit, cursor)
    if cursor is not None and (not cursor.isascii() or not cursor.isdecimal() or len(cursor) > 9):
        raise ToolError("INVALID_ARGUMENT", "Invalid catalog cursor")
    offset = int(cursor) if cursor is not None else 0
    term = text_arg(search, "search", 256).casefold() if search is not None else ""
    matching = {
        item["id"]: item for item in items
        if any(term in (item.get(field) or "").casefold() for field in fields)
    }
    ordered = sorted(matching.values(), key=lambda item: (
        (item.get(fields[0]) or "").casefold(), item["id"],
    ))
    end = offset + limit
    more = end < len(ordered)
    return {
        "data": ordered[offset:end],
        "pagination": {"has_next_page": more, "next_cursor": str(end) if more else None},
    }


def register_metadata_tools(mcp, factory, service, *, resources=None) -> None:
    cache = ReferenceCache()

    def query(document, variables=None):
        return factory.create().query(document, variables or {})["data"]

    def list_page(field, fields, search, limit, cursor, types=None):
        validate_page(limit, cursor)
        variables = {
            "search": text_arg(search, "search", 256) if search is not None else None,
            "first": limit,
            "after": cursor,
        }
        declaration = arguments = ""
        if types is not None:
            declaration = ", $types: [String]"
            arguments = ", types: $types"
            variables["types"] = types
        result = query(f"""
            query MetadataPage($search: String, $first: Int, $after: ID{declaration}) {{
                {field}(search: $search, first: $first, after: $after{arguments}) {{
                    edges {{ node {{ {fields} }} }}
                    {PAGE_FIELDS}
                }}
            }}
        """, variables)
        return connection_page(result[field])

    @mcp.tool()
    def list_labels(search: str | None = None, limit: int = 50, cursor: str | None = None) -> dict:
        """Find existing OpenCTI labels and their IDs."""
        return execute(lambda: list_page("labels", "id value color", search, limit, cursor))

    @mcp.tool()
    def list_marking_definitions(
        search: str | None = None, limit: int = 50, cursor: str | None = None,
    ) -> dict:
        """Find TLP and other markings allowed for this account. Use id values as marking_ids."""
        def operation():
            result = cache.get("allowed_markings", lambda: query(
                f"query AllowedMarkings {{ me {{ allowed_marking {{ {MARKING_FIELDS} }} }} }}"
            ))
            return catalog_page(
                result["me"]["allowed_marking"] or [], search, limit, cursor,
                ("definition", "definition_type", "id"),
            )
        return execute(operation)

    @mcp.tool()
    def list_identities(
        search: str | None = None, entity_type: str | None = None,
        limit: int = 50, cursor: str | None = None,
    ) -> dict:
        """Find organizations, people and other identities usable as authors or sources."""
        return execute(lambda: list_page(
            "identities", "id name entity_type", search, limit, cursor,
            [text_arg(entity_type, "entity_type", 100)] if entity_type is not None else None,
        ))

    @mcp.tool()
    def list_entity_types(
        parent_type: str | None = None, search: str | None = None,
        limit: int = 50, cursor: str | None = None,
    ) -> dict:
        """List OpenCTI types. Optionally select a family such as Stix-Domain-Object."""
        def operation():
            if parent_type is None:
                document = """
                    query EntityTypes {
                        defaults: subTypes { edges { node { id label } } }
                        observables: subTypes(type: "Stix-Cyber-Observable") { edges { node { id label } } }
                        metadata: subTypes(type: "Stix-Meta-Object") { edges { node { id label } } }
                    }
                """
                groups = cache.get("entity_types", lambda: query(document))
            else:
                groups = query("""
                    query EntityTypes($parent: String!) {
                        subTypes(type: $parent) { edges { node { id label } } }
                    }
                """, {"parent": text_arg(parent_type, "parent_type", 100)})
            types = (item for connection in groups.values() for item in connection_page(connection)["data"])
            return catalog_page(types, search, limit, cursor, ("label", "id"))
        return execute(operation)

    @mcp.tool()
    def get_entity_schema(entity_type: str) -> dict:
        """Return OpenCTI attribute names, types, and required/multiple flags for an entity type."""
        def operation():
            kind = text_arg(entity_type, "entity_type", 100)
            result = cache.get("entity_schema", lambda: query("""
                query EntitySchema {
                    schemaAttributes {
                        type attributes { name label type mandatory mandatoryType multiple upsert }
                    }
                }
            """))
            schema = next((item for item in result["schemaAttributes"] or [] if item["type"] == kind), None)
            if schema is None:
                raise ToolError("NOT_FOUND", "OpenCTI returned no schema for this type")
            return {"data": schema}
        return execute(operation)

    @mcp.tool()
    def list_relationship_types(source_type: str, target_type: str) -> dict:
        """List directed STIX core relationship types for this source and target type."""
        def operation():
            source = text_arg(source_type, "source_type", 100)
            target = text_arg(target_type, "target_type", 100)
            result = query("query RelationshipTypes { schemaRelationsTypesMapping { key values } }")
            mapping = {item["key"]: item["values"] for item in result["schemaRelationsTypesMapping"]}
            return {"data": sorted(set(mapping.get(f"{source}_{target}", [])))}
        return execute(operation)

    @mcp.tool()
    def list_workflow_statuses(entity_type: str) -> dict:
        """List workflow status IDs for a type. Use an enabled status ID with set_entity_status."""
        return execute(lambda: {"data": workflow_statuses(
            factory.create(), text_arg(entity_type, "entity_type", 100),
        )})

    @mcp.tool()
    def get_external_references(entity_id: str, limit: int = 100) -> dict:
        """Read sources attached to a STIX core object, core relationship, or sighting."""
        def operation():
            validate_page(limit, None)
            result = query(f"""
                query EntityReferences($id: String!, $first: Int!) {{
                    stixObjectOrStixRelationship(id: $id) {{
                        ... on StixCoreObject {{ ...ObjectReferences }}
                        ... on StixCoreRelationship {{ ...RelationshipReferences }}
                        ... on StixSightingRelationship {{ ...SightingReferences }}
                    }}
                }}
                fragment ObjectReferences on StixCoreObject {{ {selection} }}
                fragment RelationshipReferences on StixCoreRelationship {{ {selection} }}
                fragment SightingReferences on StixSightingRelationship {{ {selection} }}
            """, {"id": text_arg(entity_id, "entity_id", 512), "first": limit})
            target = result["stixObjectOrStixRelationship"]
            if not target or "externalReferences" not in target:
                raise ToolError("NOT_FOUND", "OpenCTI returned no accessible supported entity")
            page = connection_page(target["externalReferences"])
            return {"data": {"references": page["data"], "truncated": page["pagination"]["has_next_page"]}}
        selection = f"externalReferences(first: $first) {{ edges {{ node {{ {REFERENCE_FIELDS} }} }} {PAGE_FIELDS} }}"
        return execute(operation)

    @mcp.tool()
    def get_current_user() -> dict:
        """Return the connected OpenCTI user's identity, capabilities and allowed markings."""
        return execute(lambda: {"data": query("""
            query CurrentUser {
                me { id name user_email capabilities { name } allowed_marking { id definition definition_type } }
            }
        """)["me"]})

    @mcp.tool()
    async def get_server_capabilities() -> dict:
        """Return OpenCTI version, registered MCP tools, and the MCP write policy."""
        result = execute(lambda: {"data": {
            "opencti_version": query("query ServerVersion { about { version } }")["about"]["version"],
            "write_enabled": service.policy.enabled,
        }})
        if result["success"]:
            result["data"]["tools"] = sorted(tool.name for tool in await mcp.list_tools())
        return result

    @mcp.tool()
    def create_label(
        value: str, color: str | None = None, dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Create a reusable OpenCTI label. Defaults to preview."""
        return execute(lambda: {"data": service.create_label(value, color, dry_run, confirm)})

    @mcp.tool()
    def set_entity_status(
        entity_id: str, status_id: str, dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Set a workflow status using an ID from list_workflow_statuses. Defaults to preview."""
        return execute(lambda: {"data": service.set_entity_status(entity_id, status_id, dry_run, confirm)})

    @mcp.tool()
    def add_external_reference(
        entity_id: str, source_name: str, url: str | None = None,
        external_id: str | None = None, description: str | None = None,
        dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Create or reuse a source reference and attach it to the entity. Defaults to preview."""
        return execute(lambda: {"data": service.add_external_reference(
            entity_id, source_name, url, external_id, description, dry_run, confirm,
        )})

    if resources is not None:
        @resources.resource("opencti://catalog/markings", mime_type="application/json")
        def markings() -> dict:
            """List the first page of marking definitions allowed for this account."""
            return list_marking_definitions(limit=100)

        resources.resource("opencti://schema/{entity_type}", mime_type="application/json")(get_entity_schema)
