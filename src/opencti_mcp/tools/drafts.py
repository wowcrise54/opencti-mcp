from typing import Literal

from mcp.server import MCPServer

from opencti_mcp.core.common import ToolError, execute, text_arg, validate_page

_FIELDS = "id name description draft_status created_at processingCount"
_PAGE = "pageInfo { hasNextPage endCursor globalCount }"


def _read_page(connection: dict | None) -> dict:
    if connection is None:
        raise ToolError("NOT_FOUND", "Draft data is unavailable")
    page = connection["pageInfo"]
    return {
        "data": {"items": [edge["node"] for edge in connection["edges"]],
                 "total_count": page["globalCount"]},
        "pagination": {"has_next_page": page["hasNextPage"],
                       "next_cursor": page["endCursor"] if page["hasNextPage"] else None},
    }


def register_draft_tools(mcp: MCPServer, factory) -> None:
    @mcp.tool()
    def list_draft_workspaces(
        search: str | None = None, limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """List accessible draft workspaces with optional search."""
        def operation():
            validate_page(limit, cursor)
            result = factory.create().query(
                f"""query Drafts($first: Int, $after: ID, $search: String) {{
                    draftWorkspaces(first: $first, after: $after, search: $search) {{
                        edges {{ node {{ {_FIELDS} }} }} {_PAGE}
                    }}
                }}""",
                {"first": limit, "after": cursor,
                 "search": text_arg(search, "search", 256) if search is not None else None},
            )
            return _read_page(result["data"]["draftWorkspaces"])

        return execute(operation)

    @mcp.tool()
    def get_draft_workspaces(draft_id: str) -> dict:
        """Read one draft workspace and its object counts by ID."""
        def operation():
            result = factory.create().query(
                f"""query Draft($id: String!) {{
                    draftWorkspace(id: $id) {{
                        {_FIELDS}
                        objectsCount {{ totalCount entitiesCount observablesCount
                            relationshipsCount sightingsCount containersCount reviewsCount }}
                    }}
                }}""",
                {"id": text_arg(draft_id, "draft_id", 128)},
            )
            draft = result["data"]["draftWorkspace"]
            if draft is None:
                raise ToolError("NOT_FOUND", "Draft workspace is unavailable")
            return {"data": draft}

        return execute(operation)

    @mcp.tool()
    def get_draft_entities(
        draft_id: str, search: str | None = None,
        limit: int = 25, cursor: str | None = None,
        draft_operation: Literal["create", "update", "update_linked", "delete", "delete_linked"] | None = None,
    ) -> dict:
        """List STIX entities changed in a draft workspace."""
        def operation():
            validate_page(limit, cursor)
            result = factory.create().query(
                f"""query DraftEntities($id: String!, $first: Int, $after: ID,
                        $search: String, $operation: DraftOperation) {{
                    draftWorkspaceEntities(draftId: $id, first: $first, after: $after,
                            search: $search, draftOperation: $operation) {{
                        edges {{ node {{ id standard_id entity_type representative {{ main }} }} }} {_PAGE}
                    }}
                }}""",
                {"id": text_arg(draft_id, "draft_id", 128), "first": limit, "after": cursor,
                 "search": text_arg(search, "search", 256) if search is not None else None,
                 "operation": draft_operation},
            )
            return _read_page(result["data"]["draftWorkspaceEntities"])

        return execute(operation)
