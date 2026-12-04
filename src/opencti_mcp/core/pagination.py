from opencti_mcp.core.common import ToolError


def relay_page(connection: dict, cursor: str | None = None) -> dict:
    """Normalize a GraphQL connection and reject pagination that cannot advance."""
    if not isinstance(connection, dict):
        raise ToolError("UPSTREAM_BAD_RESPONSE", "OpenCTI returned no connection")
    page = connection.get("pageInfo")
    edges = connection.get("edges")
    if not isinstance(page, dict) or not isinstance(edges, list):
        raise ToolError("UPSTREAM_BAD_RESPONSE", "Invalid OpenCTI connection")
    more = page.get("hasNextPage")
    if not isinstance(more, bool):
        raise ToolError("UPSTREAM_BAD_RESPONSE", "Invalid OpenCTI page metadata")
    next_cursor = page.get("endCursor") if more else None
    if more and (not isinstance(next_cursor, str) or not next_cursor or next_cursor == cursor):
        raise ToolError("INVALID_PAGINATION", "OpenCTI did not advance the result cursor")
    return {
        "data": {"items": [edge["node"] for edge in edges if edge and edge.get("node") is not None],
                 "total_count": page.get("globalCount")},
        "pagination": {"has_next_page": more, "next_cursor": next_cursor},
    }
