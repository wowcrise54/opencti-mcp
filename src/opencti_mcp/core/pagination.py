from opencti_mcp.core.common import ToolError, normalize_page_info


def relay_page(connection: dict, cursor: str | None = None) -> dict:
    """Normalize a GraphQL connection and reject pagination that cannot advance."""
    if not isinstance(connection, dict):
        raise ToolError("UPSTREAM_BAD_RESPONSE", "OpenCTI returned no connection")
    page = connection.get("pageInfo")
    edges = connection.get("edges")
    if not isinstance(page, dict) or not isinstance(edges, list):
        raise ToolError("UPSTREAM_BAD_RESPONSE", "Invalid OpenCTI connection")
    return {
        "data": {"items": [edge["node"] for edge in edges if edge and edge.get("node") is not None],
                 "total_count": page.get("globalCount")},
        "pagination": normalize_page_info(page, cursor),
    }
