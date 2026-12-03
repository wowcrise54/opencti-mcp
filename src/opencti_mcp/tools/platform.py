from mcp.server import MCPServer

from opencti_mcp.core.common import ToolError, execute, text_arg


def register_platform_tools(mcp: MCPServer, factory) -> None:
    def read(query: str, field: str, variables: dict | None = None) -> dict:
        result = factory.create().query(query, variables or {})
        value = result["data"][field]
        if value is None:
            raise ToolError("NOT_FOUND", "OpenCTI returned no accessible result")
        return {"data": value}

    @mcp.tool()
    def get_work_status(work_id: str) -> dict:
        """Check an OpenCTI work ID, including jobs returned by commit_draft."""
        return execute(lambda: read(
            """query WorkStatus($id: ID!) {
                work(id: $id) { id status processed_time completed_time errors { message } }
            }""",
            "work", {"id": text_arg(work_id, "work_id", 512)},
        ))

    @mcp.tool()
    def get_opencti_score(entity_id: str) -> dict:
        """Read x_opencti_score for an indicator or observable by ID."""
        return execute(lambda: read(
            """query Score($id: String!) {
                stixCoreObject(id: $id) {
                    id entity_type
                    ... on Indicator { x_opencti_score }
                    ... on StixCyberObservable { x_opencti_score }
                }
            }""",
            "stixCoreObject", {"id": text_arg(entity_id, "entity_id", 200)},
        ))

    @mcp.tool()
    def list_connectors() -> dict:
        """List OpenCTI connectors and their activity, type and scope."""
        return execute(lambda: read(
            "query Connectors { connectors { id name active connector_type connector_scope } }",
            "connectors",
        ))

    @mcp.tool()
    def draft_workspaces_number(search: str | None = None) -> dict:
        """Return OpenCTI draft workspace count and total, optionally by search text."""
        return execute(lambda: read(
            """query DraftCount($search: String) {
                draftWorkspacesNumber(search: $search) { count total }
            }""",
            "draftWorkspacesNumber",
            {"search": text_arg(search, "search", 256) if search is not None else None},
        ))
