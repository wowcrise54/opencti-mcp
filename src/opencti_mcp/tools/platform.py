from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from mcp.server import MCPServer

from opencti_mcp.core.common import ToolError, eq, execute, filter_group, text_arg, validate_page
from opencti_mcp.core.pagination import relay_page

_WORK_FIELDS = """id name timestamp status event_source_id received_time processed_time completed_time
    tracking { import_expected_number import_processed_number }
    errors { timestamp message }"""
_CONNECTOR_FIELDS = """id name active connector_type connector_scope updated_at built_in
    connector_queue_details { messages_number messages_size }"""


def read_work(client, work_id: str, *, include_evidence: bool = False) -> dict:
    evidence = "event_source_id draft_context connector { id name } messages { timestamp message }" if include_evidence else ""
    result = client.query(
        f"""query WorkStatus($id: ID!) {{
            work(id: $id) {{ id status processed_time completed_time errors {{ message }} {evidence} }}
        }}""",
        {"id": work_id},
    )
    work = result["data"]["work"]
    if work is None:
        raise ToolError("NOT_FOUND", "OpenCTI returned no accessible result")
    return {"data": work}


def register_platform_tools(mcp: MCPServer, factory, *, resources=None) -> None:
    def read(query: str, field: str, variables: dict | None = None) -> dict:
        result = factory.create().query(query, variables or {})
        value = result["data"][field]
        if value is None:
            raise ToolError("NOT_FOUND", "OpenCTI returned no accessible result")
        return {"data": value}

    def works_page(connector_id, status, search, limit, cursor):
        validate_page(limit, cursor)
        filters = []
        if connector_id is not None:
            filters.append(eq("connector_id", [text_arg(connector_id, "connector_id", 200)]))
        if status is not None:
            filters.append(eq("status", [text_arg(status, "status", 64)]))
        result = read(f"""
            query Works($first: Int!, $after: ID, $search: String, $filters: FilterGroup) {{
                works(first: $first, after: $after, search: $search, filters: $filters,
                      orderBy: timestamp, orderMode: desc) {{
                    edges {{ node {{ {_WORK_FIELDS} }} }}
                    pageInfo {{ hasNextPage endCursor globalCount }}
                }}
            }}
        """, "works", {"first": limit, "after": cursor, "filters": filter_group(*filters),
                      "search": text_arg(search, "search", 256) if search is not None else None})["data"]
        return relay_page(result, cursor)

    def connector_status(connector_id):
        return read(
            f"query ConnectorStatus($id: String!) {{ connector(id: $id) {{ {_CONNECTOR_FIELDS} }} }}",
            "connector", {"id": text_arg(connector_id, "connector_id", 200)},
        )

    def platform_info():
        return read("query PlatformVersion { about { version } }", "about")

    @mcp.tool()
    def list_playbooks(
        search: str | None = None, limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """List accessible OpenCTI playbooks and their activation state."""
        def operation():
            validate_page(limit, cursor)
            result = read("""
                query Playbooks($first: Int!, $after: ID, $search: String) {
                    playbooks(first: $first, after: $after, search: $search) {
                        edges { node { id name description playbook_running updated_at } }
                        pageInfo { hasNextPage endCursor globalCount }
                    }
                }
            """, "playbooks", {"first": limit, "after": cursor,
                              "search": text_arg(search, "search", 256) if search is not None else None})["data"]
            return relay_page(result, cursor)
        return execute(operation)

    @mcp.tool()
    def get_playbook_status(playbook_id: str, execution_id: str | None = None) -> dict:
        """Read playbook queue and recent execution steps, optionally for one execution."""
        def operation():
            wanted = text_arg(execution_id, "execution_id", 200) if execution_id is not None else None
            result = read("""
                query PlaybookStatus($id: String!) {
                    playbook(id: $id) {
                        id name playbook_running queue_messages
                        last_executions {
                            id playbook_id execution_start
                            steps { id status in_timestamp out_timestamp duration error }
                        }
                    }
                }
            """, "playbook", {"id": text_arg(playbook_id, "playbook_id", 200)})
            if wanted is not None:
                data = result["data"]
                matches = [run for run in data.get("last_executions") or [] if run["id"] == wanted]
                if not matches:
                    raise ToolError("EXECUTION_NOT_IN_RECENT_HISTORY", "Execution is absent from recent history")
                return {"data": {**data, "last_executions": matches}}
            return result
        return execute(operation)

    @mcp.tool()
    def health_check() -> dict:
        """Check that the MCP server responds and can query OpenCTI."""
        upstream = execute(platform_info)
        return execute(lambda: {"data": {"mcp": "reachable",
                                         "opencti": "reachable" if upstream["success"] else "unavailable",
                                         "version": (upstream["data"] or {}).get("version"),
                                         "opencti_error": upstream["error"]}})

    @mcp.tool()
    def get_platform_version() -> dict:
        """Read the OpenCTI version reported by the configured platform."""
        return execute(platform_info)

    @mcp.tool()
    def get_connector_status(connector_id: str) -> dict:
        """Read connector activity, scope and queue status."""
        return execute(lambda: connector_status(connector_id))

    @mcp.tool()
    def list_works(
        connector_id: str | None = None, status: str | None = None, search: str | None = None,
        limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """List work history with optional connector, status and text filters."""
        return execute(lambda: works_page(connector_id, status, search, limit, cursor))

    @mcp.tool()
    def get_connector_works(connector_id: str, limit: int = 25, cursor: str | None = None) -> dict:
        """Read one page of recent work for a connector."""
        return execute(lambda: works_page(connector_id, None, None, limit, cursor))

    @mcp.tool()
    def get_failed_works(
        connector_id: str | None = None, limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """Find jobs with errors within a page of work history."""
        def operation():
            result = works_page(connector_id, None, None, limit, cursor)
            rows = result["data"]["items"]
            result["data"] = {"items": [row for row in rows if row.get("errors")
                                        or row.get("status") in {"error", "failed"}],
                              "scanned_count": len(rows), "work_total": result["data"]["total_count"]}
            return result
        return execute(operation)

    @mcp.tool()
    def get_connector_statistics(connector_id: str, limit: int = 50, cursor: str | None = None) -> dict:
        """Summarize queue metrics and a page of recent work states for a connector."""
        def operation():
            connector = connector_status(connector_id)["data"]
            page = works_page(connector["id"], None, None, limit, cursor)
            rows = page["data"]["items"]
            return {"data": {"connector": connector, "sampled_count": len(rows),
                             "counts_by_status": dict(Counter(row["status"] for row in rows)),
                             "works_with_errors": sum(bool(row.get("errors")) for row in rows),
                             "work_total": page["data"]["total_count"]}, "pagination": page["pagination"]}
        return execute(operation)

    @mcp.tool()
    def get_import_status(work_id: str) -> dict:
        """Read import progress counters and errors by OpenCTI work ID."""
        return execute(lambda: read(f"""
            query ImportStatus($id: ID!) {{ work(id: $id) {{ {_WORK_FIELDS} }} }}
        """, "work", {"id": text_arg(work_id, "work_id", 512)}))

    @mcp.tool()
    def get_work_status(work_id: str) -> dict:
        """Check an OpenCTI work ID, including jobs returned by commit_draft."""
        def operation():
            return read_work(factory.create(), text_arg(work_id, "work_id", 512))

        return execute(operation)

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

    if resources is not None:
        resources.resource("opencti://platform/version", mime_type="application/json")(get_platform_version)
