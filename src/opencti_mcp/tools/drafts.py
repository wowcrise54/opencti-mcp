from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from mcp.server import MCPServer

from opencti_mcp.core.common import ToolError, execute, text_arg, validate_page
from opencti_mcp.tools.platform import read_work

_FIELDS = "id name description draft_status created_at processingCount"
_PAGE = "pageInfo { hasNextPage endCursor globalCount }"
_DRAFT_DETAILS = """
    ... on StixCoreObject { objectLabel { id value } }
    draftVersion { draft_operation }
    ... on StixCyberObservable { observable_value x_opencti_score }
    ... on StixFile { hashes { algorithm hash } }
    ... on Indicator { x_opencti_score pattern }
    ... on Note { content created_at }
"""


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
        include_details: bool = True,
    ) -> dict:
        """List draft changes with observable values, scores, labels and note text."""
        def operation():
            validate_page(limit, cursor)
            details = _DRAFT_DETAILS if include_details else ""
            result = factory.create().query(
                f"""query DraftEntities($id: String!, $first: Int, $after: ID,
                        $search: String, $operation: DraftOperation) {{
                    draftWorkspaceEntities(draftId: $id, first: $first, after: $after,
                            search: $search, draftOperation: $operation) {{
                        edges {{ node {{
                            id standard_id entity_type representative {{ main }} {details}
                        }} }} {_PAGE}
                    }}
                }}""",
                {"id": text_arg(draft_id, "draft_id", 128), "first": limit, "after": cursor,
                 "search": text_arg(search, "search", 256) if search is not None else None,
                 "operation": draft_operation},
            )
            return _read_page(result["data"]["draftWorkspaceEntities"])

        return execute(operation)

    @mcp.tool()
    def get_draft_entity_counts(draft_id: str) -> dict:
        """Count draft changes by concrete entity type across all pages."""
        def operation():
            counts = Counter()
            cursor = None
            seen = set()
            for _ in range(50):
                result = get_draft_entities(draft_id, limit=100, cursor=cursor, include_details=False)
                if not result["success"]:
                    raise ToolError(result["error"]["code"], result["error"]["message"])
                counts.update(item["entity_type"] for item in result["data"]["items"])
                page = result["pagination"]
                if not page["has_next_page"]:
                    return {"data": {"counts_by_type": dict(counts), "total_count": sum(counts.values())}}
                cursor = page["next_cursor"]
                if not cursor or cursor in seen:
                    raise ToolError("INVALID_PAGINATION", "OpenCTI did not advance the draft cursor")
                seen.add(cursor)
            raise ToolError("DRAFT_TOO_LARGE", "Draft exceeds the 5000-entity scan limit")

        return execute(operation)

    @mcp.tool()
    def get_draft_enrichment_summary(
        draft_id: str, work_ids: list[str] | None = None,
        limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """Read draft changes and check up to 100 enrichment work IDs independently."""
        def operation():
            if len(work_ids or []) > 100:
                raise ToolError("INVALID_ARGUMENT", "Expected at most 100 work IDs")
            ids = dict.fromkeys(text_arg(work_id, "work_id", 512) for work_id in work_ids or [])
            draft = get_draft_workspaces(draft_id)
            if not draft["success"]:
                raise ToolError(draft["error"]["code"], draft["error"]["message"])
            changes = get_draft_entities(draft_id, limit=limit, cursor=cursor)
            if not changes["success"]:
                raise ToolError(changes["error"]["code"], changes["error"]["message"])
            jobs = []
            if ids:
                client = factory.create()
                for work_id in ids:
                    result = execute(lambda: read_work(client, work_id))
                    jobs.append({"work_id": work_id, "work": result["data"], "error": result["error"]})
            return {
                "data": {"draft": draft["data"], "changes": changes["data"],
                         "submitted_works": jobs, "work_ids_verified_against_draft": False},
                "pagination": changes["pagination"],
            }

        return execute(operation)

    @mcp.tool()
    def verify_draft_publication(
        draft_id: str, standard_ids: list[str], label: str | None = None,
    ) -> dict:
        """Check saved STIX core object IDs from a validated draft in main context."""
        def operation():
            if not 1 <= len(standard_ids) <= 100:
                raise ToolError("INVALID_ARGUMENT", "Expected 1 to 100 STIX standard IDs")
            ids = dict.fromkeys(text_arg(item, "standard_id", 200) for item in standard_ids)
            expected_label = text_arg(label, "label", 256) if label is not None else None
            draft = get_draft_workspaces(draft_id)
            if not draft["success"]:
                raise ToolError(draft["error"]["code"], draft["error"]["message"])
            if draft["data"]["draft_status"] != "validated":
                raise ToolError("DRAFT_NOT_VALIDATED", "The draft is not validated")
            client = factory.create()
            checks = []
            for standard_id in ids:
                result = execute(lambda: {"data": client.query(
                    """query PublishedObject($id: String!) {
                        stixCoreObject(id: $id) { id standard_id entity_type objectLabel { value } }
                    }""", {"id": standard_id},
                )["data"]["stixCoreObject"]})
                entity = result["data"]
                matched = entity is not None and entity["standard_id"] == standard_id
                label_matched = None
                if matched and expected_label is not None:
                    label_matched = any(
                        item["value"] == expected_label for item in entity.get("objectLabel") or []
                    )
                checks.append({"standard_id": standard_id, "entity": entity,
                               "matched": matched, "label_matched": label_matched,
                               "verified": matched and label_matched is not False,
                               "error": result["error"]})
            verified = sum(item["verified"] for item in checks)
            return {"data": {"draft_id": draft["data"]["id"], "items": checks,
                             "verified_count": verified, "all_verified": verified == len(checks)}}

        return execute(operation)
