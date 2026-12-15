"""Shared bounded draft reads, with no silent pagination truncation."""
from opencti_mcp.core.common import ToolError, validate_page
from opencti_mcp.core.pagination import relay_page
from opencti_mcp.infrastructure.graphql import draft_graphql

SECTIONS = {
    "entity": "draftWorkspaceEntities",
    "relationship": "draftWorkspaceRelationships",
    "sighting": "draftWorkspaceSightingRelationships",
}
BASE = "id standard_id entity_type draftVersion { draft_operation }"
ENTITY = """
    ... on StixCoreObject { x_opencti_stix_ids objectLabel { id value }
        objectMarking { definition } }
    ... on StixCyberObservable { observable_value x_opencti_score }
    ... on StixFile { hashes { algorithm hash } }
"""
AUTHOR = "createdBy { id standard_id x_opencti_stix_ids }"
ENDPOINT = "... on StixCoreObject { id standard_id entity_type x_opencti_stix_ids }"
RELATION = f"""
    ... on StixCoreRelationship {{
        x_opencti_stix_ids relationship_type fromId toId {AUTHOR}
        from {{ {ENDPOINT} }} to {{ {ENDPOINT} }}
    }}
"""
NOTE = f"""
    ... on Note {{ content {AUTHOR}
        objects(first: 100) {{
            edges {{ node {{ {ENDPOINT} }} }}
            pageInfo {{ globalCount hasNextPage endCursor }}
        }}
    }}
"""


def operation(row):
    return (row.get("draftVersion") or {}).get("draft_operation")


def aliases(row):
    if not isinstance(row, dict):
        return set()
    return {v for v in [row.get("id"), row.get("standard_id"), *(row.get("x_opencti_stix_ids") or [])]
            if isinstance(v, str) and v}


class DraftInventory:
    def __init__(self, factory):
        self.factory = factory

    def workspace(self, draft_id):
        row = self.factory.create().query(
            "query WorkflowWorkspace($id: String!) { draftWorkspace(id: $id) { id draft_status processingCount } }",
            {"id": draft_id})["data"]["draftWorkspace"]
        if not row or row.get("id") != draft_id:
            raise ToolError("NOT_FOUND", "Draft is unavailable")
        return row

    def page(self, draft_id, kind, limit=100, cursor=None, evidence=False):
        validate_page(limit, cursor)
        if kind not in SECTIONS:
            raise ToolError("INVALID_ARGUMENT", "Unknown draft section")
        field = SECTIONS[kind]
        details = ENTITY + (NOTE if evidence else "") if kind == "entity" else RELATION if kind == "relationship" and evidence else ""
        data = draft_graphql(self.factory.settings, draft_id, f"""
            query WorkflowInventory($id: String!, $first: Int!, $after: ID) {{
                {field}(draftId: $id, first: $first, after: $after) {{
                    edges {{ node {{ {BASE} {details} }} }}
                    pageInfo {{ globalCount hasNextPage endCursor }}
                }}
            }}
        """, {"id": draft_id, "first": limit, "after": cursor})
        return relay_page(data[field], cursor)

    def all(self, draft_id, kind, evidence=False):
        result, ids, cursors, cursor, total = [], set(), set(), None, None
        for _ in range(50):
            page = self.page(draft_id, kind, 100, cursor, evidence)
            count = page["data"]["total_count"]
            if type(count) is not int or (total is not None and count != total):
                raise ToolError("INCOMPLETE_INVENTORY", "Draft count changed or is unavailable")
            total = count
            for row in page["data"]["items"]:
                if not row.get("id") or row["id"] in ids:
                    raise ToolError("INCOMPLETE_INVENTORY", "Missing or duplicated draft identity")
                ids.add(row["id"])
                result.append(row)
            if not page["pagination"]["has_next_page"]:
                if len(result) != total:
                    raise ToolError("INCOMPLETE_INVENTORY", "Draft inventory count mismatch")
                return result
            cursor = page["pagination"]["next_cursor"]
            if cursor in cursors:
                raise ToolError("INVALID_PAGINATION", "Draft cursor repeated")
            cursors.add(cursor)
        raise ToolError("DRAFT_TOO_LARGE", "Draft inventory exceeds 5000 rows per section")
