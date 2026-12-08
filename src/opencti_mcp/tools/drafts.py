from __future__ import annotations

from collections import Counter
import json
from typing import TYPE_CHECKING, Literal
from uuid import uuid4

if TYPE_CHECKING:
    from mcp.server import MCPServer
    from opencti_mcp.services.write import WriteService

from opencti_mcp.core.common import ToolError, execute, text_arg, validate_page
from opencti_mcp.core.pagination import relay_page
from opencti_mcp.tools.platform import read_work
from opencti_mcp.tools.read import IoCInput

_FIELDS = "id name description draft_status created_at processingCount"
_PAGE = "pageInfo { hasNextPage endCursor globalCount }"
_OBJECT_DETAILS = """
    ... on StixCoreObject { objectLabel { id value } }
    ... on StixCyberObservable { observable_value x_opencti_score }
    ... on StixFile { hashes { algorithm hash } }
    ... on Indicator { x_opencti_score pattern }
    ... on Note { content created_at }
"""
_DRAFT_DETAILS = _OBJECT_DETAILS + " draftVersion { draft_operation }"
_EXPORT_FIELDS = {
    "entities": "draftWorkspaceEntities",
    "relationships": "draftWorkspaceRelationships",
    "sightings": "draftWorkspaceSightingRelationships",
}
_MAIN_FIELDS = {
    "entities": ("stixCoreObject", _OBJECT_DETAILS),
    "relationships": ("stixCoreRelationship",
                      "fromId toId relationship_type confidence description start_time stop_time"),
    "sightings": ("stixSightingRelationship",
                  "fromId toId confidence description first_seen last_seen attribute_count x_opencti_negative"),
}
_OBJECT_ID_FIELDS = "id standard_id entity_type representative { main }"


def _read_page(connection: dict | None, cursor: str | None = None) -> dict:
    if connection is None:
        raise ToolError("NOT_FOUND", "Draft data is unavailable")
    return relay_page(connection, cursor)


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
            return _read_page(result["data"]["draftWorkspaces"], cursor)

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
            return _read_page(result["data"]["draftWorkspaceEntities"], cursor)

        return execute(operation)

    @mcp.tool()
    def export_draft(
        draft_id: str,
        section: Literal["entities", "relationships", "sightings"] = "entities",
        limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """Export a draft section page as a STIX bundle and a change manifest."""
        def operation():
            validate_page(limit, cursor)
            workspace = text_arg(draft_id, "draft_id", 128)
            field = _EXPORT_FIELDS[section]
            response = factory.create().query(
                f"""query ExportDraft($id: String!, $first: Int, $after: ID) {{
                    {field}(draftId: $id, first: $first, after: $after) {{
                        edges {{ node {{
                            id standard_id entity_type draftVersion {{ draft_operation }}
                            toStix(version: stix_2_1)
                        }} }} {_PAGE}
                    }}
                }}""",
                {"id": workspace, "first": limit, "after": cursor},
            )
            page = _read_page(response["data"][field], cursor)
            changes = []
            objects = {}
            for item in page["data"]["items"]:
                kind = (item.get("draftVersion") or {}).get("draft_operation")
                change = {"id": item["id"], "standard_id": item.get("standard_id"),
                          "entity_type": item.get("entity_type"), "operation": kind,
                          "exported": False}
                if kind not in {"delete", "delete_linked"} and item.get("toStix"):
                    try:
                        stix = json.loads(item["toStix"])
                    except (ValueError, TypeError):
                        stix = None
                    if isinstance(stix, dict) and isinstance(stix.get("id"), str):
                        objects[stix["id"]] = stix
                        change["exported"] = True
                changes.append(change)
            return {
                "data": {
                    "draft_id": workspace, "section": section, "changes": changes,
                    "total_count": page["data"]["total_count"],
                    "bundle": {"type": "bundle", "id": f"bundle--{uuid4()}",
                               "objects": list(objects.values())},
                },
                "pagination": page["pagination"],
            }

        return execute(operation)

    @mcp.tool()
    def search_draft_entities(
        draft_id: str, search: str, limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """Search changed objects in a draft workspace."""
        return get_draft_entities(draft_id, search=search, limit=limit, cursor=cursor)

    @mcp.tool()
    def get_draft_diff(
        draft_id: str, limit: int = 25, cursor: str | None = None,
        draft_operation: Literal["create", "update", "update_linked", "delete", "delete_linked"] | None = None,
        section: Literal["entities", "relationships", "sightings"] = "entities",
    ) -> dict:
        """Compare a page of objects, relationships or sightings with the main database."""
        def operation():
            client = factory.create()
            main_field, details = _MAIN_FIELDS[section]
            if section == "entities":
                changes = get_draft_entities(
                    draft_id, limit=limit, cursor=cursor, draft_operation=draft_operation,
                )
                if not changes["success"]:
                    raise ToolError(changes["error"]["code"], changes["error"]["message"])
            else:
                validate_page(limit, cursor)
                if draft_operation is not None:
                    raise ToolError("INVALID_ARGUMENT", "Operation filtering is available for entities only")
                field = _EXPORT_FIELDS[section]
                # The relationship connection uses the StixRelationship interface.
                subtype = "StixCoreRelationship" if section == "relationships" else "StixSightingRelationship"
                response = client.query(f"""
                    query DraftRelationshipDiff($id: String!, $first: Int!, $after: ID) {{
                        {field}(draftId: $id, first: $first, after: $after) {{
                            edges {{ node {{
                                {_OBJECT_ID_FIELDS} draftVersion {{ draft_operation }}
                                ... on {subtype} {{ {details} }}
                            }} }}
                            {_PAGE}
                        }}
                    }}
                """, {"id": text_arg(draft_id, "draft_id", 128), "first": limit, "after": cursor})
                changes = _read_page(response["data"][field], cursor)
            items = []
            for draft in changes["data"]["items"]:
                version = draft.get("draftVersion") or {}
                main = None
                if draft.get("standard_id"):
                    response = client.query(
                        f"""query MainObject($id: String!) {{
                            {main_field}(id: $id) {{
                                {_OBJECT_ID_FIELDS} {details}
                            }}
                        }}""",
                        {"id": draft["standard_id"]},
                    )
                    main = response["data"][main_field]
                changed_fields = None if main is None else sorted(
                    key for key in (draft.keys() & main.keys()) - {"id", "standard_id", "draftVersion"}
                    if draft[key] != main[key]
                )
                items.append({
                    "operation": version.get("draft_operation"),
                    "draft": draft,
                    "main": main,
                    "main_lookup": "found" if main is not None else "unavailable",
                    "changed_fields": changed_fields,
                })
            return {
                "data": {"items": items, "total_count": changes["data"]["total_count"]},
                "pagination": changes["pagination"],
            }

        return execute(operation)

    @mcp.tool()
    def find_draft_duplicates(
        draft_id: str, limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """Find exact standard-ID matches for a page of newly created draft objects."""
        result = get_draft_diff(draft_id, limit, cursor, draft_operation="create")
        if not result["success"]:
            return result
        rows = result["data"]["items"]
        return {
            **result,
            "data": {
                "items": [row for row in rows if row["main"] is not None
                          and row["main"]["standard_id"] == row["draft"]["standard_id"]],
                "checked_count": len(rows),
                "total_candidates": result["data"]["total_count"],
            },
        }

    @mcp.tool()
    def validate_draft(draft_id: str) -> dict:
        """Check workspace readiness for analyst review without publishing it."""
        def operation():
            result = get_draft_workspaces(draft_id)
            if not result["success"]:
                raise ToolError(result["error"]["code"], result["error"]["message"])
            draft = result["data"]
            declared = draft.get("objectsCount") or {}
            blockers = []
            visible_counts = {}
            if draft.get("draft_status") != "open":
                blockers.append("DRAFT_NOT_OPEN")
            if draft.get("processingCount") != 0:
                blockers.append("PROCESSING_PENDING")
            if not declared.get("totalCount"):
                blockers.append("NO_CHANGES")
            if not blockers:
                selections = "\n".join(
                    f"{alias}: {field}(draftId: $id, first: 1) {{ pageInfo {{ globalCount }} }}"
                    for alias, field in _EXPORT_FIELDS.items()
                )
                response = factory.create().query(
                    f"query DraftSectionCounts($id: String!) {{ {selections} }}",
                    {"id": text_arg(draft_id, "draft_id", 128)},
                )["data"]
                expected_keys = {"entities": "reviewsCount", "relationships": "relationshipsCount",
                                 "sightings": "sightingsCount"}
                for section, key in expected_keys.items():
                    connection = response.get(section)
                    count = connection["pageInfo"]["globalCount"] if connection is not None else None
                    visible_counts[section] = count
                    if not isinstance(count, int) or count != declared.get(key):
                        blockers.append(f"{section.upper()}_COUNT_MISMATCH")
            return {"data": {"ready": not blockers, "blockers": blockers,
                             "draft": draft, "visible_counts": visible_counts}}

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
            client = factory.create()
            draft_id_value = text_arg(draft_id, "draft_id", 128)
            draft = client.query(
                "query PublicationStatus($id: String!) { draftWorkspace(id: $id) { id draft_status } }",
                {"id": draft_id_value},
            )["data"]["draftWorkspace"]
            if draft is None:
                raise ToolError("NOT_FOUND", "Draft workspace is unavailable")
            if draft["draft_status"] != "validated":
                raise ToolError("DRAFT_NOT_VALIDATED", "The draft is not validated")
            checks = []
            for standard_id in ids:
                result = execute(lambda: {"data": client.query(
                    """query PublishedObject($id: String!) {
                        stixCoreObject(id: $id) {
                            id standard_id entity_type objectLabel { value }
                            ... on StixCyberObservable { x_opencti_score }
                            ... on Indicator { x_opencti_score }
                        }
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
            return {"data": {"draft_id": draft["id"], "items": checks,
                             "verified_count": verified, "all_verified": verified == len(checks)}}

        return execute(operation)


def register_draft_write_tools(mcp: MCPServer, service: WriteService) -> None:
    @mcp.tool()
    def add_entities_to_draft(
        draft_id: str, entity_ids: list[str], container_id: str | None = None,
        dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Stage existing object references on the draft's linked or specified container."""
        return execute(lambda: {"data": service.add_entities_to_draft(
            draft_id, entity_ids, container_id, dry_run, confirm,
        )})

    @mcp.tool()
    def remove_draft_entity(
        draft_id: str, entity_id: str, kind: Literal["entity", "relationship", "sighting"] = "entity",
        dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Preview or discard an individual change through OpenCTI removeFromDraft."""
        return execute(lambda: {"data": service.remove_draft_entity(
            draft_id, entity_id, dry_run, confirm, kind,
        )})

    @mcp.tool()
    def update_draft_entity(
        draft_id: str, entity_id: str, name: str | None = None,
        description: str | None = None, dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Preview or edit the name and description of a STIX domain object changed in a draft."""
        return execute(lambda: {"data": service.update_draft_entity(
            draft_id, entity_id, name, description, dry_run, confirm,
        )})

    @mcp.tool()
    def create_draft_indicator(
        draft_id: str, name: str, pattern: str, main_observable_type: str,
        marking_ids: list[str], description: str = "", score: int = 50,
        confidence: int = 50, valid_from: str | None = None, valid_until: str | None = None,
        dry_run: bool = True, confirm: bool = False,
        stix_version: str = "2.1",
        pattern_type: str = "stix",
    ) -> dict:
        """Preview or create a STIX indicator in an open draft."""
        return execute(lambda: {"data": service.create_indicator(
            name, pattern, main_observable_type, marking_ids, description,
            score, confidence, valid_from, valid_until, dry_run, confirm, draft_id=draft_id, stix_version=stix_version, pattern_type=pattern_type,
        )})

    @mcp.tool()
    def create_draft_relationship(
        draft_id: str, from_id: str, to_id: str, relationship_type: str,
        marking_ids: list[str], description: str = "", confidence: int = 50,
        dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Preview or create a directed relationship in an open draft."""
        return execute(lambda: {"data": service.create_relationship(
            from_id, to_id, relationship_type, marking_ids,
            description, confidence, dry_run, confirm, draft_id=draft_id,
        )})

    @mcp.tool()
    def create_draft_workspace(
        name: str, dry_run: bool = True, confirm: bool = False,
        idempotency_key: str | None = None,
    ) -> dict:
        """Create an empty workspace under the existing write policy."""
        return execute(lambda: {"data": service.create_draft_workspace(name, dry_run, confirm, idempotency_key)})

    @mcp.tool()
    def update_draft_workspace(
        draft_id: str, name: str | None = None, description: str | None = None,
        dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Preview or update draft metadata. An empty description clears it."""
        return execute(lambda: {"data": service.update_draft_workspace(
            draft_id, name, description, dry_run, confirm,
        )})

    @mcp.tool()
    def prepare_incident_ioc_draft(
        title: str, source_reference: str, items: list[IoCInput], marking_ids: list[str],
        dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Preview IOC reuse and creation, or save a marked draft for review."""
        return execute(lambda: {"data": service.prepare_incident_ioc_draft(
            title, source_reference, [item.model_dump() for item in items], marking_ids,
            dry_run, confirm,
        )})


    @mcp.tool()
    def commit_draft(draft_id: str, dry_run: bool = True, confirm: bool = False) -> dict:
        """Submit a draft for asynchronous validation and publication."""
        return execute(lambda: {"data": service.commit_draft(draft_id, dry_run, confirm)})

    @mcp.tool()
    def discard_draft(draft_id: str, dry_run: bool = True, confirm: bool = False) -> dict:
        """Delete a draft workspace and discard its changes."""
        return execute(lambda: {"data": service.discard_draft(draft_id, dry_run, confirm)})

    @mcp.tool()
    def enrich_draft_observables(
        draft_id: str,
        connector: str,
        dry_run: bool = True,
        confirm: bool = False,
        ip_only: bool = False,
        domain_only: bool = False,
        all_types: bool = False,
        observable_ids: list[str] | None = None,
    ) -> dict:
        """Preview or queue draft enrichment by exact connector name or ID. Defaults to domains and IPs. Select one of ip_only, domain_only or all_types. Use observable_ids for a batch of eligible draft objects. Reports unsupported types and max_bulk. Execution requires enabled writes, dry_run=false and confirm=true."""
        return execute(lambda: {"data": service.enrich_draft_observables(
            draft_id=draft_id, connector=connector, dry_run=dry_run, confirm=confirm,
            ip_only=ip_only, domain_only=domain_only, all_types=all_types, observable_ids=observable_ids,
        )})
