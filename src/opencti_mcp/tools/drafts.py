from __future__ import annotations

from collections import Counter
import json
from typing import TYPE_CHECKING, Literal
from uuid import uuid4

from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from mcp.server import MCPServer
    from opencti_mcp.services.write import WriteService

from opencti_mcp.core.common import ToolError, execute, text_arg, validate_page
from opencti_mcp.core.pagination import relay_page
from opencti_mcp.services.intelligence import IntelligenceService
from opencti_mcp.services.draft_enrichment import summarize_work
from opencti_mcp.infrastructure.workflow_store import WorkflowStore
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
_RECONCILE_DETAILS = """
    ... on StixCoreObject { objectLabel { value } objectMarking { definition } }
    ... on StixCyberObservable { observable_value x_opencti_score }
    ... on StixFile { hashes { algorithm hash } }
"""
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


class ExpectedObservable(IoCInput):
    standard_id: str | None = None
    score: int | None = Field(default=None, ge=0, le=100)
    markings: list[str] = Field(default_factory=list)


class DraftDecision(ExpectedObservable):
    decision: Literal["keep", "keep_without_label", "remove", "review"]


class ClassificationCandidate(BaseModel):
    candidate_id: str
    observable_id: str
    type: str
    value: str
    source_validated: bool
    infrastructure_risk: Literal["clear", "risk", "unknown"] = "unknown"
    excluded: bool = False
    non_ioc: bool = False
    conflicting_evidence: bool = False


class ClassificationOverride(BaseModel):
    candidate_id: str
    decision: Literal["keep", "keep_without_label", "remove", "review"]
    reason: str


class DraftChangeInput(BaseModel):
    id: str
    kind: Literal["entity", "relationship", "sighting"] = "entity"


class DraftStageItem(IoCInput):
    description: str = Field(default="", max_length=4000)


def _ioc_identity(item_type: str, value: str) -> tuple[str, str]:
    from opencti_mcp.services.write import WriteService

    return item_type, WriteService._validate_observable(item_type, value)


def _object_matches(node: dict, identity: tuple[str, str]) -> bool:
    kind, value = identity
    if node.get("entity_type") != kind:
        return False
    if kind == "StixFile":
        return any(
            item.get("algorithm", "").upper() == "SHA-256" and item.get("hash", "").lower() == value
            for item in node.get("hashes") or []
        )
    try:
        return _ioc_identity(kind, node.get("observable_value") or "") == identity
    except ToolError:
        return False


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
        include_changes: bool = True, include_evidence: bool = False,
        work_cursor: str | None = None,
    ) -> dict:
        """Check up to 100 works. Skip draft pages for polling. Request raw work evidence for attribution."""
        def operation():
            workspace = text_arg(draft_id, "draft_id", 128)
            if len(work_ids or []) > 100:
                raise ToolError("INVALID_ARGUMENT", "Expected at most 100 work IDs")
            ids = list(dict.fromkeys(text_arg(work_id, "work_id", 512) for work_id in work_ids or []))
            store = WorkflowStore.from_factory(factory)
            recorded = store.jobs(workspace) if store else []
            by_work = {job["work_id"]: job for job in recorded if job.get("work_id")}
            unresolved = [job for job in recorded if not job.get("work_id")]
            if work_ids is None and store:
                ids = list(by_work)
            if work_ids is not None and store and any(work_id not in by_work for work_id in ids):
                raise ToolError("UNKNOWN_WORK", "Requested work does not belong to this recorded draft")
            # Automatic retrieval is paginated independently from draft changes.
            offset = 0
            if work_ids is None and store and work_cursor is not None:
                if not work_cursor.isascii() or not work_cursor.isdigit():
                    raise ToolError("INVALID_ARGUMENT", "Invalid work cursor")
                offset = int(work_cursor)
                if offset > len(ids):
                    raise ToolError("INVALID_ARGUMENT", "Invalid work cursor")
            total = len(ids)
            if work_ids is None and store:
                ids = ids[offset:offset + 100]
            draft, changes = {"data": None}, {"data": None, "pagination": None}
            section_errors = {}
            if include_changes:
                draft = get_draft_workspaces(workspace)
                if not draft["success"]:
                    section_errors["draft"] = draft["error"]
                changes = get_draft_entities(workspace, limit=limit, cursor=cursor)
                if not changes["success"]:
                    section_errors["changes"] = changes["error"]
            jobs = []
            if ids:
                client = factory.create()
                for work_id in ids:
                    jobs.append(summarize_work(client, work_id, workspace, by_work.get(work_id), include_evidence, store))
            if include_evidence and recorded:
                # Read only one explicitly scoped object per job. Missing score is not zero.
                from opencti_mcp.infrastructure.graphql import draft_graphql
                for item in jobs:
                    if not item.get("observable_id"):
                        continue
                    result = execute(lambda: {"data": draft_graphql(factory.settings, workspace, """
                        query EvidenceTarget($id: String!) {
                            stixCoreObject(id: $id) {
                                id draftVersion { draft_operation }
                                ... on StixCyberObservable { x_opencti_score }
                            }
                        }
                    """, {"id": item["observable_id"]}).get("stixCoreObject")})
                    target = result["data"] or {}
                    item["score_after"] = target.get("x_opencti_score")
                    item["score_error"] = result["error"]
            return {
                "data": {"draft_id": workspace, "draft": draft["data"], "changes": changes["data"],
                         "counts": dict(Counter(job["status"] for job in jobs)),
                         "submitted_works": jobs,
                         "work_ids_verified_against_draft": bool(jobs) and all(j["work_identity_verified"] for j in jobs),
                         "unconfirmed_submissions": [{"job_id": j["job_id"], "observable_id": j["observable_id"],
                                                      "status": j["submission_status"]} for j in unresolved],
                         "work_total": total,
                         "next_work_cursor": str(offset + len(ids)) if work_ids is None and offset + len(ids) < total else None,
                         "partial": bool(section_errors), "section_errors": section_errors},
                "pagination": changes["pagination"],
            }

        return execute(operation)

    @mcp.tool()
    def get_draft_workflow_status(draft_id: str) -> dict:
        """Read draft inventory, work progress and latest saved decision revision."""
        from opencti_mcp.services.draft_workflow import DraftWorkflowService
        return execute(lambda: {"data": DraftWorkflowService(factory, WorkflowStore.from_factory(factory)).status(
            text_arg(draft_id, "draft_id", 128))})

    @mcp.tool()
    def reconcile_draft_ledger(
        draft_id: str, decision_revision: int,
        excluded: list[IoCInput] | None = None,
        reviewed_changes: dict[str, str] | None = None,
    ) -> dict:
        """Run complete publication prechecks directly from the latest saved decision revision."""
        from opencti_mcp.services.draft_workflow import DraftWorkflowService
        return execute(lambda: {"data": DraftWorkflowService(factory, WorkflowStore.from_factory(factory)).reconcile(
            text_arg(draft_id, "draft_id", 128), decision_revision,
            [{"type": i.observable_type, "value": i.value} for i in excluded or []], reviewed_changes)})

    @mcp.tool()
    def generate_draft_report(
        draft_id: str, decision_revision: int, offset: int = 0, limit: int = 100,
    ) -> dict:
        """Return paginated structured report rows from the saved ledger and current draft state."""
        from opencti_mcp.services.draft_workflow import DraftWorkflowService
        return execute(lambda: {"data": DraftWorkflowService(factory, WorkflowStore.from_factory(factory)).report(
            text_arg(draft_id, "draft_id", 128), decision_revision, offset, limit)})

    @mcp.tool()
    def get_draft_decision_ledger(draft_id: str, revision: int | None = None) -> dict:
        """Retrieve an immutable decision revision and its mutation/reconciliation sets."""
        from opencti_mcp.services.draft_inventory import DraftInventory
        def operation():
            workspace = text_arg(draft_id, "draft_id", 128)
            DraftInventory(factory).workspace(workspace)
            store = WorkflowStore.from_factory(factory)
            if store is None:
                raise ToolError("WORKFLOW_STORE_REQUIRED", "Configure a persistent workflow database")
            return {"data": store.decision_ledger(workspace, revision)}
        return execute(operation)

    @mcp.tool()
    def get_draft_relationships(draft_id: str, limit: int = 100, cursor: str | None = None) -> dict:
        """Read draft relationship endpoints directly, without main-context lookups."""
        from opencti_mcp.services.draft_inventory import DraftInventory
        return execute(lambda: DraftInventory(factory).page(
            text_arg(draft_id, "draft_id", 128), "relationship", limit, cursor, True))

    @mcp.tool()
    def audit_draft_evidence(draft_id: str) -> dict:
        """Match signed current-work artifacts against imported Notes and relationships."""
        from opencti_mcp.services.draft_evidence import DraftEvidenceService
        return execute(lambda: {"data": DraftEvidenceService(
            factory, WorkflowStore.from_factory(factory)).inspect(text_arg(draft_id, "draft_id", 128))})

    @mcp.tool()
    def check_draft_hash_collisions(draft_id: str) -> dict:
        """Inspect all file identity conflicts without changing OpenCTI."""
        from opencti_mcp.services.hash_collisions import HashCollisionService
        return execute(lambda: {"data": HashCollisionService(factory).inspect(
            text_arg(draft_id, "draft_id", 128))})

    @mcp.tool()
    def reconcile_ioc_draft(
        draft_id: str, decisions: list[DraftDecision], excluded: list[IoCInput] | None = None,
        accepted_change_ids: list[str] | None = None, label: str = "min_obr",
    ) -> dict:
        """Check exact IoC decisions, exclusions and explicitly reviewed connector changes."""
        def operation():
            if not 1 <= len(decisions) <= 5000 or len(excluded or []) > 5000:
                raise ToolError("INVALID_ARGUMENT", "Expected 1 to 5000 decisions and up to 5000 exclusions")
            workspace = text_arg(draft_id, "draft_id", 128)
            expected_label = text_arg(label, "label", 256)
            policy = {_ioc_identity(d.observable_type, d.value): d for d in decisions}
            if len(policy) != len(decisions):
                raise ToolError("INVALID_ARGUMENT", "Duplicate decisions for one observable")
            blocked = {_ioc_identity(d.observable_type, d.value) for d in excluded or []}
            accepted = set(accepted_change_ids or [])
            client = factory.create()
            rows = []
            for section, field in _EXPORT_FIELDS.items():
                cursor, seen = None, set()
                for _ in range(50):
                    details = _RECONCILE_DETAILS if section == "entities" else ""
                    details += "draftVersion { draft_operation }"
                    response = client.query(
                        f"""query ReconcileDraft($id: String!, $after: ID) {{
                            {field}(draftId: $id, first: 100, after: $after) {{
                                edges {{ node {{ id standard_id entity_type {details} }} }} {_PAGE}
                            }}
                        }}""", {"id": workspace, "after": cursor},
                    )
                    page = _read_page(response["data"][field], cursor)
                    rows.extend(page["data"]["items"])
                    if not page["pagination"]["has_next_page"]:
                        break
                    cursor = page["pagination"]["next_cursor"]
                    if cursor in seen:
                        raise ToolError("INVALID_PAGINATION", "Draft cursor repeated")
                    seen.add(cursor)
                else:
                    raise ToolError("DRAFT_TOO_LARGE", "Draft section exceeds 5000 changes")

            active, linked, unexpected, excluded_changes = {}, [], [], []
            for row in rows:
                kind = row.get("entity_type")
                operation = (row.get("draftVersion") or {}).get("draft_operation")
                change = {"id": row["id"], "standard_id": row.get("standard_id"),
                          "type": kind, "operation": operation}
                if operation in {"delete", "delete_linked"}:
                    unexpected.append(change)
                    continue
                if operation == "update_linked":
                    linked.append(change)
                    continue
                values = [row.get("observable_value")]
                if kind == "StixFile":
                    values = [item.get("hash") for item in row.get("hashes") or []
                              if item.get("algorithm", "").upper() == "SHA-256"]
                identities = set()
                for value in filter(None, values):
                    try:
                        identities.add(_ioc_identity(kind, value))
                    except ToolError:
                        continue
                if operation in {"create", "update"}:
                    if identities & blocked:
                        excluded_changes.append(change)
                    for identity in identities & policy.keys():
                        active.setdefault(identity, []).append(row)
                    if identities & policy.keys():
                        continue
                if row["id"] not in accepted:
                    unexpected.append(change)

            checks = []
            for (kind, value), expected in policy.items():
                matches = active.get((kind, value), [])
                if expected.decision == "review":
                    status = "review"
                elif expected.decision == "remove":
                    status = "ok" if not matches else "still_active"
                elif len(matches) != 1:
                    status = "missing" if not matches else "ambiguous"
                else:
                    row = matches[0]
                    labels = {item["value"] for item in row.get("objectLabel") or []}
                    markings = {item["definition"] for item in row.get("objectMarking") or []}
                    matches_expectations = (
                        (kind, value) not in blocked
                        and (expected_label not in labels if expected.decision == "keep_without_label"
                             else expected_label in labels)
                        and (expected.standard_id is None or row.get("standard_id") == expected.standard_id)
                        and (expected.score is None or row.get("x_opencti_score") == expected.score)
                        and set(expected.markings) <= markings
                    )
                    status = "ok" if matches_expectations else "mismatch"
                checks.append({"type": kind, "value": value, "decision": expected.decision, "status": status,
                               "active_ids": [row["id"] for row in matches]})
            ready = not (excluded_changes or unexpected or any(row["id"] not in accepted for row in linked))
            return {"data": {"draft_id": workspace, "ready": ready and all(c["status"] == "ok" for c in checks),
                             "counts": dict(Counter(c["status"] for c in checks)), "items": checks,
                             "excluded_changes": excluded_changes, "linked_changes": linked,
                             "unexpected_changes": unexpected}}

        return execute(operation)

    @mcp.tool()
    def verify_draft_publication(
        draft_id: str, standard_ids: list[str] | None = None, label: str | None = None,
        expected: list[ExpectedObservable] | None = None,
    ) -> dict:
        """Verify main-context presence and metadata after validation, with exact value fallback for expected IoCs."""
        def operation():
            if (standard_ids is None) == (expected is None) or not 1 <= len(standard_ids or expected or []) <= 100:
                raise ToolError("INVALID_ARGUMENT", "Pass 1 to 100 standard_ids or expected observables")
            ids = dict.fromkeys(text_arg(item, "standard_id", 200) for item in standard_ids or [])
            candidates = [(item, _ioc_identity(item.observable_type, item.value)) for item in expected or []]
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
            def read(identifier, typed=False):
                details = """objectMarking { definition }
                    ... on StixCyberObservable { observable_value }
                    ... on StixFile { hashes { algorithm hash } }""" if typed else ""
                return {"data": client.query(
                    f"""query PublishedObject($id: String!) {{
                        stixCoreObject(id: $id) {{
                            id standard_id entity_type objectLabel {{ value }} {details}
                            ... on StixCyberObservable {{ x_opencti_score }}
                            ... on Indicator {{ x_opencti_score }}
                        }}
                    }}""", {"id": identifier},
                )["data"]["stixCoreObject"]}

            checks = []
            for standard_id in ids:
                result = execute(lambda: read(standard_id))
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

            intelligence = IntelligenceService(factory)
            for item, identity in candidates:
                kind, value = identity
                standard_id = text_arg(item.standard_id, "standard_id", 200) if item.standard_id is not None else None

                def resolve():
                    if standard_id:
                        node = read(standard_id, typed=True)["data"]
                        if node and _object_matches(node, identity):
                            return {"data": node}
                    found = intelligence._find_observable(client, value, kind)
                    if found["has_more_matches"] or len(found["items"]) > 1:
                        raise ToolError("AMBIGUOUS_IOC", "More than one observable matches")
                    if not found["items"]:
                        return {"data": None}
                    node = read(found["items"][0]["id"], typed=True)["data"]
                    if not node or not _object_matches(node, identity):
                        raise ToolError("UNCONFIRMED", "The exact lookup result could not be verified")
                    return {"data": node}

                result = execute(resolve)
                node = result["data"]
                labels = [r["value"] for r in (node or {}).get("objectLabel") or []]
                markings = [r["definition"] for r in (node or {}).get("objectMarking") or []]
                score = (node or {}).get("x_opencti_score")
                label_matched = None if node is None or expected_label is None else expected_label in labels
                score_matched = None if node is None or item.score is None else score == item.score
                markings_matched = None if node is None or not item.markings else set(item.markings) <= set(markings)
                verified = node is not None and False not in (label_matched, score_matched, markings_matched)
                id_changed = bool(node and standard_id and node["standard_id"] != standard_id)
                if result["error"]:
                    resolution = "ambiguous" if result["error"]["code"] == "AMBIGUOUS_IOC" else "unresolved"
                elif not node:
                    resolution = "missing"
                else:
                    resolution = "changed_id" if id_changed else "matched"
                checks.append({"type": kind, "value": value, "standard_id": standard_id, "matched": node is not None,
                               "main_id": (node or {}).get("id"), "main_standard_id": (node or {}).get("standard_id"),
                               "id_changed": id_changed, "resolution": resolution,
                               "labels": labels, "markings": markings, "score": score, "label_matched": label_matched,
                               "score_matched": score_matched, "markings_matched": markings_matched,
                               "verified": verified, "error": result["error"]})
            verified = sum(item["verified"] for item in checks)
            totals = {"verified_count": verified, "all_verified": verified == len(checks)}
            if expected is not None:
                totals.update(
                    present_count=sum(row["matched"] for row in checks),
                    id_changed_count=sum(row["id_changed"] for row in checks),
                    missing_count=sum(not row["matched"] and row["error"] is None for row in checks),
                    unresolved_count=sum(row["error"] is not None for row in checks),
                    label_matched_count=sum(row["label_matched"] is True for row in checks),
                    score_matched_count=sum(row["score_matched"] is True for row in checks),
                    markings_matched_count=sum(row["markings_matched"] is True for row in checks),
                )
            return {"data": {"draft_id": draft["id"], "items": checks, **totals}}

        return execute(operation)


def register_draft_write_tools(mcp: MCPServer, service: WriteService) -> None:
    @mcp.tool()
    def stage_draft_observables(
        draft_id: str, items: list[DraftStageItem], marking_ids: list[str], idempotency_key: str,
        dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Preview or stage one batch in an existing draft with per-item outcomes and replay protection."""
        return execute(lambda: {"data": service.stage_draft_observables(
            draft_id, [item.model_dump() for item in items], marking_ids, idempotency_key, dry_run, confirm,
        )})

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
    def classify_ioc_draft(
        draft_id: str, candidates: list[ClassificationCandidate], connector_id: str,
        expected_revision: int = 0, dry_run: bool = True, confirm: bool = False,
        policy_version: Literal["min-obr-v1", "min-obr-score-v1"] = "min-obr-v1",
    ) -> dict:
        """Classify staged candidates using the selected policy; persist on confirmed execution."""
        from opencti_mcp.services.draft_classification import DraftClassificationService
        def operation():
            service._authorize(dry_run, confirm)
            return {"data": DraftClassificationService(service.factory, service.workflow_store).classify(
                service._validate_id(draft_id), [c.model_dump() for c in candidates],
                service._validate_id(connector_id), expected_revision, dry_run, policy_version=policy_version)}
        return execute(operation)

    @mcp.tool()
    def revise_draft_decisions(
        draft_id: str, expected_revision: int, changes: list[ClassificationOverride],
        authorization_reference: str, dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Record explicit caller-supplied decisions in a new revision, not trusted human approval."""
        from opencti_mcp.services.draft_classification import DraftClassificationService
        def operation():
            service._authorize(dry_run, confirm)
            return {"data": DraftClassificationService(service.factory, service.workflow_store).revise(
                service._validate_id(draft_id), expected_revision, [c.model_dump() for c in changes],
                authorization_reference, dry_run)}
        return execute(operation)

    @mcp.tool()
    def apply_draft_decisions(
        draft_id: str, decision_revision: int, dry_run: bool = True, confirm: bool = False,
        idempotency_key: str | None = None, preview_digest: str | None = None,
    ) -> dict:
        """Apply the latest ledger revision in bounded batches; never infer or remove artifacts."""
        from opencti_mcp.services.draft_workflow import DraftDecisionApplier
        return execute(lambda: {"data": DraftDecisionApplier(service).run(
            draft_id, decision_revision, dry_run, confirm, idempotency_key, preview_digest)})

    @mcp.tool()
    def bulk_add_draft_labels(
        draft_id: str, entity_ids: list[str], label_name: str = "min_obr",
        dry_run: bool = True, confirm: bool = False,
        idempotency_key: str | None = None, preview_digest: str | None = None,
        decision_revision: int | None = None,
    ) -> dict:
        """Preview or label a bounded batch of active draft entities; verify readback."""
        from opencti_mcp.services.draft_bulk_mutation import DraftBulkMutationService
        return execute(lambda: {"data": DraftBulkMutationService(service).run(
            draft_id, [{"kind": "entity", "id": i} for i in entity_ids], "label", label_name,
            dry_run=dry_run, confirm=confirm, idempotency_key=idempotency_key, preview_digest=preview_digest,
            decision_revision=decision_revision)})

    @mcp.tool()
    def bulk_remove_draft_entities(
        draft_id: str, items: list[DraftChangeInput],
        dry_run: bool = True, confirm: bool = False,
        idempotency_key: str | None = None, preview_digest: str | None = None,
        decision_revision: int | None = None,
    ) -> dict:
        """Revert a bounded batch of explicit draft changes, never main entities."""
        from opencti_mcp.services.draft_bulk_mutation import DraftBulkMutationService
        return execute(lambda: {"data": DraftBulkMutationService(service).run(
            draft_id, [i.model_dump() for i in items], "remove", dry_run=dry_run,
            confirm=confirm, idempotency_key=idempotency_key, preview_digest=preview_digest,
            decision_revision=decision_revision)})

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
    def prepare_draft_ledger_publication(
        draft_id: str, decision_revision: int,
        excluded: list[IoCInput] | None = None,
        reviewed_changes: dict[str, str] | None = None,
        dry_run: bool = True, confirm: bool = False,
        snapshot_digest: str | None = None,
    ) -> dict:
        """Prepare a plan bound to the latest ledger revision and successful reconciliation."""
        from opencti_mcp.services.draft_workflow import DraftWorkflowService
        def operation():
            service._authorize(dry_run, confirm)
            return {"data": DraftWorkflowService(service.factory, service.workflow_store).prepare_publication(
                text_arg(draft_id, "draft_id", 128), decision_revision,
                [{"type": i.observable_type, "value": i.value} for i in excluded or []],
                reviewed_changes, dry_run, snapshot_digest)}
        return execute(operation)

    @mcp.tool()
    def prepare_draft_publication(
        draft_id: str, decisions: list[DraftDecision],
        excluded: list[IoCInput] | None = None,
        reviewed_changes: dict[str, str] | None = None,
        label: str = "min_obr",
        dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Evaluate publication gates; persist the plan only on confirmed execution."""
        from opencti_mcp.services.draft_publication import DraftPublicationService
        def operation():
            service._authorize(dry_run, confirm)
            if not 1 <= len(decisions) <= 5000 or len(excluded or []) > 5000:
                raise ToolError("INVALID_ARGUMENT", "Invalid decision or exclusion count")
            guard = DraftPublicationService(service.factory, service.workflow_store)
            args = (text_arg(draft_id, "draft_id", 128), [item.model_dump() for item in decisions],
                    [item.model_dump() for item in excluded or []], reviewed_changes, label)
            return {"data": guard.evaluate(*args) if dry_run else guard.prepare(*args)}
        return execute(operation)

    @mcp.tool()
    def get_draft_publication_plan(draft_id: str, plan_id: str) -> dict:
        """Read a stored publication plan, including its trusted approval state."""
        def operation():
            if service.workflow_store is None:
                raise ToolError("WORKFLOW_STORE_REQUIRED", "Configure a persistent workflow database")
            # Verify upstream workspace access, not only local storage identity.
            response = service.factory.create().query(
                "query PlanWorkspace($id: String!) { draftWorkspace(id: $id) { id } }",
                {"id": draft_id})["data"]["draftWorkspace"]
            if not response or response["id"] != draft_id:
                raise ToolError("NOT_FOUND", "Draft is unavailable")
            return {"data": service.workflow_store.plan(draft_id, plan_id)}
        return execute(operation)

    @mcp.tool()
    def commit_draft(draft_id: str, dry_run: bool = True, confirm: bool = False,
                     publication_plan_id: str | None = None) -> dict:
        """Submit a draft; strict mode requires an independently approved current plan."""
        return execute(lambda: {"data": service.commit_draft(draft_id, dry_run, confirm, publication_plan_id)})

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
