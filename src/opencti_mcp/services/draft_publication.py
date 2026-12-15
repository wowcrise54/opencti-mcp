"""Fail-closed publication planning for explicitly enabled strict deployments.

This guard covers MCP commits, not direct OpenCTI UI/API mutations.
"""
from __future__ import annotations

import os

from opencti_mcp.core.common import ToolError
from opencti_mcp.core.pagination import relay_page
from opencti_mcp.infrastructure.graphql import draft_graphql
from opencti_mcp.infrastructure.workflow_store import digest
from opencti_mcp.services.draft_enrichment import summarize_work, TERMINAL_WORK_STATUSES
from opencti_mcp.services.hash_collisions import HashCollisionService

POLICY_VERSION = "ioc-publication-v1"
SECTIONS = ("draftWorkspaceEntities", "draftWorkspaceRelationships",
            "draftWorkspaceSightingRelationships")


def strict_publication():
    return os.getenv("OPENCTI_MCP_STRICT_IOC_PUBLICATION", "false").lower() == "true"


def canonical(value):
    if isinstance(value, dict):
        return {key: canonical(item) for key, item in value.items()}
    if isinstance(value, list):
        # STIX reference sets and snapshot rows have no ordering semantics.
        return sorted((canonical(item) for item in value), key=digest)
    return value


class DraftPublicationService:
    def __init__(self, factory, store):
        self.factory = factory
        self.store = store
        if store is None:
            raise ToolError("WORKFLOW_STORE_REQUIRED", "Configure a persistent workflow database")

    def snapshot(self, draft_id):
        rows = []
        client = self.factory.create()
        workspace = client.query("""
            query GuardWorkspace($id: String!) {
                draftWorkspace(id: $id) { id draft_status processingCount
                    objectsCount { totalCount reviewsCount relationshipsCount sightingsCount }
                }
            }
        """, {"id": draft_id})["data"]["draftWorkspace"]
        if not workspace or workspace.get("id") != draft_id:
            raise ToolError("NOT_FOUND", "Draft is unavailable")
        counts = workspace.get("objectsCount") or {}
        for section, count_key in zip(SECTIONS, ("reviewsCount", "relationshipsCount", "sightingsCount")):
            cursor, seen, section_rows = None, set(), []
            for _ in range(50):
                details = """
                    ... on StixCoreObject { objectLabel { id value } objectMarking { definition } }
                    ... on StixCyberObservable { observable_value x_opencti_score }
                    ... on StixFile { hashes { algorithm hash } }
                    ... on Note { content }
                """ if section == SECTIONS[0] else ""
                data = draft_graphql(self.factory.settings, draft_id, f"""
                    query GuardSnapshot($id: String!, $after: ID) {{
                        {section}(draftId: $id, first: 100, after: $after) {{
                            edges {{ node {{ id standard_id entity_type
                                draftVersion {{ draft_operation }}
                                toStix(version: stix_2_1) {details}
                            }} }}
                            pageInfo {{ globalCount hasNextPage endCursor }}
                        }}
                    }}
                """, {"id": draft_id, "after": cursor})
                page = relay_page(data[section], cursor)
                for row in page["data"]["items"]:
                    # STIX serialization must be complete for active changes.
                    operation = (row.get("draftVersion") or {}).get("draft_operation")
                    if operation not in {"delete", "delete_linked"} and not row.get("toStix"):
                        raise ToolError("INCOMPLETE_SNAPSHOT", "An active change has no STIX representation")
                    section_rows.append(row)
                if not page["pagination"]["has_next_page"]:
                    break
                cursor = page["pagination"]["next_cursor"]
                if cursor in seen:
                    raise ToolError("INVALID_PAGINATION", "Snapshot cursor repeated")
                seen.add(cursor)
            else:
                raise ToolError("DRAFT_TOO_LARGE", "Snapshot section exceeds scan limit")
            if len(section_rows) != counts.get(count_key) or len({r["id"] for r in section_rows}) != len(section_rows):
                raise ToolError("DRAFT_INCOMPLETE", "Snapshot count differs from the declared count")
            rows.extend({"section": section, **row} for row in section_rows)
        return {"workspace": workspace, "rows": rows}

    def evaluate(self, draft_id, decisions, excluded=None, reviewed_changes=None, label="min_obr", *, require_no_notes=False, decision_revision=None):
        # Import locally to avoid circular registration dependencies.
        from opencti_mcp.services.write import WriteService

        ledger = None
        if decision_revision is not None:
            ledger = self.store.decision_ledger(draft_id)
            if ledger["revision"] != decision_revision or canonical(ledger["reconcile_decisions"]) != canonical(decisions) or ledger["label"] != label:
                raise ToolError("LEDGER_CONFLICT", "Use the latest saved decision revision")
            if ledger["policy_version"] == "min-obr-score-v1":
                require_no_notes = True
        snapshot = self.snapshot(draft_id)
        workspace, rows = snapshot["workspace"], snapshot["rows"]
        blockers = []
        if workspace.get("draft_status") != "open":
            blockers.append("DRAFT_NOT_OPEN")
        if workspace.get("processingCount") != 0:
            blockers.append("PROCESSING_PENDING")
        if not rows:
            blockers.append("NO_CHANGES")

        def identity(item):
            kind = item.get("observable_type", item.get("type"))
            return kind, WriteService._validate_observable(kind, item["value"])

        expected = {identity(item): item for item in decisions}
        if not expected or len(expected) != len(decisions):
            raise ToolError("INVALID_DECISIONS", "Expected unique, nonempty decisions")
        excluded_keys = {identity(item) for item in excluded or []}
        reviewed_changes = reviewed_changes or {}
        # A reviewed change is bound to the exact content, not just an ID.
        change_digests = {}
        matched = {}
        for row in rows:
            op = (row.get("draftVersion") or {}).get("draft_operation")
            if op in {"delete", "delete_linked"}:
                blockers.append("UNEXPECTED_DELETE:" + row["id"])
                continue
            if op not in {"create", "update", "update_linked"}:
                blockers.append("UNKNOWN_OPERATION:" + row["id"])
                continue
            kind = row["entity_type"]
            if require_no_notes and kind == "Note" and op in {"create", "update"}:
                blockers.append("UNEXPECTED_NOTE_CHANGE:" + row["id"])
            values = [row.get("observable_value")]
            if kind == "StixFile":
                values = [h["hash"] for h in row.get("hashes") or []
                          if h["algorithm"].upper() == "SHA-256"]
            keys = set()
            for value in filter(None, values):
                try:
                    keys.add(identity({"type": kind, "value": value}))
                except ToolError:
                    pass
            if keys & excluded_keys and op in {"create", "update"}:
                blockers.append("EXCLUDED_CHANGE:" + row["id"])
            if keys & expected.keys() and op in {"create", "update"}:
                for key in keys & expected.keys():
                    matched.setdefault(key, []).append(row)
                continue
            change_digest = digest(canonical(row))
            change_digests[row["id"]] = change_digest
            if reviewed_changes.get(row["id"]) != change_digest:
                blockers.append("UNREVIEWED_CHANGE:" + row["id"])

        for key, decision in expected.items():
            action = decision["decision"]
            matches = matched.get(key, [])
            if action == "review":
                blockers.append("UNRESOLVED_REVIEW:" + key[1])
            elif action == "remove":
                if matches:
                    blockers.append("REMOVE_STILL_ACTIVE:" + key[1])
            elif action in {"keep", "keep_without_label"}:
                if len(matches) != 1 or key in excluded_keys:
                    blockers.append("KEEP_MISSING_OR_AMBIGUOUS:" + key[1])
                    continue
                row = matches[0]
                labels = {item["value"] for item in row.get("objectLabel") or []}
                markings = {item["definition"] for item in row.get("objectMarking") or []}
                if (label in labels) != (action == "keep"):
                    blockers.append("LABEL_MISMATCH:" + key[1])
                # Strict IoC publication needs explicit expected score and marking.
                if decision.get("score") is None or row.get("x_opencti_score") != decision["score"]:
                    blockers.append("SCORE_MISMATCH:" + key[1])
                if not decision.get("markings") or not set(decision["markings"]) <= markings:
                    blockers.append("MARKING_MISMATCH:" + key[1])
                if decision.get("standard_id") != row.get("standard_id") or not decision.get("standard_id"):
                    blockers.append("IDENTITY_MISMATCH:" + key[1])
            else:
                raise ToolError("INVALID_DECISION", "Unknown decision")

        jobs = self.store.jobs(draft_id)
        if ledger is not None:
            expected_ids = {item["observable_id"] for item in ledger["items"]}
            if any(job["observable_id"] not in expected_ids for job in jobs):
                blockers.append("UNACCOUNTED_ENRICHMENT_JOB")
        client = self.factory.create()
        work_checks = []
        for job in jobs:
            if not job.get("work_id"):
                blockers.append("UNCONFIRMED_SUBMISSION:" + job["job_id"])
                continue
            result = summarize_work(client, job["work_id"], draft_id, job, not require_no_notes, self.store)
            work_checks.append({key: result.get(key) for key in (
                "work_id", "status", "work_identity_verified", "provider_verdict",
                "attribution_status", "evidence_ids", "provider_status", "receipt_id")})
            if result["status"] not in TERMINAL_WORK_STATUSES or not result["work_identity_verified"]:
                blockers.append("WORK_UNRESOLVED:" + job["work_id"])
        # Unattributed provider evidence remains visible to the independent reviewer.
        # It is never inferred from score. Explicit manual decisions can be approved.
        collisions = HashCollisionService(self.factory).inspect(draft_id)
        if not collisions["ready"]:
            blockers.append("HASH_COLLISIONS")
        payload = {"policy_version": POLICY_VERSION, "draft_id": draft_id,
                   "decisions": decisions, "excluded": excluded or [],
                   "reviewed_changes": reviewed_changes, "label": label,
                   "change_digests": change_digests, "work_checks": work_checks,
                   "collisions": collisions, "blockers": blockers,
                   "ready": not blockers}
        binding = {}
        if ledger is not None:
            if self.store.decision_ledger(draft_id)["revision"] != decision_revision:
                raise ToolError("LEDGER_CONFLICT", "Decision ledger changed during evaluation")
            binding.update(decision_revision=decision_revision, classification_policy=ledger["policy_version"],
                           ledger_digest=digest(canonical(ledger)))
        if require_no_notes:
            binding["require_no_notes"] = True
        payload.update(binding)
        payload["snapshot_digest"] = digest(canonical({
            "snapshot": snapshot, "decisions": decisions, "excluded": excluded or [],
            "reviewed_changes": reviewed_changes, "label": label,
            "work_checks": work_checks, "collisions": collisions,
            "policy_version": POLICY_VERSION, **binding,
        }))
        return payload

    def prepare(self, draft_id, decisions, excluded=None, reviewed_changes=None, label="min_obr"):
        payload = self.evaluate(draft_id, decisions, excluded, reviewed_changes, label)
        return self.store.save_plan(draft_id, payload)

    def verify_plan(self, draft_id, plan_id):
        if not plan_id:
            raise ToolError("PUBLICATION_PLAN_REQUIRED", "Prepare and independently approve a plan")
        plan = self.store.plan(draft_id, plan_id)
        if not plan["ready"] or not plan["approval"]:
            raise ToolError("PUBLICATION_BLOCKED", "Plan is blocked or lacks trusted approval")
        options = {}
        if plan.get("decision_revision") is not None:
            options["decision_revision"] = plan["decision_revision"]
        if plan.get("require_no_notes"):
            options["require_no_notes"] = True
        current = self.evaluate(draft_id, plan["decisions"], plan["excluded"],
                                plan["reviewed_changes"], plan["label"], **options)
        if not current["ready"]:
            raise ToolError("PUBLICATION_BLOCKED", "Current publication checks failed")
        if current["snapshot_digest"] != plan["snapshot_digest"]:
            raise ToolError("DRAFT_CHANGED", "Draft or evidence changed after approval")
        return plan
