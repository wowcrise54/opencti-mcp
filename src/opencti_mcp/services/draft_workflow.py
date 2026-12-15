"""Orchestrate the saved decision revision without caller-generated mutation lists."""
from collections import Counter

from opencti_mcp.core.common import ToolError, execute, text_arg
from opencti_mcp.infrastructure.workflow_store import digest
from opencti_mcp.services.draft_bulk_mutation import DraftBulkMutationService
from opencti_mcp.services.draft_classification import row_matches
from opencti_mcp.services.draft_enrichment import summarize_work, TERMINAL_WORK_STATUSES
from opencti_mcp.services.draft_inventory import DraftInventory, operation
from opencti_mcp.services.draft_publication import DraftPublicationService

ACTIVE = {"create", "update"}
KNOWN = ACTIVE | {"update_linked", "delete", "delete_linked"}


class DraftWorkflowService:
    def __init__(self, factory, store):
        self.factory, self.store = factory, store
        self.inventory = DraftInventory(factory)
        if store is None:
            raise ToolError("WORKFLOW_STORE_REQUIRED", "Configure a persistent workflow database")

    def ledger(self, draft_id, revision):
        ledger = self.store.decision_ledger(draft_id)
        if type(revision) is not int or revision != ledger["revision"]:
            raise ToolError("LEDGER_CONFLICT", "Use the latest decision ledger revision")
        return ledger

    def _entities(self, draft_id):
        return {row["id"]: row for row in self.inventory.all(draft_id, "entity")}

    def status(self, draft_id):
        workspace = self.inventory.workspace(draft_id)
        jobs = self.store.jobs(draft_id)
        client = self.factory.create()
        works = []
        for job in jobs:
            if job.get("work_id"):
                result = summarize_work(client, job["work_id"], draft_id, job, False)
                works.append({key: result.get(key) for key in
                              ("work_id", "observable_id", "status", "work_identity_verified", "error")})
            else:
                works.append({"observable_id": job["observable_id"], "work_id": None,
                              "status": "unconfirmed", "work_identity_verified": False})
        try:
            ledger = self.store.decision_ledger(draft_id)
        except ToolError as exc:
            if exc.code != "LEDGER_NOT_FOUND":
                raise
            ledger = None
        sections = {}
        note_changes = []
        for kind in ("entity", "relationship", "sighting"):
            rows = self.inventory.all(draft_id, kind)
            sections[kind] = dict(Counter(operation(row) or "unknown" for row in rows))
            if kind == "entity":
                note_changes = [{"id": row["id"], "operation": operation(row)} for row in rows
                                if row.get("entity_type") == "Note" and operation(row) != "update_linked"]
        pending = [row for row in works if not row.get("work_identity_verified")
                   or row["status"] not in TERMINAL_WORK_STATUSES]
        return {"draft_id": draft_id, "workspace": workspace, "work_count": len(works),
                "work_counts": dict(Counter(row["status"] for row in works)),
                "unresolved_works": pending, "sections": sections, "note_changes": note_changes,
                "decision_revision": ledger["revision"] if ledger else None,
                "decision_counts": ledger["counts"] if ledger else None,
                "policy_version": ledger["policy_version"] if ledger else None,
                "enrichment_terminal": bool(works) and not pending,
                "limits": ["Status is not reconciliation or publication approval."]}

    def reconcile(self, draft_id, revision, excluded=None, reviewed_changes=None):
        ledger = self.ledger(draft_id, revision)
        # Bind expected metadata to the saved revision. Exclusions not staged
        # can still be supplied separately, e.g. from the source ledger.
        decisions = ledger["reconcile_decisions"]
        exclusions = [{"type": item["type"], "value": item["value"]}
                      for item in ledger["items"] if item.get("excluded")]
        exclusions.extend(excluded or [])
        unique = {(row["type"], row["value"]): row for row in exclusions}
        result = DraftPublicationService(self.factory, self.store).evaluate(
            draft_id, decisions, list(unique.values()), reviewed_changes, ledger["label"],
            require_no_notes=ledger["policy_version"] == "min-obr-score-v1", decision_revision=revision)
        self.ledger(draft_id, revision)
        return {**result, "decision_revision": revision,
                "classification_policy": ledger["policy_version"],
                "limits": ["Reviewed change digests bind content, not human approval.",
                           "Source and infrastructure assessments are caller-supplied."]}

    def prepare_publication(self, draft_id, revision, excluded=None, reviewed_changes=None,
                            dry_run=True, snapshot_digest=None):
        result = self.reconcile(draft_id, revision, excluded, reviewed_changes)
        if dry_run:
            return result
        if not result["ready"] or not snapshot_digest or result["snapshot_digest"] != snapshot_digest:
            raise ToolError("PUBLICATION_BLOCKED", "Use a current successful reconciliation snapshot")
        self.ledger(draft_id, revision)
        return self.store.save_plan(draft_id, result)

    def report(self, draft_id, revision, offset=0, limit=100):
        if not 0 <= offset <= 5000 or not 1 <= limit <= 100:
            raise ToolError("INVALID_ARGUMENT", "Use offset 0..5000 and limit 1..100")
        workspace = self.inventory.workspace(draft_id)
        ledger = self.ledger(draft_id, revision)
        # A validated draft may no longer expose draft rows. Do not report
        # absence from a closed draft as loss from the main context.
        rows = self._entities(draft_id) if workspace["draft_status"] == "open" else {}
        items = []
        for item in ledger["items"]:
            row = rows.get(item["observable_id"])
            items.append({
                "candidate_id": item["candidate_id"], "observable_id": item["observable_id"],
                "type": item["type"], "value": item["value"],
                "standard_id": item.get("standard_id"), "decision": item["decision"],
                "decision_reason": item["decision_reason"], "decision_origin": item["decision_origin"],
                "score_before": item.get("score_before"), "score_at_classification": item.get("score_after"),
                "work_status_at_classification": item.get("work_status"),
                "expected_markings": item.get("expected_markings", []),
                "current_draft_operation": operation(row) if row else None,
                "current_draft_score": row.get("x_opencti_score") if row else None,
                "current_draft_label": (any(label.get("value") == ledger["label"]
                                            for label in row["objectLabel"])
                                        if row and row.get("objectLabel") is not None else None),
            })
        self.ledger(draft_id, revision)
        return {"draft_id": draft_id, "decision_revision": revision,
                "policy_version": ledger["policy_version"], "workspace": workspace,
                "counts": ledger["counts"], "total": len(items), "offset": offset,
                "next_offset": offset + limit if offset + limit < len(items) else None,
                "items": items[offset:offset+limit],
                "limits": ["Only staged candidates are in this report; merge the original source coverage separately.",
                           "Classification metadata is historical; current draft fields are read-only observations.",
                           "Closed drafts require verify_draft_publication for main-context verification."]}


class DraftDecisionApplier:
    def __init__(self, write):
        self.write = write
        self.workflow = DraftWorkflowService(write.factory, write.workflow_store)
        self.bulk = DraftBulkMutationService(write)

    def preview(self, draft_id, revision):
        self.bulk._open(draft_id)
        ledger = self.workflow.ledger(draft_id, revision)
        rows = self.workflow._entities(draft_id)
        groups = {"label": [], "remove": []}
        skipped, blockers = [], []
        for item in ledger["items"]:
            identifier, decision = item["observable_id"], item["decision"]
            row = rows.get(identifier)
            op = operation(row) if row else None
            if decision == "review":
                blockers.append({"id": identifier, "code": "UNRESOLVED_REVIEW"})
                continue
            if decision == "remove" and (row is None or op == "update_linked"):
                skipped.append({"id": identifier, "status": "no_active_change",
                                "residual_operation": op, "requires_artifact_audit": op == "update_linked",
                                "retry_allowed": False})
                continue
            if (decision not in {"keep", "keep_without_label", "remove"}
                    or not item.get("identity_verified") or not row_matches(item, row)
                    or row.get("standard_id") != item.get("standard_id")):
                blockers.append({"id": identifier, "code": "LEDGER_IDENTITY_MISMATCH"})
                continue
            if decision in {"keep", "keep_without_label"}:
                if (type(item.get("score_after")) is not int
                        or row.get("x_opencti_score") != item["score_after"]
                        or not item.get("expected_markings")
                        or not set(item["expected_markings"]) <= {
                            marking.get("definition") for marking in row.get("objectMarking") or []}
                        or row.get("objectLabel") is None):
                    blockers.append({"id": identifier, "code": "LEDGER_METADATA_MISMATCH"})
                    continue
                present = any(label.get("value") == ledger["label"] for label in row["objectLabel"])
                if decision == "keep_without_label":
                    if present:
                        blockers.append({"id": identifier, "code": "LABEL_MISMATCH"})
                    else:
                        skipped.append({"id": identifier, "status": "keep_without_label"})
                    continue
                if present:
                    skipped.append({"id": identifier, "status": "already_exists"})
                    continue
            groups["remove" if decision == "remove" else "label"].append({"id": identifier, "kind": "entity"})
        # If any source decision is blocked, do not issue any mutations.
        batches = []
        if not blockers:
            limit = self.write.policy.max_bulk
            for action, items in groups.items():
                items.sort(key=lambda item: item["id"])
                for start in range(0, len(items), limit):
                    batch = items[start:start + limit]
                    label = ledger["label"] if action == "label" else None
                    preview = self.bulk.run(draft_id, batch, action, label, decision_revision=revision)
                    batches.append({"action": action, "label": label, "items": batch, "preview": preview})
        self.workflow.ledger(draft_id, revision)
        result = {"draft_id": draft_id, "decision_revision": revision, "label": ledger["label"],
                  "batches": batches, "skipped": sorted(skipped, key=lambda row: row["id"]),
                  "blockers": blockers, "ready": not blockers and all(b["preview"]["ready"] for b in batches),
                  "counts": {action: len(items) for action, items in groups.items()}}
        return {**result, "preview_digest": digest(result)}

    def run(self, draft_id, revision, dry_run=True, confirm=False,
            idempotency_key=None, preview_digest=None):
        self.write._authorize(dry_run, confirm)
        draft_id = self.write._validate_id(draft_id)
        if dry_run:
            return self.preview(draft_id, revision)
        key = text_arg(idempotency_key or "", "idempotency_key", 256)
        if not preview_digest:
            raise ToolError("PREVIEW_REQUIRED", "Use the successful workflow preview digest")

        def perform():
            plan = self.preview(draft_id, revision)
            if not plan["ready"] or plan["preview_digest"] != preview_digest:
                raise ToolError("DRAFT_CHANGED", "Workflow preview is blocked or stale")
            results, stopped = [], False
            for index, batch in enumerate(plan["batches"]):
                if stopped:
                    results.append({"index": index, "action": batch["action"], "status": "not_attempted"})
                    continue
                child_key = digest([key, draft_id, revision, preview_digest, index])
                response = execute(lambda: {"data": self.bulk.run(
                    draft_id, batch["items"], batch["action"], batch["label"],
                    dry_run=False, confirm=True, idempotency_key=child_key,
                    preview_digest=batch["preview"]["preview_digest"], decision_revision=revision)})
                data = response["data"] or {}
                # A confirmed removal that left only update_linked is not
                # another removal target. It still requires artifact audit.
                linked_only = (batch["action"] == "remove" and response["success"]
                               and not data.get("readback_error") and bool(data.get("items"))
                               and all(row["status"] in {"verified", "linked_change_remaining"}
                                       for row in data["items"]))
                ok = response["success"] and (data.get("ready") or linked_only)
                results.append({"index": index, "action": batch["action"],
                                "status": "completed" if ok else "blocked_or_unconfirmed",
                                "result": data, "error": response["error"]})
                stopped = not ok
            final = execute(lambda: {"data": self.preview(draft_id, revision)}) if not stopped else None
            remaining = final["data"] if final and final["success"] else None
            applied = bool(remaining and remaining["ready"] and not any(remaining["counts"].values()))
            return {"draft_id": draft_id, "decision_revision": revision, "applied": applied,
                    "batches": results, "remaining": remaining, "final_read_error": final["error"] if final else None,
                    "requires_reconciliation": True,
                    "limits": ["Not atomic. Stop on unknown outcomes; inspect state before retrying.",
                               "No artifacts are implicitly accepted or removed. This is not publication approval."]}

        return self.write.idempotency.run("apply_draft_decisions", key,
                                          (draft_id, revision, preview_digest), perform)
