"""Bounded draft-scoped batch mutations with preview and readback.

No batch is atomic upstream. Stop on unknown outcomes, never automatically
repeat a mutation, and verify state before another execution.
"""
from collections import Counter

from opencti_mcp.core.common import ToolError, execute, text_arg
from opencti_mcp.infrastructure.workflow_store import digest
from opencti_mcp.services.draft_inventory import DraftInventory, operation

ACTIVE = {"create", "update"}
REMOVABLE = {"create", "update", "delete"}


class DraftBulkMutationService:
    def __init__(self, write):
        self.write = write
        self.inventory = DraftInventory(write.factory)

    def _open(self, draft_id):
        workspace = self.inventory.workspace(draft_id)
        if workspace.get("draft_status") != "open" or workspace.get("processingCount") != 0:
            raise ToolError("DRAFT_NOT_READY", "Draft must be open with no pending processing")

    def _rows(self, draft_id, kinds):
        return {(kind, row["id"]): row for kind in sorted(kinds)
                for row in self.inventory.all(draft_id, kind)}

    def _request(self, draft_id, items, action, label):
        draft_id = self.write._validate_id(draft_id)
        if not 1 <= len(items) <= self.write.policy.max_bulk:
            raise ToolError("BULK_LIMIT", f"Expected 1 to {self.write.policy.max_bulk} changes")
        identities = [(item["kind"], self.write._validate_id(item["id"])) for item in items]
        if len(set(identities)) != len(identities) or len({i[1] for i in identities}) != len(identities):
            raise ToolError("INVALID_ARGUMENT", "Duplicate change IDs")
        if any(kind not in {"entity", "relationship", "sighting"} for kind, _ in identities):
            raise ToolError("INVALID_ARGUMENT", "Unsupported draft change kind")
        if action == "label" and any(kind != "entity" for kind, _ in identities):
            raise ToolError("INVALID_ARGUMENT", "Only entities can receive draft labels")
        return draft_id, sorted(identities), self.write._validate_text(label, 80) if action == "label" else None

    def _preview(self, draft_id, identities, action, label, decision_revision=None):
        self._open(draft_id)
        current = self._rows(draft_id, {kind for kind, _ in identities})
        decision_rows = None
        if decision_revision is not None:
            if self.write.workflow_store is None:
                raise ToolError("WORKFLOW_STORE_REQUIRED", "Configure a persistent workflow database")
            ledger = self.write.workflow_store.decision_ledger(draft_id)
            if ledger["revision"] != decision_revision:
                raise ToolError("LEDGER_CONFLICT", "Decision ledger changed")
            if action == "label" and label != ledger["label"]:
                raise ToolError("LABEL_MISMATCH", "Use the decision ledger label")
            decision_rows = {i["observable_id"]: i for i in ledger["items"]}
            allowed = {i["observable_id"] for i in ledger["items"] if i["decision"] == ("keep" if action == "label" else "remove") and i.get("identity_verified")}
            if any(kind != "entity" or identifier not in allowed for kind, identifier in identities):
                raise ToolError("LEDGER_SCOPE_MISMATCH", "Batch includes changes outside the selected decision set")
        label_id = None
        if action == "label":
            label_id = self.write._get_label(self.write.factory.create(), label, False)["id"]
        plan = []
        for kind, identifier in identities:
            row = current.get((kind, identifier))
            op = operation(row) if row else None
            if row is None:
                status = "not_in_draft"
            elif decision_rows is not None and not self._ledger_row_matches(decision_rows[identifier], row, action):
                status = "ledger_metadata_mismatch"
            elif op not in (ACTIVE if action == "label" else REMOVABLE):
                status = "unsupported_operation"
            elif action == "label" and row.get("objectLabel") is None:
                status = "label_state_unavailable"
            elif action == "label" and any(l.get("id") == label_id for l in row["objectLabel"]):
                status = "already_exists"
            else:
                status = "planned"
            plan.append({"kind": kind, "id": identifier, "operation": op, "status": status,
                         "row_digest": digest(row) if row is not None else None})
        ready = all(i["status"] in {"planned", "already_exists"} for i in plan)
        result = {"draft_id": draft_id, "action": action, "label": label, "label_id": label_id,
                  "ready": ready, "items": plan, "decision_revision": decision_revision}
        return {**result, "preview_digest": digest(result)}

    @staticmethod
    def _ledger_row_matches(item, row, action):
        from opencti_mcp.services.draft_classification import row_matches
        if not row_matches(item, row) or row.get("standard_id") != item.get("standard_id"):
            return False
        if action == "label":
            return (row.get("x_opencti_score") == item.get("score_after")
                    and set(item["expected_markings"]) <= {m.get("definition") for m in row.get("objectMarking") or []})
        return True

    def run(self, draft_id, items, action, label=None, *, dry_run=True, confirm=False,
            idempotency_key=None, preview_digest=None, decision_revision=None):
        self.write._authorize(dry_run, confirm)
        if action not in {"label", "remove"}:
            raise ToolError("INVALID_ARGUMENT", "Unknown bulk action")
        draft_id, identities, label = self._request(draft_id, items, action, label)
        if dry_run:
            return self._preview(draft_id, identities, action, label, decision_revision)
        key = text_arg(idempotency_key or "", "idempotency_key", 256)
        if not preview_digest:
            raise ToolError("PREVIEW_REQUIRED", "Use the digest from the successful batch preview")

        def perform():
            plan = self._preview(draft_id, identities, action, label, decision_revision)
            if not plan["ready"] or plan["preview_digest"] != preview_digest:
                raise ToolError("DRAFT_CHANGED", "Batch preview is blocked or stale")
            results, stopped = [], False
            for item in plan["items"]:
                kind, identifier = item["kind"], item["id"]
                row = {**item}
                if stopped:
                    row["status"] = "not_attempted"
                elif decision_revision is not None and self.write.workflow_store.decision_ledger(draft_id)["revision"] != decision_revision:
                    row["status"] = "ledger_changed"
                    stopped = True
                elif item["status"] == "already_exists":
                    row["status"] = "already_exists"
                else:
                    def mutation():
                        # Existing primitives use the draft header and never delete
                        # the main object. No raw main-context operation here.
                        if action == "label":
                            return {"data": self.write.add_label(identifier, label,
                                    dry_run=False, confirm=True, draft_id=draft_id)}
                        return {"data": self.write.remove_draft_entity(
                                    draft_id, identifier, False, True, kind)}
                    response = execute(mutation)
                    row["mutation"] = response
                    data = response.get("data") or {}
                    if not response["success"] or data.get("status") not in {"applied", "already_exists", "removed"}:
                        row["status"] = "unconfirmed"
                        stopped = True
                    else:
                        row["status"] = "submitted"
                results.append(row)
            read = execute(lambda: {"data": [
                {"kind": kind, "row": row} for (kind, _), row in
                self._rows(draft_id, {k for k, _ in identities}).items()]})
            if read["success"]:
                current = {(item["kind"], item["row"]["id"]): item["row"] for item in read["data"]}
                for item in results:
                    row = current.get((item["kind"], item["id"]))
                    op = operation(row) if row else None
                    item["readback_operation"] = op
                    if item["status"] in {"not_attempted", "ledger_changed"}:
                        continue
                    if action == "label":
                        observed = (op in ACTIVE and row.get("objectLabel") is not None
                                    and any(l.get("id") == plan["label_id"] for l in row["objectLabel"]))
                        item["readback_verified"] = bool(observed)
                    else:
                        # update_linked can remain after a successful revert.
                        # It is reported separately and still needs an artifact audit.
                        item["readback_verified"] = row is None
                        if op == "update_linked":
                            item["linked_change_remaining"] = True
                    if item["status"] == "unconfirmed":
                        # Observed state is useful, but cannot resolve causality.
                        continue
                    if item["readback_verified"]:
                        if item["status"] != "already_exists":
                            item["status"] = "verified"
                    elif action == "remove" and op == "update_linked":
                        item["status"] = "linked_change_remaining"
                    else:
                        item["status"] = "readback_mismatch"
            else:
                for item in results:
                    item["readback_verified"] = False
            return {"draft_id": draft_id, "action": action, "preview_digest": preview_digest,
                    "decision_revision": decision_revision,
                    "counts": dict(Counter(item["status"] for item in results)), "items": results,
                    "readback_error": read["error"], "ready": read["success"] and all(
                        i["status"] in {"verified", "already_exists"} and i.get("readback_verified")
                        for i in results),
                    "limits": ["Batch is not atomic; inspect partial and unknown outcomes before retry."]}

        return self.write.idempotency.run("draft_bulk_" + action, key,
                                          (draft_id, identities, label, preview_digest, decision_revision), perform)
