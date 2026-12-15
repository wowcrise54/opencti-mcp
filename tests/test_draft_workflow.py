from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from opencti_mcp.core.common import ToolError
from opencti_mcp.core.idempotency import IdempotencyStore
from opencti_mcp.services.draft_workflow import DraftDecisionApplier, DraftWorkflowService


def fixture():
    write = Mock()
    write.factory = Mock()
    write.policy = SimpleNamespace(max_bulk=1)
    write.idempotency = IdempotencyStore()
    write._validate_id.side_effect = lambda value: value
    items, rows = [], {}
    for i, decision in enumerate(("keep", "keep", "remove")):
        identifier = str(i)
        value = f"example{i}.test"
        item = {"observable_id": identifier, "candidate_id": identifier,
                "type": "Domain-Name", "value": value, "decision": decision,
                "identity_verified": True, "standard_id": "domain-name--" + identifier,
                "score_after": 100 if decision == "keep" else 0,
                "expected_markings": ["TLP:AMBER"], "label_present": False}
        items.append(item)
        rows[identifier] = {"id": identifier, "entity_type": "Domain-Name",
                            "observable_value": value, "standard_id": item["standard_id"],
                            "x_opencti_score": item["score_after"], "objectLabel": [],
                            "objectMarking": [{"definition": "TLP:AMBER"}],
                            "draftVersion": {"draft_operation": "create"}}
    ledger = {"revision": 1, "label": "min_obr", "items": items, "policy_version": "min-obr-score-v1"}
    write.workflow_store.decision_ledger.return_value = ledger
    applier = DraftDecisionApplier(write)
    applier.workflow._entities = Mock(side_effect=lambda _: rows)
    applier.bulk = Mock()
    def batch(draft_id, items, action, label, **kwargs):
        if kwargs.get("dry_run", True):
            return {"ready": True, "preview_digest": "preview"}
        result = []
        for item in items:
            row = rows[item["id"]]
            if action == "label":
                row["objectLabel"] = [{"value": "min_obr"}]
            else:
                row["draftVersion"]["draft_operation"] = "update_linked"
            result.append({"status": "verified" if action == "label" else "linked_change_remaining"})
        return {"ready": action == "label", "items": result, "readback_error": None}
    applier.bulk.run.side_effect = batch
    return applier, write, rows, ledger


def test_applier_batches_without_caller_lists_and_skips_linked_on_readback():
    svc, write, rows, ledger = fixture()
    plan = svc.run("draft", 1)
    assert plan["ready"] and plan["counts"] == {"label": 2, "remove": 1}
    assert len(plan["batches"]) == 3
    assert all(call.kwargs.get("dry_run", True) for call in svc.bulk.run.call_args_list)
    result = svc.run("draft", 1, False, True, "key", plan["preview_digest"])
    assert result["applied"] and result["requires_reconciliation"]
    assert result["remaining"]["counts"] == {"label": 0, "remove": 0}
    assert any(item.get("requires_artifact_audit") for item in result["remaining"]["skipped"])
    count = svc.bulk.run.call_count
    assert svc.run("draft", 1, False, True, "key", plan["preview_digest"]) == result
    assert svc.bulk.run.call_count == count


def test_review_and_stale_revision_block_application():
    svc, write, rows, ledger = fixture()
    ledger["items"][0]["decision"] = "review"
    assert not svc.run("draft", 1)["ready"]
    svc.bulk.run.assert_not_called()
    with pytest.raises(ToolError, match="latest"):
        svc.run("draft", 2)


def test_failed_batch_stops_subsequent_batches():
    svc, write, rows, ledger = fixture()
    plan = svc.run("draft", 1)
    original = svc.bulk.run.side_effect
    def fail(*args, **kwargs):
        if kwargs.get("dry_run", True):
            return original(*args, **kwargs)
        raise TimeoutError()
    svc.bulk.run.side_effect = fail
    result = svc.run("draft", 1, False, True, "key", plan["preview_digest"])
    assert not result["applied"]
    assert [b["status"] for b in result["batches"]] == [
        "blocked_or_unconfirmed", "not_attempted", "not_attempted"]


def test_metadata_change_blocks_preview():
    svc, write, rows, ledger = fixture()
    rows["0"]["x_opencti_score"] = 20
    plan = svc.run("draft", 1)
    assert not plan["ready"]
    svc.bulk.run.assert_not_called()


def test_reconcile_uses_saved_revision_and_no_note_gate(monkeypatch):
    import opencti_mcp.services.draft_workflow as module
    svc, write, rows, ledger = fixture()
    ledger["reconcile_decisions"] = [{"type": "Domain-Name", "value": "example0.test",
                                      "decision": "keep", "score": 100, "standard_id": "domain-name--0",
                                      "markings": ["TLP:AMBER"]}]
    write.workflow_store.jobs.return_value = []
    evaluator = Mock()
    evaluator.evaluate.return_value = {"blockers": [], "ready": True}
    monkeypatch.setattr(module, "DraftPublicationService", lambda *_: evaluator)
    result = svc.workflow.reconcile("draft", 1)
    assert result["ready"] and result["decision_revision"] == 1
    assert evaluator.evaluate.call_args.args[1] == ledger["reconcile_decisions"]
    assert evaluator.evaluate.call_args.kwargs["require_no_notes"] is True


def test_publication_plan_requires_matching_reconciliation(monkeypatch):
    svc, write, rows, ledger = fixture()
    svc.workflow.reconcile = Mock(return_value={"ready": True, "snapshot_digest": "current",
                                                 "decision_revision": 1})
    with pytest.raises(ToolError, match="successful reconciliation"):
        svc.workflow.prepare_publication("draft", 1, dry_run=False, snapshot_digest="old")
    write.workflow_store.save_plan.assert_not_called()
    svc.workflow.prepare_publication("draft", 1, dry_run=False, snapshot_digest="current")
    write.workflow_store.save_plan.assert_called_once()
