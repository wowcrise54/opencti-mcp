from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from opencti_mcp.core.common import ToolError
from opencti_mcp.core.idempotency import IdempotencyStore
from opencti_mcp.services.draft_bulk_mutation import DraftBulkMutationService


def fixture():
    write = Mock()
    write.factory = Mock()
    write.policy = SimpleNamespace(max_bulk=100)
    write._validate_id.side_effect = lambda v: v
    write._validate_text.side_effect = lambda v, _: v
    write._get_label.return_value = {"id": "label"}
    write.idempotency = IdempotencyStore()
    service = DraftBulkMutationService(write)
    service.inventory = Mock()
    service.inventory.workspace.return_value = {"draft_status": "open", "processingCount": 0}
    state = {"one": {"id": "one", "objectLabel": [], "draftVersion": {"draft_operation": "update"}},
             "two": {"id": "two", "objectLabel": [{"id": "label"}], "draftVersion": {"draft_operation": "create"}}}
    service.inventory.all.side_effect = lambda *_: list(state.values())
    return service, write, state


def test_preview_and_execute_labels_skip_existing_and_verify():
    svc, write, state = fixture()
    items = [{"kind": "entity", "id": i} for i in state]
    plan = svc.run("draft", items, "label", "min_obr")
    assert plan["ready"]
    write.add_label.assert_not_called()

    def label(identifier, *args, **kwargs):
        assert kwargs["draft_id"] == "draft"
        state[identifier]["objectLabel"] = [{"id": "label"}]
        return {"status": "applied"}
    write.add_label.side_effect = label
    out = svc.run("draft", items, "label", "min_obr", dry_run=False, confirm=True,
                  idempotency_key="key", preview_digest=plan["preview_digest"])
    assert out["ready"] and out["counts"] == {"verified": 1, "already_exists": 1}
    assert write.add_label.call_count == 1
    assert svc.run("draft", items, "label", "min_obr", dry_run=False, confirm=True,
                   idempotency_key="key", preview_digest=plan["preview_digest"]) == out
    assert write.add_label.call_count == 1


def test_linked_or_foreign_changes_block_whole_batch():
    svc, write, state = fixture()
    state["one"]["draftVersion"]["draft_operation"] = "update_linked"
    items = [{"kind": "entity", "id": "one"}, {"kind": "entity", "id": "foreign"}]
    plan = svc.run("draft", items, "remove")
    assert not plan["ready"]
    with pytest.raises(ToolError, match="blocked or stale"):
        svc.run("draft", items, "remove", dry_run=False, confirm=True,
                idempotency_key="key", preview_digest=plan["preview_digest"])
    write.remove_draft_entity.assert_not_called()


def test_unknown_removal_stops_remaining_mutations():
    svc, write, state = fixture()
    items = [{"kind": "entity", "id": i} for i in state]
    plan = svc.run("draft", items, "remove")
    write.remove_draft_entity.side_effect = TimeoutError()
    out = svc.run("draft", items, "remove", dry_run=False, confirm=True,
                  idempotency_key="key", preview_digest=plan["preview_digest"])
    assert not out["ready"] and out["counts"] == {"unconfirmed": 1, "not_attempted": 1}
    assert write.remove_draft_entity.call_count == 1


def test_ledger_bound_batch_rejects_review_items():
    svc, write, state = fixture()
    write.workflow_store.decision_ledger.return_value = {
        "revision": 1, "label": "min_obr",
        "items": [{"observable_id": "one", "decision": "review", "identity_verified": True}]}
    with pytest.raises(ToolError, match="outside"):
        svc.run("draft", [{"kind": "entity", "id": "one"}], "label", "min_obr",
                decision_revision=1)
    write.add_label.assert_not_called()


def test_stale_ledger_revision_blocks_preview():
    svc, write, state = fixture()
    write.workflow_store.decision_ledger.return_value = {"revision": 2, "label": "min_obr", "items": []}
    with pytest.raises(ToolError, match="changed"):
        svc.run("draft", [{"kind": "entity", "id": "one"}], "remove", decision_revision=1)
    write.remove_draft_entity.assert_not_called()
