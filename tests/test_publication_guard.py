from types import SimpleNamespace
from unittest.mock import Mock
import pytest

from opencti_mcp.core.common import ToolError
from opencti_mcp.services.write import WriteService, WritePolicy
from opencti_mcp.services.draft_publication import DraftPublicationService


def test_strict_commit_without_plan_never_calls_upstream(monkeypatch, tmp_path):
    monkeypatch.setenv("OPENCTI_MCP_STRICT_IOC_PUBLICATION", "true")
    monkeypatch.setenv("OPENCTI_MCP_WORKFLOW_DB", str(tmp_path / "workflow.db"))
    factory = SimpleNamespace(settings=SimpleNamespace(url="https://test", token="token"), create=Mock())
    service = WriteService(factory, WritePolicy(enabled=True))
    with pytest.raises(ToolError) as error:
        service.commit_draft("draft", False, True)
    assert error.value.code == "PUBLICATION_PLAN_REQUIRED"
    factory.create.assert_not_called()


def test_stale_plan_is_blocked(tmp_path):
    from opencti_mcp.infrastructure.workflow_store import WorkflowStore
    store = WorkflowStore(str(tmp_path / "workflow.db"), "tenant")
    plan = store.save_plan("draft", {"ready": True, "snapshot_digest": "old",
                                    "decisions": [], "excluded": [], "reviewed_changes": {}, "label": "min_obr"})
    store.approve("draft", plan["plan_id"], "old", "operator")
    guard = DraftPublicationService(Mock(), store)
    guard.evaluate = lambda *_: {"ready": True, "snapshot_digest": "new"}
    with pytest.raises(ToolError) as error:
        guard.verify_plan("draft", plan["plan_id"])
    assert error.value.code == "DRAFT_CHANGED"


def test_ledger_bound_plan_rejects_new_revision(tmp_path):
    from opencti_mcp.infrastructure.workflow_store import WorkflowStore
    store = WorkflowStore(str(tmp_path / "workflow.db"), "tenant")
    ledger = {"policy_version": "min-obr-score-v1", "label": "min_obr", "reconcile_decisions": []}
    store.save_decision_ledger("draft", 0, ledger)
    plan = store.save_plan("draft", {"ready": True, "snapshot_digest": "old",
                                    "decision_revision": 1, "require_no_notes": True,
                                    "decisions": [], "excluded": [], "reviewed_changes": {}, "label": "min_obr"})
    store.approve("draft", plan["plan_id"], "old", "operator")
    store.save_decision_ledger("draft", 1, ledger)
    guard = DraftPublicationService(Mock(), store)
    with pytest.raises(ToolError) as error:
        guard.verify_plan("draft", plan["plan_id"])
    assert error.value.code == "LEDGER_CONFLICT"
