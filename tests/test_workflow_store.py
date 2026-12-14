import pytest

from opencti_mcp.core.common import ToolError
from opencti_mcp.infrastructure.workflow_store import WorkflowStore


def test_submission_survives_restart_and_is_not_replayed(tmp_path):
    path = str(tmp_path / "workflow.db")
    store = WorkflowStore(path, "tenant")
    item = {"observable_id": "obs", "connector_id": "connector", "value": "example.test",
            "type": "Domain-Name", "score_before": 0}
    job, created = store.reserve_job("draft", item)
    assert created
    store.finish_submission(job["job_id"], "work")
    restarted = WorkflowStore(path, "tenant")
    replay, created = restarted.reserve_job("draft", item)
    assert not created and replay["work_id"] == "work"
    assert WorkflowStore(path, "other").jobs("draft") == []
    receipt = {"draft_id": "draft", "work_id": "work", "observable_id": "obs",
               "connector_id": "connector", "value": "example.test", "provider_verdict": "Red"}
    restarted.record_receipt(receipt)
    assert restarted.jobs("draft")[0]["receipt"] == receipt
    with pytest.raises(ToolError, match="does not match"):
        restarted.record_receipt({**receipt, "observable_id": "other"})


def test_unknown_submission_stays_reserved(tmp_path):
    store = WorkflowStore(str(tmp_path / "workflow.db"), "tenant")
    item = {"observable_id": "obs", "connector_id": "conn"}
    first, created = store.reserve_job("draft", item)
    assert created
    replay, created = store.reserve_job("draft", item)
    assert not created and replay["work_id"] is None
    assert replay["job_id"] == first["job_id"]


def test_plan_requires_trusted_approval_and_single_commit(tmp_path):
    store = WorkflowStore(str(tmp_path / "workflow.db"), "tenant")
    plan = store.save_plan("draft", {"ready": True, "snapshot_digest": "digest"})
    with pytest.raises(ToolError, match="approval"):
        store.claim_commit("draft", plan["plan_id"])
    store.approve("draft", plan["plan_id"], "digest", "operator")
    store.claim_commit("draft", plan["plan_id"])
    with pytest.raises(ToolError, match="reserved"):
        store.existing_commit("draft")
    store.finish_commit("draft", {"status": "submitted", "work": {"id": "work"}})
    assert store.existing_commit("draft")["work"]["id"] == "work"
