import pytest

from opencti_mcp.core.common import ToolError
from opencti_mcp.infrastructure.workflow_store import WorkflowStore
from opencti_mcp.services.draft_classification import decide, mutation_sets

CANDIDATE = {"type": "Domain-Name", "source_validated": True, "infrastructure_risk": "clear",
             "excluded": False, "non_ioc": False, "conflicting_evidence": False}
ROW = {"x_opencti_score": 100, "objectMarking": [{"definition": "TLP:AMBER"}], "objectLabel": []}
WORK = {"work_identity_verified": True, "attribution_status": "verified",
        "attribution_method": "signed_connector_work_receipt", "status": "complete",
        "provider_status": "report", "provider_verdict": "Red"}


@pytest.mark.parametrize("candidate,row,work,decision", [
    ({}, {}, {}, "keep"),
    ({"excluded": True}, {}, {}, "remove"),
    ({"infrastructure_risk": "unknown"}, {}, {}, "review"),
    ({}, {}, {"attribution_status": "unresolved"}, "review"),
    ({}, {"x_opencti_score": None}, {}, "review"),
    ({}, {"x_opencti_score": 20}, {"provider_verdict": "Grey"}, "remove"),
    ({"type": "StixFile"}, {"x_opencti_score": 20}, {"provider_verdict": "Grey"}, "review"),
    ({}, {"x_opencti_score": 80}, {"provider_verdict": "Orange"}, "keep"),
    ({}, {"x_opencti_score": 0}, {"provider_status": "no_report", "provider_verdict": None}, "review"),
    ({}, {"x_opencti_score": 0}, {"provider_verdict": "Green"}, "remove"),
    ({"conflicting_evidence": True}, {"x_opencti_score": 0}, {"provider_verdict": "Green"}, "review"),
    ({}, {}, {"status": "complete_with_errors"}, "review"),
    ({}, {"objectMarking": None}, {}, "review"),
])
def test_policy(candidate, row, work, decision):
    assert decide({**CANDIDATE, **candidate}, {**ROW, **row}, {**WORK, **work}, True, "TLP:AMBER")[0] == decision


def test_reconciliation_payload_preserves_metadata():
    item = {"type": "Domain-Name", "value": "example.test", "observable_id": "obs",
            "decision": "keep", "standard_id": "domain-name--x", "score_after": 100,
            "expected_markings": ["TLP:AMBER"], "label_present": False, "draft_operation": "update"}
    result = mutation_sets([item], "min_obr")
    assert result["label_ids"] == ["obs"]
    assert result["reconcile_decisions"][0]["markings"] == ["TLP:AMBER"]
    assert result["reconcile_decisions"][0]["score"] == 100
    assert result["reconcile_decisions"][0]["standard_id"] == "domain-name--x"


def test_revisions_are_durable_and_credential_scoped(tmp_path):
    path = str(tmp_path / "workflow.db")
    store = WorkflowStore(path, "tenant")
    assert store.save_decision_ledger("draft", 0, {"items": []})["revision"] == 1
    assert store.save_decision_ledger("draft", 1, {"items": [{"decision": "review"}]})["revision"] == 2
    reopened = WorkflowStore(path, "tenant")
    assert reopened.decision_ledger("draft", 1)["items"] == []
    assert reopened.decision_ledger("draft")["revision"] == 2
    with pytest.raises(ToolError, match="changed"):
        reopened.save_decision_ledger("draft", 1, {"items": []})
    with pytest.raises(ToolError, match="unavailable"):
        WorkflowStore(path, "other").decision_ledger("draft")


def test_exclusion_does_not_remove_a_different_identity():
    assert decide({**CANDIDATE, "excluded": True}, ROW, WORK, False, "TLP:AMBER")[0] == "review"


def test_conflicting_grey_network_is_reviewed():
    assert decide({**CANDIDATE, "conflicting_evidence": True},
                  {**ROW, "x_opencti_score": 20}, {**WORK, "provider_verdict": "Grey"},
                  True, "TLP:AMBER")[0] == "review"


def test_unverified_removal_is_not_emitted():
    item = {"type": "Domain-Name", "value": "example.test", "observable_id": "obs",
            "decision": "remove", "draft_operation": "update", "identity_verified": False}
    assert mutation_sets([item], "min_obr")["remove_items"] == []


@pytest.mark.parametrize("kind", ["Domain-Name", "IPv4-Addr", "IPv6-Addr", "Url", "StixFile"])
@pytest.mark.parametrize("score,expected", [(0, "remove"), (20, "remove"), (21, "keep"), (60, "keep"), (100, "keep"), (None, "review"), (101, "review"), (True, "review")])
def test_score_only_policy_without_provider_receipt(kind, score, expected):
    from opencti_mcp.services.draft_classification import decide_score
    work = {"work_identity_verified": True, "status": "complete"}
    assert decide_score({**CANDIDATE, "type": kind}, {**ROW, "x_opencti_score": score},
                        work, True, "TLP:AMBER")[0] == expected


@pytest.mark.parametrize("work", [{}, {"status": "complete", "work_identity_verified": False},
                                  {"status": "complete_with_errors", "work_identity_verified": True}])
def test_score_only_still_checks_work_identity_and_completion(work):
    from opencti_mcp.services.draft_classification import decide_score
    assert decide_score(CANDIDATE, ROW, work, True, "TLP:AMBER")[0] == "review"


def test_score_only_ignores_provider_verdict_but_preserves_risk_gate():
    from opencti_mcp.services.draft_classification import decide_score
    work = {**WORK, "provider_verdict": "Green", "provider_status": "no_report"}
    assert decide_score(CANDIDATE, ROW, work, True, "TLP:AMBER")[0] == "keep"
    assert decide_score({**CANDIDATE, "infrastructure_risk": "unknown"}, ROW, work, True, "TLP:AMBER")[0] == "review"
    assert decide_score({**CANDIDATE, "excluded": True}, ROW, work, True, "TLP:AMBER")[0] == "remove"


def test_score_only_classification_persists_without_signing_key(tmp_path, monkeypatch):
    from unittest.mock import Mock
    from opencti_mcp.services.draft_classification import DraftClassificationService
    import opencti_mcp.services.draft_classification as module

    monkeypatch.delenv("OPENTIP_RECEIPT_KEY", raising=False)
    store = WorkflowStore(str(tmp_path / "workflow.db"), "tenant")
    svc = DraftClassificationService(Mock(), store)
    svc.inventory = Mock()
    svc.inventory.workspace.return_value = {"draft_status": "open", "processingCount": 0}
    candidate = {**CANDIDATE, "candidate_id": "source-1",
                 "observable_id": "11111111-1111-4111-8111-111111111111", "value": "example.test"}
    row = {**ROW, "id": candidate["observable_id"], "entity_type": "Domain-Name",
           "standard_id": "domain-name--original", "observable_value": "example.test",
           "draftVersion": {"draft_operation": "create"}}
    svc.inventory.all.return_value = [row]
    job = {"observable_id": row["id"], "type": "Domain-Name", "value": "example.test",
           "standard_id": row["standard_id"], "connector_id": "conn", "work_id": "work"}
    monkeypatch.setattr(store, "jobs", lambda draft: [job])
    read = Mock(return_value={"work_identity_verified": True, "status": "complete", "work_id": "work"})
    monkeypatch.setattr(module, "summarize_work", read)
    result = svc.classify("draft", [candidate], "conn", dry_run=False, policy_version="min-obr-score-v1")
    assert result["revision"] == 1 and result["counts"] == {"keep": 1}
    assert result["policy_version"] == "min-obr-score-v1"
    assert read.call_args.args[4] is False
    assert store.decision_ledger("draft")["items"][0]["provider_verdict"] is None
