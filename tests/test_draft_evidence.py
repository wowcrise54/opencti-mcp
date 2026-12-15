from types import SimpleNamespace
from opencti_mcp.services.draft_enrichment import summarize_work


def test_score_is_not_verdict_and_receipt_needs_matching_work():
    job = {"observable_id": "obs", "connector_id": "conn", "score_before": 100}
    work = {"id": "work", "status": "complete", "draft_context": "draft",
            "connector": {"id": "conn"}}
    client = SimpleNamespace(query=lambda *_: {"data": {"work": work}})
    row = summarize_work(client, "work", "draft", job, True)
    assert row["provider_verdict"] is None and row["attribution_status"] == "unresolved"
    job["receipt"] = {"provider_verdict": "Red", "evidence_ids": ["note"]}
    assert summarize_work(client, "work", "draft", job, True)["provider_verdict"] == "Red"
    work["draft_context"] = "other"
    row = summarize_work(client, "work", "draft", job, True)
    assert row["status"] == "unconfirmed" and row["provider_verdict"] is None
