import base64
import hashlib
import hmac
import json
from types import SimpleNamespace

import pytest

from opencti_mcp.infrastructure.workflow_store import WorkflowStore
from opencti_mcp.services.draft_enrichment import summarize_work
from opencti_mcp.services.provider_receipts import PREFIX, verify_receipt

KEY = bytes.fromhex("ab" * 32)
JOB = {"draft_id": "draft", "work_id": "work", "connector_id": "conn",
       "observable_id": "obs", "type": "Domain-Name", "value": "example.test"}


def token(**overrides):
    query_digest = hmac.new(KEY, b"query-v1\0domain\0example.test", hashlib.sha256).hexdigest()
    row = {"schema": 1, "draft_id": "draft", "work_id": "work", "connector_id": "conn",
           "observable_id": "obs", "observable_type": "Domain-Name", "query_type": "domain",
           "query_digest": query_digest, "provider_status": "report", "raw_provider_verdict": "Orange",
           "provider_verdict": "Orange", "generated_note_ids": ["note--1"], **overrides}
    encoded = base64.urlsafe_b64encode(json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).decode().rstrip("=")
    return PREFIX + encoded + "." + hmac.new(KEY, (PREFIX + encoded).encode(), hashlib.sha256).hexdigest()


def work(message):
    return {"id": "work", "status": "complete", "draft_context": "draft",
            "connector": {"id": "conn"}, "messages": [{"message": message}]}


@pytest.fixture(autouse=True)
def config(monkeypatch):
    monkeypatch.setenv("OPENTIP_RECEIPT_KEY", KEY.hex())
    monkeypatch.setenv("OPENCTI_MCP_OPENTIP_RECEIPT_CONNECTOR_ID", "conn")


def test_signed_receipt_persisted_and_returned(tmp_path):
    store = WorkflowStore(str(tmp_path / "workflow.db"), "tenant")
    job, _ = store.reserve_job("draft", JOB)
    store.finish_submission(job["job_id"], "work")
    client = SimpleNamespace(query=lambda *_: {"data": {"work": work("Sent\n" + token())}})
    row = summarize_work(client, "work", "draft", store.jobs("draft")[0], True, store)
    assert row["provider_verdict"] == "Orange"
    assert row["attribution_method"] == "signed_connector_work_receipt"
    assert row["receipt_id"].startswith("sha256:")
    assert row["generated_note_ids"] == ["note--1"] and not row["evidence_import_verified"]
    assert store.jobs("draft")[0]["receipt"]["provider_verdict"] == "Orange"
    client = SimpleNamespace(query=lambda *_: {"data": {"work": work("Sent")}})
    assert summarize_work(client, "work", "draft", store.jobs("draft")[0], True, store)["provider_verdict"] == "Orange"


@pytest.mark.parametrize("changes", [
    {"work_id": "another"}, {"draft_id": "another"}, {"observable_id": "another"},
    {"connector_id": "another"}, {"observable_type": "Url"}, {"query_digest": "0"*64},
    {"raw_provider_verdict": "Green"}, {"provider_status": "no_report"},
])
def test_mismatched_receipts_rejected(changes):
    with pytest.raises(ValueError):
        verify_receipt(token(**changes), JOB, KEY)


def test_no_report_and_gray_are_not_inferred_from_score():
    receipt = verify_receipt(token(provider_status="no_report", raw_provider_verdict=None,
                                   provider_verdict=None, generated_note_ids=[]), JOB, KEY)
    assert receipt["provider_verdict"] is None and receipt["provider_status"] == "no_report"
    assert verify_receipt(token(raw_provider_verdict="Gray", provider_verdict="Grey"), JOB, KEY)["provider_verdict"] == "Grey"


def test_invalid_signature_and_conflict_are_unresolved():
    valid = token()
    invalid = valid[:-1] + ("0" if valid[-1] != "0" else "1")
    for message in (invalid, valid + "\n" + token(raw_provider_verdict="Red", provider_verdict="Red")):
        client = SimpleNamespace(query=lambda *_: {"data": {"work": work(message)}})
        row = summarize_work(client, "work", "draft", JOB, True)
        assert row["attribution_status"] == "unresolved" and row["receipt_error"]


def test_url_path_case_cannot_be_substituted():
    job = {**JOB, "type": "Url", "value": "https://example.test/AbC"}
    query_digest = hmac.new(KEY, b"query-v1\0url\0https://example.test/abc", hashlib.sha256).hexdigest()
    with pytest.raises(ValueError, match="query mismatch"):
        verify_receipt(token(observable_type="Url", query_type="url", query_digest=query_digest), job, KEY)


def test_schema_two_manifest_is_verified_and_invalid_manifest_rejected():
    note = {"type": "note", "id": "note--1", "author_ref": "identity--author",
            "marker": "a"*32, "content_sha256": "b"*64, "object_refs": ["domain-name--x"]}
    receipt = verify_receipt(token(schema=2, artifacts=[note]), JOB, KEY)
    assert receipt["artifacts"] == [note] and receipt["schema"] == 2
    with pytest.raises(ValueError):
        verify_receipt(token(schema=2, artifacts=[{**note, "marker": "wrong"}]), JOB, KEY)
