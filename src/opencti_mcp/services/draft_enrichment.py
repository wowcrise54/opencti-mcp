"""Correlate persisted submissions, OpenCTI works and trusted provider receipts."""
from opencti_mcp.core.common import execute
from opencti_mcp.tools.platform import read_work


TERMINAL_WORK_STATUSES = {"complete", "complete_with_errors", "failed", "error"}


def summarize_work(client, work_id, draft_id, job=None, include_evidence=False):
    # Always request context for stored jobs: status without identity is not evidence.
    result = execute(lambda: read_work(client, work_id, include_evidence=include_evidence or job is not None))
    work = result["data"] or {}
    context_matches = work.get("draft_context") == draft_id if work.get("draft_context") else None
    connector_matches = (work.get("connector") or {}).get("id") == job["connector_id"] if job else None
    identity_matches = bool(job and work.get("id") == work_id and context_matches and connector_matches)
    status = work.get("status")
    if status == "complete" and work.get("errors"):
        status = "complete_with_errors"
    if work and (context_matches is False or (job and not identity_matches)):
        status = "unconfirmed"
        result["error"] = {"code": "WORK_CONTEXT_MISMATCH", "message": "Work identity or context could not be verified"}
    receipt = job.get("receipt") if job else None
    verified = bool(identity_matches and receipt and status in TERMINAL_WORK_STATUSES)
    item = {
        "work_id": work_id, "work": result["data"], "error": result["error"],
        "status": status or "unconfirmed", "draft_context_matches": context_matches,
        "work_identity_verified": identity_matches,
    }
    if job is not None:
        item.update(observable_id=job["observable_id"], observable_type=job.get("type"),
                    observable_value=job.get("value"), connector_id=job["connector_id"],
                    score_before=job.get("score_before"))
    if include_evidence:
        item.update(
            provider_verdict=receipt["provider_verdict"] if verified else None,
            attribution_status="verified" if verified else "unresolved",
            attribution_method="trusted_connector_receipt" if verified else None,
            evidence_ids=receipt.get("evidence_ids", []) if verified else [],
        )
    return item
