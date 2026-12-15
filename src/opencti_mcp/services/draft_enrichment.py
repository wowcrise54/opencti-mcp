"""Correlate persisted submissions, OpenCTI works and trusted provider receipts."""
from opencti_mcp.core.common import ToolError, execute
from opencti_mcp.services.provider_receipts import resolve_receipt
from opencti_mcp.tools.platform import read_work


TERMINAL_WORK_STATUSES = {"complete", "complete_with_errors", "failed", "error"}


def summarize_work(client, work_id, draft_id, job=None, include_evidence=False, store=None):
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
    receipt, method, receipt_error = None, None, None
    if include_evidence and identity_matches and status in TERMINAL_WORK_STATUSES:
        try:
            receipt, method = resolve_receipt(work, job)
            if receipt and method == "signed_connector_work_receipt" and store is not None:
                store.record_receipt(receipt)
        except (ValueError, TypeError, KeyError, ToolError) as exc:
            receipt, method = None, None
            receipt_error = {"code": "RECEIPT_UNVERIFIED", "message": str(exc)}
    verified = receipt is not None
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
            attribution_method=method if verified else None,
            evidence_ids=receipt.get("evidence_ids", []) if verified else [],
            raw_provider_verdict=receipt.get("raw_provider_verdict") if verified else None,
            provider_status=receipt.get("provider_status", "report") if verified else "unresolved",
            receipt_id=receipt.get("receipt_id") if verified else None,
            generated_note_ids=receipt.get("generated_note_ids", []) if verified else [],
            evidence_import_verified=False,
            receipt_error=receipt_error,
        )
    return item
