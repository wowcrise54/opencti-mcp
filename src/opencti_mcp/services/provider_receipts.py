"""Verify signed connector results from OpenCTI work messages.

No MCP input can supply a receipt or a signing key. Identity is bound to the
persisted submission, not inferred from scores, Note counts or timestamps.
"""
import base64
import hashlib
import hmac
import json
import os
import re

PREFIX = "OPENTIP_RECEIPT_V1:"
ZONES = {"red": "Red", "orange": "Orange", "yellow": "Yellow",
         "gray": "Grey", "grey": "Grey", "green": "Green"}
DEFAULT_CONNECTOR = "b9670a13-a9cb-45fc-a367-5f0893e7771f"


def signing_key(connector_id):
    if connector_id != os.getenv("OPENCTI_MCP_OPENTIP_RECEIPT_CONNECTOR_ID", DEFAULT_CONNECTOR):
        return None
    raw = os.getenv("OPENTIP_RECEIPT_KEY", "")
    if not raw:
        return None
    if not re.fullmatch(r"[0-9a-fA-F]{64}", raw):
        raise ValueError("OPENTIP_RECEIPT_KEY must contain 64 hexadecimal characters")
    return bytes.fromhex(raw)


def expected_query(job):
    kind = job.get("type")
    value = job.get("value")
    if kind == "StixFile":
        hashes = {row["algorithm"]: row["hash"] for row in job.get("hashes_before") or []}
        for algorithm in ("SHA-256", "SHA-1", "MD5"):
            if hashes.get(algorithm):
                return "hash", hashes[algorithm].lower()
        if isinstance(value, str) and re.fullmatch(r"(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})", value):
            return "hash", value.lower()
        raise ValueError("Missing original file hash")
    if not isinstance(value, str) or not value:
        raise ValueError("Missing original observable value")
    if kind in {"Domain-Name", "Hostname"}:
        return "domain", value.lower()
    if kind == "IPv4-Addr":
        return "ip", value
    if kind == "Url":
        return "url", value
    raise ValueError("Unsupported receipt observable type")


def verify_receipt(token, job, key):
    if not isinstance(token, str) or len(token) > 8192 or not token.startswith(PREFIX):
        raise ValueError("Invalid receipt envelope")
    encoded, signature = token[len(PREFIX):].split(".")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", encoded) or not re.fullmatch(r"[0-9a-f]{64}", signature):
        raise ValueError("Invalid receipt encoding")
    expected = hmac.new(key, (PREFIX + encoded).encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        raise ValueError("Invalid receipt signature")
    row = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    fields = {"schema", "work_id", "draft_id", "observable_id", "connector_id", "observable_type",
              "query_type", "query_digest", "provider_status", "raw_provider_verdict",
              "provider_verdict", "generated_note_ids"}
    if not isinstance(row, dict) or type(row.get("schema")) is not int or row["schema"] not in {1, 2}:
        raise ValueError("Unsupported receipt schema")
    if row["schema"] == 2:
        fields.add("artifacts")
    if set(row) != fields:
        raise ValueError("Unsupported receipt fields")
    for field in ("work_id", "draft_id", "observable_id", "connector_id"):
        if not isinstance(job.get(field), str) or not job[field] or row[field] != job[field]:
            raise ValueError("Receipt identity mismatch")
    if row["observable_type"] != job.get("type"):
        raise ValueError("Receipt observable type mismatch")
    kind, value = expected_query(job)
    expected_digest = hmac.new(key, ("query-v1\0" + kind + "\0" + value).encode(), hashlib.sha256).hexdigest()
    if row["query_type"] != kind or row["query_digest"] != expected_digest:
        raise ValueError("Receipt query mismatch")
    status, raw = row["provider_status"], row["raw_provider_verdict"]
    if status not in {"report", "no_report"} or (raw is not None and (not isinstance(raw, str) or len(raw) > 64)):
        raise ValueError("Invalid provider result")
    normalized = ZONES.get(raw.strip().lower()) if raw else None
    if row["provider_verdict"] != normalized or (status == "no_report" and (raw is not None or normalized is not None)):
        raise ValueError("Invalid provider verdict")
    notes = row["generated_note_ids"]
    if not isinstance(notes, list) or len(notes) > 100 or any(
        not isinstance(note, str) or not note.startswith("note--") or len(note) > 128 for note in notes
    ) or len(set(notes)) != len(notes) or (status == "no_report" and notes):
        raise ValueError("Invalid generated Note references")
    if row["schema"] == 2:
        validate_artifacts(row)
    return {**row, "value": job["value"], "receipt_id": "sha256:" + hashlib.sha256(token.encode()).hexdigest(),
            "signed_receipt": token, "evidence_ids": []}


def resolve_receipt(work, job):
    """Return a receipt and its method; conflicts never fall back to stale data."""
    stored = job.get("receipt")
    key = signing_key(job.get("connector_id"))
    tokens = set()
    for entry in work.get("messages") or []:
        message = entry.get("message") if isinstance(entry, dict) else None
        if isinstance(message, str):
            for line in message.splitlines():
                if line.startswith(PREFIX):
                    tokens.add(line)
    if stored and stored.get("signed_receipt"):
        tokens.add(stored["signed_receipt"])
    if tokens:
        if key is None:
            raise ValueError("Receipt verification key unavailable")
        if len(tokens) != 1:
            raise ValueError("Conflicting signed receipts")
        receipt = verify_receipt(next(iter(tokens)), job, key)
        if stored and stored != receipt:
            raise ValueError("Stored receipt conflicts with signed provider result")
        return receipt, "signed_connector_work_receipt"
    if stored:
        return stored, "trusted_connector_receipt"
    return None, None


def validate_artifacts(row):
    """Signed manifest describes emitted objects, not successful imports."""
    artifacts = row["artifacts"]
    if not isinstance(artifacts, list) or len(artifacts) > 40:
        raise ValueError("Invalid artifact manifest")
    ids, notes = set(), set()
    for item in artifacts:
        if not isinstance(item, dict):
            raise ValueError("Invalid artifact")
        kind = item.get("type")
        fields = {"type", "id", "author_ref"}
        if kind == "note":
            fields |= {"marker", "content_sha256", "object_refs"}
        elif kind == "relationship":
            fields |= {"source_ref", "target_ref", "relationship_type"}
        else:
            raise ValueError("Unsupported artifact")
        if set(item) != fields or any(not isinstance(item.get(k), str) or not item[k] or len(item[k]) > 256
                                      for k in fields - {"object_refs"}):
            raise ValueError("Invalid artifact fields")
        if not item["id"].startswith(kind + "--") or item["id"] in ids:
            raise ValueError("Invalid artifact identity")
        ids.add(item["id"])
        if not item["author_ref"].startswith("identity--"):
            raise ValueError("Invalid artifact author")
        if kind == "note":
            notes.add(item["id"])
            if not re.fullmatch(r"[a-f0-9]{64}", item["content_sha256"]) or not re.fullmatch(r"[a-f0-9]{32}", item["marker"]):
                raise ValueError("Invalid note marker")
            if not isinstance(item["object_refs"], list) or len(item["object_refs"]) != 1 or not isinstance(item["object_refs"][0], str):
                raise ValueError("Invalid note target")
    if notes != set(row["generated_note_ids"]) or (row["provider_status"] == "no_report" and artifacts):
        raise ValueError("Manifest conflicts with provider receipt")
