"""Deterministic, conservative min_obr decisions from live state and signed receipts.

Caller-supplied source validation and infrastructure review are not independently
verified by OpenCTI. Manual decisions are recorded assertions, not trusted human
publication approvals.
"""
from collections import Counter

from opencti_mcp.core.common import ToolError, text_arg
from opencti_mcp.infrastructure.workflow_store import digest
from opencti_mcp.services.draft_enrichment import summarize_work
from opencti_mcp.services.draft_inventory import DraftInventory, operation
from opencti_mcp.services.provider_receipts import signing_key
from opencti_mcp.services.write import WriteService

POLICY_VERSION = "min-obr-v1"
SCORE_POLICY_VERSION = "min-obr-score-v1"
NETWORK = {"Domain-Name", "Hostname", "IPv4-Addr", "IPv6-Addr"}
SCORE_MAPPING = {"Red": 100, "Orange": 80, "Yellow": 60, "Grey": 20, "Green": 0}
ACTIVE = {"create", "update"}


def decide(candidate, row, work, identity_verified, marking):
    """First matching rule wins. Never derive verdict from score."""
    if row is not None and not identity_verified:
        return "review", "identity_unverified"
    if candidate["excluded"]:
        return "remove", "exact_exclusion"
    if candidate["non_ioc"]:
        return "remove", "confirmed_non_ioc"
    if not candidate["source_validated"]:
        return "review", "source_unresolved"
    if candidate["infrastructure_risk"] != "clear":
        return "review", "infrastructure_review_required"
    if not identity_verified or row is None:
        return "review", "identity_unverified"
    if not work or not work.get("work_identity_verified") or work.get("attribution_status") != "verified":
        return "review", "provider_attribution_unresolved"
    if work.get("attribution_method") != "signed_connector_work_receipt":
        return "review", "signed_receipt_required"
    if work.get("status") != "complete":
        return "review", "work_not_successfully_completed"
    if work.get("provider_status") != "report":
        return "review", "no_usable_provider_report"
    verdict = work.get("provider_verdict")
    if verdict not in SCORE_MAPPING:
        return "review", "unknown_provider_verdict"
    score = row.get("x_opencti_score")
    # Configuration may use a different mapping. Until explicitly supported
    # by policy, such a discrepancy must be reviewed, never normalized.
    if type(score) is not int or score != SCORE_MAPPING[verdict]:
        return "review", "score_verdict_conflict_or_missing"
    if verdict == "Green":
        if candidate["conflicting_evidence"]:
            return "review", "green_conflicts_with_source_evidence"
        return "remove", "verified_green"
    if candidate["conflicting_evidence"]:
        return "review", "conflicting_evidence"
    if candidate["type"] in NETWORK and score <= 20:
        return "remove", "network_score_not_above_20"
    if candidate["type"] in {"Url", "StixFile"} and verdict != "Red":
        return "review", "file_or_url_malicious_verdict_not_established"
    if marking not in {m.get("definition") for m in row.get("objectMarking") or []}:
        return "review", "required_marking_unverified"
    if row.get("objectLabel") is None:
        return "review", "label_state_unverified"
    return "keep", "verified_provider_policy"


def decide_score(candidate, row, work, identity_verified, marking):
    """Use the stored platform score, not a provider verdict or Note.

    Successful current work and verified identity are technical gates.
    A complete work may leave a pre-existing score unchanged (including
    no-report cases). This policy deliberately evaluates the stored rating.
    """
    if row is not None and not identity_verified:
        return "review", "identity_unverified"
    if candidate["excluded"]:
        return "remove", "exact_exclusion"
    if candidate["non_ioc"]:
        return "remove", "confirmed_non_ioc"
    if not candidate["source_validated"]:
        return "review", "source_unresolved"
    if candidate["infrastructure_risk"] != "clear":
        return "review", "infrastructure_review_required"
    if not identity_verified or row is None:
        return "review", "identity_unverified"
    if not work or not work.get("work_identity_verified"):
        return "review", "work_identity_unverified"
    if work.get("status") != "complete":
        return "review", "work_not_successfully_completed"
    if candidate["conflicting_evidence"]:
        return "review", "conflicting_evidence"
    score = row.get("x_opencti_score")
    if type(score) is not int or not 0 <= score <= 100:
        return "review", "score_missing_or_invalid"
    if score <= 20:
        return "remove", "score_not_above_20"
    if marking not in {m.get("definition") for m in row.get("objectMarking") or []}:
        return "review", "required_marking_unverified"
    if row.get("objectLabel") is None:
        return "review", "label_state_unverified"
    return "keep", "score_above_20"


def normalize(kind, value):
    return WriteService._validate_observable(kind, value)


def row_matches(candidate, row, job=None):
    if not row or operation(row) not in ACTIVE or row.get("id") != candidate["observable_id"]:
        return False
    if row.get("entity_type") != candidate["type"] or not row.get("standard_id"):
        return False
    try:
        if candidate["type"] == "StixFile":
            values = [normalize("StixFile", h["hash"]) for h in row.get("hashes") or []
                      if h.get("algorithm", "").upper() == "SHA-256"]
            if values != [candidate["value"]]:
                return False
        elif normalize(candidate["type"], row.get("observable_value")) != candidate["value"]:
            return False
        if job is not None:
            if job.get("type") != candidate["type"] or job.get("standard_id") != row["standard_id"]:
                return False
            if candidate["type"] == "StixFile":
                # Preserve all original hashes, not only the SHA-256 identity.
                def hash_set(hashes):
                    return sorted((h["algorithm"].upper(), h["hash"].lower()) for h in hashes)
                if hash_set(job.get("hashes_before") or []) != hash_set(row.get("hashes") or []):
                    return False
            elif normalize(candidate["type"], job.get("value")) != candidate["value"]:
                return False
    except (ToolError, ValueError, TypeError, KeyError, AttributeError):
        return False
    return True


def mutation_sets(items, label):
    reconcile = []
    labels, removals = [], []
    for item in items:
        row = {key: item[key] for key in ("type", "value", "decision")}
        # Never silently invent metadata. Incomplete expectations remain visible.
        if item["decision"] in {"keep", "keep_without_label"}:
            row.update(standard_id=item["standard_id"], score=item["score_after"],
                       markings=item["expected_markings"])
        reconcile.append(row)
        if item["decision"] == "keep" and not item["label_present"]:
            labels.append(item["observable_id"])
        if item["decision"] == "remove" and item["draft_operation"] in ACTIVE and item.get("identity_verified"):
            removals.append({"id": item["observable_id"], "kind": "entity"})
    return {"label_name": label, "label_ids": labels, "remove_items": removals,
            "reconcile_decisions": reconcile,
            "counts": dict(Counter(item["decision"] for item in items))}


class DraftClassificationService:
    def __init__(self, factory, store):
        self.factory, self.store = factory, store
        self.inventory = DraftInventory(factory)
        if store is None:
            raise ToolError("WORKFLOW_STORE_REQUIRED", "Configure a persistent workflow database")

    def _open(self, draft_id):
        row = self.inventory.workspace(draft_id)
        if row.get("draft_status") != "open" or row.get("processingCount") != 0:
            raise ToolError("DRAFT_NOT_READY", "Draft must be open with no pending processing")

    def classify(self, draft_id, candidates, connector_id, expected_revision=0, dry_run=True,
                 label="min_obr", marking="TLP:AMBER", policy_version=POLICY_VERSION):
        if policy_version not in {POLICY_VERSION, SCORE_POLICY_VERSION}:
            raise ToolError("INVALID_ARGUMENT", "Unsupported classification policy")
        score_only = policy_version == SCORE_POLICY_VERSION
        self._open(draft_id)
        if not 1 <= len(candidates) <= 5000:
            raise ToolError("INVALID_ARGUMENT", "Expected 1 to 5000 staged source candidates")
        if not score_only and signing_key(connector_id) is None:
            raise ToolError("TRUSTED_CONNECTOR_REQUIRED", "Configure the trusted connector receipt key")
        candidate_ids, observable_ids, identities = set(), set(), set()
        normalized = []
        for candidate in candidates:
            item = dict(candidate)
            item["candidate_id"] = text_arg(item["candidate_id"], "candidate_id", 256)
            item["observable_id"] = WriteService._validate_id(item["observable_id"])
            item["value"] = normalize(item["type"], item["value"])
            identity = (item["type"], item["value"])
            if item["candidate_id"] in candidate_ids or item["observable_id"] in observable_ids or identity in identities:
                raise ToolError("INVALID_DECISIONS", "Duplicate candidate, observable or normalized value")
            candidate_ids.add(item["candidate_id"])
            observable_ids.add(item["observable_id"])
            identities.add(identity)
            normalized.append(item)
        jobs = {j["observable_id"]: j for j in self.store.jobs(draft_id) if j["connector_id"] == connector_id}
        if jobs.keys() - observable_ids:
            raise ToolError("INCOMPLETE_LEDGER", "Classification input omits recorded enrichment candidates")
        rows = {r["id"]: r for r in self.inventory.all(draft_id, "entity")}
        client = self.factory.create()
        items = []
        for candidate in normalized:
            identifier = candidate["observable_id"]
            row, job = rows.get(identifier), jobs.get(identifier)
            work = summarize_work(client, job["work_id"], draft_id, job, not score_only, self.store) if job and job.get("work_id") else {}
            identity_verified = row_matches(candidate, row, job)
            policy = decide_score if score_only else decide
            decision, reason = policy(candidate, row, work, identity_verified, marking)
            row = row or {}
            items.append({**candidate, "decision": decision, "decision_reason": reason,
                          "decision_origin": "automatic", "identity_verified": identity_verified,
                          "standard_id": row.get("standard_id"), "draft_operation": operation(row),
                          "score_before": work.get("score_before"), "score_after": row.get("x_opencti_score"),
                          "expected_markings": [marking],
                          "observed_markings": sorted(m["definition"] for m in row.get("objectMarking") or []),
                          "label_present": any(l.get("value") == label for l in row.get("objectLabel") or []),
                          "label_state_known": row.get("objectLabel") is not None,
                          "work_id": work.get("work_id"), "work_status": work.get("status", "unconfirmed"),
                          "provider_status": work.get("provider_status", "unresolved"),
                          "provider_verdict": work.get("provider_verdict"),
                          "raw_provider_verdict": work.get("raw_provider_verdict"),
                          "attribution_status": work.get("attribution_status", "unresolved"),
                          "receipt_id": work.get("receipt_id"),
                          "snapshot_digest": digest(row)})
        payload = {"draft_id": draft_id, "policy_version": policy_version,
                   "connector_id": connector_id, "label": label, "required_marking": marking,
                   "items": items, **mutation_sets(items, label),
                   "limits": ["Source and infrastructure assessments are caller-supplied.",
                              "This is not a publication gate or human approval.",
                              "Only staged candidate coverage is checked, not original PDF completeness."]}
        if score_only:
            payload["limits"].append("Stored score may predate enrichment or remain unchanged after no_report; no provider verdict is inferred.")
        return {"dry_run": True, **payload} if dry_run else self.store.save_decision_ledger(
            draft_id, expected_revision, payload)

    def revise(self, draft_id, expected_revision, changes, authorization_reference, dry_run=True):
        self._open(draft_id)
        previous = self.store.decision_ledger(draft_id)
        if previous["revision"] != expected_revision:
            raise ToolError("LEDGER_CONFLICT", "Decision ledger changed")
        authorization = text_arg(authorization_reference, "authorization_reference", 4000)
        if not 1 <= len(changes) <= len(previous["items"]):
            raise ToolError("INVALID_DECISIONS", "Invalid number of explicit candidate decisions")
        updates = {c["candidate_id"]: c for c in changes}
        if len(updates) != len(changes) or updates.keys() - {i["candidate_id"] for i in previous["items"]}:
            raise ToolError("INVALID_DECISIONS", "Unknown or duplicate candidate IDs")
        current = {r["id"]: r for r in self.inventory.all(draft_id, "entity")}
        items = []
        for old in previous["items"]:
            item = dict(old)
            if old["candidate_id"] in updates:
                change = updates[old["candidate_id"]]
                action = change["decision"]
                reason = text_arg(change["reason"], "reason", 2000)
                if action not in {"keep", "keep_without_label", "remove", "review"}:
                    raise ToolError("INVALID_DECISIONS", "Unknown manual decision")
                row = current.get(old["observable_id"])
                if action == "remove" and row is not None and not row_matches(old, row):
                    raise ToolError("IDENTITY_MISMATCH", "Cannot revert a change with unverified source identity")
                if action in {"keep", "keep_without_label"}:
                    if not old["identity_verified"]:
                        raise ToolError("IDENTITY_MISMATCH", "Resolve identity before retaining a candidate")
                    if (old["excluded"] or old["non_ioc"] or not old["source_validated"]
                            or old["infrastructure_risk"] != "clear"):
                        raise ToolError("UNSAFE_OVERRIDE", "Resolve source, exclusion and infrastructure blockers first")
                    if not row_matches(old, row) or digest(row) != old["snapshot_digest"]:
                        raise ToolError("DRAFT_CHANGED", "Refresh classification before changing a retention decision")
                    if previous["required_marking"] not in old["observed_markings"]:
                        raise ToolError("MARKING_UNVERIFIED", "Required marking is unavailable")
                    if type(old["score_after"]) is not int or not old["label_state_known"]:
                        raise ToolError("METADATA_UNVERIFIED", "Score or label state is unavailable")
                    if action == "keep_without_label" and old["label_present"]:
                        raise ToolError("LABEL_MISMATCH", "Current reconciliation requires absence of min_obr")
                item.update(decision=action, decision_reason=reason, decision_origin="caller_override",
                            authorization_reference=authorization, previous_decision=old["decision"],
                            authorization_verified=False)
            items.append(item)
        payload = {k: v for k, v in previous.items() if k != "revision"}
        payload.update(items=items, **mutation_sets(items, previous["label"]))
        return {"dry_run": True, **payload} if dry_run else self.store.save_decision_ledger(
            draft_id, expected_revision, payload)
