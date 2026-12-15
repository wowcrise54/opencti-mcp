"""Match signed current-work manifests to actual draft artifacts conservatively."""
import hashlib
from collections import Counter

from opencti_mcp.core.common import ToolError, execute
from opencti_mcp.infrastructure.workflow_store import digest
from opencti_mcp.services.draft_enrichment import summarize_work
from opencti_mcp.services.draft_inventory import DraftInventory, aliases, operation
from opencti_mcp.services.provider_receipts import signing_key, verify_receipt

ACTIVE = {"create", "update"}


def match_artifact(artifact, row, job):
    if operation(row) not in ACTIVE:
        return False
    if artifact["author_ref"] not in aliases(row.get("createdBy")):
        return False
    if artifact["type"] == "note":
        if row.get("entity_type") != "Note":
            return False
        content = row.get("content")
        if not isinstance(content, str) or "OPENTIP-EVIDENCE-V2:" + artifact["marker"] not in content.splitlines():
            return False
        if hashlib.sha256(content.encode()).hexdigest() != artifact["content_sha256"]:
            return False
        refs = row.get("objects") or {}
        page = refs.get("pageInfo") or {}
        edges = refs.get("edges") or []
        if page.get("hasNextPage") is not False or page.get("globalCount") != 1 or len(edges) != 1:
            return False
        target = edges[0].get("node") or {}
        return (target.get("id") == job["observable_id"]
                and artifact["object_refs"][0] in aliases(target))
    # Do not mutate a relationship description to insert a marker. A signed
    # ID/alias and exact directed endpoints identify the emitted relationship.
    # This proves correspondence, not which writer caused an existing update.
    return (artifact["id"] in aliases(row)
            and row.get("relationship_type") == artifact["relationship_type"]
            and row.get("fromId") == job["observable_id"]
            and row.get("fromId") == (row.get("from") or {}).get("id")
            and row.get("toId") == (row.get("to") or {}).get("id")
            and artifact["source_ref"] in aliases(row.get("from"))
            and artifact["target_ref"] in aliases(row.get("to")))


class DraftEvidenceService:
    def __init__(self, factory, store):
        self.factory, self.store = factory, store
        self.inventory = DraftInventory(factory)

    def inspect(self, draft_id):
        if self.store is None:
            raise ToolError("WORKFLOW_STORE_REQUIRED", "Configure a persistent workflow database")
        workspace = self.inventory.workspace(draft_id)
        jobs = self.store.jobs(draft_id)
        sections, section_errors = {}, {}
        for kind in ("entity", "relationship"):
            response = execute(lambda: {"data": self.inventory.all(draft_id, kind, True)})
            if response["success"]:
                sections[kind] = response["data"]
            else:
                section_errors[kind] = response["error"]
        candidates = [r for r in sections.get("entity", []) if r.get("entity_type") == "Note"] + sections.get("relationship", [])
        results, work_results = [], []
        client = self.factory.create()
        for job in jobs:
            if not job.get("work_id"):
                work_results.append({"observable_id": job["observable_id"], "status": "unconfirmed"})
                continue
            summary = summarize_work(client, job["work_id"], draft_id, job, True, self.store)
            work_results.append({k: summary.get(k) for k in (
                "work_id", "observable_id", "status", "attribution_status", "provider_status", "receipt_id")})
        # Read once after summarize_work persisted newly verified receipts.
        fresh = {j["work_id"]: j for j in self.store.jobs(draft_id) if j.get("work_id")}
        for summary in work_results:
            if summary.get("attribution_status") != "verified":
                continue
            job = fresh[summary["work_id"]]
            stored = job.get("receipt") or {}
            try:
                key = signing_key(job["connector_id"])
                if key is None:
                    continue
                receipt = verify_receipt(stored.get("signed_receipt"), job, key)
                if receipt["receipt_id"] != summary.get("receipt_id"):
                    continue
            except (ValueError, KeyError, TypeError):
                continue
            if receipt["schema"] != 2:
                for note_id in receipt["generated_note_ids"]:
                    results.append({"work_id": job["work_id"], "observable_id": job["observable_id"],
                                    "emitted_id": note_id, "type": "note", "status": "legacy_unresolved"})
                continue
            for artifact in receipt["artifacts"]:
                matches = [r for r in candidates if match_artifact(artifact, r, job)]
                section = "entity" if artifact["type"] == "note" else "relationship"
                status = "inventory_unavailable" if section in section_errors else "missing" if not matches else "ambiguous" if len(matches) != 1 else (
                    "verified" if artifact["type"] == "note" else "matched_relationship")
                results.append({"work_id": job["work_id"], "observable_id": job["observable_id"],
                                "emitted_id": artifact["id"], "type": artifact["type"], "status": status,
                                "matches": [{"id": r["id"], "standard_id": r.get("standard_id"),
                                             "operation": operation(r), "observed_digest": digest(r)} for r in matches]})
        claimed = Counter(m["id"] for r in results for m in r.get("matches", []))
        for row in results:
            if any(claimed[m["id"]] != 1 for m in row.get("matches", [])):
                row["status"] = "ambiguous"
        verified = {r["matches"][0]["id"] for r in results if r["status"] == "verified"}
        return {"draft_id": draft_id, "processing_count": workspace.get("processingCount"),
                "works": work_results, "artifacts": results,
                "partial": bool(section_errors), "section_errors": section_errors,
                "counts": dict(Counter(r["status"] for r in results)),
                "verified_note_ids": sorted(verified),
                "unverified_change_ids": sorted(r["id"] for r in candidates if r["id"] not in verified),
                "limits": ["Relationship correspondence is not proof of mutation provenance or authorization.",
                           "Artifact verification is not a publication approval."]}
