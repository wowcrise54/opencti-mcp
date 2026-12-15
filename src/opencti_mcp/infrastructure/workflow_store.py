"""Durable, credential-scoped draft workflow records.

The database must be accessible only to the server and trusted operators.
No MCP tool may write provider receipts or human approvals.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import closing, contextmanager
from time import time
from uuid import uuid4

from opencti_mcp.core.common import ToolError


def canonical_json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


class WorkflowStore:
    def __init__(self, path: str, namespace: str):
        self.path = path
        self.namespace = namespace
        with self.transaction() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS workflow_jobs_v1 (
                    namespace TEXT NOT NULL, job_id TEXT NOT NULL,
                    draft_id TEXT NOT NULL, observable_id TEXT NOT NULL,
                    connector_id TEXT NOT NULL, work_id TEXT,
                    state TEXT NOT NULL, payload TEXT NOT NULL,
                    receipt TEXT, created_at REAL NOT NULL,
                    PRIMARY KEY(namespace, job_id),
                    UNIQUE(namespace, draft_id, observable_id, connector_id),
                    UNIQUE(namespace, work_id)
                );
                CREATE TABLE IF NOT EXISTS workflow_plans_v1 (
                    namespace TEXT NOT NULL, plan_id TEXT NOT NULL,
                    draft_id TEXT NOT NULL, payload TEXT NOT NULL,
                    expires REAL NOT NULL, approval TEXT,
                    PRIMARY KEY(namespace, plan_id)
                );
                CREATE TABLE IF NOT EXISTS workflow_decision_ledgers_v1 (
                    namespace TEXT NOT NULL, draft_id TEXT NOT NULL,
                    revision INTEGER NOT NULL, payload TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    PRIMARY KEY(namespace, draft_id, revision)
                );
                CREATE TABLE IF NOT EXISTS workflow_commits_v1 (
                    namespace TEXT NOT NULL, draft_id TEXT NOT NULL,
                    plan_id TEXT NOT NULL, result TEXT,
                    PRIMARY KEY(namespace, draft_id)
                );
            """)

    @classmethod
    def from_factory(cls, factory):
        path = os.getenv("OPENCTI_MCP_WORKFLOW_DB")
        if not path:
            return None
        settings = factory.settings
        namespace = digest([settings.url, settings.token])
        return cls(path, namespace)

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.path, timeout=30)) as db:
            db.row_factory = sqlite3.Row
            with db:
                db.execute("BEGIN IMMEDIATE")
                yield db

    @staticmethod
    def _job(row):
        return {
            **json.loads(row["payload"]),
            "job_id": row["job_id"], "draft_id": row["draft_id"],
            "observable_id": row["observable_id"],
            "connector_id": row["connector_id"], "work_id": row["work_id"],
            "submission_status": row["state"],
            "receipt": json.loads(row["receipt"]) if row["receipt"] else None,
        }

    def reserve_job(self, draft_id, item):
        """One submission per draft, observable and connector.

        A crash after reservation is deliberately unresolved, not retryable.
        """
        identity = (self.namespace, draft_id, item["observable_id"], item["connector_id"])
        with self.transaction() as db:
            row = db.execute("""
                SELECT * FROM workflow_jobs_v1
                WHERE namespace=? AND draft_id=? AND observable_id=? AND connector_id=?
            """, identity).fetchone()
            if row:
                return self._job(row), False
            job_id = str(uuid4())
            db.execute("""
                INSERT INTO workflow_jobs_v1
                (namespace, draft_id, observable_id, connector_id, job_id, state, payload, created_at)
                VALUES (?, ?, ?, ?, ?, 'reserved', ?, ?)
            """, (*identity, job_id, canonical_json(item), time()))
            return {**item, "job_id": job_id}, True

    def finish_submission(self, job_id, work_id):
        with self.transaction() as db:
            result = db.execute("""
                UPDATE workflow_jobs_v1 SET work_id=?, state=?
                WHERE namespace=? AND job_id=? AND state='reserved'
            """, (work_id, "queued" if work_id else "unconfirmed", self.namespace, job_id))
            if result.rowcount != 1:
                raise ToolError("WORKFLOW_STATE_CONFLICT", "Submission reservation is unavailable")

    def jobs(self, draft_id):
        with self.transaction() as db:
            rows = db.execute("""
                SELECT * FROM workflow_jobs_v1 WHERE namespace=? AND draft_id=?
                ORDER BY created_at, job_id
            """, (self.namespace, draft_id)).fetchall()
            return [self._job(row) for row in rows]

    def record_receipt(self, receipt):
        """Trusted operator/connector interface, never exposed as an MCP tool."""
        required = ("draft_id", "work_id", "observable_id", "connector_id", "value")
        if not isinstance(receipt, dict) or any(
            not isinstance(receipt.get(key), str) or not receipt[key] for key in required
        ):
            raise ToolError("INVALID_RECEIPT", "Missing receipt identity or verdict")
        receipt = dict(receipt)
        from opencti_mcp.services.provider_receipts import ZONES
        verdict = receipt.get("provider_verdict")
        if verdict is not None:
            normalized = ZONES.get(verdict.strip().lower()) if isinstance(verdict, str) else None
            if normalized is None:
                raise ToolError("INVALID_RECEIPT", "Unsupported OpenTIP verdict")
            receipt["provider_verdict"] = normalized
        elif not receipt.get("signed_receipt") or receipt.get("provider_status") not in {"no_report", "report"}:
            raise ToolError("INVALID_RECEIPT", "Missing OpenTIP verdict")
        if not isinstance(receipt.get("evidence_ids", []), list) or any(
            not isinstance(value, str) or not value for value in receipt.get("evidence_ids", [])
        ):
            raise ToolError("INVALID_RECEIPT", "Invalid evidence identifiers")
        with self.transaction() as db:
            row = db.execute("""
                SELECT * FROM workflow_jobs_v1 WHERE namespace=? AND work_id=?
            """, (self.namespace, receipt["work_id"])).fetchone()
            if not row:
                raise ToolError("UNKNOWN_WORK", "Receipt has no recorded submission")
            job = self._job(row)
            if any(job.get(key) != receipt[key] for key in required):
                raise ToolError("RECEIPT_MISMATCH", "Receipt does not match the recorded submission")
            if receipt.get("signed_receipt"):
                from opencti_mcp.services.provider_receipts import signing_key, verify_receipt
                try:
                    key = signing_key(job["connector_id"])
                    if key is None or verify_receipt(receipt["signed_receipt"], job, key) != receipt:
                        raise ValueError("Receipt mismatch")
                except (ValueError, TypeError, KeyError) as exc:
                    raise ToolError("INVALID_RECEIPT", "Signed receipt verification failed") from exc
            serialized = canonical_json(receipt)
            if row["receipt"] is not None and row["receipt"] != serialized:
                raise ToolError("RECEIPT_CONFLICT", "A different receipt already exists")
            db.execute("""
                UPDATE workflow_jobs_v1 SET receipt=? WHERE namespace=? AND job_id=?
            """, (serialized, self.namespace, job["job_id"]))

    def save_plan(self, draft_id, payload, ttl=900):
        plan_id = str(uuid4())
        with self.transaction() as db:
            db.execute("""
                INSERT INTO workflow_plans_v1(namespace,plan_id,draft_id,payload,expires)
                VALUES (?,?,?,?,?)
            """, (self.namespace, plan_id, draft_id, canonical_json(payload), time() + ttl))
        return {"plan_id": plan_id, **payload}

    def plan(self, draft_id, plan_id):
        with self.transaction() as db:
            row = db.execute("""
                SELECT * FROM workflow_plans_v1 WHERE namespace=? AND draft_id=? AND plan_id=?
            """, (self.namespace, draft_id, plan_id)).fetchone()
        if not row or row["expires"] <= time():
            raise ToolError("PLAN_EXPIRED", "Publication plan is unavailable or expired")
        return {"plan_id": plan_id, **json.loads(row["payload"]), "approval": row["approval"]}

    def approve(self, draft_id, plan_id, snapshot_digest, reviewer):
        """Call only from a separately trusted administrative process."""
        plan = self.plan(draft_id, plan_id)
        if not plan["ready"] or plan["snapshot_digest"] != snapshot_digest or not reviewer.strip():
            raise ToolError("APPROVAL_REJECTED", "Plan is blocked or digest does not match")
        approval = canonical_json({"reviewer": reviewer, "approved_at": time(),
                                   "snapshot_digest": snapshot_digest})
        with self.transaction() as db:
            result = db.execute("""
                UPDATE workflow_plans_v1 SET approval=?
                WHERE namespace=? AND draft_id=? AND plan_id=? AND expires>? AND approval IS NULL
            """, (approval, self.namespace, draft_id, plan_id, time()))
            if result.rowcount != 1:
                raise ToolError("APPROVAL_REJECTED", "Plan expired or was already approved")

    def existing_commit(self, draft_id):
        with self.transaction() as db:
            row = db.execute("""
                SELECT result FROM workflow_commits_v1 WHERE namespace=? AND draft_id=?
            """, (self.namespace, draft_id)).fetchone()
        if not row:
            return None
        if row["result"] is None:
            raise ToolError("MUTATION_UNCONFIRMED", "A commit was reserved; inspect OpenCTI before retry")
        return json.loads(row["result"])

    def claim_commit(self, draft_id, plan_id):
        with self.transaction() as db:
            plan = db.execute("""
                SELECT approval FROM workflow_plans_v1
                WHERE namespace=? AND draft_id=? AND plan_id=? AND expires>?
            """, (self.namespace, draft_id, plan_id, time())).fetchone()
            if not plan or not plan["approval"]:
                raise ToolError("APPROVAL_REQUIRED", "Trusted approval of the current plan is required")
            try:
                db.execute("""
                    INSERT INTO workflow_commits_v1(namespace,draft_id,plan_id) VALUES (?,?,?)
                """, (self.namespace, draft_id, plan_id))
            except sqlite3.IntegrityError as exc:
                raise ToolError("MUTATION_UNCONFIRMED", "A commit has already been reserved") from exc

    def finish_commit(self, draft_id, result):
        with self.transaction() as db:
            db.execute("""
                UPDATE workflow_commits_v1 SET result=? WHERE namespace=? AND draft_id=?
            """, (canonical_json(result), self.namespace, draft_id))


    def decision_ledger(self, draft_id, revision=None):
        with self.transaction() as db:
            if revision is None:
                row = db.execute("""
                    SELECT revision,payload FROM workflow_decision_ledgers_v1
                    WHERE namespace=? AND draft_id=? ORDER BY revision DESC LIMIT 1
                """, (self.namespace, draft_id)).fetchone()
            else:
                row = db.execute("""
                    SELECT revision,payload FROM workflow_decision_ledgers_v1
                    WHERE namespace=? AND draft_id=? AND revision=?
                """, (self.namespace, draft_id, revision)).fetchone()
        if row is None:
            raise ToolError("LEDGER_NOT_FOUND", "Decision ledger revision is unavailable")
        return {"revision": row["revision"], **json.loads(row["payload"])}

    def save_decision_ledger(self, draft_id, expected_revision, payload):
        """Append a revision with compare-and-set; never overwrite history."""
        if type(expected_revision) is not int or expected_revision < 0:
            raise ToolError("INVALID_ARGUMENT", "Expected a nonnegative ledger revision")
        with self.transaction() as db:
            current = db.execute("""
                SELECT COALESCE(MAX(revision),0) FROM workflow_decision_ledgers_v1
                WHERE namespace=? AND draft_id=?
            """, (self.namespace, draft_id)).fetchone()[0]
            if current != expected_revision:
                raise ToolError("LEDGER_CONFLICT", "Decision ledger has changed; retrieve current revision")
            revision = current + 1
            db.execute("""
                INSERT INTO workflow_decision_ledgers_v1(namespace,draft_id,revision,payload,created_at)
                VALUES (?,?,?,?,?)
            """, (self.namespace, draft_id, revision, canonical_json(payload), time()))
        return {"revision": revision, **payload}
