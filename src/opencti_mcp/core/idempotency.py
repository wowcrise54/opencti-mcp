import hashlib
import json
import sqlite3
from contextlib import closing
from time import time
from copy import deepcopy
from dataclasses import dataclass
from threading import Lock
from time import monotonic

from opencti_mcp.core.common import ToolError


@dataclass
class Entry:
    fingerprint: tuple
    expires: float | None = None
    result: dict | None = None


class IdempotencyStore:
    """Prevent replays while the original mutation is pending or recently finished."""

    def __init__(self):
        self.lock = Lock()
        self.entries: dict[tuple[str, str], Entry] = {}

    def run(self, operation, key, fingerprint, perform):
        if key is None:
            return perform()
        entry_key = (operation, key)
        with self.lock:
            now = monotonic()
            self.entries = {key: entry for key, entry in self.entries.items()
                            if entry.expires is None or entry.expires > now}
            existing = self.entries.get(entry_key)
            if existing is not None:
                if existing.fingerprint != fingerprint:
                    raise ToolError("IDEMPOTENCY_CONFLICT", "The key was used with different arguments")
                if existing.result is not None:
                    return deepcopy(existing.result)
                if existing.expires is None:
                    raise ToolError("MUTATION_IN_PROGRESS", "The original request is still in progress")
                raise ToolError("MUTATION_UNCONFIRMED", "Check OpenCTI before attempting the operation again")
            if len(self.entries) >= 1024:
                raise ToolError("IDEMPOTENCY_CAPACITY", "The idempotency store is full")
            entry = Entry(fingerprint)
            self.entries[entry_key] = entry
        try:
            result = perform()
            with self.lock:
                entry.result = deepcopy(result)
            return result
        finally:
            with self.lock:
                entry.expires = monotonic() + 3600

class PersistentIdempotencyStore:
    """Reserve each key transactionally before issuing an upstream mutation."""

    def __init__(self, path, namespace):
        self.path = path
        self.namespace = namespace
        with closing(sqlite3.connect(path)) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS idempotency (
                    namespace TEXT NOT NULL, operation TEXT NOT NULL, key TEXT NOT NULL,
                    fingerprint TEXT NOT NULL, result TEXT, expires REAL,
                    PRIMARY KEY (namespace, operation, key)
                )
            """)

    def run(self, operation, key, fingerprint, perform):
        if key is None:
            return perform()
        identity = self.namespace, operation, key
        digest = hashlib.sha256(json.dumps(fingerprint, sort_keys=True).encode()).hexdigest()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM idempotency WHERE expires <= ?", (time(),))
            existing = db.execute("""
                SELECT fingerprint, result FROM idempotency
                WHERE namespace = ? AND operation = ? AND key = ?
            """, identity).fetchone()
            if existing is not None:
                if existing[0] != digest:
                    raise ToolError("IDEMPOTENCY_CONFLICT", "The key was used with different arguments")
                if existing[1] is not None:
                    return json.loads(existing[1])
                raise ToolError("MUTATION_UNCONFIRMED", "Check OpenCTI before attempting the operation again")
            db.execute("""
                INSERT INTO idempotency(namespace, operation, key, fingerprint) VALUES (?, ?, ?, ?)
            """, (*identity, digest))

        result = perform()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""
                UPDATE idempotency SET result = ?, expires = ?
                WHERE namespace = ? AND operation = ? AND key = ?
            """, (json.dumps(result), time() + 3600, *identity))
        return result
