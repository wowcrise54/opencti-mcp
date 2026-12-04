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
