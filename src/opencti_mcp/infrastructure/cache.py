from copy import deepcopy
from threading import Lock
from time import monotonic


class ReferenceCache:
    """Short-lived values for a fixed set of catalogs on one server instance."""

    def __init__(self, ttl_seconds: float = 60):
        self.ttl_seconds = ttl_seconds
        self.entries = {}
        self.lock = Lock()

    def get(self, key, load):
        with self.lock:
            now = monotonic()
            cached = self.entries.get(key)
            if cached is None or cached[0] <= now:
                value = load()
                cached = monotonic() + self.ttl_seconds, value
                self.entries[key] = cached
            return deepcopy(cached[1])
