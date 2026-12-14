"""Read-only, fail-closed file identity checks across draft and main."""
import re

from opencti_mcp.core.common import ToolError, eq, filter_group, unpack_page
from opencti_mcp.infrastructure.graphql import draft_graphql
from opencti_mcp.core.pagination import relay_page

HASH_LENGTHS = {"MD5": 32, "SHA-1": 40, "SHA-256": 64, "SHA-512": 128}


def normalize_hashes(rows):
    hashes = {}
    for row in rows:
        algorithm = row["algorithm"].upper()
        value = row["hash"].lower()
        if algorithm not in HASH_LENGTHS:
            raise ToolError("UNSUPPORTED_HASH", "Cannot verify an unsupported hash algorithm")
        if not re.fullmatch(r"[0-9a-f]{%d}" % HASH_LENGTHS[algorithm], value):
            raise ToolError("INVALID_HASH", "Invalid hash value")
        if algorithm in hashes and hashes[algorithm] != value:
            raise ToolError("CONFLICTING_HASHES", "Multiple values for one hash algorithm")
        hashes[algorithm] = value
    return hashes


class HashCollisionService:
    def __init__(self, factory):
        self.factory = factory

    def draft_files(self, draft_id):
        cursor, seen = None, set()
        files = []
        for _ in range(50):
            data = draft_graphql(self.factory.settings, draft_id, """
                query CollisionDraft($id: String!, $after: ID) {
                    draftWorkspaceEntities(draftId: $id, first: 100, after: $after) {
                        edges { node { id standard_id entity_type draftVersion { draft_operation }
                            ... on StixFile { hashes { algorithm hash } }
                        } }
                        pageInfo { hasNextPage endCursor globalCount }
                    }
                }
            """, {"id": draft_id, "after": cursor})
            page = relay_page(data["draftWorkspaceEntities"], cursor)
            files.extend(row for row in page["data"]["items"] if row["entity_type"] == "StixFile")
            if not page["pagination"]["has_next_page"]:
                return files
            cursor = page["pagination"]["next_cursor"]
            if cursor in seen:
                raise ToolError("INVALID_PAGINATION", "Draft cursor repeated")
            seen.add(cursor)
        raise ToolError("DRAFT_TOO_LARGE", "File collision scan exceeded its limit")

    def owners(self, client, algorithm, value):
        cursor, seen, owners = None, set(), {}
        for _ in range(50):
            raw = client.stix_cyber_observable.list(
                types=["StixFile"], filters=filter_group(eq("hashes." + algorithm, [value])),
                first=100, after=cursor, withPagination=True, getAll=False,
                customAttributes="id standard_id entity_type ... on StixFile { hashes { algorithm hash } }",
            )
            if not isinstance(raw, dict) or not isinstance(raw.get("pagination"), dict):
                raise ToolError("INCOMPLETE_HASH_LOOKUP", "Expected paginated hash lookup")
            items, page = unpack_page(raw, cursor)
            for item in items:
                if normalize_hashes(item.get("hashes") or []).get(algorithm) != value:
                    raise ToolError("INCOMPLETE_HASH_LOOKUP", "Hash lookup returned a non-exact match")
                owners[item["id"]] = item
            if not page["has_next_page"]:
                return list(owners.values())
            cursor = page["next_cursor"]
            if cursor in seen:
                raise ToolError("INVALID_PAGINATION", "Hash lookup cursor repeated")
            seen.add(cursor)
        raise ToolError("INCOMPLETE_HASH_LOOKUP", "Hash lookup exceeded its page limit")

    def inspect(self, draft_id):
        files = self.draft_files(draft_id)
        client = self.factory.create()
        active = []
        conflicts = []
        cache = {}
        draft_owners = {}
        for row in files:
            operation = (row.get("draftVersion") or {}).get("draft_operation")
            if operation in {"delete", "delete_linked"}:
                conflicts.append({"code": "UNEXPECTED_DELETE", "observable_id": row["id"]})
                continue
            if operation not in {"create", "update", "update_linked"}:
                conflicts.append({"code": "UNKNOWN_DRAFT_OPERATION", "observable_id": row["id"]})
                continue
            hashes = normalize_hashes(row.get("hashes") or [])
            if not hashes:
                conflicts.append({"code": "MISSING_HASHES", "observable_id": row["id"]})
                continue
            active.append((row, hashes))
            for key in hashes.items():
                draft_owners.setdefault(key, set()).add(row["id"])
        for row, hashes in active:
            owners = {}
            competing_draft = set()
            different_sha256 = False
            for key in hashes.items():
                competing_draft.update(draft_owners[key] - {row["id"]})
                if key not in cache:
                    cache[key] = self.owners(client, *key)
                for owner in cache[key]:
                    owners.setdefault(owner["id"], {"id": owner["id"],
                        "standard_id": owner.get("standard_id"), "matched_algorithms": []})
                    owners[owner["id"]]["matched_algorithms"].append(key[0])
                    main_hashes = normalize_hashes(owner.get("hashes") or [])
                    if (hashes.get("SHA-256") and main_hashes.get("SHA-256")
                            and hashes["SHA-256"] != main_hashes["SHA-256"]):
                        different_sha256 = True
            if different_sha256 or len(owners) > 1 or competing_draft:
                conflicts.append({
                    "code": "CONFLICTING_SHA256" if different_sha256 else "MULTIPLE_HASH_OWNERS",
                    "observable_id": row["id"], "hashes": hashes,
                    "owners": list(owners.values()), "draft_owners": sorted(competing_draft),
                    "blocking": True,
                })
        return {"draft_id": draft_id, "ready": not conflicts, "scan_complete": True,
                "checked_count": len(files), "conflicts": conflicts}
