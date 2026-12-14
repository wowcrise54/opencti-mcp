from unittest.mock import Mock
import pytest

from opencti_mcp.core.common import ToolError
from opencti_mcp.services.hash_collisions import HashCollisionService, normalize_hashes


def file(identity, sha=None, md5=None):
    hashes = []
    if sha:
        hashes.append({"algorithm": "SHA-256", "hash": sha})
    if md5:
        hashes.append({"algorithm": "MD5", "hash": md5})
    return {"id": identity, "hashes": hashes, "draftVersion": {"draft_operation": "update"}}


def test_two_hash_owners_block_publication():
    service = HashCollisionService(Mock())
    service.draft_files = lambda _: [file("draft", "a" * 64, "b" * 32)]
    service.owners = lambda _, alg, value: [
        file("a", sha=value) if alg == "SHA-256" else file("b", md5=value)
    ]
    result = service.inspect("draft")
    assert result["ready"] is False
    assert result["conflicts"][0]["code"] == "MULTIPLE_HASH_OWNERS"


def test_single_owner_with_changed_standard_id_is_not_collision():
    service = HashCollisionService(Mock())
    service.draft_files = lambda _: [file("draft", "a" * 64, "b" * 32)]
    service.owners = lambda *_: [file("main", "a" * 64, "b" * 32)]
    assert service.inspect("draft")["ready"] is True


def test_invalid_hash_fails_closed():
    with pytest.raises(ToolError):
        normalize_hashes([{"algorithm": "MD5", "hash": "invalid"}])
