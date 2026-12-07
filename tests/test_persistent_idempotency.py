import pytest

from opencti_mcp.core.common import ToolError
from opencti_mcp.core.idempotency import PersistentIdempotencyStore


def test_replay_survives_reopen(tmp_path):
    path = tmp_path / "idempotency.sqlite3"
    first = PersistentIdempotencyStore(path, "tenant")
    assert first.run("write", "key", ("name",), lambda: {"id": "result"}) == {"id": "result"}
    second = PersistentIdempotencyStore(path, "tenant")
    assert second.run("write", "key", ("name",), lambda: pytest.fail("replayed write")) == {"id": "result"}
    with pytest.raises(ToolError, match="different arguments"):
        second.run("write", "key", ("different",), lambda: pytest.fail("conflicting write"))


def test_uncertain_write_is_not_replayed_after_reopen(tmp_path):
    path = tmp_path / "idempotency.sqlite3"

    def fail():
        raise TimeoutError

    with pytest.raises(TimeoutError):
        PersistentIdempotencyStore(path, "tenant").run("write", "key", (), fail)
    with pytest.raises(ToolError, match="Check OpenCTI"):
        PersistentIdempotencyStore(path, "tenant").run("write", "key", (), lambda: pytest.fail("replayed write"))

def test_commit_rejects_empty_draft_before_publication():
    from types import SimpleNamespace
    from unittest.mock import Mock

    from opencti_mcp.services.write import WritePolicy, WriteService

    api = Mock()
    api.query.return_value = {"data": {"draftWorkspace": {
        "id": "draft", "draft_status": "open", "processingCount": 0, "objectsCount": {"totalCount": 0},
    }}}
    service = WriteService(SimpleNamespace(create=lambda: api), WritePolicy(enabled=True))
    with pytest.raises(ToolError, match="no changes"):
        service.commit_draft("draft", False, True)
    assert api.query.call_count == 1

def test_commit_accepts_relationship_only_draft_and_reuses_submission():
    from types import SimpleNamespace
    from unittest.mock import Mock

    from opencti_mcp.services.write import WritePolicy, WriteService

    api = Mock()
    state = {"data": {
        "draftWorkspace": {
            "id": "draft", "draft_status": "open", "processingCount": 0,
            "objectsCount": {"totalCount": 1, "reviewsCount": 0, "relationshipsCount": 1, "sightingsCount": 0},
        },
        "entities": {"pageInfo": {"globalCount": 0}},
        "relationships": {"pageInfo": {"globalCount": 1}},
        "sightings": {"pageInfo": {"globalCount": 0}},
    }}
    work = {"data": {"draftWorkspaceValidate": {"id": "work", "status": "wait"}}}
    api.query.side_effect = [state, work, state]
    service = WriteService(SimpleNamespace(create=lambda: api), WritePolicy(enabled=True))
    assert service.commit_draft("draft", False, True)["work"]["id"] == "work"
    assert service.commit_draft("draft", False, True)["work"]["id"] == "work"
    assert api.query.call_count == 3
