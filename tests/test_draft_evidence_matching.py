import hashlib

from opencti_mcp.services.draft_evidence import match_artifact


def test_note_id_remapping_is_safe_only_with_signed_content_and_target():
    marker = "a" * 32
    content = "Verdict\nOPENTIP-EVIDENCE-V2:" + marker
    artifact = {"type": "note", "id": "note--original", "author_ref": "identity--author",
                "marker": marker, "content_sha256": hashlib.sha256(content.encode()).hexdigest(),
                "object_refs": ["file--original"]}
    row = {"id": "internal", "standard_id": "note--different", "entity_type": "Note", "content": content,
           "draftVersion": {"draft_operation": "create"},
           "createdBy": {"standard_id": "identity--author"},
           "objects": {"pageInfo": {"hasNextPage": False, "globalCount": 1},
                       "edges": [{"node": {"id": "obs", "standard_id": "file--original"}}]}}
    assert match_artifact(artifact, row, {"observable_id": "obs"})
    assert not match_artifact(artifact, row, {"observable_id": "wrong"})
    assert not match_artifact(artifact, {**row, "content": content + "!"}, {"observable_id": "obs"})
    assert not match_artifact(artifact, {**row, "createdBy": None}, {"observable_id": "obs"})


def test_relationship_requires_exact_direction_and_alias():
    artifact = {"type": "relationship", "id": "relationship--old", "author_ref": "identity--author",
                "source_ref": "url--x", "target_ref": "domain-name--y", "relationship_type": "related-to"}
    row = {"id": "rel", "x_opencti_stix_ids": ["relationship--old"],
           "draftVersion": {"draft_operation": "update"}, "createdBy": {"standard_id": "identity--author"},
           "relationship_type": "related-to", "fromId": "obs", "toId": "host",
           "from": {"id": "obs", "standard_id": "url--x"},
           "to": {"id": "host", "standard_id": "domain-name--y"}}
    assert match_artifact(artifact, row, {"observable_id": "obs"})
    assert not match_artifact(artifact, {**row, "fromId": "host"}, {"observable_id": "obs"})
    assert not match_artifact(artifact, {**row, "x_opencti_stix_ids": []}, {"observable_id": "obs"})
