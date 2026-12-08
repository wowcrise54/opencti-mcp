from types import SimpleNamespace

from opencti_mcp.tools.drafts import register_draft_tools


def draft_tools(query):
    tools = {}
    def tool():
        return lambda fn: tools.setdefault(fn.__name__, fn)
    register_draft_tools(SimpleNamespace(tool=tool), SimpleNamespace(
        create=lambda: SimpleNamespace(query=query),
    ))
    return tools


def test_draft_summary_reads_47_works_individually_and_keeps_partial_results():
    ids = [f"work-{index}" for index in range(47)]
    calls = []

    def query(graphql, variables):
        if "draftWorkspaceEntities" in graphql:
            assert "observable_value" in graphql and "x_opencti_score" in graphql
            assert "objectLabel" in graphql and "... on Note" in graphql
            return {"data": {"draftWorkspaceEntities": {
                "edges": [], "pageInfo": {"hasNextPage": False, "globalCount": 0},
            }}}
        if "draftWorkspace(" in graphql:
            return {"data": {"draftWorkspace": {"id": "draft"}}}
        assert graphql.count("work(id:") == 1
        work_id = variables["id"]
        calls.append(work_id)
        if work_id == ids[1]:
            raise RuntimeError("private upstream error")
        return {"data": {"work": {"id": work_id, "status": "complete"}}}

    result = draft_tools(query)["get_draft_enrichment_summary"]("draft", ids)
    assert result["success"]
    assert calls == ids
    jobs = result["data"]["submitted_works"]
    assert jobs[1]["error"]["code"] == "OPENCTI_ERROR"
    assert jobs[-1]["work"]["status"] == "complete"


def test_draft_counts_cover_multiple_pages():
    def query(_graphql, variables):
        next_page = variables["after"] is None
        kinds = ["Note", "Domain-Name"] if next_page else ["Domain-Name"]
        return {"data": {"draftWorkspaceEntities": {
            "edges": [{"node": {"entity_type": kind}} for kind in kinds],
            "pageInfo": {"hasNextPage": next_page, "endCursor": "next", "globalCount": 3},
        }}}

    result = draft_tools(query)["get_draft_entity_counts"]("draft")
    assert result["data"]["counts_by_type"] == {"Note": 1, "Domain-Name": 2}


def test_publication_matches_standard_ids_and_checks_label():
    ids = ["domain-name--one", "domain-name--two"]

    def query(graphql, variables):
        if "draftWorkspace(" in graphql:
            assert "objectsCount" not in graphql
            return {"data": {"draftWorkspace": {"id": "draft", "draft_status": "validated"}}}
        assert "... on StixCyberObservable { x_opencti_score }" in graphql
        item = {"id": "published-id", "standard_id": ids[0], "objectLabel": [{"value": "reviewed"}],
                "x_opencti_score": 0}
        return {"data": {"stixCoreObject": item if variables["id"] == ids[0] else None}}

    result = draft_tools(query)["verify_draft_publication"]("draft", ids, "reviewed")
    assert result["data"]["verified_count"] == 1
    assert result["data"]["items"][0]["entity"]["x_opencti_score"] == 0
    assert result["data"]["all_verified"] is False

def test_draft_diff_compares_main_object_and_surfaces_version_operation():
    def query(graphql, variables):
        if "draftWorkspaceEntities" in graphql:
            return {"data": {"draftWorkspaceEntities": {
                "edges": [{"node": {
                    "standard_id": "indicator--one", "entity_type": "Indicator",
                    "pattern": "new", "draftVersion": {"draft_operation": "update"},
                }}],
                "pageInfo": {"hasNextPage": False, "globalCount": 1},
            }}}
        assert variables == {"id": "indicator--one"}
        return {"data": {"stixCoreObject": {"standard_id": "indicator--one", "pattern": "old"}}}

    result = draft_tools(query)["get_draft_diff"]("draft")
    change = result["data"]["items"][0]
    assert change["operation"] == "update"
    assert change["main"]["pattern"] == "old"
    assert change["draft"]["pattern"] == "new"


def test_validate_draft_rejects_pending_processing_without_mutating():
    def query(graphql, variables):
        assert "mutation" not in graphql
        assert variables == {"id": "draft"}
        return {"data": {"draftWorkspace": {
            "id": "draft", "draft_status": "open", "processingCount": 2,
            "objectsCount": {"totalCount": 5},
        }}}

    result = draft_tools(query)["validate_draft"]("draft")
    assert result["success"]
    assert result["data"]["ready"] is False
    assert "PROCESSING_PENDING" in result["data"]["blockers"]

def test_draft_creation_preview_requires_no_api():
    from opencti_mcp.services.write import WritePolicy, WriteService

    def unexpected_api():
        raise AssertionError("Preview should not contact OpenCTI")

    service = WriteService(SimpleNamespace(create=unexpected_api), WritePolicy())
    assert service.create_draft_workspace(" Review ", True, False) == {
        "status": "dry_run", "name": "Review",
    }

def test_metadata_patch_uses_one_guarded_mutation():
    from opencti_mcp.services.write import WritePolicy, WriteService

    def query(graphql, variables):
        assert "draftWorkspaceFieldPatch" in graphql
        assert variables == {"id": "draft", "input": [
            {"key": "name", "value": ["Review"]},
            {"key": "description", "value": [""]},
        ]}
        return {"data": {"draftWorkspaceFieldPatch": {"id": "draft"}}}

    service = WriteService(
        SimpleNamespace(create=lambda: SimpleNamespace(query=query)),
        WritePolicy(enabled=True),
    )
    assert service.update_draft_workspace("draft", " Review ", "", False, True)["id"] == "draft"


def test_duplicate_candidates_exclude_updates():
    def query(graphql, variables):
        if "draftWorkspaceEntities" in graphql:
            assert variables["operation"] == "create"
            return {"data": {"draftWorkspaceEntities": {
                "edges": [{"node": {
                    "standard_id": "indicator--one",
                    "draftVersion": {"draft_operation": "create"},
                }}],
                "pageInfo": {"hasNextPage": False, "globalCount": 1},
            }}}
        return {"data": {"stixCoreObject": {"standard_id": "indicator--one"}}}

    result = draft_tools(query)["find_draft_duplicates"]("draft")
    assert len(result["data"]["items"]) == 1
    assert result["data"]["checked_count"] == 1

def test_draft_creations_use_only_the_requested_draft_context(monkeypatch):
    from opencti_mcp.services.write import WritePolicy, WriteService

    service = WriteService(SimpleNamespace(), WritePolicy(enabled=True))
    calls = []

    def query(draft_id, graphql, variables):
        assert draft_id == "draft"
        if "draftWorkspace(" in graphql:
            return {"draftWorkspace": {"id": "draft", "draft_status": "open"}}
        field = "indicatorAdd" if "indicatorAdd" in graphql else "stixCoreRelationshipAdd"
        calls.append((field, variables["input"]))
        return {field: {"id": field}}

    monkeypatch.setattr(service, "_draft_graphql", query)
    service.create_indicator(
        "Domain", "[domain-name:value = 'example.test']", "Domain-Name", ["marking"],
        dry_run=False, confirm=True, draft_id="draft",
    )
    service.create_relationship(
        "source", "target", "related-to", ["marking"], dry_run=False, confirm=True,
        draft_id="draft",
    )
    assert [field for field, _ in calls] == ["indicatorAdd", "stixCoreRelationshipAdd"]
    assert all(item["objectMarking"] == ["marking"] and item["update"] is False
               for _, item in calls)

def test_export_draft_preserves_deletes_and_paginates_relationships():
    def query(graphql, variables):
        assert "draftWorkspaceRelationships(" in graphql
        assert variables == {"id": "draft", "first": 2, "after": "cursor"}
        return {"data": {"draftWorkspaceRelationships": {
            "edges": [
                {"node": {"id": "a", "toStix": '{"type":"relationship","id":"relationship--a"}',
                          "draftVersion": {"draft_operation": "create"}}},
                {"node": {"id": "b", "toStix": None,
                          "draftVersion": {"draft_operation": "delete"}}},
            ],
            "pageInfo": {"hasNextPage": True, "endCursor": "next", "globalCount": 3},
        }}}

    result = draft_tools(query)["export_draft"]("draft", "relationships", 2, "cursor")
    assert result["pagination"]["next_cursor"] == "next"
    assert result["data"]["bundle"]["objects"][0]["id"] == "relationship--a"
    assert result["data"]["changes"][1]["operation"] == "delete"
    assert len(result["data"]["bundle"]["objects"]) == 1

def test_draft_entity_patch_requires_membership_and_never_uses_main_client(monkeypatch):
    from opencti_mcp.services.write import WritePolicy, WriteService

    service = WriteService(SimpleNamespace(), WritePolicy(enabled=True))

    def query(draft_id, graphql, variables):
        assert draft_id == "draft"
        if "draftWorkspace(" in graphql:
            return {"draftWorkspace": {"id": "draft", "draft_status": "open"}}
        if "stixCoreObject(" in graphql:
            return {"stixCoreObject": {
                "id": "entity", "parent_types": ["Stix-Domain-Object"],
                "draftVersion": {"draft_operation": "create"},
            }}
        assert "stixDomainObjectEdit" in graphql
        assert variables == {"id": "entity", "input": [{"key": "description", "value": [""]}]}
        return {"stixDomainObjectEdit": {"fieldPatch": {"id": "entity"}}}

    monkeypatch.setattr(service, "_draft_graphql", query)
    result = service.update_draft_entity("draft", "entity", None, "", False, True)
    assert result["draft_id"] == "draft"
    assert result["id"] == "entity"

def test_remove_draft_change_uses_native_remove_from_draft(monkeypatch):
    from opencti_mcp.services.write import WritePolicy, WriteService

    service = WriteService(SimpleNamespace(), WritePolicy(enabled=True))

    def query(draft_id, graphql, variables):
        assert draft_id == "draft"
        if "draftWorkspace(" in graphql:
            return {"draftWorkspace": {"id": "draft", "draft_status": "open"}}
        assert "removeFromDraft" in graphql
        assert variables == {"id": "entity"}
        return {"stixCoreObjectEdit": {"removeFromDraft": "entity"}}

    monkeypatch.setattr(service, "_draft_graphql", query)
    assert service.remove_draft_entity("draft", "entity", False, True)["status"] == "removed"

def test_add_existing_entities_stages_container_references(monkeypatch):
    from opencti_mcp.services.write import WritePolicy, WriteService

    service = WriteService(SimpleNamespace(), WritePolicy(enabled=True))

    def query(draft_id, graphql, variables):
        assert draft_id == "draft"
        if "draftWorkspace(" in graphql:
            return {"draftWorkspace": {
                "id": "draft", "draft_status": "open", "entity_id": "report",
            }}
        if "container(" in graphql:
            return {"container": {"id": "report"}}
        assert "relationsAdd" in graphql
        assert variables == {"id": "report", "input": {
            "relationship_type": "object", "toIds": ["first", "second"],
        }}
        return {"stixCoreObjectEdit": {"relationsAdd": {"id": "report"}}}

    monkeypatch.setattr(service, "_draft_graphql", query)
    result = service.add_entities_to_draft(
        "draft", ["first", "second", "first"], None, False, True,
    )
    assert result["entity_ids"] == ["first", "second"]
    assert result["container_id"] == "report"

def test_validate_draft_accepts_relationship_only_draft():
    def query(graphql, variables):
        assert "mutation" not in graphql
        if "draftWorkspace(" in graphql:
            return {"data": {"draftWorkspace": {
                "id": "draft", "draft_status": "open", "processingCount": 0,
                "objectsCount": {"totalCount": 1, "reviewsCount": 0,
                                 "relationshipsCount": 1, "sightingsCount": 0},
            }}}
        assert "draftWorkspaceRelationships" in graphql
        return {"data": {
            "entities": {"pageInfo": {"globalCount": 0}},
            "relationships": {"pageInfo": {"globalCount": 1}},
            "sightings": {"pageInfo": {"globalCount": 0}},
        }}

    result = draft_tools(query)["validate_draft"]("draft")
    assert result["data"]["ready"] is True
    assert result["data"]["visible_counts"]["relationships"] == 1

def test_draft_replay_returns_original_id_and_rejects_key_reuse():
    import pytest
    from unittest.mock import Mock
    from opencti_mcp.core.common import ToolError
    from opencti_mcp.services.write import WritePolicy, WriteService

    api = Mock()
    api.query.return_value = {"data": {"draftWorkspaceAdd": {"id": "draft"}}}
    service = WriteService(SimpleNamespace(create=lambda: api), WritePolicy(enabled=True))

    first = service.create_draft_workspace("Review", False, True, "key")
    second = service.create_draft_workspace(" Review ", False, True, "key")
    assert first == second
    assert api.query.call_count == 1
    with pytest.raises(ToolError) as error:
        service.create_draft_workspace("Different", False, True, "key")
    assert error.value.code == "IDEMPOTENCY_CONFLICT"

def test_draft_diff_compares_relationship_fields():
    def query(graphql, variables):
        if "draftWorkspaceRelationships(" in graphql:
            return {"data": {"draftWorkspaceRelationships": {
                "edges": [{"node": {
                    "standard_id": "relationship--one", "description": "changed",
                    "draftVersion": {"draft_operation": "update"},
                }}],
                "pageInfo": {"hasNextPage": False, "globalCount": 1},
            }}}
        assert "stixCoreRelationship(id:" in graphql
        assert variables == {"id": "relationship--one"}
        return {"data": {"stixCoreRelationship": {
            "standard_id": "relationship--one", "description": "previous",
        }}}

    result = draft_tools(query)["get_draft_diff"]("draft", section="relationships")
    item = result["data"]["items"][0]
    assert item["changed_fields"] == ["description"]
    assert item["operation"] == "update"
