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
            return {"data": {"draftWorkspace": {"id": "draft", "draft_status": "validated"}}}
        item = {"id": "published-id", "standard_id": ids[0], "objectLabel": [{"value": "reviewed"}]}
        return {"data": {"stixCoreObject": item if variables["id"] == ids[0] else None}}

    result = draft_tools(query)["verify_draft_publication"]("draft", ids, "reviewed")
    assert result["data"]["verified_count"] == 1
    assert result["data"]["all_verified"] is False
