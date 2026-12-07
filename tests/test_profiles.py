from opencti_mcp.config import Settings
from opencti_mcp.server import create_server


def test_read_profile_exposes_only_annotated_read_tools(monkeypatch):
    monkeypatch.setenv("OPENCTI_MCP_PROFILE", "read")
    monkeypatch.setenv("OPENCTI_MCP_TOOL_GROUPS", "cases,platform")
    server = create_server(Settings("https://opencti.example", "token"))
    tools = {tool.name: tool for tool in server._tool_manager.list_tools()}
    assert {"get_case", "list_cases", "health_check"} <= tools.keys()
    assert {"assign_case", "create_case", "get_playbook_status", "get_entity", "execute_graphql"}.isdisjoint(tools)
    assert all(tool.annotations.read_only_hint for tool in tools.values())


def test_default_profile_exposes_guarded_destructive_tool(monkeypatch):
    monkeypatch.delenv("OPENCTI_MCP_PROFILE", raising=False)
    monkeypatch.delenv("OPENCTI_MCP_TOOL_GROUPS", raising=False)
    server = create_server(Settings("https://opencti.example", "token"))
    tools = {tool.name: tool for tool in server._tool_manager.list_tools()}
    assert tools["delete_entities"].annotations.destructive_hint
    assert tools["delete_entitites"].annotations.destructive_hint
    assert not tools["create_case"].annotations.read_only_hint
    assert "execute_graphql" not in tools

def test_resources_and_prompts_follow_enabled_groups(monkeypatch):
    import asyncio

    monkeypatch.setenv("OPENCTI_MCP_PROFILE", "read")
    monkeypatch.setenv("OPENCTI_MCP_TOOL_GROUPS", "metadata,platform,cases,ioc_enrichment")
    server = create_server(Settings("https://opencti.example", "token"))

    async def inspect():
        resources = {str(item.uri) for item in await server.list_resources()}
        templates = {item.uri_template for item in await server.list_resource_templates()}
        prompts = {item.name for item in await server.list_prompts()}
        return resources, templates, prompts

    resources, templates, prompts = asyncio.run(inspect())
    assert {"opencti://platform/version", "opencti://catalog/markings"} <= resources
    assert "opencti://schema/{entity_type}" in templates
    assert {"investigate_incident", "qualify_ioc"} <= prompts

def test_mutation_audit_records_outcome_without_arguments(monkeypatch, caplog):
    import asyncio
    import logging

    monkeypatch.delenv("OPENCTI_MCP_PROFILE", raising=False)
    monkeypatch.delenv("OPENCTI_MCP_TOOL_GROUPS", raising=False)
    monkeypatch.setenv("OPENCTI_MCP_WRITE_ENABLED", "false")
    caplog.set_level(logging.INFO, logger="opencti_mcp.audit")
    server = create_server(Settings("https://opencti.example", "token"))

    asyncio.run(server.call_tool("create_case", {
        "case_type": "Case-Rfi", "name": "private-case-name", "marking_ids": ["secret-marking"],
        "dry_run": False, "confirm": True,
    }))
    assert "create_case" in caplog.text
    assert "WRITE_DISABLED" in caplog.text
    assert "private-case-name" not in caplog.text
    assert "secret-marking" not in caplog.text

def test_mcp_publishes_structured_response_fields(monkeypatch):
    monkeypatch.delenv("OPENCTI_MCP_PROFILE", raising=False)
    monkeypatch.delenv("OPENCTI_MCP_TOOL_GROUPS", raising=False)
    server = create_server(Settings("https://opencti.example", "token"))
    tools = {tool.name: tool for tool in server._tool_manager.list_tools()}
    schema = tools["get_case"].fn_metadata.output_schema
    assert {"success", "data", "error", "pagination", "meta"} <= schema["properties"].keys()


def test_requested_tools_are_registered_in_full_profile(monkeypatch):
    monkeypatch.setenv("OPENCTI_MCP_PROFILE", "full")
    monkeypatch.delenv("OPENCTI_MCP_TOOL_GROUPS", raising=False)
    server = create_server(Settings("https://opencti.example", "token"))
    tools = {tool.name for tool in server._tool_manager.list_tools()}
    expected = set("""
        search_incidents get_incident_context create_incident list_cases get_case create_case
        update_case_status get_case_iocs get_case_tasks create_case_task update_task_status
        assign_case find_related_incidents create_rfi
        create_draft_workspace update_draft_workspace search_draft_entities add_entities_to_draft
        create_draft_indicator create_draft_relationship update_draft_entity remove_draft_entity
        get_draft_diff validate_draft find_draft_duplicates export_draft
        count_entities get_entity_distribution get_intelligence_statistics get_intelligence_trends
        get_top_threat_actors get_top_malware get_top_attack_techniques get_label_statistics
        get_source_statistics get_expired_indicators get_orphan_entities get_data_quality_report
        import_stix_bundle validate_stix_bundle export_entities export_stix_bundle export_container
        import_ioc_list list_taxii_collections list_live_streams list_feeds get_intelligence_delta
        health_check get_platform_version get_connector_status get_connector_works list_works
        get_failed_works get_connector_statistics get_import_status list_playbooks get_playbook_status
    """.split())
    assert len(expected) == 58
    assert expected <= tools
    assert "execute_graphql" not in tools

def test_draft_group_has_lifecycle_tools_without_general_writes(monkeypatch):
    monkeypatch.setenv("OPENCTI_MCP_PROFILE", "destructive")
    monkeypatch.setenv("OPENCTI_MCP_TOOL_GROUPS", "drafts")
    server = create_server(Settings("https://opencti.example", "token"))
    tools = {tool.name for tool in server._tool_manager.list_tools()}
    assert {"create_draft_workspace", "prepare_incident_ioc_draft", "get_draft_diff",
            "commit_draft", "discard_draft", "enrich_draft_observables"} <= tools
    assert {"create_indicator", "delete_entities", "update_entity"}.isdisjoint(tools)

def test_case_schema_validates_data_and_preserves_metadata(monkeypatch):
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import Mock

    import opencti_mcp.server as server_module

    api = Mock()
    api.stix_domain_object.read.return_value = {
        "id": "case", "entity_type": "Case-Incident", "name": "Investigation",
        "severity": "high", "status": {"id": "status", "template": {"name": "Open"}},
    }
    monkeypatch.setattr(server_module, "OpenCTIClientFactory", lambda _: SimpleNamespace(create=lambda: api))
    monkeypatch.setenv("OPENCTI_MCP_PROFILE", "full")
    monkeypatch.delenv("OPENCTI_MCP_TOOL_GROUPS", raising=False)
    server = server_module.create_server(Settings("https://opencti.example", "token"))
    tools = {tool.name: tool for tool in server._tool_manager.list_tools()}
    schema = tools["get_case"].fn_metadata.output_schema
    assert "CaseRecord" in schema["$defs"]
    payload = asyncio.run(server.call_tool("get_case", {"case_id": "case"})).structured_content
    assert payload["data"]["severity"] == "high"
    assert payload["data"]["status"]["template"]["name"] == "Open"

def test_requested_stage_one_to_four_tools_are_registered(monkeypatch):
    monkeypatch.setenv("OPENCTI_MCP_PROFILE", "full")
    monkeypatch.delenv("OPENCTI_MCP_TOOL_GROUPS", raising=False)
    server = create_server(Settings("https://opencti.example", "token"))
    tools = {tool.name for tool in server._tool_manager.list_tools()}
    expected = set("""
        get_report get_report_objects get_report_iocs get_report_ttps create_report
        update_report create_grouping search_groupings add_objects_to_container
        remove_objects_from_container create_note get_entity_notes create_opinion
        get_entity_opinions get_entity_files get_file_content
        advanced_search_entities advanced_search_indicators search_by_external_id search_by_stix_id
        search_by_alias bulk_get_entities search_relationships search_observables
        search_vulnerabilities get_vulnerability_profile get_vulnerability_threat_actors
        get_vulnerability_malware get_vulnerability_iocs get_vulnerability_ttps
        get_vulnerability_mitigations get_vulnerability_priority get_recent_vulnerabilities
        search_detection_rules get_detection_rule get_detection_rules_by_entity
        export_detection_rules validate_detection_rule get_detection_coverage find_detection_gaps
    """.split())
    assert len(expected) == 40
    assert expected <= tools
