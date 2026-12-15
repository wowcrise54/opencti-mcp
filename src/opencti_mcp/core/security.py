import os
from inspect import signature

from mcp.types import ToolAnnotations

from opencti_mcp.core.audit import audit_mutation
from opencti_mcp.core.types import GenericToolResponse
from opencti_mcp.infrastructure.concurrency import RequestConcurrency


_ACCESS = {"read": 0, "write": 1, "destructive": 2, "admin": 3, "full": 3}
_DESTRUCTIVE = {
    "delete_entities", "delete_entitites", "delete_relationship", "discard_draft",
    "remove_draft_entity", "bulk_remove_draft_entities", "apply_draft_decisions", "remove_label", "bulk_remove_labels", "merge_entities",
    "revoke_indicator", "commit_draft", "mark_false_positive", "remove_objects_from_container",
}
_ADMIN = {
    "get_connector_status", "get_connector_works", "get_connector_statistics",
    "list_connectors", "list_works", "get_failed_works", "get_import_status",
    "list_playbooks", "get_playbook_status",
}


class ToolProfile:
    def __init__(self, names, client_profile=None, concurrency=None):
        profile = os.getenv("OPENCTI_MCP_PROFILE", "full").strip().lower()
        if profile not in _ACCESS:
            raise ValueError(f"Unknown OPENCTI_MCP_PROFILE: {profile}")
        setting = os.getenv("OPENCTI_MCP_TOOL_GROUPS")
        if client_profile is not None and client_profile not in _ACCESS:
            raise ValueError("Invalid MCP HTTP client profile")
        self.level = min(_ACCESS[profile], _ACCESS[client_profile]) if client_profile else _ACCESS[profile]
        self.concurrency = concurrency or RequestConcurrency.from_env()
        self.groups = names if setting is None else {value.strip() for value in setting.split(",") if value.strip()}
        unknown = self.groups - names
        if unknown:
            raise ValueError(f"Unknown OPENCTI_MCP_TOOL_GROUPS: {', '.join(sorted(unknown))}")


class ToolGroup:
    def __init__(self, server, profile: ToolProfile, group: str):
        self.server = server
        self.profile = profile
        self.group = group

    async def list_tools(self):
        return await self.server.list_tools()

    def resource(self, *args, **kwargs):
        def register(function):
            return self.server.resource(*args, **kwargs)(self.profile.concurrency.wrap(function))
        return register

    def tool(self, name=None):
        def register(function):
            tool_name = name or function.__name__
            mutates = "dry_run" in signature(function).parameters
            destructive = tool_name in _DESTRUCTIVE
            level = 3 if tool_name in _ADMIN else 2 if destructive else 1 if mutates else 0
            if self.group not in self.profile.groups or level > self.profile.level:
                return function
            implementation = audit_mutation(tool_name, function) if mutates else function
            return self.server.tool(
                name=tool_name,
                annotations=ToolAnnotations(
                    read_only_hint=not mutates, destructive_hint=destructive,
                    idempotent_hint=not mutates, open_world_hint=True,
                ),
                meta={"opencti/group": self.group, "opencti/access": ("read", "write", "destructive", "admin")[level]},
            )(self.profile.concurrency.wrap(implementation, default_output=GenericToolResponse))
        return register
