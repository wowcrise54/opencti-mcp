import logging
import os
from secrets import compare_digest

import uvicorn
from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.datastructures import Headers
from starlette.responses import Response

from opencti_mcp.config import Settings
from opencti_mcp.core.security import ToolGroup, ToolProfile
from opencti_mcp.infrastructure.client import OpenCTIClientFactory
from opencti_mcp.services.analytics import AnalyticsService
from opencti_mcp.services.attack import AttackService
from opencti_mcp.services.cases import CaseService, CaseWriteService
from opencti_mcp.services.cti import CTIService
from opencti_mcp.services.graph import GraphService
from opencti_mcp.services.intelligence import IntelligenceService
from opencti_mcp.services.ioc import IoCService
from opencti_mcp.services.stix import StixService
from opencti_mcp.services.write import WritePolicy, WriteService
from opencti_mcp.tools.attack import register_attack_tools
from opencti_mcp.tools.analytics import register_analytics_tools
from opencti_mcp.tools.cases import register_case_tools
from opencti_mcp.tools.cti import register_cti_tools
from opencti_mcp.tools.drafts import register_draft_tools, register_draft_write_tools
from opencti_mcp.tools.graph import register_graph_tools
from opencti_mcp.tools.import_export import register_import_export_tools
from opencti_mcp.tools.ioc_enrichment import register_ioc_enrichment_tools
from opencti_mcp.tools.metadata import register_metadata_tools
from opencti_mcp.tools.platform import register_platform_tools
from opencti_mcp.tools.prompts import register_prompts
from opencti_mcp.tools.read import register_read_tools
from opencti_mcp.tools.write import register_write_tools


def create_server(settings: Settings | None = None) -> MCPServer:
    factory = OpenCTIClientFactory(settings or Settings.from_env())
    intelligence = IntelligenceService(factory)
    server = MCPServer("OpenCTI MCP")
    write = WriteService(factory, WritePolicy.from_env())
    groups = {
        "read": (register_read_tools, intelligence, IoCService(factory)),
        "graph": (register_graph_tools, GraphService(factory, intelligence)),
        "cti": (register_cti_tools, CTIService(factory, intelligence)),
        "attack": (register_attack_tools, AttackService(factory, intelligence)),
        "analytics": (register_analytics_tools, AnalyticsService(factory)),
        "drafts": (register_draft_tools, factory),
        "platform": (register_platform_tools, factory),
        "import_export": (register_import_export_tools, StixService(factory), write),
        "cases": (register_case_tools, CaseService(factory), CaseWriteService(write)),
        "write": (register_write_tools, write),
        "ioc_enrichment": (register_ioc_enrichment_tools, factory, intelligence, write),
        "metadata": (register_metadata_tools, factory, write),
    }
    profile = ToolProfile(set(groups))
    for group, (register, *services) in groups.items():
        registry = ToolGroup(server, profile, group)
        options = {"resources": registry} if group in {"metadata", "platform"} and group in profile.groups else {}
        register(registry, *services, **options)
        if group == "drafts":
            register_draft_write_tools(registry, write)
    register_prompts(server, profile.groups)
    return server


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    server = create_server()
    transport = os.getenv("OPENCTI_MCP_TRANSPORT", "stdio")
    if transport == "stdio":
        server.run(transport="stdio")
        return
    if transport != "streamable-http":
        raise SystemExit("OPENCTI_MCP_TRANSPORT must be stdio or streamable-http")

    token = os.getenv("OPENCTI_MCP_HTTP_TOKEN", "")
    if len(token) < 32 or not token.isascii() or any(char.isspace() for char in token):
        raise SystemExit("Set OPENCTI_MCP_HTTP_TOKEN to a random ASCII token of at least 32 characters")
    allowed_host = os.getenv("OPENCTI_MCP_HTTP_HOST", "127.0.0.1:8000")
    expected = f"Bearer {token}".encode("ascii")
    app = server.streamable_http_app(
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[allowed_host],
        ),
    )

    async def authenticated_app(scope, receive, send):
        if scope["type"] == "http":
            authorization = Headers(scope=scope).get("authorization", "")
            scheme, _, credentials = authorization.partition(" ")
            actual = f"{scheme.capitalize()} {credentials}".encode("latin-1")
            if not compare_digest(actual, expected):
                response = Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})
                await response(scope, receive, send)
                return
        await app(scope, receive, send)

    uvicorn.run(authenticated_app, host="0.0.0.0", port=8000, proxy_headers=False)


if __name__ == "__main__":
    main()
