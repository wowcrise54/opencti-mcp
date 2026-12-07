import json
import logging
import os
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import replace
from secrets import compare_digest

import uvicorn
from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.datastructures import Headers
from starlette.responses import Response

from opencti_mcp.config import Settings
from opencti_mcp.core.security import ToolGroup, ToolProfile
from opencti_mcp.infrastructure.client import OpenCTIClientFactory
from opencti_mcp.infrastructure.concurrency import RequestConcurrency
from opencti_mcp.services.analytics import AnalyticsService
from opencti_mcp.services.attack import AttackService
from opencti_mcp.services.cases import CaseService, CaseWriteService
from opencti_mcp.services.containers import ContainerService, ContainerWriteService
from opencti_mcp.services.cti import CTIService
from opencti_mcp.services.detection import DetectionService
from opencti_mcp.services.graph import GraphService
from opencti_mcp.services.intelligence import IntelligenceService
from opencti_mcp.services.ioc import IoCService
from opencti_mcp.services.search import SearchService
from opencti_mcp.services.stix import StixService
from opencti_mcp.services.vulnerabilities import VulnerabilityService
from opencti_mcp.services.write import WritePolicy, WriteService
from opencti_mcp.tools.attack import register_attack_tools
from opencti_mcp.tools.analytics import register_analytics_tools
from opencti_mcp.tools.cases import register_case_tools
from opencti_mcp.tools.containers import register_container_tools, register_container_write_tools
from opencti_mcp.tools.cti import register_cti_tools
from opencti_mcp.tools.detection import register_detection_tools
from opencti_mcp.tools.drafts import register_draft_tools, register_draft_write_tools
from opencti_mcp.tools.graph import register_graph_tools
from opencti_mcp.tools.import_export import register_import_export_tools
from opencti_mcp.tools.ioc_enrichment import register_ioc_enrichment_tools
from opencti_mcp.tools.metadata import register_metadata_tools
from opencti_mcp.tools.platform import register_platform_tools
from opencti_mcp.tools.prompts import register_prompts
from opencti_mcp.tools.read import register_read_tools
from opencti_mcp.tools.search import register_search_tools
from opencti_mcp.tools.vulnerabilities import register_vulnerability_tools
from opencti_mcp.tools.write import register_write_tools


def create_server(
    settings: Settings | None = None, *, client_profile: str | None = None, concurrency=None,
) -> MCPServer:
    factory = OpenCTIClientFactory(settings or Settings.from_env())
    intelligence = IntelligenceService(factory)
    server = MCPServer("OpenCTI MCP")
    write = WriteService(factory, WritePolicy.from_env())
    search = SearchService(factory)
    attack = AttackService(factory, intelligence)
    groups = {
        "read": (register_read_tools, intelligence, IoCService(factory)),
        "containers": (register_container_tools, ContainerService(factory), search),
        "search": (register_search_tools, search),
        "vulnerabilities": (register_vulnerability_tools, VulnerabilityService(factory, search)),
        "graph": (register_graph_tools, GraphService(factory, intelligence)),
        "cti": (register_cti_tools, CTIService(factory, intelligence)),
        "attack": (register_attack_tools, attack),
        "detection": (register_detection_tools, DetectionService(factory, search, intelligence, attack)),
        "analytics": (register_analytics_tools, AnalyticsService(factory)),
        "drafts": (register_draft_tools, factory),
        "platform": (register_platform_tools, factory),
        "import_export": (register_import_export_tools, StixService(factory), write),
        "cases": (register_case_tools, CaseService(factory), CaseWriteService(write)),
        "write": (register_write_tools, write),
        "ioc_enrichment": (register_ioc_enrichment_tools, factory, intelligence, write),
        "metadata": (register_metadata_tools, factory, write),
    }
    profile = ToolProfile(set(groups), client_profile, concurrency)
    for group, (register, *services) in groups.items():
        registry = ToolGroup(server, profile, group)
        options = {"resources": registry} if group in {"metadata", "platform"} and group in profile.groups else {}
        register(registry, *services, **options)
        if group == "containers":
            register_container_write_tools(registry, ContainerWriteService(write))
        if group == "drafts":
            register_draft_write_tools(registry, write)
    register_prompts(server, profile.groups)
    return server


def _bearer(token):
    if len(token) < 32 or not token.isascii() or any(char.isspace() for char in token):
        raise ValueError("Set each MCP HTTP token to a random ASCII value of at least 32 characters")
    return f"Bearer {token}".encode("ascii")


def http_clients(settings):
    configured = os.getenv("OPENCTI_MCP_HTTP_CLIENTS")
    if configured is None:
        return [(_bearer(os.getenv("OPENCTI_MCP_HTTP_TOKEN", "")), settings, None)]
    clients = json.loads(configured)
    if not isinstance(clients, dict) or not clients:
        raise ValueError("OPENCTI_MCP_HTTP_CLIENTS must be a nonempty JSON object")
    result = []
    credentials = set()
    for entry in clients.values():
        if not isinstance(entry, dict) or set(entry) != {"token_env", "upstream_token_env", "profile"}:
            raise ValueError("Each MCP HTTP client requires token_env, upstream_token_env and profile")
        if not all(isinstance(value, str) and value for value in entry.values()):
            raise ValueError("MCP HTTP client settings must be nonempty strings")
        bearer = _bearer(os.getenv(entry["token_env"], ""))
        if bearer in credentials:
            raise ValueError("MCP HTTP bearer tokens must be distinct")
        credentials.add(bearer)
        upstream = os.getenv(entry["upstream_token_env"], "").strip()
        if not upstream:
            raise ValueError("Missing upstream OpenCTI token for an MCP HTTP client")
        result.append((bearer, replace(settings, token=upstream), entry["profile"]))
    return result


def create_http_app(settings):
    allowed_host = os.getenv("OPENCTI_MCP_HTTP_HOST", "127.0.0.1:8000")
    concurrency = RequestConcurrency.from_env()
    clients = [
        (bearer, create_server(client_settings, client_profile=profile, concurrency=concurrency).streamable_http_app(
            stateless_http=True,
            json_response=True,
            transport_security=TransportSecuritySettings(
                enable_dns_rebinding_protection=True, allowed_hosts=[allowed_host],
            ),
        ))
        for bearer, client_settings, profile in http_clients(settings)
    ]

    @asynccontextmanager
    async def lifespan(app):
        async with AsyncExitStack() as stack:
            for _, client_app in clients:
                await stack.enter_async_context(client_app.router.lifespan_context(client_app))
            yield

    lifecycle = Starlette(lifespan=lifespan)

    async def authenticated_app(scope, receive, send):
        if scope["type"] == "http":
            authorization = Headers(scope=scope).get("authorization", "")
            scheme, _, credentials = authorization.partition(" ")
            actual = f"{scheme.capitalize()} {credentials}".encode("latin-1")
            for expected, client_app in clients:
                if compare_digest(actual, expected):
                    await client_app(scope, receive, send)
                    return
            response = Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})
            await response(scope, receive, send)
            return
        await lifecycle(scope, receive, send)

    return authenticated_app


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    transport = os.getenv("OPENCTI_MCP_TRANSPORT", "stdio")
    if transport == "stdio":
        create_server().run(transport="stdio")
        return
    if transport != "streamable-http":
        raise SystemExit("OPENCTI_MCP_TRANSPORT must be stdio or streamable-http")

    uvicorn.run(create_http_app(Settings.from_env()), host="0.0.0.0", port=8000, proxy_headers=False)


if __name__ == "__main__":
    main()
