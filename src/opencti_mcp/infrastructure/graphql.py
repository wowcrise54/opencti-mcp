import requests

from opencti_mcp.core.common import ToolError
from opencti_mcp.core.exceptions import graphql_error
from opencti_mcp.infrastructure.retry import retry_read_once


def draft_graphql(settings, draft_id: str, query: str, variables: dict) -> dict:
    def request():
        response = requests.post(
            f"{settings.url}/graphql",
            headers={"Authorization": f"Bearer {settings.token}", "opencti-draft-id": draft_id},
            json={"query": query, "variables": variables},
            verify=settings.verify_tls,
            timeout=settings.timeout,
            allow_redirects=False,
        )
        try:
            payload = response.json()
        except ValueError:
            response.raise_for_status()
            raise ToolError("ENRICHMENT_API_ERROR", "OpenCTI returned an invalid draft response")
        if not isinstance(payload, dict):
            response.raise_for_status()
            raise ToolError("ENRICHMENT_API_ERROR", "OpenCTI returned an invalid draft response")
        for error in payload.get("errors") or []:
            extensions = error.get("extensions") or {}
            for name in (error.get("name"), extensions.get("code")):
                mapped = graphql_error(name) if isinstance(name, str) else None
                if mapped is not None:
                    raise ToolError(*mapped)
        response.raise_for_status()
        if payload.get("errors") or not isinstance(payload.get("data"), dict):
            raise ToolError("ENRICHMENT_API_ERROR", "OpenCTI rejected the draft operation")
        return payload["data"]

    return retry_read_once(request) if query.lstrip().startswith("query ") else request()
