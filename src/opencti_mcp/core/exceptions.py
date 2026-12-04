from requests.exceptions import ConnectionError, HTTPError, Timeout


_GRAPHQL_ERRORS = {
    "AUTH_REQUIRED": ("OPENCTI_AUTH_REQUIRED", "OpenCTI authentication is required"),
    "UNAUTHENTICATED": ("OPENCTI_AUTH_REQUIRED", "OpenCTI authentication is required"),
    "FORBIDDEN_ACCESS": ("OPENCTI_FORBIDDEN", "OpenCTI denied access to the requested operation"),
    "FORBIDDEN": ("OPENCTI_FORBIDDEN", "OpenCTI denied access to the requested operation"),
    "DRAFT_LOCKED": ("DRAFT_LOCKED", "OpenCTI reports that the draft is locked"),
    "GRAPHQL_VALIDATION_FAILED": ("OPENCTI_SCHEMA_ERROR", "OpenCTI rejected the GraphQL query schema"),
}
_HTTP_ERRORS = {
    401: _GRAPHQL_ERRORS["UNAUTHENTICATED"],
    403: _GRAPHQL_ERRORS["FORBIDDEN"],
    429: ("OPENCTI_RATE_LIMITED", "OpenCTI rate limit was reached"),
}


def graphql_error(name: str) -> tuple[str, str] | None:
    return _GRAPHQL_ERRORS.get(name)


def upstream_error(error: Exception) -> tuple[str, str]:
    if isinstance(error, Timeout):
        return "OPENCTI_TIMEOUT", "OpenCTI did not respond within the configured timeout"
    if isinstance(error, ConnectionError):
        return "OPENCTI_UNREACHABLE", "Could not connect to OpenCTI"
    if isinstance(error, HTTPError) and error.response is not None:
        mapped = _HTTP_ERRORS.get(error.response.status_code)
        if mapped is not None:
            return mapped
    if isinstance(error, ValueError) and error.args and isinstance(error.args[0], dict):
        name = error.args[0].get("name")
        mapped = graphql_error(name) if isinstance(name, str) else None
        if mapped is not None:
            return mapped
    return "OPENCTI_ERROR", "Ошибка обращения к OpenCTI"
