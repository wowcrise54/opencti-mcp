from opencti_mcp.core.common import execute


def register_vulnerability_tools(mcp, vulnerabilities):
    @mcp.tool()
    def search_vulnerabilities(
        query: str | None = None, updated_since: str | None = None,
        limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """Search OpenCTI vulnerabilities by text or CVE name and optional update date."""
        return execute(lambda: vulnerabilities.search(query, updated_since, limit, cursor))

    @mcp.tool()
    def get_vulnerability_profile(vulnerability_id: str) -> dict:
        """Read a vulnerability and its OpenCTI CVSS, KEV, EPSS and reference fields."""
        return execute(lambda: vulnerabilities.profile(vulnerability_id))

    @mcp.tool()
    def get_vulnerability_threat_actors(vulnerability_id: str, limit: int = 25, cursor: str | None = None) -> dict:
        """List direct threat actor relationships for a vulnerability."""
        return execute(lambda: vulnerabilities.related(vulnerability_id, "actors", limit, cursor))

    @mcp.tool()
    def get_vulnerability_malware(vulnerability_id: str, limit: int = 25, cursor: str | None = None) -> dict:
        """List direct malware relationships for a vulnerability."""
        return execute(lambda: vulnerabilities.related(vulnerability_id, "malware", limit, cursor))

    @mcp.tool()
    def get_vulnerability_iocs(vulnerability_id: str, limit: int = 25, cursor: str | None = None) -> dict:
        """List direct indicator and observable relationships for a vulnerability."""
        return execute(lambda: vulnerabilities.related(vulnerability_id, "iocs", limit, cursor))

    @mcp.tool()
    def get_vulnerability_ttps(vulnerability_id: str, limit: int = 25, cursor: str | None = None) -> dict:
        """List direct attack-pattern relationships for a vulnerability."""
        return execute(lambda: vulnerabilities.related(vulnerability_id, "ttps", limit, cursor))

    @mcp.tool()
    def get_vulnerability_mitigations(vulnerability_id: str, limit: int = 25, cursor: str | None = None) -> dict:
        """List directly linked OpenCTI courses of action."""
        return execute(lambda: vulnerabilities.related(vulnerability_id, "mitigations", limit, cursor))

    @mcp.tool()
    def get_vulnerability_priority(vulnerability_id: str) -> dict:
        """Derive a triage priority from recorded CVSS, EPSS and CISA KEV evidence."""
        return execute(lambda: vulnerabilities.priority(vulnerability_id))

    @mcp.tool()
    def get_recent_vulnerabilities(days: int = 30, limit: int = 25, cursor: str | None = None) -> dict:
        """List OpenCTI vulnerabilities updated during the last N days."""
        return execute(lambda: vulnerabilities.recent(days, limit, cursor))
