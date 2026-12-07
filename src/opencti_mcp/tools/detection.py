from opencti_mcp.core.common import execute
from opencti_mcp.services.detection import validate_rule


def register_detection_tools(mcp, detection):
    @mcp.tool()
    def search_detection_rules(
        query: str | None = None, pattern_types: list[str] | None = None,
        limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """Search stored OpenCTI rules by text and detection pattern format."""
        return execute(lambda: detection.search(query, pattern_types, limit, cursor))

    @mcp.tool()
    def get_detection_rule(rule_id: str) -> dict:
        """Read a stored detection rule and its lifecycle fields."""
        return execute(lambda: detection.get(rule_id))

    @mcp.tool()
    def get_detection_rules_by_entity(entity_id: str, limit: int = 25, cursor: str | None = None) -> dict:
        """List detection rules directly linked to an entity through indicates relationships."""
        return execute(lambda: detection.linked(entity_id, limit, cursor))

    @mcp.tool()
    def export_detection_rules(
        query: str | None = None, pattern_types: list[str] | None = None,
        limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """Export one page of stored rules as JSON with a SHA-256 digest."""
        return execute(lambda: detection.export(query, pattern_types, limit, cursor))

    @mcp.tool()
    def validate_detection_rule(pattern: str, pattern_type: str, stix_version: str = "2.1") -> dict:
        """Validate STIX syntax or Sigma structure and report unavailable validators for other formats."""
        return execute(lambda: validate_rule(pattern, pattern_type, stix_version))

    @mcp.tool()
    def get_detection_coverage(technique_ids: list[str], limit: int = 25) -> dict:
        """Assess up to 20 MITRE techniques using active rule relationships stored in OpenCTI."""
        return execute(lambda: detection.coverage(technique_ids, limit, False))

    @mcp.tool()
    def find_detection_gaps(technique_ids: list[str], limit: int = 25) -> dict:
        """Return techniques with missing or inconclusive rule coverage in OpenCTI."""
        return execute(lambda: detection.coverage(technique_ids, limit, True))
