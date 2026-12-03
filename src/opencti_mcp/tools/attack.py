"""MCP tools for MITRE ATT&CK analysis."""

from typing import Annotated, Literal

from mcp.server import MCPServer
from pydantic import Field

from opencti_mcp.core.common import execute
from opencti_mcp.services.attack import AttackService
from opencti_mcp.tools.cti import EntityID, Limit

TechniqueID = Annotated[str, Field(min_length=1, max_length=20)]
EntityIDs = Annotated[list[EntityID], Field(min_length=1, max_length=20)]
Domain = Literal["enterprise-attack", "mobile-attack", "ics-attack"]


def register_attack_tools(mcp: MCPServer, attack: AttackService) -> None:
    @mcp.tool()
    def get_attack_technique(technique_id: TechniqueID) -> dict:
        """Find an OpenCTI ATT&CK technique or subtechnique by its exact MITRE ID."""
        return execute(lambda: attack.technique(technique_id))

    @mcp.tool()
    def search_attack_techniques(
        query: str | None = None, limit: Limit = 25, cursor: str | None = None,
    ) -> dict:
        """Search technique names or exact MITRE IDs. Use the cursor to continue even on sparse pages."""
        return execute(lambda: attack.search(query, limit, cursor))

    @mcp.tool()
    def get_entity_ttps(
        entity_id: EntityID, include_defenses: bool = False, limit: Limit = 25, cursor: str | None = None,
    ) -> dict:
        """Get techniques directly used by an OpenCTI entity. Optionally batch linked defenses."""
        return execute(lambda: attack.entity_ttps(entity_id, limit, cursor, include_defenses=include_defenses))

    @mcp.tool()
    def get_actors_by_technique(
        technique_id: TechniqueID, limit: Limit = 25, cursor: str | None = None,
    ) -> dict:
        """Get Threat Actors and Intrusion Sets directly linked to a technique by uses."""
        return execute(lambda: attack.related(technique_id, "actors", limit, cursor))

    @mcp.tool()
    def get_malware_by_technique(
        technique_id: TechniqueID, limit: Limit = 25, cursor: str | None = None,
    ) -> dict:
        """Get Malware objects directly linked to a technique by uses."""
        return execute(lambda: attack.related(technique_id, "malware", limit, cursor))

    @mcp.tool()
    def get_technique_mitigations(
        technique_id: TechniqueID, limit: Limit = 25, cursor: str | None = None,
    ) -> dict:
        """Read Course of Action objects with a mitigates relationship to a technique."""
        return execute(lambda: attack.related(technique_id, "mitigations", limit, cursor))

    @mcp.tool()
    def get_attack_matrix(
        entity_ids: EntityIDs, domain: Domain = "enterprise-attack",
        limit: Limit = 100, cursor: str | None = None,
    ) -> dict:
        """Group techniques used by internal OpenCTI entity IDs into tactics for one domain and page."""
        return execute(lambda: attack.matrix(entity_ids, domain, limit, cursor))

    @mcp.tool()
    def export_attack_navigator(
        entity_ids: EntityIDs,
        name: Annotated[str, Field(min_length=1, max_length=120)] = "OpenCTI ATT&CK",
        domain: Domain = "enterprise-attack", limit: Limit = 100,
    ) -> dict:
        """Return Navigator Layer 4.5 JSON in data. Select threats by internal OpenCTI entity IDs."""
        return execute(lambda: attack.navigator(entity_ids, name, domain, limit))

    @mcp.tool()
    def compare_ttp_profiles(entity_a_id: EntityID, entity_b_id: EntityID, limit: Limit = 100) -> dict:
        """Compare two entities' direct techniques by MITRE ID, sampling up to limit links per entity."""
        return execute(lambda: attack.compare(entity_a_id, entity_b_id, limit))

    @mcp.tool()
    def get_detection_rules_by_technique(
        technique_id: TechniqueID, limit: Limit = 25, cursor: str | None = None,
    ) -> dict:
        """Read Sigma and other linked detection rules, including format, pattern and revoked status."""
        return execute(lambda: attack.related(technique_id, "detection_rules", limit, cursor))
