"""MCP tools for specialized threat intelligence analysis."""

from typing import Annotated

from mcp.server import MCPServer
from pydantic import Field

from opencti_mcp.core.common import execute
from opencti_mcp.services.cti import CTIService, THREAT_ACTORS

EntityID = Annotated[str, Field(min_length=1, max_length=200)]
Limit = Annotated[int, Field(ge=1, le=100)]
TargetIDs = Annotated[list[EntityID], Field(max_length=20)]


def register_cti_tools(mcp: MCPServer, cti: CTIService) -> None:
    @mcp.tool()
    def get_threat_actor_profile(entity_id: EntityID, limit: Limit = 25, cursor: str | None = None) -> dict:
        """Get a Threat Actor Group or Individual profile and selected relationships."""
        return execute(lambda: cti.profile(entity_id, THREAT_ACTORS, limit, cursor))

    @mcp.tool()
    def get_intrusion_set_profile(entity_id: EntityID, limit: Limit = 25, cursor: str | None = None) -> dict:
        """Get an Intrusion Set profile with its tools, targets, and attribution links."""
        return execute(lambda: cti.profile(entity_id, ("Intrusion-Set",), limit, cursor))

    @mcp.tool()
    def get_malware_profile(entity_id: EntityID, limit: Limit = 25, cursor: str | None = None) -> dict:
        """Get a Malware profile and relationships to indicators, variants, and other objects."""
        return execute(lambda: cti.profile(entity_id, ("Malware",), limit, cursor))

    @mcp.tool()
    def get_campaign_profile(entity_id: EntityID, limit: Limit = 25, cursor: str | None = None) -> dict:
        """Get a Campaign profile with its attribution, capabilities, and targets."""
        return execute(lambda: cti.profile(entity_id, ("Campaign",), limit, cursor))

    @mcp.tool()
    def get_infrastructure_profile(entity_id: EntityID, limit: Limit = 25, cursor: str | None = None) -> dict:
        """Get an Infrastructure profile with its users, components, and connections."""
        return execute(lambda: cti.profile(entity_id, ("Infrastructure",), limit, cursor))

    @mcp.tool()
    def get_threat_actor_iocs(entity_id: EntityID, limit: Limit = 25) -> dict:
        """List indicators for a Threat Actor or Intrusion Set, including paths via up to five related objects."""
        return execute(lambda: cti.iocs(entity_id, actor=True, limit=limit))

    @mcp.tool()
    def get_malware_iocs(entity_id: EntityID, limit: Limit = 25) -> dict:
        """List directly linked Malware indicators, STIX patterns, and evidence paths."""
        return execute(lambda: cti.iocs(entity_id, actor=False, limit=limit))

    @mcp.tool()
    def get_targeted_sectors(
        entity_id: EntityID, since: str | None = None, until: str | None = None,
        limit: Limit = 25, cursor: str | None = None,
    ) -> dict:
        """List directly targeted sectors. ISO 8601 dates constrain relationship start time."""
        return execute(lambda: cti.targets(entity_id, "Sector", since, until, limit, cursor))

    @mcp.tool()
    def get_targeted_countries(
        entity_id: EntityID, since: str | None = None, until: str | None = None,
        limit: Limit = 25, cursor: str | None = None,
    ) -> dict:
        """List directly targeted countries. ISO 8601 dates constrain relationship start time."""
        return execute(lambda: cti.targets(entity_id, "Country", since, until, limit, cursor))

    @mcp.tool()
    def get_threat_landscape(
        since: str | None = None, until: str | None = None,
        country_ids: TargetIDs | None = None, sector_ids: TargetIDs | None = None,
        limit: Limit = 50, cursor: str | None = None,
    ) -> dict:
        """Summarize targeting by country and sector on one relationship page.

        The requested country and sector IDs form a union. ISO 8601 dates
        constrain relationship start time. Counts describe the current page.
        """
        return execute(lambda: cti.landscape(since, until, country_ids, sector_ids, limit, cursor))

    @mcp.tool()
    def compare_threat_actors(actor_a_id: EntityID, actor_b_id: EntityID, limit: Limit = 50) -> dict:
        """Compare observed capabilities and targets of two Threat Actors or Intrusion Sets.

        Shared and actor-only results describe the bounded relationship sample.
        """
        return execute(lambda: cti.compare(actor_a_id, actor_b_id, limit))

    @mcp.tool()
    def get_diamond_model(entity_id: EntityID, limit: Limit = 50) -> dict:
        """Project immediate CTI relationships into adversary, capability, infrastructure and victim."""
        return execute(lambda: cti.diamond(entity_id, limit))
