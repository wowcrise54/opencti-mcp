from typing import Literal

from opencti_mcp.core.common import execute
from opencti_mcp.core.types import StixExport, ToolResponse
from opencti_mcp.services.stix import StixService
from opencti_mcp.services.write import WriteService
from opencti_mcp.tools.read import IoCInput


def register_import_export_tools(mcp, service: StixService, write: WriteService):
    @mcp.tool()
    def list_taxii_collections(
        search: str | None = None, limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """List accessible native TAXII collections."""
        return execute(lambda: service.list_sharing("taxiiCollections", search, limit, cursor))

    @mcp.tool()
    def list_live_streams(
        search: str | None = None, limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """List accessible native live streams."""
        return execute(lambda: service.list_sharing("streamCollections", search, limit, cursor))

    @mcp.tool()
    def list_feeds(
        search: str | None = None, limit: int = 25, cursor: str | None = None,
    ) -> dict:
        """List accessible native CSV feeds."""
        return execute(lambda: service.list_sharing("feeds", search, limit, cursor))

    @mcp.tool()
    def get_intelligence_delta(
        since: str, until: str | None = None, limit: int = 50, cursor: str | None = None,
        section: Literal["entities", "relationships", "sightings"] = "entities",
    ) -> dict:
        """Read current objects, relationships or sightings changed in a fixed time window."""
        return execute(lambda: service.delta(since, until, limit, cursor, section))

    @mcp.tool()
    def validate_stix_bundle(bundle: dict, allow_opencti_extensions: bool = False) -> dict:
        """Validate STIX 2.1 locally, optionally permitting extension fields on known object types."""
        return execute(lambda: service.validate_bundle(bundle, allow_opencti_extensions=allow_opencti_extensions))

    @mcp.tool()
    def import_stix_bundle(
        bundle: dict, dry_run: bool = True, confirm: bool = False,
        allow_opencti_extensions: bool = False,
    ) -> dict:
        """Validate and import STIX 2.1, optionally permitting extension fields on known object types."""
        return execute(lambda: service.import_bundle(
            write, bundle, dry_run, confirm, allow_opencti_extensions=allow_opencti_extensions,
        ))

    @mcp.tool()
    def import_ioc_list(
        items: list[IoCInput], marking_ids: list[str], dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Validate and deduplicate IoCs before importing them as marked observables."""
        return execute(lambda: service.import_iocs(
            write, [item.model_dump() for item in items], marking_ids, dry_run, confirm,
        ))

    @mcp.tool()
    def export_entities(entity_ids: list[str]) -> ToolResponse[StixExport]:
        """Export explicit STIX object and core relationship IDs as a bundle."""
        return execute(lambda: service.export_entities(entity_ids))

    @mcp.tool()
    def export_stix_bundle(
        entity_ids: list[str], relationship_limit: int = 50, cursor: str | None = None,
    ) -> ToolResponse[StixExport]:
        """Export selected objects and a page of core relationships between them."""
        return execute(lambda: service.export_bundle(entity_ids, relationship_limit, cursor))

    @mcp.tool()
    def export_container(
        container_id: str, limit: int = 50, cursor: str | None = None,
    ) -> ToolResponse[StixExport]:
        """Export a report or case with one page of directly referenced objects."""
        return execute(lambda: service.export_container(container_id, limit, cursor))

