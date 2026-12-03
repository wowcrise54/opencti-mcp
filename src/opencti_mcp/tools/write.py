"""Register guarded OpenCTI mutations."""

from mcp.server import MCPServer

from opencti_mcp.core.common import execute
from opencti_mcp.services.write import WriteService
from opencti_mcp.tools.read import IoCInput


def register_write_tools(mcp: MCPServer, service: WriteService) -> None:
    @mcp.tool()
    def prepare_incident_ioc_draft(
        title: str, source_reference: str, items: list[IoCInput], marking_ids: list[str],
        dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Preview IOC reuse and creation, or save a marked draft for review."""
        return execute(lambda: {"data": service.prepare_incident_ioc_draft(
            title, source_reference, [item.model_dump() for item in items], marking_ids,
            dry_run, confirm,
        )})


    @mcp.tool()
    def commit_draft(draft_id: str, dry_run: bool = True, confirm: bool = False) -> dict:
        """Submit a draft for asynchronous validation and publication."""
        return execute(lambda: {"data": service.commit_draft(draft_id, dry_run, confirm)})

    @mcp.tool()
    def discard_draft(draft_id: str, dry_run: bool = True, confirm: bool = False) -> dict:
        """Delete a draft workspace and discard its changes."""
        return execute(lambda: {"data": service.discard_draft(draft_id, dry_run, confirm)})

    @mcp.tool()
    def delete_entities(
        entity_ids: list[str], dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Delete explicit STIX core object IDs and report each result."""
        return execute(lambda: {"data": service.delete_entities(entity_ids, dry_run, confirm)})

    mcp.tool(name="delete_entitites")(delete_entities)

    @mcp.tool()
    def enrich_draft_observables(
        draft_id: str,
        connector: str,
        dry_run: bool = True,
        confirm: bool = False,
        ip_only: bool = False,
        domain_only: bool = False,
    ) -> dict:
        """Preview or queue domain/IP enrichment in an open draft using one approved connector (exact name or ID). Never publishes the draft. Execution requires enabled writes, dry_run=false and confirm=true; a connector may send values to its provider. Pass ip_only or domain_only (mutually exclusive) to restrict enrichment to those observable types server-side."""
        return execute(lambda: {"data": service.enrich_draft_observables(
            draft_id=draft_id, connector=connector, dry_run=dry_run, confirm=confirm,
            ip_only=ip_only, domain_only=domain_only,
        )})

    @mcp.tool()
    def create_indicator(
        name: str,
        pattern: str,
        main_observable_type: str,
        marking_ids: list[str],
        description: str = "",
        score: int = 50,
        confidence: int = 50,
        valid_from: str | None = None,
        valid_until: str | None = None,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict:
        """create indicator in OpenCTI with dry-run by default."""
        return execute(lambda: {"data": service.create_indicator(
            name=name,
            pattern=pattern,
            main_observable_type=main_observable_type,
            marking_ids=marking_ids,
            description=description,
            score=score,
            confidence=confidence,
            valid_from=valid_from,
            valid_until=valid_until,
            dry_run=dry_run,
            confirm=confirm,
        )})

    @mcp.tool()
    def create_observable(
        observable_type: str,
        value: str,
        marking_ids: list[str],
        description: str = "",
        score: int = 50,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict:
        """create observable in OpenCTI with dry-run by default."""
        return execute(lambda: {"data": service.create_observable(
            observable_type=observable_type,
            value=value,
            marking_ids=marking_ids,
            description=description,
            score=score,
            dry_run=dry_run,
            confirm=confirm,
        )})

    @mcp.tool()
    def create_relationship(
        from_id: str,
        to_id: str,
        relationship_type: str,
        marking_ids: list[str],
        description: str = "",
        confidence: int = 50,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict:
        """create relationship in OpenCTI with dry-run by default."""
        return execute(lambda: {"data": service.create_relationship(
            from_id=from_id,
            to_id=to_id,
            relationship_type=relationship_type,
            marking_ids=marking_ids,
            description=description,
            confidence=confidence,
            dry_run=dry_run,
            confirm=confirm,
        )})

    @mcp.tool()
    def add_label(
        entity_id: str,
        label_name: str,
        create_if_missing: bool = False,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict:
        """add label in OpenCTI with dry-run by default."""
        return execute(lambda: {"data": service.add_label(
            entity_id=entity_id,
            label_name=label_name,
            create_if_missing=create_if_missing,
            dry_run=dry_run,
            confirm=confirm,
        )})

    @mcp.tool()
    def bulk_label_entities(
        entity_ids: list[str],
        label_name: str,
        create_if_missing: bool = False,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict:
        """bulk label entities in OpenCTI with dry-run by default."""
        return execute(lambda: {"data": service.bulk_label_entities(
            entity_ids=entity_ids,
            label_name=label_name,
            create_if_missing=create_if_missing,
            dry_run=dry_run,
            confirm=confirm,
        )})
