"""Register guarded OpenCTI mutations."""

from mcp.server import MCPServer

from opencti_mcp.core.common import execute
from opencti_mcp.services.write import WriteService


def register_write_tools(mcp: MCPServer, service: WriteService) -> None:
    @mcp.tool()
    def delete_entities(
        entity_ids: list[str], dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Delete explicit STIX core object IDs and report each result."""
        return execute(lambda: {"data": service.delete_entities(entity_ids, dry_run, confirm)})

    mcp.tool(name="delete_entitites")(delete_entities)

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
        stix_version: str = "2.1",
        pattern_type: str = "stix",
    ) -> dict:
        """Create an indicator with dry-run by default. Call list_marking_definitions for marking_ids."""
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
            stix_version=stix_version, pattern_type=pattern_type,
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
        draft_id: str | None = None,
    ) -> dict:
        """Create an observable, optionally inside an open draft. Dry-run by default."""
        return execute(lambda: {"data": service.create_observable(
            observable_type=observable_type,
            value=value,
            marking_ids=marking_ids,
            description=description,
            score=score,
            dry_run=dry_run,
            confirm=confirm,
            draft_id=draft_id,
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
        draft_id: str | None = None,
    ) -> dict:
        """Add a label. Pass draft_id to attach an existing label to an object changed in that draft."""
        return execute(lambda: {"data": service.add_label(
            entity_id=entity_id,
            label_name=label_name,
            create_if_missing=create_if_missing,
            dry_run=dry_run,
            confirm=confirm,
            draft_id=draft_id,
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

    def patch_fields(entity_id: str, changes: dict, operation: str, dry_run: bool, confirm: bool) -> dict:
        return execute(lambda: {"data": service.update_fields(entity_id, changes, operation, dry_run, confirm)})

    @mcp.tool()
    def update_entity(
        entity_id: str, changes: dict[str, str | int], dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Patch name, description or confidence of a STIX domain object."""
        return patch_fields(entity_id, changes, "update_entity", dry_run, confirm)

    @mcp.tool()
    def update_indicator(
        indicator_id: str, pattern: str | None = None, confidence: int | None = None,
        score: int | None = None, valid_until: str | None = None,
        dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Patch the supplied indicator fields. valid_until is an ISO 8601 timestamp with timezone."""
        changes = {"pattern": pattern, "confidence": confidence, "x_opencti_score": score,
                   "valid_until": valid_until}
        return patch_fields(indicator_id, {key: value for key, value in changes.items() if value is not None},
                            "update_indicator", dry_run, confirm)

    @mcp.tool()
    def update_observable(
        observable_id: str, changes: dict[str, str | int], dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Patch observable description/score, supported IP/domain/hostname/URL values, or file name/size."""
        return patch_fields(observable_id, changes, "update_observable", dry_run, confirm)

    @mcp.tool()
    def update_relationship(
        relationship_id: str, changes: dict[str, str | int], dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Patch description, confidence, start_time or stop_time of a STIX core relationship."""
        return patch_fields(relationship_id, changes, "update_relationship", dry_run, confirm)

    @mcp.tool()
    def delete_relationship(relationship_id: str, dry_run: bool = True, confirm: bool = False) -> dict:
        """Delete one STIX core relationship by ID. Defaults to preview."""
        return execute(lambda: {"data": service.delete_relationship(relationship_id, dry_run, confirm)})

    @mcp.tool()
    def remove_label(
        entity_id: str, label_name: str, dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Detach a label by exact name from one object or core relationship."""
        return execute(lambda: {"data": service.remove_label(entity_id, label_name, dry_run, confirm)})

    @mcp.tool()
    def bulk_remove_labels(
        entity_ids: list[str], label_names: list[str], dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Detach each named label from each supplied ID and report each pair separately."""
        return execute(lambda: {"data": service.bulk_remove_labels(entity_ids, label_names, dry_run, confirm)})

    @mcp.tool()
    def set_entity_score(
        entity_id: str, score: int, dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Set x_opencti_score (0–100) on an object that supports it."""
        return patch_fields(entity_id, {"x_opencti_score": score}, "set_entity_score", dry_run, confirm)

    @mcp.tool()
    def set_entity_confidence(
        entity_id: str, confidence: int, dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Set confidence (0–100) on a STIX domain object or core relationship."""
        return patch_fields(entity_id, {"confidence": confidence}, "set_entity_confidence", dry_run, confirm)

    @mcp.tool()
    def revoke_indicator(indicator_id: str, dry_run: bool = True, confirm: bool = False) -> dict:
        """Set revoked=true on an indicator."""
        return patch_fields(indicator_id, {"revoked": True}, "revoke_indicator", dry_run, confirm)

    @mcp.tool()
    def find_duplicate_entities(entity_id: str, limit: int = 20, cursor: str | None = None) -> dict:
        """Find potential duplicates of the same type by name or observable value."""
        return execute(lambda: service.find_duplicate_entities(entity_id, limit, cursor))

    @mcp.tool()
    def merge_entities(
        target_id: str, source_ids: list[str], dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Merge explicit same-type source objects into the retained target. Defaults to preview."""
        return execute(lambda: {"data": service.merge_entities(target_id, source_ids, dry_run, confirm)})

    @mcp.tool()
    def get_entity_history(entity_id: str, limit: int = 20, cursor: str | None = None) -> dict:
        """List available OpenCTI history events for the object, newest first."""
        return execute(lambda: service.get_entity_history(entity_id, limit, cursor))
