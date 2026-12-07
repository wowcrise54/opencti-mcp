from typing import Literal

from opencti_mcp.core.common import execute, text_arg
from opencti_mcp.services.intelligence import parse_date


def register_container_tools(mcp, containers, search):
    @mcp.tool()
    def get_report(report_id: str) -> dict:
        """Read a report and its publication details."""
        return execute(lambda: containers.report(report_id))

    @mcp.tool()
    def get_report_objects(report_id: str, limit: int = 25, cursor: str | None = None) -> dict:
        """List objects and relationships explicitly referenced by a report."""
        return execute(lambda: containers.objects(report_id, limit, cursor))

    @mcp.tool()
    def get_report_iocs(report_id: str, limit: int = 25, cursor: str | None = None) -> dict:
        """List indicators and observables explicitly referenced by a report."""
        return execute(lambda: containers.objects(report_id, limit, cursor, ("Indicator", "Stix-Cyber-Observable")))

    @mcp.tool()
    def get_report_ttps(report_id: str, limit: int = 25, cursor: str | None = None) -> dict:
        """List attack patterns explicitly referenced by a report."""
        return execute(lambda: containers.objects(report_id, limit, cursor, ("Attack-Pattern",)))

    @mcp.tool()
    def search_groupings(query: str | None = None, limit: int = 25, cursor: str | None = None) -> dict:
        """Search accessible OpenCTI groupings."""
        return execute(lambda: search.list(
            "grouping", limit, cursor, query=query,
            customAttributes="id standard_id entity_type name description context created_at updated_at",
        ))

    @mcp.tool()
    def get_entity_notes(entity_id: str, limit: int = 25, cursor: str | None = None) -> dict:
        """List notes that reference the entity."""
        return execute(lambda: search.list(
            "note", limit, cursor, equal={"objects": [entity_id]},
            customAttributes="id standard_id attribute_abstract content created_at updated_at",
        ))

    @mcp.tool()
    def get_entity_opinions(entity_id: str, limit: int = 25, cursor: str | None = None) -> dict:
        """List opinions that reference the entity."""
        return execute(lambda: search.list(
            "opinion", limit, cursor, equal={"objects": [entity_id]},
            customAttributes="id standard_id opinion explanation created_at updated_at",
        ))

    @mcp.tool()
    def get_entity_files(entity_id: str, limit: int = 25, cursor: str | None = None) -> dict:
        """List files attached to an accessible core object."""
        return execute(lambda: containers.files(entity_id, limit, cursor))

    @mcp.tool()
    def get_file_content(entity_id: str, file_id: str, cursor: str | None = None) -> dict:
        """Read an entity attachment as base64, up to 1 MiB."""
        return execute(lambda: containers.file_content(entity_id, file_id, cursor))

def register_container_write_tools(mcp, write):
    @mcp.tool()
    def create_report(
        name: str, published: str, object_ids: list[str], marking_ids: list[str],
        description: str = "", dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Create a marked report with its initial references in one OpenCTI mutation."""
        return execute(lambda: {"data": write.create(
            "report", object_ids, marking_ids, dry_run, confirm,
            name=text_arg(name, "name", 255), published=parse_date(published).isoformat(),
            description=text_arg(description, "description", 16000) if description else "",
        )})

    @mcp.tool()
    def update_report(
        report_id: str, name: str | None = None, description: str | None = None,
        published: str | None = None, dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Update report name, description or publication date."""
        def run():
            patch = {}
            if name is not None:
                patch["name"] = text_arg(name, "name", 255)
            if description is not None:
                patch["description"] = text_arg(description, "description", 16000) if description else ""
            if published is not None:
                patch["published"] = parse_date(published).isoformat()
            return {"data": write.update_report(report_id, patch, dry_run, confirm)}
        return execute(run)

    @mcp.tool()
    def create_grouping(
        name: str, context: str, marking_ids: list[str], object_ids: list[str] | None = None,
        description: str = "", dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Create a marked grouping."""
        return execute(lambda: {"data": write.create(
            "grouping", object_ids or [], marking_ids, dry_run, confirm,
            name=text_arg(name, "name", 255), context=text_arg(context, "context", 128),
            description=text_arg(description, "description", 16000) if description else "",
        )})

    @mcp.tool()
    def add_objects_to_container(
        container_id: str, object_ids: list[str], dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Add references to an existing container and return the result for each reference."""
        return execute(lambda: {"data": write.change_objects(container_id, object_ids, False, dry_run, confirm)})

    @mcp.tool()
    def remove_objects_from_container(
        container_id: str, object_ids: list[str], dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Remove references from an existing container."""
        return execute(lambda: {"data": write.change_objects(container_id, object_ids, True, dry_run, confirm)})

    @mcp.tool()
    def create_note(
        entity_id: str, content: str, marking_ids: list[str],
        dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Create a marked note attached to an entity."""
        return execute(lambda: {"data": write.create(
            "note", [entity_id], marking_ids, dry_run, confirm, content=text_arg(content, "content", 16000),
        )})

    @mcp.tool()
    def create_opinion(
        entity_id: str, opinion: Literal["strongly-disagree", "disagree", "neutral", "agree", "strongly-agree"],
        marking_ids: list[str], explanation: str = "", dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Create a marked STIX opinion attached to an entity."""
        return execute(lambda: {"data": write.create(
            "opinion", [entity_id], marking_ids, dry_run, confirm, opinion=opinion,
            explanation=text_arg(explanation, "explanation", 16000) if explanation else "",
        )})
