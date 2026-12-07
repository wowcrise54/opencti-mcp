from typing import Literal

from opencti_mcp.core.common import execute
from opencti_mcp.core.types import CaseRecord, CaseTasks, IncidentRecord, ObjectPage, ToolResponse
from opencti_mcp.services.cases import CASE_TYPES, CaseService, CaseWriteService


def register_case_tools(mcp, service: CaseService, mutations: CaseWriteService) -> None:
    @mcp.tool()
    def find_related_incidents(incident_id: str, scan_limit: int = 50) -> dict:
        """Find incidents connected directly or through shared indicators and observables."""
        return execute(lambda: service.find_related_incidents(incident_id, scan_limit))

    @mcp.tool()
    def assign_case(
        case_id: str, assignee_id: str, dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Add an OpenCTI user as assignee while preserving existing assignees."""
        return execute(lambda: {"data": mutations.assign_case(case_id, assignee_id, dry_run, confirm)})

    @mcp.tool()
    def create_case_task(
        case_id: str, name: str, marking_ids: list[str], description: str = "",
        due_date: str | None = None, dry_run: bool = True, confirm: bool = False,
        existing_task_id: str | None = None, idempotency_key: str | None = None,
    ) -> dict:
        """Create and link a task, or retry a case link using an existing task ID."""
        return execute(lambda: {"data": mutations.create_case_task(
            case_id, name, description, marking_ids, due_date, dry_run, confirm,
            existing_task_id, idempotency_key,
        )})

    @mcp.tool()
    def create_incident(
        name: str, marking_ids: list[str], description: str = "",
        dry_run: bool = True, confirm: bool = False,
        idempotency_key: str | None = None,
    ) -> dict:
        """Preview or create a marked STIX Incident."""
        return execute(lambda: {"data": mutations.create(
            "Incident", name, description, marking_ids, dry_run, confirm, idempotency_key,
        )})

    @mcp.tool()
    def create_case(
        case_type: Literal["Case-Incident", "Case-Rfi", "Case-Rft"], name: str,
        marking_ids: list[str], description: str = "",
        dry_run: bool = True, confirm: bool = False,
        idempotency_key: str | None = None,
    ) -> dict:
        """Preview or create a marked Incident Response, RFI or Takedown case."""
        return execute(lambda: {"data": mutations.create(
            case_type, name, description, marking_ids, dry_run, confirm, idempotency_key,
        )})

    @mcp.tool()
    def create_rfi(
        name: str, marking_ids: list[str], description: str = "",
        dry_run: bool = True, confirm: bool = False,
        idempotency_key: str | None = None,
    ) -> dict:
        """Preview or create a marked Request for Information case."""
        return execute(lambda: {"data": mutations.create(
            "Case-Rfi", name, description, marking_ids, dry_run, confirm, idempotency_key,
        )})

    @mcp.tool()
    def update_case_status(
        case_id: str, status_id: str, dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Set a status enabled in the target case's workflow."""
        return execute(lambda: {"data": mutations.set_status(
            case_id, status_id, CASE_TYPES, dry_run, confirm,
        )})

    @mcp.tool()
    def update_task_status(
        task_id: str, status_id: str, dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Set a status enabled in the target task's workflow."""
        return execute(lambda: {"data": mutations.set_status(
            task_id, status_id, ("Task",), dry_run, confirm,
        )})

    @mcp.tool()
    def search_incidents(
        search: str | None = None, limit: int = 25, cursor: str | None = None,
    ) -> ToolResponse[ObjectPage[IncidentRecord]]:
        """Search STIX Incident objects with cursor pagination."""
        return execute(lambda: service.search_incidents(search, limit, cursor))

    @mcp.tool()
    def list_cases(
        search: str | None = None,
        case_type: Literal["Case-Incident", "Case-Rfi", "Case-Rft"] | None = None,
        limit: int = 25, cursor: str | None = None,
    ) -> ToolResponse[ObjectPage[CaseRecord]]:
        """Search Incident Response, RFI and Takedown cases."""
        return execute(lambda: service.list_cases(search, case_type, limit, cursor))

    @mcp.tool()
    def get_case(case_id: str) -> ToolResponse[CaseRecord]:
        """Read case metadata and workflow status by ID."""
        return execute(lambda: service.get_case(case_id))

    @mcp.tool()
    def get_case_iocs(case_id: str, limit: int = 25, cursor: str | None = None) -> dict:
        """List indicators and observables directly referenced by a case."""
        return execute(lambda: service.get_case_iocs(case_id, limit, cursor))

    @mcp.tool()
    def get_case_tasks(case_id: str) -> ToolResponse[CaseTasks]:
        """Read the tasks linked to an Incident Response, RFI or Takedown case."""
        return execute(lambda: service.get_case_tasks(case_id))

    @mcp.tool()
    def get_incident_context(
        incident_id: str, limit: int = 25, cursor: str | None = None,
        sighting_cursor: str | None = None,
    ) -> dict:
        """Read incident metadata, references, containers, relationships and sightings."""
        return execute(lambda: service.get_incident_context(incident_id, limit, cursor, sighting_cursor))
