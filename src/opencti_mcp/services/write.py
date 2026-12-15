from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlsplit

from stix2patterns.validator import run_validator

from opencti_mcp.core.common import ToolError, eq, filter_group, summary, unpack_page, validate_page
from opencti_mcp.core.idempotency import IdempotencyStore, PersistentIdempotencyStore
from opencti_mcp.infrastructure.client import OpenCTIClientFactory
from opencti_mcp.infrastructure.graphql import draft_graphql
from opencti_mcp.services.detection import validate_rule
from opencti_mcp.services.intelligence import IntelligenceService

logger = logging.getLogger(__name__)

OBSERVABLE_KEYS = {
    "IPv4-Addr": "IPv4-Addr.value",
    "IPv6-Addr": "IPv6-Addr.value",
    "Domain-Name": "Domain-Name.value",
    "Url": "Url.value",
    "Hostname": "Hostname.value",
    "StixFile": None,
}

LIFECYCLE_HANDLERS = {
    "domain": ("stix_domain_object", "stixDomainObjectEdit"),
    "observable": ("stix_cyber_observable", "stixCyberObservableEdit"),
    "relationship": ("stix_core_relationship", "stixCoreRelationshipEdit"),
}

LIFECYCLE_UPDATES = {
    "update_entity": ({"name", "description", "confidence"}, {"domain"}),
    "update_indicator": ({"pattern", "confidence", "x_opencti_score", "valid_until"}, {"domain"}),
    "update_observable": ({"value", "name", "size", "x_opencti_description", "x_opencti_score"}, {"observable"}),
    "update_relationship": ({"description", "confidence", "start_time", "stop_time"}, {"relationship"}),
    "set_entity_score": ({"x_opencti_score"}, {"domain", "observable"}),
    "set_entity_confidence": ({"confidence"}, {"domain", "relationship"}),
    "revoke_indicator": ({"revoked"}, {"domain"}),
}


ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$")

@dataclass(frozen=True)
class WritePolicy:
    enabled: bool = False
    max_bulk: int = 100

    @classmethod
    def from_env(cls) -> "WritePolicy":
        enabled = (
            os.getenv("OPENCTI_MCP_WRITE_ENABLED", "false").lower()
            == "true"
        )
        max_bulk = int(
            os.getenv("OPENCTI_MCP_MAX_BULK_WRITE", "100")
        )
        if not 1 <= max_bulk <= 500:
            raise ValueError("MAX_BULK_WRITE must be between 1 and 500")

        return cls(enabled=enabled, max_bulk=max_bulk)

class WriteService:
    def __init__(
        self,
        factory: OpenCTIClientFactory,
        policy: WritePolicy | None = None,
    ):
        self.factory = factory
        self.policy = policy or WritePolicy()
        path = os.getenv("OPENCTI_MCP_IDEMPOTENCY_DB")
        from opencti_mcp.infrastructure.workflow_store import WorkflowStore
        self.workflow_store = WorkflowStore.from_factory(factory)
        self.idempotency = IdempotencyStore()
        if path:
            settings = factory.settings
            namespace = hashlib.sha256(f"{settings.url}\0{settings.token}".encode()).hexdigest()
            self.idempotency = PersistentIdempotencyStore(path, namespace)

    def commit_draft(self, draft_id: str, dry_run: bool, confirm: bool,
                     publication_plan_id: str | None = None) -> dict:
        draft_id = self._validate_id(draft_id)
        self._authorize(dry_run, confirm)
        from opencti_mcp.services.draft_publication import DraftPublicationService, strict_publication
        guard = None
        if strict_publication():
            guard = DraftPublicationService(self.factory, self.workflow_store)
            if not dry_run:
                previous = self.workflow_store.existing_commit(draft_id)
                if previous is not None:
                    return previous
            if not publication_plan_id:
                raise ToolError("PUBLICATION_PLAN_REQUIRED", "Prepare and approve a publication plan")
            guard.verify_plan(draft_id, publication_plan_id)
        if dry_run:
            return {"status": "dry_run", "draft_id": draft_id, "strict_guard_checked": guard is not None}
        api = self.factory.create()
        state = api.query("""
            query CheckPublication($id: String!) {
                draftWorkspace(id: $id) {
                    id draft_status processingCount
                    objectsCount { totalCount reviewsCount relationshipsCount sightingsCount }
                }
                entities: draftWorkspaceEntities(draftId: $id, first: 1) { pageInfo { globalCount } }
                relationships: draftWorkspaceRelationships(draftId: $id, first: 1) { pageInfo { globalCount } }
                sightings: draftWorkspaceSightingRelationships(draftId: $id, first: 1) { pageInfo { globalCount } }
            }
        """, {"id": draft_id})["data"]
        workspace = state["draftWorkspace"]
        if not workspace or workspace.get("draft_status") != "open":
            raise ToolError("DRAFT_NOT_OPEN", "The requested draft is unavailable or closed")
        if workspace.get("processingCount") != 0:
            raise ToolError("PROCESSING_PENDING", "Wait for draft processing to finish")
        counts = workspace.get("objectsCount") or {}
        if not counts.get("totalCount"):
            raise ToolError("NO_CHANGES", "The draft has no changes to publish")
        for section, key in (("entities", "reviewsCount"), ("relationships", "relationshipsCount"),
                             ("sightings", "sightingsCount")):
            visible = ((state.get(section) or {}).get("pageInfo") or {}).get("globalCount")
            if type(visible) is not int or visible != counts.get(key):
                raise ToolError("DRAFT_INCOMPLETE", f"Visible {section} do not match the draft change count")

        def submit():
            result = api.query(
                """mutation CommitDraft($id: ID!) {
                    draftWorkspaceValidate(id: $id) { id status }
                }""",
                {"id": workspace["id"]},
            )
            work = result["data"]["draftWorkspaceValidate"]
            if not work or not work.get("id"):
                raise ToolError("UNCONFIRMED", "OpenCTI did not return a validation job")
            return {"status": "submitted", "draft_id": workspace["id"], "work": work}

        if guard is not None:
            # Recheck after the legacy platform readiness checks. This cannot
            # eliminate races with OpenCTI UI or other upstream clients.
            guard.verify_plan(draft_id, publication_plan_id)
            self.workflow_store.claim_commit(draft_id, publication_plan_id)
            result = submit()
            self.workflow_store.finish_commit(draft_id, result)
            return result
        return self.idempotency.run("commit_draft", workspace["id"], (), submit)

    def discard_draft(self, draft_id: str, dry_run: bool, confirm: bool) -> dict:
        draft_id = self._validate_id(draft_id)
        self._authorize(dry_run, confirm)
        if dry_run:
            return {"status": "dry_run", "draft_id": draft_id}
        result = self.factory.create().query(
            "mutation DiscardDraft($id: ID!) { draftWorkspaceDelete(id: $id) }",
            {"id": draft_id},
        )
        deleted = result["data"]["draftWorkspaceDelete"]
        if not deleted:
            raise ToolError("UNCONFIRMED", "OpenCTI did not confirm draft deletion")
        return {"status": "deleted", "draft_id": deleted}

    def delete_entities(self, entity_ids: list[str], dry_run: bool, confirm: bool) -> dict:
        if not 1 <= len(entity_ids) <= self.policy.max_bulk:
            raise ToolError("BATCH_LIMIT", "Invalid bulk write size")
        ids = list(dict.fromkeys(self._validate_id(item) for item in entity_ids))
        self._authorize(dry_run, confirm)
        if dry_run:
            return {"status": "dry_run", "entity_ids": ids}
        client = self.factory.create()
        items = []
        for entity_id in ids:
            try:
                result = client.query(
                    "mutation DeleteEntity($id: ID!) { stixCoreObjectEdit(id: $id) { delete } }",
                    {"id": entity_id},
                )
                deleted = (result["data"]["stixCoreObjectEdit"] or {}).get("delete")
                items.append({"id": entity_id, "status": "deleted" if deleted else "unconfirmed"})
            except Exception:
                logger.error("Entity deletion unconfirmed for entity_id=%s", entity_id)
                items.append({"id": entity_id, "status": "unconfirmed"})
        return {"items": items, "complete": all(item["status"] == "deleted" for item in items)}

    def _draft_graphql(self, draft_id: str, query: str, variables: dict) -> dict:
        return draft_graphql(self.factory.settings, draft_id, query, variables)

    def enrich_draft_observables(
        self, draft_id: str, connector: str, dry_run: bool = True, confirm: bool = False,
        ip_only: bool = False, domain_only: bool = False, all_types: bool = False,
        observable_ids: list[str] | None = None,
    ) -> dict:
        self._authorize(dry_run, confirm)
        if sum((ip_only, domain_only, all_types)) > 1:
            raise ToolError("INVALID_ARGUMENTS", "ip_only, domain_only and all_types are mutually exclusive")
        if domain_only:
            allowed = {"Domain-Name"}
        elif ip_only:
            allowed = {"IPv4-Addr", "IPv6-Addr"}
        else:
            allowed = {"Domain-Name", "IPv4-Addr", "IPv6-Addr"}
        draft_id = self._validate_id(draft_id)
        connector = self._validate_text(connector)
        requested = None
        if observable_ids is not None:
            if not observable_ids:
                raise ToolError("INVALID_ARGUMENT", "Expected at least one observable ID")
            requested = {self._validate_id(item) for item in observable_ids}
            if len(requested) > self.policy.max_bulk:
                raise ToolError("BULK_LIMIT", f"Expected at most {self.policy.max_bulk} observable IDs per batch")
        selected = {}
        cursor = None
        seen_cursors = set()
        for _ in range(50):
            data = self._draft_graphql(draft_id, """
                query ($draft: String!, $after: ID) {
                  draftWorkspace(id: $draft) { id draft_status }
                  draftWorkspaceEntities(draftId: $draft, first: 100, after: $after) {
                    pageInfo { hasNextPage endCursor }
                    edges { node { id entity_type draftVersion { draft_operation }
                      ... on StixCyberObservable { observableId: id observable_value x_opencti_score }
                       ... on StixFile { hashes { algorithm hash } }
                       standard_id
                    } }
                  }
                }
            """, {"draft": draft_id, "after": cursor})
            workspace = data.get("draftWorkspace") or {}
            if workspace.get("id") != draft_id or workspace.get("draft_status") != "open":
                raise ToolError("DRAFT_NOT_OPEN", "The requested draft is not open or not accessible")
            page = data["draftWorkspaceEntities"]
            for edge in page["edges"]:
                node = edge["node"]
                operation = (node.get("draftVersion") or {}).get("draft_operation")
                if requested is not None and (node["id"] not in requested or not operation):
                    continue
                if ((node.get("observableId") if all_types else node["entity_type"] in allowed)
                        and operation not in {"delete", "delete_linked"}):
                    selected[node["id"]] = node
            if not page["pageInfo"]["hasNextPage"]:
                break
            cursor = page["pageInfo"]["endCursor"]
            if not cursor or cursor in seen_cursors:
                raise ToolError("INVALID_PAGINATION", "OpenCTI did not advance the draft cursor")
            seen_cursors.add(cursor)
        else:
            raise ToolError("DRAFT_TOO_LARGE", "Draft exceeds the enrichment scan limit")

        if requested is not None and requested - selected.keys():
            raise ToolError("DRAFT_OBSERVABLE_NOT_FOUND", "Some requested IDs have no eligible change in the draft")

        by_type = {}
        for kind in sorted({node["entity_type"] for node in selected.values()}):
            available = self._draft_graphql(draft_id, """
                query ($type: String!) { enrichmentConnectors(type: $type) { id name active } }
            """, {"type": kind})["enrichmentConnectors"]
            matches = {item["id"] for item in available if item["active"] and connector in (item["name"], item["id"])}
            if len(matches) > 1:
                raise ToolError("AMBIGUOUS_CONNECTOR", "Use the exact connector ID")
            by_type[kind] = next(iter(matches), None)

        items = [{"observable_id": node["id"], "type": node["entity_type"],
                  "value": node.get("observable_value"), "connector_id": by_type[node["entity_type"]],
                  "score_before": node.get("x_opencti_score"), "standard_id": node.get("standard_id"),
                  "hashes_before": node.get("hashes") or [],
                  "status": "planned" if by_type[node["entity_type"]] else "unsupported"}
                 for node in selected.values()]
        planned = sum(item["status"] == "planned" for item in items)
        if not dry_run and planned > self.policy.max_bulk:
            raise ToolError("BULK_LIMIT", f"Use batches of at most {self.policy.max_bulk} jobs with observable_ids")
        if not dry_run:
            for item in items:
                if item["status"] != "planned":
                    continue
                job_id = None
                if self.workflow_store:
                    job, created = self.workflow_store.reserve_job(draft_id, item)
                    job_id = job["job_id"]
                    item["job_id"] = job_id
                    if not created:
                        item.update(status="queued" if job.get("work_id") else "unconfirmed",
                                    work_id=job.get("work_id"), replayed=True)
                        continue
                try:
                    data = self._draft_graphql(draft_id, """
                        mutation ($id: ID!, $connector: ID!) {
                          stixCoreObjectEdit(id: $id) { askEnrichment(connectorId: $connector) { id } }
                        }
                    """, {"id": item["observable_id"], "connector": item["connector_id"]})
                    work = (data.get("stixCoreObjectEdit") or {}).get("askEnrichment") or {}
                    if self.workflow_store:
                        self.workflow_store.finish_submission(job_id, work.get("id"))
                    if work.get("id"):
                        item.update(status="queued", work_id=work["id"])
                    else:
                        item["status"] = "unconfirmed"
                except Exception as error:
                    # A timed-out mutation may already be queued; never retry it blindly.
                    logger.warning("Draft enrichment submission unconfirmed: %s", type(error).__name__)
                    item["status"] = "unconfirmed"
                    if isinstance(error, ToolError) and error.code == "DRAFT_LOCKED":
                        item["error_code"] = error.code
        return {"draft_id": draft_id, "connector": connector, "dry_run": dry_run,
                "max_bulk": self.policy.max_bulk,
                "counts": {state: sum(item["status"] == state for item in items)
                           for state in ("planned", "unsupported", "queued", "unconfirmed")}, "items": items}

    def _authorize(self, dry_run: bool, confirm: bool) -> None:
        if dry_run:
            return
        if not self.policy.enabled:
            raise ToolError(
                "WRITE_DISABLED",
                "OpenCTI write operations are disabled",
            )
        if not confirm:
            raise ToolError(
                "CONFIRMATION_REQUIRED",
                "Set confirm=true to execute the mutation",
            )

    def create_draft_workspace(
        self, name: str, dry_run: bool, confirm: bool, idempotency_key: str | None = None,
    ) -> dict:
        name = self._validate_text(name)
        if idempotency_key is not None:
            idempotency_key = self._validate_text(idempotency_key, 128)
        self._authorize(dry_run, confirm)
        if dry_run:
            return {"status": "dry_run", "name": name}

        def create():
            draft_id = self._create_draft(self.factory.create(), name)
            return {"status": "created", "name": name, "draft_id": draft_id}

        return self.idempotency.run("create_draft_workspace", idempotency_key, (name,), create)

    def _draft_metadata_patch(self, name: str | None, description: str | None) -> list[dict]:
        patch = []
        if name is not None:
            patch.append({"key": "name", "value": [self._validate_text(name)]})
        if description is not None:
            if len(description) > 16000:
                raise ToolError("INVALID_ARGUMENT", "Description exceeds 16000 characters")
            patch.append({"key": "description", "value": [description]})
        if not patch:
            raise ToolError("INVALID_ARGUMENT", "Supply a name or description")
        return patch

    def update_draft_workspace(
        self, draft_id: str, name: str | None, description: str | None,
        dry_run: bool, confirm: bool,
    ) -> dict:
        draft_id = self._validate_id(draft_id)
        patch = self._draft_metadata_patch(name, description)
        self._authorize(dry_run, confirm)
        if dry_run:
            return {"status": "dry_run", "draft_id": draft_id, "patch": patch}
        result = self.factory.create().query("""
            mutation UpdateDraft($id: ID!, $input: [EditInput!]!) {
                draftWorkspaceFieldPatch(id: $id, input: $input) { id name description }
            }
        """, {"id": draft_id, "input": patch})["data"]["draftWorkspaceFieldPatch"]
        if not result or result.get("id") != draft_id:
            raise ToolError("UNCONFIRMED", "OpenCTI did not confirm the requested draft update")
        return result

    @staticmethod
    def _create_draft(api, name: str) -> str:
        draft = api.query("""
            mutation CreateDraft($input: DraftWorkspaceAddInput!) {
                draftWorkspaceAdd(input: $input) { id }
            }
        """, {"input": {"name": name}})["data"].get("draftWorkspaceAdd")
        if not draft or not draft.get("id"):
            raise ToolError("UNCONFIRMED", "OpenCTI did not confirm draft creation")
        return draft["id"]

    def prepare_incident_ioc_draft(
        self, title: str, source_reference: str, items: list[dict], marking_ids: list[str],
        dry_run: bool, confirm: bool,
    ) -> dict:
        title = self._validate_text(title)
        source_reference = self._validate_text(source_reference, 1024)
        marking_ids = self._validate_markings(marking_ids)
        if not 1 <= len(items) <= self.policy.max_bulk:
            raise ToolError("INVALID_ARGUMENT", f"Expected 1 to {self.policy.max_bulk} IOCs")
        unique = {}
        for item in items:
            observable_type = item["observable_type"]
            value = self._validate_observable(observable_type, item["value"])
            unique[observable_type, value] = None

        self._authorize(dry_run, confirm)
        api = self.factory.create()
        self._verify_markings(api, marking_ids)
        intelligence = IntelligenceService(self.factory)
        plan = []
        for observable_type, value in unique:
            matches = intelligence._find_observable(api, value, observable_type)
            existing_ids = [item["id"] for item in matches["items"]]
            if matches["has_more_matches"] or len(existing_ids) > 1:
                raise ToolError("AMBIGUOUS_IOC", "More than one observable matches an IOC")
            plan.append({"observable_type": observable_type, "value": value,
                         "existing_id": next(iter(existing_ids), None)})
        result = {"title": title, "source_reference": source_reference, "items": plan}
        if dry_run:
            return {**result, "status": "dry_run"}

        draft_id = self._create_draft(api, title)
        result["draft_id"] = draft_id
        suffix = f" [{draft_id}]"
        object_ids = []
        try:
            for entry in plan:
                entity_id = entry["existing_id"]
                if entity_id is None:
                    entity_id = self._create_draft_observable(
                        draft_id, entry["observable_type"], entry["value"], marking_ids,
                    )["id"]
                entry["observable_id"] = entity_id
                object_ids.append(entity_id)

            data = self._draft_graphql(draft_id, """
                mutation DraftGrouping($input: GroupingAddInput!) {
                    groupingAdd(input: $input) { id }
                }
            """, {"input": {
                "name": title[:255 - len(suffix)] + suffix,
                "context": "suspicious-activity",
                "description": source_reference,
                "objects": object_ids,
                "objectMarking": marking_ids,
                "update": False,
            }})
            grouping_id = data["groupingAdd"]["id"]
            if not grouping_id:
                raise ToolError("UNCONFIRMED", "OpenCTI did not confirm grouping creation")
        except Exception as exc:
            logger.warning("Incident draft preparation interrupted: %s", type(exc).__name__)
            return {**result, "status": "incomplete",
                    "message": "Review this draft before retrying. An unconfirmed write may have succeeded."}
        return {**result, "status": "prepared", "grouping_id": grouping_id}

    @staticmethod
    def _validate_id(value: str) -> str:
        if not isinstance(value, str) or not ID_PATTERN.fullmatch(value):
            raise ToolError("INVALID_ID", "Invalid OpenCTI identifier")
        return value

    @staticmethod
    def _validate_markings(marking_ids: list[str]) -> list[str]:
        if not isinstance(marking_ids, list) or not marking_ids:
            raise ToolError(
                "INVALID_MARKINGS",
                "At least one marking definition ID is required",
            )
        return list(dict.fromkeys(
            WriteService._validate_id(item)
            for item in marking_ids
        ))

    @staticmethod
    def _validate_text(value: str, maximum: int = 255) -> str:
        if not isinstance(value, str):
            raise ToolError("INVALID_VALUE", "Expected a string")
        value = value.strip()
        if not value or len(value) > maximum:
            raise ToolError(
                "INVALID_VALUE",
                f"String length must be between 1 and {maximum}",
            )
        return value

    @staticmethod
    def _validate_score(score: int) -> int:
        if isinstance(score, bool) or not isinstance(score, int):
            raise ToolError("INVALID_SCORE", "Score must be an integer")
        if not 0 <= score <= 100:
            raise ToolError("INVALID_SCORE", "Score must be 0..100")
        return score

    @staticmethod
    def _parse_datetime(value: str | None) -> datetime | None:
        if value is None:
            return None
        try:
            parsed = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )
        except (ValueError, AttributeError) as exc:
            raise ToolError(
                "INVALID_DATE",
                "Expected an ISO 8601 date-time",
            ) from exc

        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ToolError(
                "INVALID_DATE",
                "Date-time must include a timezone",
            )
        return parsed

    def _verify_markings(self, api, marking_ids: list[str]) -> None:
        for marking_id in marking_ids:
            if api.marking_definition.read(id=marking_id) is None:
                raise ToolError(
                    "MARKING_NOT_FOUND",
                    f"Marking definition not found: {marking_id}",
                )

    @staticmethod
    def _result(result: dict | None, operation: str) -> dict:
        if not isinstance(result, dict) or not result.get("id"):
            raise ToolError(
                "EMPTY_RESULT",
                "OpenCTI returned no entity identifier",
            )

        logger.info(
            "opencti_write operation=%s entity_id=%s",
            operation,
            result["id"],
        )

        return {
            "status": "submitted",
            "operation": operation,
            "id": result["id"],
            "standard_id": result.get("standard_id"),
            "entity_type": result.get("entity_type"),
        }

    @staticmethod
    def _validate_observable(
        observable_type: str,
        value: str,
    ) -> str:
        value = WriteService._validate_text(value, 2048)

        if observable_type in {"IPv4-Addr", "IPv6-Addr"}:
            try:
                address = ipaddress.ip_address(value)
            except ValueError as exc:
                raise ToolError(
                    "INVALID_IOC", "Invalid IP address"
                ) from exc

            expected_version = (
                4 if observable_type == "IPv4-Addr" else 6
            )
            if address.version != expected_version:
                raise ToolError(
                    "INVALID_IOC", "Incorrect IP address version"
                )
            return str(address)

        if observable_type in {"Domain-Name", "Hostname"}:
            value = value.rstrip(".").lower()
            try:
                value = value.encode("idna").decode("ascii")
            except UnicodeError as exc:
                raise ToolError(
                    "INVALID_IOC", "Invalid domain encoding"
                ) from exc

            if len(value) > 253 or not all(
                re.fullmatch(
                    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
                    part,
                )
                for part in value.split(".")
            ):
                raise ToolError("INVALID_IOC", "Invalid domain")

            if observable_type == "Domain-Name" and "." not in value:
                raise ToolError(
                    "INVALID_IOC", "Expected a qualified domain name"
                )
            return value

        if observable_type == "Url":
            try:
                parsed = urlsplit(value)
                hostname = parsed.hostname
                port = parsed.port
            except ValueError as exc:
                raise ToolError("INVALID_IOC", "Invalid URL") from exc

            if (
                parsed.scheme.lower() not in {"http", "https"}
                or not hostname
                or parsed.username is not None
                or parsed.password is not None
            ):
                raise ToolError(
                    "INVALID_IOC",
                    "Expected an HTTP(S) URL without credentials",
                )
            return value

        if observable_type == "StixFile":
            if not re.fullmatch(r"[a-fA-F0-9]{64}", value):
                raise ToolError(
                    "INVALID_IOC",
                    "StixFile currently accepts SHA-256 hashes",
                )
            return value.lower()

        raise ToolError(
            "UNSUPPORTED_TYPE",
            f"Unsupported observable type: {observable_type}",
        )

    def create_indicator(
        self,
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
        *,
        draft_id: str | None = None,
        stix_version: str = "2.1",
        pattern_type: str = "stix",
    ) -> dict:
        if draft_id is not None:
            draft_id = self._validate_id(draft_id)
        name = self._validate_text(name)
        pattern = self._validate_text(pattern, 8192)
        score = self._validate_score(score)
        confidence = self._validate_score(confidence)
        marking_ids = self._validate_markings(marking_ids)

        if main_observable_type not in OBSERVABLE_KEYS:
            raise ToolError(
                "UNSUPPORTED_TYPE",
                "Unsupported main observable type",
            )

        pattern_type = self._validate_text(pattern_type, 64).lower()
        if pattern_type not in {"stix", "sigma"}:
            raise ToolError("UNSUPPORTED_TYPE", "Indicator creation supports STIX and Sigma patterns")
        if pattern_type == "sigma":
            if not validate_rule(pattern, "sigma")["data"]["valid"]:
                raise ToolError("INVALID_SIGMA_PATTERN", "Invalid Sigma rule structure")
        else:
            if stix_version not in {"2.0", "2.1"}:
                raise ToolError("INVALID_ARGUMENT", "Expected STIX pattern version 2.0 or 2.1")
            errors = run_validator(pattern, stix_version=stix_version)
            if errors:
                raise ToolError(
                    "INVALID_STIX_PATTERN",
                    str(errors[0])[:300],
                )

            expected_type = (
                "file" if main_observable_type == "StixFile"
                else main_observable_type.lower()
            )
            if not re.search(
                rf"(?<![\w-]){re.escape(expected_type)}\s*:",
                pattern,
                flags=re.IGNORECASE,
            ):
                raise ToolError(
                    "PATTERN_TYPE_MISMATCH",
                    "Pattern does not contain the selected observable type",
                )

        start = self._parse_datetime(valid_from)
        end = self._parse_datetime(valid_until)
        if start and end and end <= start:
            raise ToolError(
                "INVALID_DATE",
                "valid_until must be later than valid_from",
            )

        self._authorize(dry_run, confirm)

        if dry_run:
            return {
                "status": "dry_run",
                "operation": "create_indicator",
                "name": name,
                "main_observable_type": main_observable_type,
                "marking_ids": marking_ids,
                "validated": True,
                "pattern_type": pattern_type,
                "pattern_version": stix_version if pattern_type == "stix" else None,
                **({"draft_id": draft_id} if draft_id is not None else {}),
            }

        inputs = dict(
            name=name,
            description=description,
            pattern_type=pattern_type,
            pattern_version=stix_version if pattern_type == "stix" else None,
            pattern=pattern,
            x_opencti_main_observable_type=main_observable_type,
            x_opencti_score=score,
            confidence=confidence,
            valid_from=valid_from,
            valid_until=valid_until,
            objectMarking=marking_ids,
            x_opencti_create_observables=False,
            update=False,
        )
        if draft_id is not None:
            return self._create_draft_object(
                draft_id, "indicatorAdd", "IndicatorAddInput", inputs,
            )
        api = self.factory.create()
        self._verify_markings(api, marking_ids)
        result = api.indicator.create(**inputs)
        return self._result(result, "create_indicator")

    def create_observable(
        self,
        observable_type: str,
        value: str,
        marking_ids: list[str],
        description: str = "",
        score: int = 50,
        dry_run: bool = True,
        confirm: bool = False,
        draft_id: str | None = None,
    ) -> dict:
        if observable_type not in OBSERVABLE_KEYS:
            raise ToolError(
                "UNSUPPORTED_TYPE",
                "Unsupported observable type",
            )

        value = self._validate_observable(observable_type, value)
        score = self._validate_score(score)
        marking_ids = self._validate_markings(marking_ids)
        if draft_id is not None:
            draft_id = self._validate_id(draft_id)
        self._authorize(dry_run, confirm)

        if dry_run:
            return {
                "status": "dry_run",
                "operation": "create_observable",
                "observable_type": observable_type,
                "value": value,
                "marking_ids": marking_ids,
                **({"draft_id": draft_id} if draft_id is not None else {}),
            }

        api = self.factory.create()
        self._verify_markings(api, marking_ids)

        if draft_id is not None:
            self._require_open_draft(draft_id)
            return self._create_draft_observable(draft_id, observable_type, value, marking_ids, description, score)
        return self._create_observable(api, observable_type, value, marking_ids, description, score)

    def stage_draft_observables(
        self, draft_id: str, items: list[dict], marking_ids: list[str], idempotency_key: str,
        dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        self._authorize(dry_run, confirm)
        if not 1 <= len(items) <= self.policy.max_bulk:
            raise ToolError("BULK_LIMIT", f"Expected 1 to {self.policy.max_bulk} observables")
        draft_id = self._validate_id(draft_id)
        markings = self._validate_markings(marking_ids)
        key = self._validate_text(idempotency_key, 128)
        plan = {}
        for item in items:
            kind = item["observable_type"]
            value = self._validate_observable(kind, item["value"])
            description = item.get("description", "").strip()
            if len(description) > 4000:
                raise ToolError("INVALID_ARGUMENT", "Expected descriptions of at most 4000 characters")
            if (kind, value) in plan:
                raise ToolError("INVALID_ARGUMENT", "Duplicate normalized observables in the batch")
            plan[kind, value] = description

        def stage():
            self._require_open_draft(draft_id)
            self._verify_markings(self.factory.create(), markings)
            existing = {}
            cursor, seen = None, set()
            for _ in range(50):
                page = self._draft_graphql(draft_id, """
                    query StagedObservables($id: String!, $after: ID) {
                        draftWorkspaceEntities(draftId: $id, first: 100, after: $after) {
                            edges { node {
                                id standard_id entity_type draftVersion { draft_operation }
                                ... on StixCyberObservable { observable_value }
                                ... on StixFile { hashes { algorithm hash } }
                            } }
                            pageInfo { hasNextPage endCursor }
                        }
                    }
                """, {"id": draft_id, "after": cursor})["draftWorkspaceEntities"]
                for edge in page["edges"]:
                    row = edge["node"]
                    kind = row["entity_type"]
                    values = [row.get("observable_value")]
                    if kind == "StixFile":
                        values = [h["hash"] for h in row.get("hashes") or []
                                  if h.get("algorithm", "").upper() == "SHA-256"]
                    for value in filter(None, values):
                        try:
                            identity = kind, self._validate_observable(kind, value)
                        except ToolError:
                            continue
                        if identity in plan:
                            existing.setdefault(identity, []).append(row)
                if not page["pageInfo"]["hasNextPage"]:
                    break
                cursor = page["pageInfo"]["endCursor"]
                if not cursor or cursor in seen:
                    raise ToolError("INVALID_PAGINATION", "Draft cursor failed to advance")
                seen.add(cursor)
            else:
                raise ToolError("DRAFT_TOO_LARGE", "Draft exceeds the 5000-entity scan limit")

            outcomes = []
            halted = False
            for (kind, value), description in plan.items():
                item = {"type": kind, "value": value}
                matches = existing.get((kind, value), [])
                if matches:
                    node = matches[0]
                    operation = (node.get("draftVersion") or {}).get("draft_operation")
                    status = "already_staged" if len(matches) == 1 and operation in {"create", "update"} else "conflict"
                    item.update(status=status, id=node["id"], standard_id=node.get("standard_id"))
                elif dry_run or halted:
                    item["status"] = "planned" if dry_run else "not_attempted"
                else:
                    try:
                        item.update(self._create_draft_observable(draft_id, kind, value, markings, description, 0))
                    except Exception as error:
                        logger.warning("Draft staging write unconfirmed: %s", type(error).__name__)
                        item["status"] = "unconfirmed"
                        if isinstance(error, ToolError):
                            item["error_code"] = error.code
                        halted = True
                outcomes.append(item)
            return {"draft_id": draft_id, "dry_run": dry_run, "max_bulk": self.policy.max_bulk,
                    "counts": dict(Counter(item["status"] for item in outcomes)), "items": outcomes}

        if dry_run:
            return stage()
        return self.idempotency.run("stage_draft_observables", key,
                                    (draft_id, tuple(markings), tuple(plan.items())), stage)

    def _create_draft_observable(
        self, draft_id: str, observable_type: str, value: str, marking_ids: list[str],
        description: str | None = None, score: int | None = None,
    ) -> dict:
        key = observable_type.replace("-", "")
        inputs = {"value": value}
        if observable_type == "StixFile":
            inputs = {"hashes": [{"algorithm": "SHA-256", "hash": value}]}
        data = self._draft_graphql(draft_id, f"""
            mutation DraftObservable($type: String!, $observable: {key}AddInput,
                $markings: [String], $description: String, $score: Int) {{
                stixCyberObservableAdd(type: $type, {key}: $observable,
                    objectMarking: $markings, x_opencti_description: $description,
                    x_opencti_score: $score, update: false, createIndicator: false)
                {{ id standard_id entity_type }}
            }}
        """, {"type": observable_type, "observable": inputs, "markings": marking_ids,
              "description": description, "score": score})
        return {**self._result(data.get("stixCyberObservableAdd"), "create_observable"), "draft_id": draft_id}

    def _create_observable(
        self, api, observable_type: str, value: str, marking_ids: list[str],
        description: str = "", score: int = 50,
    ) -> dict:
        arguments = {
            "objectMarking": marking_ids,
            "x_opencti_score": score,
            "update": False,
            "createIndicator": False,
        }

        if observable_type == "StixFile":
            arguments["observableData"] = {
                "type": "file",
                "hashes": {"SHA-256": value},
                "x_opencti_description": description,
            }
        else:
            arguments.update({
                "simple_observable_key":
                    OBSERVABLE_KEYS[observable_type],
                "simple_observable_value": value,
                "simple_observable_description": description,
            })

        result = api.stix_cyber_observable.create(**arguments)
        return self._result(result, "create_observable")

    def create_relationship(
        self,
        from_id: str,
        to_id: str,
        relationship_type: str,
        marking_ids: list[str],
        description: str = "",
        confidence: int = 50,
        dry_run: bool = True,
        confirm: bool = False,
        *,
        draft_id: str | None = None,
    ) -> dict:
        if draft_id is not None:
            draft_id = self._validate_id(draft_id)
        from_id = self._validate_id(from_id)
        to_id = self._validate_id(to_id)
        marking_ids = self._validate_markings(marking_ids)
        confidence = self._validate_score(confidence)

        if from_id == to_id:
            raise ToolError(
                "INVALID_RELATIONSHIP",
                "Source and target cannot be identical",
            )

        if not re.fullmatch(
            r"[a-z][a-z0-9-]{0,79}", relationship_type
        ):
            raise ToolError(
                "INVALID_RELATIONSHIP",
                "Invalid relationship type",
            )

        self._authorize(dry_run, confirm)

        if dry_run:
            return {
                "status": "dry_run",
                "operation": "create_relationship",
                "from_id": from_id,
                "to_id": to_id,
                "relationship_type": relationship_type,
                "marking_ids": marking_ids,
                **({"draft_id": draft_id} if draft_id is not None else {}),
            }

        if draft_id is not None:
            return self._create_draft_object(
                draft_id, "stixCoreRelationshipAdd", "StixCoreRelationshipAddInput",
                {"fromId": from_id, "toId": to_id, "relationship_type": relationship_type,
                 "description": description, "confidence": confidence,
                 "objectMarking": marking_ids, "update": False},
            )

        api = self.factory.create()
        self._verify_markings(api, marking_ids)

        for entity_id in (from_id, to_id):
            if api.stix_core_object.read(
                id=entity_id,
                customAttributes="id",
            ) is None:
                raise ToolError(
                    "ENTITY_NOT_FOUND",
                    f"Entity not found: {entity_id}",
                )

        existing = api.stix_core_relationship.read(
            fromId=from_id,
            toId=to_id,
            relationship_type=relationship_type,
        )
        if existing:
            return {
                "status": "already_exists",
                "operation": "create_relationship",
                "id": existing["id"],
            }

        result = api.stix_core_relationship.create(
            fromId=from_id,
            toId=to_id,
            relationship_type=relationship_type,
            description=description,
            confidence=confidence,
            objectMarking=marking_ids,
            update=False,
        )

        return self._result(result, "create_relationship")

    def update_draft_entity(
        self, draft_id: str, entity_id: str, name: str | None, description: str | None,
        dry_run: bool, confirm: bool,
    ) -> dict:
        draft_id = self._validate_id(draft_id)
        entity_id = self._validate_id(entity_id)
        patch = self._draft_metadata_patch(name, description)
        self._authorize(dry_run, confirm)
        if dry_run:
            return {"status": "dry_run", "draft_id": draft_id, "id": entity_id, "patch": patch}
        self._require_open_draft(draft_id)
        target = self._draft_graphql(draft_id, """
            query DraftEntity($id: String!) {
                stixCoreObject(id: $id) { id parent_types draftVersion { draft_operation } }
            }
        """, {"id": entity_id}).get("stixCoreObject") or {}
        operation = (target.get("draftVersion") or {}).get("draft_operation")
        if operation not in {"create", "update", "update_linked"}:
            raise ToolError("NOT_IN_DRAFT", "The object has no editable change in this draft")
        if "Stix-Domain-Object" not in target.get("parent_types", []):
            raise ToolError("UNSUPPORTED_TYPE", "Name and description edits require a STIX domain object")
        result = self._draft_graphql(draft_id, """
            mutation UpdateDraftEntity($id: ID!, $input: [EditInput!]!) {
                stixDomainObjectEdit(id: $id) {
                    fieldPatch(input: $input) { id standard_id entity_type }
                }
            }
        """, {"id": target["id"], "input": patch})
        updated = (result.get("stixDomainObjectEdit") or {}).get("fieldPatch")
        return {**self._result(updated, "update_draft_entity"), "draft_id": draft_id}

    def remove_draft_entity(
        self, draft_id: str, entity_id: str, dry_run: bool, confirm: bool,
        kind: str = "entity",
    ) -> dict:
        draft_id = self._validate_id(draft_id)
        entity_id = self._validate_id(entity_id)
        field = {
            "entity": "stixCoreObjectEdit",
            "relationship": "stixCoreRelationshipEdit",
            "sighting": "stixSightingRelationshipEdit",
        }.get(kind)
        if field is None:
            raise ToolError("INVALID_ARGUMENT", "Unsupported draft object kind")
        self._authorize(dry_run, confirm)
        plan = {"draft_id": draft_id, "id": entity_id, "kind": kind}
        if dry_run:
            return {"status": "dry_run", **plan}
        self._require_open_draft(draft_id)
        result = self._draft_graphql(draft_id, f"""
            mutation RemoveDraftChange($id: ID!) {{
                {field}(id: $id) {{ removeFromDraft }}
            }}
        """, {"id": entity_id})
        removed = (result.get(field) or {}).get("removeFromDraft")
        if not removed:
            raise ToolError("UNCONFIRMED", "OpenCTI did not confirm removal of the draft change")
        return {**plan, "status": "removed", "removed_id": removed}

    def add_entities_to_draft(
        self, draft_id: str, entity_ids: list[str], container_id: str | None,
        dry_run: bool, confirm: bool,
    ) -> dict:
        draft_id = self._validate_id(draft_id)
        if not 1 <= len(entity_ids) <= self.policy.max_bulk:
            raise ToolError("INVALID_ARGUMENT", f"Expected 1 to {self.policy.max_bulk} object IDs")
        targets = list(dict.fromkeys(self._validate_id(value) for value in entity_ids))
        if container_id is not None:
            container_id = self._validate_id(container_id)
        self._authorize(dry_run, confirm)
        plan = {"draft_id": draft_id, "container_id": container_id, "entity_ids": targets}
        if dry_run:
            return {"status": "dry_run", **plan}
        workspace = self._require_open_draft(draft_id)
        container_id = container_id or workspace.get("entity_id")
        if not container_id:
            raise ToolError("CONTAINER_REQUIRED", "Provide a container ID for this standalone draft")
        container = self._draft_graphql(draft_id, """
            query DraftContainer($id: String!) { container(id: $id) { id } }
        """, {"id": container_id}).get("container")
        if not container:
            raise ToolError("NOT_FOUND", "The requested container is unavailable in this draft")
        if container["id"] in targets or container_id in targets:
            raise ToolError("INVALID_ARGUMENT", "A container cannot include itself")
        result = self._draft_graphql(draft_id, """
            mutation AddDraftObjects($id: ID!, $input: StixRefRelationshipsAddInput!) {
                stixCoreObjectEdit(id: $id) { relationsAdd(input: $input) { id } }
            }
        """, {"id": container["id"], "input": {"relationship_type": "object", "toIds": targets}})
        updated = (result.get("stixCoreObjectEdit") or {}).get("relationsAdd")
        if not updated or updated.get("id") != container["id"]:
            raise ToolError("UNCONFIRMED", "OpenCTI did not confirm the container update")
        return {**plan, "status": "staged", "container_id": container["id"]}

    def _require_open_draft(self, draft_id: str) -> dict:
        workspace = self._draft_graphql(draft_id, """
            query CheckDraft($id: String!) {
                draftWorkspace(id: $id) { id draft_status entity_id }
            }
        """, {"id": draft_id}).get("draftWorkspace") or {}
        if workspace.get("id") != draft_id or workspace.get("draft_status") != "open":
            raise ToolError("DRAFT_NOT_OPEN", "The requested draft is unavailable or closed")
        return workspace

    def _create_draft_object(self, draft_id: str, field: str, input_type: str, inputs: dict) -> dict:
        self._require_open_draft(draft_id)
        result = self._draft_graphql(draft_id, f"""
            mutation CreateDraftObject($input: {input_type}!) {{
                {field}(input: $input) {{ id standard_id entity_type }}
            }}
        """, {"input": {key: value for key, value in inputs.items() if value is not None}})
        return {**self._result(result.get(field), field), "draft_id": draft_id}

    def _read_target(self, api, entity_id: str):
        fields = "id entity_type parent_types objectLabel { id }"

        entity = api.stix_core_object.read(
            id=entity_id,
            customAttributes=fields,
        )

        if entity:
            parents = entity.get("parent_types") or []
            if "Stix-Cyber-Observable" in parents:
                return entity, "observable"
            if "Stix-Domain-Object" in parents:
                return entity, "domain"

        relationship = api.stix_core_relationship.read(
            id=entity_id,
            customAttributes=fields,
        )
        if relationship:
            return relationship, "relationship"

        raise ToolError(
            "ENTITY_NOT_FOUND",
            f"Unsupported or missing entity: {entity_id}",
        )

    @staticmethod
    def _get_label(
        api,
        label_name: str,
        create_if_missing: bool,
    ) -> dict:
        filters = filter_group(eq("value", [label_name]))
        label = api.label.read(filters=filters)
        if label is None and create_if_missing:
            label = api.label.create(value=label_name)

        if not label:
            raise ToolError(
                "LABEL_NOT_FOUND",
                "Label does not exist",
            )

        return label

    def _apply_label(
        self,
        api,
        entity_id: str,
        label_id: str,
    ) -> dict:
        target, kind = self._read_target(api, entity_id)

        existing_labels = {
            item["id"]
            for item in (target.get("objectLabel") or [])
        }
        if label_id in existing_labels:
            return {
                "id": entity_id,
                "status": "already_exists",
            }

        handlers = {
            "observable": api.stix_cyber_observable,
            "domain": api.stix_domain_object,
            "relationship": api.stix_core_relationship,
        }

        success = handlers[kind].add_label(
            id=entity_id,
            label_id=label_id,
        )

        if success is not True:
            raise ToolError(
                "LABEL_FAILED",
                "OpenCTI did not confirm label assignment",
            )

        logger.info(
            "opencti_write operation=add_label entity_id=%s",
            entity_id,
        )
        return {"id": entity_id, "status": "applied"}

    def add_label(
        self,
        entity_id: str,
        label_name: str,
        create_if_missing: bool = False,
        dry_run: bool = True,
        confirm: bool = False,
        draft_id: str | None = None,
    ) -> dict:
        entity_id = self._validate_id(entity_id)
        label_name = self._validate_text(label_name, 80)
        if draft_id is not None:
            draft_id = self._validate_id(draft_id)
            if create_if_missing:
                raise ToolError("INVALID_ARGUMENT", "Draft labeling requires an existing label")
        self._authorize(dry_run, confirm)

        if dry_run:
            return {
                "status": "dry_run",
                "operation": "add_label",
                "entity_id": entity_id,
                "label_name": label_name,
                **({"draft_id": draft_id} if draft_id is not None else {}),
            }

        api = self.factory.create()
        if draft_id is not None:
            self._require_open_draft(draft_id)
            return self._add_draft_label(api, draft_id, entity_id, label_name)
        target, _ = self._read_target(api, entity_id)
        label = self._get_label(
            api, label_name, create_if_missing
        )
        return self._apply_label(
            api, entity_id, label["id"]
        )

    def _add_draft_label(self, api, draft_id: str, entity_id: str, label_name: str) -> dict:
        target = self._draft_graphql(draft_id, """
            query DraftLabelTarget($id: String!) {
                stixCoreObject(id: $id) {
                    id parent_types objectLabel { id }
                    draftVersion { draft_operation }
                }
            }
        """, {"id": entity_id}).get("stixCoreObject") or {}
        operation = (target.get("draftVersion") or {}).get("draft_operation")
        if operation not in {"create", "update", "update_linked"}:
            raise ToolError("NOT_IN_DRAFT", "The object has no editable change in this draft")
        parents = target.get("parent_types") or []
        if "Stix-Cyber-Observable" in parents:
            edit = "stixCyberObservableEdit"
        elif "Stix-Domain-Object" in parents:
            edit = "stixDomainObjectEdit"
        else:
            raise ToolError("UNSUPPORTED_TYPE", "Draft labeling supports observables and domain objects")
        label = self._get_label(api, label_name, False)
        result = {"id": target["id"], "draft_id": draft_id}
        if any(existing["id"] == label["id"] for existing in target.get("objectLabel") or []):
            return {**result, "status": "already_exists"}
        data = self._draft_graphql(draft_id, f"""
            mutation DraftAddLabel($id: ID!, $input: StixRefRelationshipAddInput!) {{
                {edit}(id: $id) {{ relationAdd(input: $input) {{ id }} }}
            }}
        """, {"id": target["id"], "input": {"toId": label["id"], "relationship_type": "object-label"}})
        self._result((data.get(edit) or {}).get("relationAdd"), "add_label")
        return {**result, "status": "applied"}

    def bulk_label_entities(
        self,
        entity_ids: list[str],
        label_name: str,
        create_if_missing: bool = False,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict:
        if not 1 <= len(entity_ids) <= self.policy.max_bulk:
            raise ToolError("BATCH_LIMIT", "Invalid bulk write size")
        entity_ids = list(dict.fromkeys(self._validate_id(item) for item in entity_ids))
        label_name = self._validate_text(label_name, 80)
        self._authorize(dry_run, confirm)
        if dry_run:
            return {"status": "dry_run", "entity_ids": entity_ids, "label_name": label_name}

        api = self.factory.create()
        for entity_id in entity_ids:
            self._read_target(api, entity_id)
        label = self._get_label(api, label_name, create_if_missing)
        results = []
        for entity_id in entity_ids:
            try:
                results.append(self._apply_label(api, entity_id, label["id"]))
            except Exception:
                logger.error("Bulk label failed for entity_id=%s", entity_id)
                results.append({"id": entity_id, "status": "failed"})
        return {"items": results, "complete": all(item["status"] != "failed" for item in results)}

    def update_fields(
        self, entity_id: str, changes: dict, operation: str, dry_run: bool, confirm: bool,
    ) -> dict:
        entity_id = self._validate_id(entity_id)
        allowed, kinds = LIFECYCLE_UPDATES[operation]
        if not changes or changes.keys() - allowed:
            raise ToolError("INVALID_FIELDS", f"Allowed fields: {', '.join(sorted(allowed))}")
        self._authorize(dry_run, confirm)

        normalized = {}
        for key, value in changes.items():
            if key in {"confidence", "x_opencti_score"}:
                value = self._validate_score(value)
            elif key in {"valid_until", "start_time", "stop_time"}:
                if not isinstance(value, str):
                    raise ToolError("INVALID_DATE", "Expected an ISO 8601 date-time")
                value = self._parse_datetime(value).isoformat()
            elif key == "revoked":
                if value is not True:
                    raise ToolError("INVALID_VALUE", "revoked must be true")
            elif key == "size":
                if type(value) is not int or value < 0:
                    raise ToolError("INVALID_VALUE", "size must be a non-negative integer")
            elif key in {"description", "x_opencti_description"} and value == "":
                pass
            else:
                value = self._validate_text(value, {"description": 16000, "x_opencti_description": 16000, "pattern": 8192,
                                                     "value": 2048}.get(key, 255))
            normalized[key] = value

        if {"start_time", "stop_time"} <= normalized.keys():
            if self._parse_datetime(normalized["stop_time"]) < self._parse_datetime(normalized["start_time"]):
                raise ToolError("INVALID_DATE", "stop_time must not precede start_time")

        if dry_run:
            return {"status": "dry_run", "operation": operation, "id": entity_id, "changes": normalized}

        api = self.factory.create()
        target, kind = self._read_target(api, entity_id)
        if kind not in kinds or (
            operation in {"update_indicator", "revoke_indicator"} and target["entity_type"] != "Indicator"
        ):
            raise ToolError("UNSUPPORTED_TYPE", "Target type does not support this operation")

        if kind == "observable":
            observable_type = target["entity_type"]
            if "value" in normalized and not OBSERVABLE_KEYS.get(observable_type):
                raise ToolError("UNSUPPORTED_TYPE", "This observable type does not support value updates")
            if "value" in normalized:
                normalized["value"] = self._validate_observable(observable_type, normalized["value"])
            if normalized.keys() & {"name", "size"} and observable_type != "StixFile":
                raise ToolError("INVALID_FIELDS", "name and size are only supported on StixFile observables")

        if operation == "update_indicator" and normalized.keys() & {"pattern", "valid_until"}:
            indicator = api.indicator.read(id=target["id"], customAttributes="id pattern_type pattern_version valid_from")
            if not indicator:
                raise ToolError("ENTITY_NOT_FOUND", "Indicator is missing or inaccessible")
            if "pattern" in normalized and (indicator.get("pattern_type") or "").lower() == "stix":
                if run_validator(normalized["pattern"], stix_version=indicator.get("pattern_version") or "2.1"):
                    raise ToolError("INVALID_STIX_PATTERN", "Invalid STIX indicator pattern")
            if "pattern" in normalized and (indicator.get("pattern_type") or "").lower() == "sigma":
                if not validate_rule(normalized["pattern"], "sigma")["data"]["valid"]:
                    raise ToolError("INVALID_SIGMA_PATTERN", "Invalid Sigma rule structure")
            if "valid_until" in normalized and indicator.get("valid_from"):
                if self._parse_datetime(normalized["valid_until"]) <= self._parse_datetime(indicator["valid_from"]):
                    raise ToolError("INVALID_DATE", "valid_until must be later than valid_from")

        edit_input = [
            {"key": key, "value": [str(value).lower() if isinstance(value, bool) else str(value)]}
            for key, value in normalized.items()
        ]
        handler = getattr(api, LIFECYCLE_HANDLERS[kind][0])
        result = self._result(handler.update_field(id=target["id"], input=edit_input), operation)
        result["status"] = "updated"
        return result

    def delete_relationship(self, relationship_id: str, dry_run: bool, confirm: bool) -> dict:
        relationship_id = self._validate_id(relationship_id)
        self._authorize(dry_run, confirm)
        if dry_run:
            return {"status": "dry_run", "relationship_id": relationship_id}
        data = self.factory.create().query(
            "mutation ($id: ID!) { stixCoreRelationshipEdit(id: $id) { delete } }",
            {"id": relationship_id},
        )["data"]
        deleted = (data.get("stixCoreRelationshipEdit") or {}).get("delete")
        if not deleted:
            raise ToolError("UNCONFIRMED", "OpenCTI did not confirm relationship deletion")
        return {"status": "deleted", "relationship_id": deleted}

    def _remove_label(self, api, entity_id: str, label_id: str) -> dict:
        target, kind = self._read_target(api, entity_id)
        if label_id not in {label["id"] for label in target.get("objectLabel") or []}:
            return {"id": target["id"], "status": "already_absent"}
        edit = LIFECYCLE_HANDLERS[kind][1]
        data = api.query(
            f"""mutation ($id: ID!, $label: StixRef!) {{
                {edit}(id: $id) {{
                    relationDelete(toId: $label, relationship_type: "object-label") {{ id }}
                }}
            }}""",
            {"id": target["id"], "label": label_id},
        )["data"]
        removed = (data.get(edit) or {}).get("relationDelete") or {}
        if removed.get("id") != target["id"]:
            raise ToolError("UNCONFIRMED", "OpenCTI did not confirm label removal")
        return {"id": target["id"], "status": "removed"}

    def remove_label(self, entity_id: str, label_name: str, dry_run: bool, confirm: bool) -> dict:
        entity_id = self._validate_id(entity_id)
        label_name = self._validate_text(label_name, 80)
        self._authorize(dry_run, confirm)
        if dry_run:
            return {"status": "dry_run", "entity_id": entity_id, "label_name": label_name}
        api = self.factory.create()
        label = self._get_label(api, label_name, False)
        return self._remove_label(api, entity_id, label["id"])

    def bulk_remove_labels(
        self, entity_ids: list[str], label_names: list[str], dry_run: bool, confirm: bool,
    ) -> dict:
        if not 1 <= len(entity_ids) * len(label_names) <= self.policy.max_bulk:
            raise ToolError("BATCH_LIMIT", "Invalid number of entity-label pairs")
        ids = list(dict.fromkeys(self._validate_id(value) for value in entity_ids))
        names = list(dict.fromkeys(self._validate_text(value, 80) for value in label_names))
        self._authorize(dry_run, confirm)
        if dry_run:
            return {"status": "dry_run", "entity_ids": ids, "label_names": names}

        api = self.factory.create()
        labels = {name: self._get_label(api, name, False)["id"] for name in names}
        items = []
        for entity_id in ids:
            for name, label_id in labels.items():
                try:
                    item = self._remove_label(api, entity_id, label_id)
                except ToolError as error:
                    item = {"id": entity_id, "status": "unconfirmed", "error_code": error.code}
                except Exception as error:
                    logger.warning("Label removal unconfirmed: %s", type(error).__name__)
                    item = {"id": entity_id, "status": "unconfirmed"}
                items.append({**item, "label_name": name})
        return {"items": items, "complete": all(item["status"] != "unconfirmed" for item in items)}

    def find_duplicate_entities(
        self, entity_id: str, limit: int, cursor: str | None,
    ) -> dict:
        entity_id = self._validate_id(entity_id)
        validate_page(limit, cursor)
        api = self.factory.create()
        source = api.stix_core_object.read(id=entity_id)
        if not source:
            raise ToolError("ENTITY_NOT_FOUND", "Entity is missing or inaccessible")
        query = source.get("observable_value") or source.get("name") or source.get("value")
        if not query:
            raise ToolError("UNSUPPORTED_TYPE", "Entity has no searchable name or observable value")
        raw = api.stix_core_object.list(
            types=[source["entity_type"]], search=query, first=limit, after=cursor, withPagination=True,
        )
        items, page = unpack_page(raw, cursor)
        return {"data": {"entity_id": source["id"], "items": [
            summary(item) for item in items if item["id"] != source["id"]
        ]}, "pagination": page}

    def merge_entities(
        self, target_id: str, source_ids: list[str], dry_run: bool, confirm: bool,
    ) -> dict:
        target_id = self._validate_id(target_id)
        if not 1 <= len(source_ids) <= self.policy.max_bulk:
            raise ToolError("BATCH_LIMIT", "Invalid number of merge sources")
        ids = list(dict.fromkeys(self._validate_id(value) for value in source_ids))
        if target_id in ids:
            raise ToolError("INVALID_ARGUMENT", "Merge target must differ from sources")
        self._authorize(dry_run, confirm)
        if dry_run:
            return {"status": "dry_run", "target_id": target_id, "source_ids": ids}

        api = self.factory.create()
        target, kind = self._read_target(api, target_id)
        if kind == "relationship":
            raise ToolError("UNSUPPORTED_TYPE", "Merge requires STIX core objects")
        canonical = []
        for source_id in ids:
            source, source_kind = self._read_target(api, source_id)
            if source_kind != kind or source["entity_type"] != target["entity_type"]:
                raise ToolError("UNSUPPORTED_TYPE", "Merge target and sources must have the same type")
            if source["id"] == target["id"]:
                raise ToolError("INVALID_ARGUMENT", "Merge source resolves to the target")
            canonical.append(source["id"])

        result = self._result(
            api.stix.merge(id=target["id"], object_ids=list(dict.fromkeys(canonical))), "merge_entities",
        )
        if result["id"] != target["id"]:
            raise ToolError("UNCONFIRMED", "OpenCTI returned a different merge target")
        return {**result, "status": "merged"}

    def get_entity_history(self, entity_id: str, limit: int, cursor: str | None) -> dict:
        entity_id = self._validate_id(entity_id)
        validate_page(limit, cursor)
        api = self.factory.create()
        target, _ = self._read_target(api, entity_id)
        raw = api.log.list(
            filters=filter_group(
                eq("context_data.id", [target["id"]]),
                eq("event_type", ["mutation", "create", "update", "delete", "merge"]),
            ),
            first=limit, after=cursor, orderMode="desc", withPagination=True,
            customAttributes="""id event_type event_scope timestamp user { id name }
                context_data { message commit changes { field previous new added removed } }""",
        )
        items, page = unpack_page(raw, cursor)
        return {"data": {"entity_id": target["id"], "items": items}, "pagination": page}

    def create_label(self, value: str, color: str | None, dry_run: bool, confirm: bool) -> dict:
        value = self._validate_text(value)
        if color is not None and not re.fullmatch(r"#[0-9a-fA-F]{6}", color):
            raise ToolError("INVALID_COLOR", "color must be a #RRGGBB hex color")
        self._authorize(dry_run, confirm)
        if dry_run:
            return {"status": "dry_run", "value": value, "color": color}

        api = self.factory.create()
        existing = api.label.read(filters=filter_group(eq("value", [value])))
        if existing:
            return {**existing, "status": "already_exists"}
        label = api.label.create(value=value, color=color)
        self._result(label, "create_label")
        return {**label, "status": "created"}

    def set_entity_status(
        self, entity_id: str, status_id: str, dry_run: bool, confirm: bool,
        *, allowed_types: tuple[str, ...] | None = None,
    ) -> dict:
        entity_id = self._validate_id(entity_id)
        status_id = self._validate_id(status_id)
        self._authorize(dry_run, confirm)
        if dry_run:
            return {"status": "dry_run", "id": entity_id, "status_id": status_id}

        api = self.factory.create()
        target, kind = self._read_target(api, entity_id)
        if allowed_types is not None and target["entity_type"] not in allowed_types:
            raise ToolError("UNSUPPORTED_TYPE", "Target does not match the requested workflow object type")
        workflow = workflow_statuses(api, target["entity_type"])
        if not workflow["workflowEnabled"] or not any(
            status["id"] == status_id and not status.get("disabled")
            for status in workflow["statuses"]
        ):
            raise ToolError("INVALID_STATUS", "Status is not enabled for the entity's workflow")

        handler = getattr(api, LIFECYCLE_HANDLERS[kind][0])
        updated = handler.update_field(
            id=target["id"], input=[{"key": "x_opencti_workflow_id", "value": [status_id]}],
        )
        return {**self._result(updated, "set_entity_status"), "status": "updated", "status_id": status_id}

    def add_external_reference(
        self, entity_id: str, source_name: str, url: str | None, external_id: str | None,
        description: str | None, dry_run: bool, confirm: bool,
    ) -> dict:
        entity_id = self._validate_id(entity_id)
        reference = {"source_name": self._validate_text(source_name)}
        if url is not None:
            url = self._validate_text(url, 2048)
            try:
                parsed = urlsplit(url)
                valid = parsed.scheme in {"http", "https"} and parsed.hostname and not (
                    parsed.username or parsed.password or any(char.isspace() for char in url)
                )
            except ValueError:
                valid = False
            if not valid:
                raise ToolError("INVALID_URL", "url must be an absolute HTTP(S) URL without credentials")
            reference["url"] = url
        if external_id is not None:
            reference["external_id"] = self._validate_text(external_id)
        if description is not None:
            reference["description"] = self._validate_text(description, 16000)
        if not (url or external_id):
            raise ToolError("INVALID_REFERENCE", "Provide a URL or external_id")
        self._authorize(dry_run, confirm)
        if dry_run:
            return {"status": "dry_run", "id": entity_id, "reference": reference}

        api = self.factory.create()
        target, kind = self._read_target(api, entity_id)
        created = api.external_reference.create(**reference)
        self._result(created, "add_external_reference")
        edit = "stixCoreRelationshipEdit" if kind == "relationship" else "stixCoreObjectEdit"
        result = api.query(f"""
            mutation AttachReference($id: ID!, $input: StixRefRelationshipAddInput!) {{
                {edit}(id: $id) {{ relationAdd(input: $input) {{ id }} }}
            }}
        """, {"id": target["id"], "input": {
            "toId": created["id"], "relationship_type": "external-reference",
        }})
        relation = (result["data"][edit] or {}).get("relationAdd")
        self._result(relation, "attach_external_reference")
        return {
            "status": "attached", "id": target["id"], "reference_id": created["id"],
            "relationship_id": relation["id"],
        }


def workflow_statuses(api, entity_type: str) -> dict:
    response = api.query("""
        query WorkflowStatuses($type: String!) {
            subType(id: $type) {
                id workflowEnabled statuses { id order disabled template { name color } }
            }
        }
    """, {"type": entity_type})
    workflow = response["data"]["subType"]
    if workflow is None:
        raise ToolError("NOT_FOUND", "OpenCTI returned no workflow metadata for this type")
    return workflow
