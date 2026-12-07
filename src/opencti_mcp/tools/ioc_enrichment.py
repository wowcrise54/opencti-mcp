from __future__ import annotations

from datetime import UTC, datetime
from typing import TypedDict

from opencti_mcp.core.common import ToolError, execute, text_arg
from opencti_mcp.services.intelligence import parse_date


WORK_FIELDS = """
    id status event_source_id draft_context processed_time completed_time
    connector { id name }
    messages { timestamp message } errors { timestamp message }
"""
SIGHTING_FIELDS = """
    id fromId toId first_seen last_seen attribute_count x_opencti_negative description
"""
LIFECYCLE_FIELDS = """
    id name valid_from valid_until revoked x_opencti_detection x_opencti_score confidence
    status { id template { name } }
"""


class IoCInput(TypedDict):
    value: str
    observable_type: str


def _lifecycle_state(indicator: dict) -> str:
    now = datetime.now(UTC)
    start = parse_date(indicator.get("valid_from"))
    end = parse_date(indicator.get("valid_until"))
    if indicator["revoked"]:
        return "revoked"
    if end is not None and end <= now:
        return "expired"
    if start is not None and start > now:
        return "pending"
    return "active"


def _dates(first_seen: str | None, last_seen: str | None) -> dict:
    start, end = parse_date(first_seen), parse_date(last_seen)
    if start and end and start > end:
        raise ToolError("INVALID_ARGUMENT", "first_seen must be at or before last_seen")
    return {key: value.isoformat() for key, value in (("first_seen", start), ("last_seen", end)) if value}


def _count(count: int) -> int:
    if not 1 <= count <= 2_147_483_647:
        raise ToolError("INVALID_ARGUMENT", "count must be a positive GraphQL Int")
    return count


def register_ioc_enrichment_tools(mcp, factory, intelligence, write) -> None:
    def read(document, field, variables):
        result = factory.create().query(document, variables)["data"][field]
        if result is None:
            raise ToolError("NOT_FOUND", "OpenCTI returned no accessible result")
        return {"data": result}

    def mutate(document, root, variables, field=None):
        data = factory.create().query(document, variables)["data"].get(root)
        result = (data or {}).get(field) if field else data
        if not result or not result.get("id"):
            raise ToolError("UNCONFIRMED", "OpenCTI returned no ID. Check platform state before retrying")
        return result

    def enrichers(observable_type):
        kind = text_arg(observable_type, "observable_type", 100)
        connectors = factory.create().query("""
            query AvailableEnrichers($type: String!) {
                enrichmentConnectors(type: $type) { id name active connector_scope }
            }
        """, {"type": kind})["data"]["enrichmentConnectors"]
        return {"data": {"observable_type": kind, "items": [
            item for item in connectors or [] if item and item["active"]
        ]}}

    def observable(observable_id):
        return read("""
            query EnrichmentTarget($id: String!) {
                stixCyberObservable(id: $id) { id standard_id entity_type observable_value }
            }
        """, "stixCyberObservable", {"id": text_arg(observable_id, "observable_id", 200)})["data"]

    def enrich(target, connector, dry_run, by_type):
        kind = target["entity_type"]
        if kind not in by_type:
            by_type[kind] = enrichers(kind)["data"]["items"]
        matches = {item["id"] for item in by_type[kind] if connector in (item["id"], item["name"])}
        if len(matches) > 1:
            raise ToolError("AMBIGUOUS_CONNECTOR", "Use the exact connector ID")
        result = {"observable_id": target["id"], "standard_id": target["standard_id"],
                  "observable_type": kind, "connector_id": next(iter(matches), None)}
        if not matches:
            return {"data": {**result, "status": "unsupported"}}
        if dry_run:
            return {"data": {**result, "status": "planned"}}
        work = execute(lambda: {"data": mutate("""
            mutation EnrichObservable($id: ID!, $connector: ID!) {
                stixCoreObjectEdit(id: $id) { askEnrichment(connectorId: $connector) { id } }
            }
        """, "stixCoreObjectEdit", {"id": target["id"], "connector": result["connector_id"]}, "askEnrichment")})
        if not work["success"]:
            return {"data": {**result, "status": "unconfirmed", "error": work["error"]}}
        return {"data": {**result, "status": "queued", "work_id": work["data"]["id"]}}

    @mcp.tool()
    def get_available_enrichers(observable_type: str) -> dict:
        """List active OpenCTI enrichment connectors for a concrete observable type."""
        return execute(lambda: enrichers(observable_type))

    @mcp.tool()
    def enrich_observable(observable_id: str, connector: str, dry_run: bool = True, confirm: bool = False) -> dict:
        """Preview or queue one active connector by its exact ID or name on an existing observable."""
        def operation():
            write._authorize(dry_run, confirm)
            selected = text_arg(connector, "connector", 256)
            return enrich(observable(observable_id), selected, dry_run, {})
        return execute(operation)

    @mcp.tool()
    def bulk_enrich_observables(
        observable_ids: list[str], connector: str, dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Preview or queue enrichment on existing observables, with per-object results."""
        def operation():
            write._authorize(dry_run, confirm)
            if not 1 <= len(observable_ids) <= write.policy.max_bulk:
                raise ToolError("BULK_LIMIT", f"Expected 1 to {write.policy.max_bulk} observable IDs")
            selected = text_arg(connector, "connector", 256)
            by_type, seen, items = {}, set(), []
            for item in dict.fromkeys(observable_ids):
                def submit():
                    target = observable(item)
                    if target["id"] in seen:
                        return {"data": {"observable_id": target["id"], "status": "duplicate"}}
                    seen.add(target["id"])
                    return enrich(target, selected, dry_run, by_type)
                result = execute(submit)
                items.append({"input_id": item, "result": result["data"], "error": result["error"]})
            return {"data": {"dry_run": dry_run, "items": items}}
        return execute(operation)

    @mcp.tool()
    def get_enrichment_results(work_id: str) -> dict:
        """Read an OpenCTI Work by ID, including execution status, connector messages and errors."""
        return execute(lambda: read(f"""
            query EnrichmentResult($id: ID!) {{ work(id: $id) {{ {WORK_FIELDS} }} }}
        """, "work", {"id": text_arg(work_id, "work_id", 512)}))

    @mcp.tool()
    def get_indicator_lifecycle(indicator_id: str) -> dict:
        """Read indicator validity, detection, revocation, score and workflow status."""
        def operation():
            result = read(f"""
                query IndicatorLifecycle($id: String!) {{ indicator(id: $id) {{ {LIFECYCLE_FIELDS} }} }}
            """, "indicator", {"id": text_arg(indicator_id, "indicator_id", 200)})
            result["data"]["lifecycle_state"] = _lifecycle_state(result["data"])
            return result
        return execute(operation)

    @mcp.tool()
    def get_indicator_decay_history(indicator_id: str) -> dict:
        """Read recorded score changes, base score and applied decay rule from OpenCTI."""
        def operation():
            result = read("""
                query IndicatorDecayHistory($id: String!) {
                    indicator(id: $id) {
                        id x_opencti_score decay_base_score decay_base_score_date
                        decay_applied_rule { decay_rule_id decay_lifetime decay_pound decay_points decay_revoke_score }
                        decay_history { score updated_at refreshed_at }
                    }
                }
            """, "indicator", {"id": text_arg(indicator_id, "indicator_id", 200)})
            data = result["data"]
            data["history_available"] = bool(data["decay_history"])
            return result
        return execute(operation)

    @mcp.tool()
    def get_ioc_provenance(value: str, observable_type: str) -> dict:
        """Find the authors, original STIX IDs, external references and reports for a matching IoC."""
        return execute(lambda: intelligence.get_ioc_evidence(value, observable_type))

    def verdict(value, observable_type):
        evidence = intelligence.get_ioc_evidence(value, observable_type, include_jobs=True)["data"]
        indicators = {item["id"]: item for item in evidence["indicators"]}
        ids = list(dict.fromkeys([*indicators, *(item["id"] for item in evidence["items"])]))
        truncated = evidence["truncated"] or len(ids) > 20
        sightings, errors = {}, []
        strong_positive = False
        for entity_id in ids[:20]:
            cursor = None
            seen = set()
            indicator = indicators.get(entity_id)
            for _ in range(2):
                result = execute(lambda: intelligence.get_entity_sightings(entity_id, None, None, 25, cursor))
                if not result["success"]:
                    errors.append({"entity_id": entity_id, **result["error"]})
                    break
                for sighting in result["data"]["items"]:
                    sightings[sighting["id"]] = {**sighting, "entity_id": entity_id}
                    strong_positive |= bool(
                        sighting.get("x_opencti_negative") is False and indicator and indicator["active"]
                        and (indicator.get("confidence") or 0) >= 75
                    )
                page = result["pagination"]
                if not page["has_next_page"]:
                    break
                cursor = page.get("next_cursor")
                if not cursor or cursor in seen:
                    truncated = True
                    break
                seen.add(cursor)
            else:
                truncated = True
        positive = sum(item.get("x_opencti_negative") is False for item in sightings.values())
        negative = sum(item.get("x_opencti_negative") is True for item in sightings.values())
        active = any(item["active"] for item in indicators.values())
        incomplete = truncated or bool(errors)
        if strong_positive and not negative and not incomplete:
            classification, reason = "malicious", "active_high_confidence_indicator_with_positive_sighting"
        elif active or positive:
            classification = "suspicious"
            reason = "conflicting_sightings" if negative else "active_indicator_or_positive_sighting"
        elif negative and not incomplete:
            classification, reason = "false_positive", "negative_sightings_without_active_indicator_or_positive_sighting"
        else:
            classification, reason = "unknown", "insufficient_evidence"
            if incomplete:
                reason = "incomplete_evidence"
            elif not evidence["matched"]:
                reason = "no_opencti_match"
        scores = [item["x_opencti_score"] for item in [*evidence["items"], *indicators.values()]
                  if item.get("x_opencti_score") is not None]
        return {"data": {
            **evidence, "verdict": classification, "reasons": [reason], "evidence_incomplete": incomplete,
            "opencti_score": max(scores, default=None),
            "sightings": {"positive_count": positive, "false_positive_count": negative,
                          "items": list(sightings.values()), "errors": errors},
        }}

    @mcp.tool()
    def get_ioc_verdict(value: str, observable_type: str) -> dict:
        """Qualify an IoC from linked indicators and sightings with supporting OpenCTI evidence."""
        return execute(lambda: verdict(value, observable_type))

    @mcp.tool()
    def bulk_ioc_verdict(items: list[IoCInput]) -> dict:
        """Qualify up to 25 IoCs and return evidence or an error for each input."""
        def operation():
            if not 1 <= len(items) <= 25:
                raise ToolError("INVALID_ARGUMENT", "Expected 1 to 25 IoCs")
            results = {}
            rows = []
            for item in items:
                key = item["value"], item["observable_type"]
                if key not in results:
                    results[key] = execute(lambda: verdict(*key))
                result = results[key]
                rows.append({**item, "result": result["data"], "error": result["error"]})
            return {"data": {"items": rows}}
        return execute(operation)

    @mcp.tool()
    def promote_observable_to_indicator(
        observable_id: str, dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Preview or use the native OpenCTI promotion of an observable to an indicator."""
        def operation():
            write._authorize(dry_run, confirm)
            target = observable(observable_id)
            if dry_run:
                return {"data": {"status": "dry_run", "observable": target}}
            indicator = mutate("""
                mutation PromoteObservable($id: ID!) {
                    stixCyberObservableEdit(id: $id) { promoteToIndicator { id standard_id name pattern } }
                }
            """, "stixCyberObservableEdit", {"id": target["id"]}, "promoteToIndicator")
            return {"data": {"observable_id": target["id"], "indicator": indicator}}
        return execute(operation)

    @mcp.tool()
    def create_sighting(
        entity_id: str, where_sighted_id: str, first_seen: str | None = None,
        last_seen: str | None = None, count: int = 1, description: str | None = None,
        created_by_id: str | None = None, marking_ids: list[str] | None = None,
        dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Preview or register a positive sighting with optional author and marking IDs."""
        def operation():
            write._authorize(dry_run, confirm)
            data = {
                "fromId": text_arg(entity_id, "entity_id", 200),
                "toId": text_arg(where_sighted_id, "where_sighted_id", 200),
                **_dates(first_seen, last_seen), "attribute_count": _count(count),
                "x_opencti_negative": False, "update": False,
            }
            if description is not None:
                data["description"] = text_arg(description, "description", 4000)
            if created_by_id is not None:
                data["createdBy"] = text_arg(created_by_id, "created_by_id", 200)
            if marking_ids is not None:
                data["objectMarking"] = write._validate_markings(marking_ids)
            if dry_run:
                return {"data": {"status": "dry_run", "input": data}}
            return {"data": mutate(f"""
                mutation CreateSighting($input: StixSightingRelationshipAddInput!) {{
                    stixSightingRelationshipAdd(input: $input) {{ {SIGHTING_FIELDS} }}
                }}
            """, "stixSightingRelationshipAdd", {"input": data})}
        return execute(operation)

    def patch_sighting(sighting_id, changes, dry_run, reason=None):
        if not changes:
            raise ToolError("INVALID_ARGUMENT", "Supply at least one sighting field to change")
        if dry_run:
            return {"data": {"status": "dry_run", "sighting_id": sighting_id, "changes": changes,
                             "reason": reason}}
        return {"data": mutate(f"""
            mutation EditSighting($id: ID!, $input: [EditInput]!, $reason: String) {{
                stixSightingRelationshipEdit(id: $id) {{
                    fieldPatch(input: $input, commitMessage: $reason) {{ {SIGHTING_FIELDS} }}
                }}
            }}
        """, "stixSightingRelationshipEdit", {
            "id": sighting_id, "input": [{"key": key, "value": [value]} for key, value in changes.items()],
            "reason": reason,
        }, "fieldPatch")}

    @mcp.tool()
    def update_sighting(
        sighting_id: str, first_seen: str | None = None, last_seen: str | None = None,
        count: int | None = None, description: str | None = None,
        dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Preview or update sighting dates, count and description."""
        def operation():
            write._authorize(dry_run, confirm)
            target = text_arg(sighting_id, "sighting_id", 200)
            changes = _dates(first_seen, last_seen)
            if count is not None:
                changes["attribute_count"] = _count(count)
            if description is not None:
                changes["description"] = text_arg(description, "description", 4000)
            if (first_seen is None) != (last_seen is None):
                current = read("""
                    query SightingDates($id: String!) {
                        stixSightingRelationship(id: $id) { id first_seen last_seen }
                    }
                """, "stixSightingRelationship", {"id": target})["data"]
                target = current["id"]
                _dates(first_seen or current["first_seen"], last_seen or current["last_seen"])
            return patch_sighting(target, changes, dry_run)
        return execute(operation)

    @mcp.tool()
    def mark_false_positive(
        sighting_id: str, reason: str, dry_run: bool = True, confirm: bool = False,
    ) -> dict:
        """Preview or mark a sighting as negative, recording the reason in OpenCTI's edit history."""
        def operation():
            write._authorize(dry_run, confirm)
            return patch_sighting(text_arg(sighting_id, "sighting_id", 200), {"x_opencti_negative": True},
                                  dry_run, text_arg(reason, "reason", 1000))
        return execute(operation)
