import hashlib
import json
from datetime import UTC, datetime

import yaml
from stix2patterns.validator import run_validator

from opencti_mcp.core.common import ToolError, text_arg
from opencti_mcp.services.attack import DETECTION_FORMATS
from opencti_mcp.services.graph import list_core_relationships
from opencti_mcp.services.intelligence import parse_date


RULE_FIELDS = """id standard_id entity_type name pattern pattern_type valid_from valid_until
    revoked x_opencti_detection description confidence"""
RELATION_FIELDS = f"""
    id relationship_type
    from {{ ... on Indicator {{ {RULE_FIELDS} }} }}
    to {{ ... on BasicObject {{ id entity_type }} }}
"""


def rule_status(rule):
    if rule.get("revoked") is True:
        return "inactive"
    if not rule.get("pattern"):
        return "unknown"
    now = datetime.now(UTC)
    try:
        start, end = parse_date(rule.get("valid_from")), parse_date(rule.get("valid_until"))
    except ToolError:
        return "unknown"
    if (start and start > now) or (end and end <= now):
        return "inactive"
    return "active"


def validate_rule(pattern, pattern_type, stix_version="2.1"):
    pattern = text_arg(pattern, "pattern", 65536)
    pattern_type = text_arg(pattern_type, "pattern_type", 64).lower()
    if pattern_type not in DETECTION_FORMATS | {"stix"}:
        raise ToolError("INVALID_ARGUMENT", "Unsupported pattern type")
    if pattern_type == "sigma":
        try:
            rule = yaml.safe_load(pattern)
        except yaml.YAMLError:
            rule = None
        detection = rule.get("detection") if isinstance(rule, dict) else None
        valid = (
            isinstance(rule, dict) and isinstance(rule.get("title"), str) and bool(rule["title"].strip())
            and isinstance(rule.get("logsource"), dict) and isinstance(detection, dict)
            and isinstance(detection.get("condition"), str) and bool(detection["condition"].strip())
            and len(detection) > 1
        )
        return {"data": {"pattern_type": pattern_type, "valid": valid, "validation": "sigma-structure",
                         "errors": [] if valid else ["Expected title, logsource, selection and condition"]}}
    if pattern_type != "stix":
        return {"data": {"pattern_type": pattern_type, "valid": None, "validation": "unavailable"}}
    if stix_version not in {"2.0", "2.1"}:
        raise ToolError("INVALID_ARGUMENT", "Expected STIX pattern version 2.0 or 2.1")
    errors = run_validator(pattern, stix_version=stix_version)
    return {"data": {"pattern_type": pattern_type, "valid": not errors,
                     "validation": f"stix-{stix_version}", "errors": errors}}


class DetectionService:
    def __init__(self, factory, search, intelligence, attack):
        self.factory = factory
        self.search_service = search
        self.intelligence = intelligence
        self.attack = attack

    def search(self, query, pattern_types, limit, cursor):
        types = sorted(DETECTION_FORMATS) if pattern_types is None else [
            value.lower() for value in self.search_service.values(pattern_types, "pattern_types")
        ]
        if set(types) - DETECTION_FORMATS:
            raise ToolError("INVALID_ARGUMENT", "Unsupported detection rule format")
        return self.search_service.list(
            "indicator", limit, cursor, query=query,
            equal={"pattern_type": types}, customAttributes=RULE_FIELDS,
        )

    def get(self, rule_id):
        rule = self.factory.create().indicator.read(
            id=text_arg(rule_id, "rule_id", 200), customAttributes=RULE_FIELDS,
        )
        if not rule or (rule.get("pattern_type") not in DETECTION_FORMATS and not rule.get("x_opencti_detection")):
            raise ToolError("NOT_FOUND", "Detection rule not found or inaccessible")
        return {"data": rule}

    def _linked(self, entity_id, limit, cursor):
        edges, page = list_core_relationships(
            self.factory, ("indicates",), limit, cursor, RELATION_FIELDS,
            toId=[entity_id], fromTypes=["Indicator"],
        )
        rules = {}
        for edge in edges:
            rule = edge["from"]
            if edge["to"]["id"] == entity_id and (
                rule.get("pattern_type") in DETECTION_FORMATS or rule.get("x_opencti_detection")
            ):
                stored = rules.setdefault(rule["id"], {**rule, "relationship_ids": []})
                stored["relationship_ids"].append(edge["id"])
        return {"data": {"entity_id": entity_id, "items": list(rules.values())}, "pagination": page}

    def linked(self, entity_id, limit, cursor):
        entity = self.intelligence.get_entity(entity_id)["data"]
        return self._linked(entity["id"], limit, cursor)

    def export(self, query, pattern_types, limit, cursor):
        page = self.search(query, pattern_types, limit, cursor)
        content = json.dumps(page["data"]["items"], ensure_ascii=False, sort_keys=True)
        return {"data": {"format": "json", "content": content,
                         "sha256": hashlib.sha256(content.encode()).hexdigest()},
                "pagination": page["pagination"]}

    def coverage(self, technique_ids, limit, gaps_only):
        ids = self.search_service.values(technique_ids, "technique_ids")
        if len(technique_ids) > 20:
            raise ToolError("INVALID_ARGUMENT", "Supply at most 20 MITRE technique IDs")
        items = []
        for mitre_id in ids:
            technique = self.attack.technique(mitre_id)["data"]
            linked = self._linked(technique["id"], limit, None)
            rules = linked["data"]["items"]
            active = [rule["id"] for rule in rules if rule_status(rule) == "active"]
            incomplete = linked["pagination"]["has_next_page"] or any(
                rule_status(rule) == "unknown" for rule in rules
            )
            status = "covered" if active else "unknown" if incomplete else "gap"
            if not gaps_only or status != "covered":
                items.append({"technique_id": technique["technique_id"], "status": status,
                              "active_rule_ids": active, "incomplete": incomplete})
        return {"data": {"basis": "active OpenCTI indicates relationships", "items": items}}
