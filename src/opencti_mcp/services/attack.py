"""Read-only MITRE ATT&CK queries backed by OpenCTI."""

import re

from opencti_mcp.core.common import ToolError, eq, filter_group, text_arg, unpack_page, validate_page
from opencti_mcp.services.cti import ACTORS
from opencti_mcp.services.graph import list_core_relationships

MITRE_ID = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
DOMAIN_CHAINS = {
    "enterprise-attack": {"mitre-attack", "mitre-enterprise-attack"},
    "mobile-attack": {"mitre-mobile-attack"},
    "ics-attack": {"mitre-ics-attack", "mitre-ics"},
}
TECHNIQUE_FIELDS = """
    id entity_type name x_mitre_id x_mitre_platforms revoked
    killChainPhases { kill_chain_name phase_name }
"""
SOURCE_FIELDS = """
    ... on BasicObject { id entity_type }
    ... on Campaign { name }
    ... on CourseOfAction { name description }
    ... on Indicator { name pattern_type pattern revoked valid_until x_opencti_detection }
    ... on IntrusionSet { name }
    ... on Malware { name }
    ... on ThreatActor { name }
    ... on Tool { name }
"""
RELATION_FIELDS = f"""
    id relationship_type confidence
    from {{ {SOURCE_FIELDS} }}
    to {{ ... on AttackPattern {{ {TECHNIQUE_FIELDS} }} }}
"""
DEFENSE_TYPES = ("Course-Of-Action", "Indicator")
DETECTION_FORMATS = frozenset({
    "eql", "pcre", "sigma", "snort", "spl", "suricata", "tanium-signal", "yara",
})


def _technique(item):
    mitre_id = (item.get("x_mitre_id") or "").upper()
    if not MITRE_ID.fullmatch(mitre_id):
        return None

    phases = item.get("killChainPhases") or []
    tactics_by_domain = {
        domain: sorted({
            phase["phase_name"] for phase in phases
            if phase.get("kill_chain_name") in chains and phase.get("phase_name")
        })
        for domain, chains in DOMAIN_CHAINS.items()
    }
    return {
        "id": item["id"],
        "technique_id": mitre_id,
        "parent_technique_id": mitre_id.split(".")[0] if "." in mitre_id else None,
        "name": item.get("name"),
        "platforms": item.get("x_mitre_platforms") or [],
        "tactics": sorted({tactic for tactics in tactics_by_domain.values() for tactic in tactics}),
        "tactics_by_domain": {domain: tactics for domain, tactics in tactics_by_domain.items() if tactics},
        "revoked": item.get("revoked"),
    }


def _defense(edge):
    source = edge["from"]
    kind = edge["relationship_type"]
    evidence = {"relationship_id": edge["id"], "confidence": edge.get("confidence")}
    if kind == "mitigates" and source["entity_type"] == "Course-Of-Action":
        return "mitigations", {
            "id": source["id"], "name": source.get("name"),
            "description": (source.get("description") or "")[:2000], **evidence,
        }
    if kind == "indicates" and source["entity_type"] == "Indicator":
        format_name = (source.get("pattern_type") or "").lower()
        if source.get("pattern") and (format_name in DETECTION_FORMATS or source.get("x_opencti_detection")):
            return "detection_rules", {
                "id": source["id"], "name": source.get("name"), "pattern_type": format_name,
                "pattern": source["pattern"], "revoked": source.get("revoked"),
                "valid_until": source.get("valid_until"), **evidence,
            }
    return None


class AttackService:
    def __init__(self, factory, intelligence):
        self.factory = factory
        self.intelligence = intelligence

    def _catalog(self, limit, cursor, **filters):
        validate_page(limit, cursor)
        raw = self.factory.create().attack_pattern.list(
            customAttributes=TECHNIQUE_FIELDS, first=limit, after=cursor,
            withPagination=True, getAll=False, **filters,
        )
        items, page = unpack_page(raw, cursor)
        return [technique for item in items if (technique := _technique(item))], page

    def _relationships(self, kinds, limit, cursor=None, **filters):
        return list_core_relationships(
            self.factory, kinds, limit, cursor, RELATION_FIELDS, toTypes=["Attack-Pattern"], **filters,
        )

    def technique(self, mitre_id):
        mitre_id = text_arg(mitre_id, "MITRE ID", 9).upper()
        if not MITRE_ID.fullmatch(mitre_id):
            raise ToolError("INVALID_ARGUMENT", "Expected a MITRE technique ID such as T1059.001")
        items, page = self._catalog(2, None, filters=filter_group(eq("x_mitre_id", [mitre_id])))
        matches = [item for item in items if item["technique_id"] == mitre_id]
        if not matches:
            raise ToolError("NOT_FOUND", "MITRE technique not found or inaccessible")
        if len(matches) > 1 or page["has_next_page"]:
            raise ToolError("AMBIGUOUS_TECHNIQUE", "More than one OpenCTI record matches the MITRE ID")
        return {"data": matches[0]}

    def search(self, query, limit, cursor):
        query = text_arg(query, "query", 256) if query is not None else None
        filters = {"search": query}
        if query and MITRE_ID.fullmatch(query.upper()):
            filters = {"filters": filter_group(eq("x_mitre_id", [query.upper()]))}
        items, page = self._catalog(limit, cursor, **filters)
        return {"data": {"techniques": items}, "pagination": page}

    def entity_ttps(self, entity_id, limit, cursor, *, include_defenses=False):
        entity = self.intelligence.get_entity(entity_id)["data"]
        items, page = self._relationships(("uses",), limit, cursor, fromId=[entity["id"]])
        techniques = {}
        for edge in items:
            if edge["from"]["id"] == entity["id"] and (technique := _technique(edge["to"])):
                item = techniques.setdefault(technique["id"], {**technique, "relationship_ids": []})
                item["relationship_ids"].append(edge["id"])

        data = {"entity_id": entity["id"], "techniques": list(techniques.values()),
                "truncated": page["has_next_page"]}
        if include_defenses:
            data["defenses_truncated"] = False
            for item in techniques.values():
                item.update(mitigations=[], detection_rules=[])
            if techniques:
                edges, defense_page = self._relationships(
                    ("mitigates", "indicates"), 100, toId=list(techniques), fromTypes=list(DEFENSE_TYPES),
                )
                for edge in edges:
                    item = techniques.get(edge["to"]["id"])
                    if item is not None and (defense := _defense(edge)):
                        key, record = defense
                        item[key].append(record)
                data["defenses_truncated"] = defense_page["has_next_page"]
        return {"data": data, "pagination": page}

    def related(self, mitre_id, category, limit, cursor):
        kinds, source_types = {
            "actors": (("uses",), ACTORS),
            "malware": (("uses",), ("Malware",)),
            "mitigations": (("mitigates",), ("Course-Of-Action",)),
            "detection_rules": (("indicates",), ("Indicator",)),
        }[category]
        technique = self.technique(mitre_id)["data"]
        edges, page = self._relationships(
            kinds, limit, cursor, toId=[technique["id"]], fromTypes=list(source_types),
        )
        items = []
        for edge in edges:
            source = edge["from"]
            if (edge["to"]["id"] != technique["id"] or source["entity_type"] not in source_types
                    or edge["relationship_type"] not in kinds):
                continue
            if category in ("actors", "malware"):
                items.append({**source, "relationship_id": edge["id"], "confidence": edge.get("confidence")})
            elif defense := _defense(edge):
                items.append(defense[1])
        return {"data": {"technique": technique, category: items, "truncated": page["has_next_page"]},
                "pagination": page}

    def matrix(self, entity_ids, domain, limit, cursor=None):
        ids = list(dict.fromkeys(text_arg(value, "entity_id", 200) for value in entity_ids))
        if not 1 <= len(ids) <= 20 or domain not in DOMAIN_CHAINS:
            raise ToolError("INVALID_ARGUMENT", "Supply 1 to 20 OpenCTI entity IDs and a supported ATT&CK domain")
        edges, page = self._relationships(("uses",), limit, cursor, fromId=ids)
        entries = {}
        unclassified = set()
        for edge in edges:
            source_id = edge["from"]["id"]
            technique = _technique(edge["to"])
            if source_id not in ids or not technique:
                continue
            tech_id = technique["technique_id"]
            if not technique["tactics_by_domain"]:
                unclassified.add(tech_id)
            for tactic in technique["tactics_by_domain"].get(domain, []):
                entry = entries.setdefault((tactic, tech_id), {
                    "tactic": tactic, "technique_id": tech_id, "name": technique["name"],
                    "sources": {},
                })
                entry["sources"].setdefault(source_id, []).append(edge["id"])

        tactics = {}
        for (tactic, _), entry in sorted(entries.items()):
            sources = entry.pop("sources")
            tactics.setdefault(tactic, []).append({
                **entry, "score": len(sources),
                "sources": [{"entity_id": id, "relationship_ids": evidence} for id, evidence in sources.items()],
            })
        return {"data": {
            "domain": domain, "tactics": tactics, "relationships_sampled": len(edges),
            "unclassified_technique_ids": sorted(unclassified), "truncated": page["has_next_page"],
        }, "pagination": page}

    def navigator(self, entity_ids, name, domain, limit):
        name = text_arg(name, "layer name", 120)
        matrix = self.matrix(entity_ids, domain, limit)["data"]
        techniques = [
            {"techniqueID": item["technique_id"], "tactic": tactic, "score": item["score"]}
            for tactic, entries in matrix["tactics"].items() for item in entries
        ]
        metadata = []
        if matrix["truncated"]:
            metadata.append({"name": "Coverage", "value": "Partial relationship sample"})
        if matrix["unclassified_technique_ids"]:
            metadata.append({
                "name": "Techniques without domain mapping",
                "value": ", ".join(matrix["unclassified_technique_ids"]),
            })
        return {"data": {
            "name": name, "domain": domain, "versions": {"layer": "4.5", "navigator": "4.9.0"},
            "techniques": techniques, "metadata": metadata,
        }}

    def compare(self, entity_a_id, entity_b_id, limit):
        first = self.entity_ttps(entity_a_id, limit, None)["data"]
        second = self.entity_ttps(entity_b_id, limit, None)["data"]
        if first["entity_id"] == second["entity_id"]:
            raise ToolError("INVALID_ARGUMENT", "Two distinct entities are required")

        profiles = []
        for result in (first, second):
            profile = {}
            for technique in result["techniques"]:
                tech_id = technique["technique_id"]
                profile.setdefault(tech_id, []).append(technique)
            profiles.append(profile)
        a, b = profiles
        return {"data": {
            "entity_a_id": first["entity_id"], "entity_b_id": second["entity_id"],
            "shared": [{"technique_id": id, "entity_a": a[id], "entity_b": b[id]}
                       for id in sorted(a.keys() & b.keys())],
            "entity_a_only": [record for id in sorted(a.keys() - b.keys()) for record in a[id]],
            "entity_b_only": [record for id in sorted(b.keys() - a.keys()) for record in b[id]],
            "entity_a_truncated": first["truncated"], "entity_b_truncated": second["truncated"],
            "truncated": first["truncated"] or second["truncated"],
        }}
