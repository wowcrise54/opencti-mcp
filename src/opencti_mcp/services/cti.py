"""Read-only, bounded projections of OpenCTI relationships."""

from opencti_mcp.core.common import ToolError, text_arg, unpack_page, validate_page
from opencti_mcp.services.intelligence import parse_date

THREAT_ACTORS = ("Threat-Actor-Group", "Threat-Actor-Individual")
ACTORS = (*THREAT_ACTORS, "Intrusion-Set")
PROFILE_RELATIONS = {
    **dict.fromkeys(THREAT_ACTORS, ("uses", "targets", "attributed-to", "originates-from")),
    "Intrusion-Set": ("uses", "targets", "attributed-to", "originates-from"),
    "Malware": ("uses", "indicates", "targets", "communicates-with", "variant-of", "exploits"),
    "Campaign": ("uses", "targets", "attributed-to", "originates-from"),
    "Infrastructure": ("uses", "consists-of", "communicates-with", "hosts", "indicates"),
}
PROFILE_FIELDS = (
    "aliases", "first_seen", "last_seen", "threat_actor_types", "roles", "goals",
    "sophistication", "resource_level", "primary_motivation", "secondary_motivations",
    "personal_motivations", "malware_types", "is_family", "capabilities",
    "architecture_execution_envs", "implementation_languages", "objective", "infrastructure_types",
)
CAPABILITIES = ("Attack-Pattern", "Malware", "Tool")
VICTIMS = ("Sector", "Country", "Region", "City", "Organization", "Individual", "System")
CTI_TYPES = (*PROFILE_RELATIONS, *CAPABILITIES, *VICTIMS, "Vulnerability")
ENDPOINT_FIELDS = """
    ... on BasicObject { id entity_type }
    ... on AttackPattern { name }
    ... on Campaign { name }
    ... on City { name }
    ... on Country { name }
    ... on Individual { name }
    ... on Indicator { name pattern pattern_type valid_until revoked }
    ... on Infrastructure { name }
    ... on IntrusionSet { name }
    ... on Malware { name }
    ... on Organization { name }
    ... on Region { name }
    ... on Sector { name }
    ... on System { name }
    ... on ThreatActor { name }
    ... on Tool { name }
    ... on Vulnerability { name }
    ... on StixCyberObservable { observable_value }
"""
RELATION_FIELDS = f"""
    id relationship_type start_time confidence
    from {{ {ENDPOINT_FIELDS} }}
    to {{ {ENDPOINT_FIELDS} }}
"""


def _period(since, until):
    start, end = parse_date(since), parse_date(until)
    if start and end and start > end:
        raise ToolError("INVALID_ARGUMENT", "since must be on or before until")
    return {
        "startTimeStart": start.isoformat() if start else None,
        "startTimeStop": end.isoformat() if end else None,
    }


def _neighbor(edge, root_id):
    return edge["to"] if edge["from"]["id"] == root_id else edge["from"]


def _group_targets(edges):
    groups = {}
    for edge in edges:
        target = edge["to"]
        group = groups.setdefault(target["id"], {
            **target, "relationship_ids": [], "sources": {},
        })
        source = edge["from"]
        group["sources"][source["id"]] = source
        group["relationship_ids"].append(edge["id"])
    return [
        {**group, "source_count": len(group["sources"]), "sources": list(group["sources"].values())}
        for group in groups.values()
    ]


class CTIService:
    def __init__(self, factory, intelligence):
        self.factory = factory
        self.intelligence = intelligence

    def _entity(self, entity_id, allowed_types, *, extra_fields=()):
        entity = self.intelligence.get_entity(entity_id, extra_fields=extra_fields)["data"]
        if entity["entity_type"] not in allowed_types:
            raise ToolError("INVALID_ARGUMENT", "Expected one of: " + ", ".join(allowed_types))
        return entity

    def _relationships(self, kinds, limit, cursor=None, **filters):
        validate_page(limit, cursor)
        raw = self.factory.create().stix_core_relationship.list(
            relationship_type=list(kinds),
            customAttributes=RELATION_FIELDS,
            first=limit,
            after=cursor,
            withPagination=True,
            getAll=False,
            **filters,
        )
        items, pagination = unpack_page(raw)
        edges = [
            edge for edge in items
            if edge.get("id") and (edge.get("from") or {}).get("id") and (edge.get("to") or {}).get("id")
        ]
        return edges, pagination

    def profile(self, entity_id, allowed_types, limit, cursor=None):
        entity = self._entity(entity_id, allowed_types, extra_fields=PROFILE_FIELDS)
        edges, page = self._relationships(
            PROFILE_RELATIONS[entity["entity_type"]], limit, cursor, fromOrToId=[entity["id"]],
        )
        return {
            "data": {"entity": entity, "relationships": edges, "truncated": page["has_next_page"]},
            "pagination": page,
        }

    def iocs(self, entity_id, actor, limit):
        kinds = ("indicates", "related-to")
        entity = self._entity(entity_id, ACTORS if actor else ("Malware",))
        root_id = entity["id"]
        edges, page = self._relationships(
            (*kinds, "uses") if actor else kinds, limit, fromOrToId=[root_id],
        )
        indicators = {}
        intermediates = {}

        def add_indicators(edges, roots):
            for edge in edges:
                if edge["relationship_type"] not in kinds:
                    continue
                side = edge["from"]
                other = edge["to"]
                if edge["relationship_type"] == "related-to" and side["id"] in roots:
                    side, other = other, side
                if side["entity_type"] == "Indicator" and other["id"] in roots:
                    item = indicators.setdefault(side["id"], {**side, "paths": []})
                    item["paths"].append([*roots[other["id"]], edge["id"]])

        add_indicators(edges, {root_id: []})
        for edge in edges:
            target = edge["to"]
            if (actor and edge["from"]["id"] == root_id and edge["relationship_type"] == "uses"
                    and target["entity_type"] in ("Malware", "Infrastructure")):
                intermediates.setdefault(target["id"], [edge["id"]])

        truncated = page["has_next_page"] or len(intermediates) > 5
        if intermediates:
            roots = dict(list(intermediates.items())[:5])
            linked, page = self._relationships(kinds, limit, fromOrToId=list(roots))
            add_indicators(linked, roots)
            truncated |= page["has_next_page"]

        return {"data": {
            "entity_id": root_id,
            "indicators": list(indicators.values())[:limit],
            "truncated": truncated or len(indicators) > limit,
        }}

    def targets(self, entity_id, target_type, since, until, limit, cursor):
        period = _period(since, until)
        root_id = self._entity(entity_id, tuple(PROFILE_RELATIONS))["id"]
        edges, page = self._relationships(
            ("targets",), limit, cursor, fromId=[root_id], toTypes=[target_type], **period,
        )
        targets = _group_targets(
            edge for edge in edges
            if edge["from"]["id"] == root_id and edge["to"]["entity_type"] == target_type
        )
        return {"data": {"entity_id": root_id, "targets": targets, "truncated": page["has_next_page"]},
                "pagination": page}

    def landscape(self, since, until, country_ids, sector_ids, limit, cursor):
        period = _period(since, until)
        target_ids = [
            text_arg(value, "target ID", 200) for value in (*(country_ids or []), *(sector_ids or []))
        ]
        target_types = [
            kind for kind, ids in (("Country", country_ids), ("Sector", sector_ids))
            if ids or not target_ids
        ]
        edges, page = self._relationships(
            ("targets",), limit, cursor, fromTypes=[*ACTORS, "Campaign", "Malware"],
            toTypes=target_types, toId=list(dict.fromkeys(target_ids)) or None, **period,
        )
        groups = _group_targets(edges)
        return {"data": {
            "countries": [group for group in groups if group["entity_type"] == "Country"],
            "sectors": [group for group in groups if group["entity_type"] == "Sector"],
            "relationships_sampled": len(edges),
            "truncated": page["has_next_page"],
        }, "pagination": page}

    def compare(self, actor_a_id, actor_b_id, limit):
        actors = [self._entity(value, ACTORS) for value in (actor_a_id, actor_b_id)]
        actor_ids = [actor["id"] for actor in actors]
        if actor_ids[0] == actor_ids[1]:
            raise ToolError("INVALID_ARGUMENT", "Two distinct actors are required")
        edges, page = self._relationships(("uses", "targets"), limit, fromId=actor_ids)
        findings = {actor_id: {} for actor_id in actor_ids}
        for edge in edges:
            source, target = edge["from"], edge["to"]
            kind = edge["relationship_type"]
            if target["entity_type"] not in (CAPABILITIES if kind == "uses" else VICTIMS):
                continue
            key = (kind, target["id"])
            finding = findings[source["id"]].setdefault(key, {
                **target, "relationship_type": kind, "relationship_ids": [],
            })
            finding["relationship_ids"].append(edge["id"])

        first, second = (findings[actor_id] for actor_id in actor_ids)
        return {"data": {
            "actors": actors,
            "shared": [{"actor_a": value, "actor_b": second[key]} for key, value in first.items()
                       if key in second],
            "actor_a_only": [value for key, value in first.items() if key not in second],
            "actor_b_only": [value for key, value in second.items() if key not in first],
            "relationships_sampled": len(edges),
            "truncated": page["has_next_page"],
        }}

    def diamond(self, entity_id, limit):
        entity = self._entity(entity_id, CTI_TYPES)
        root_id = entity["id"]
        edges, page = self._relationships(
            ("uses", "targets", "attributed-to", "hosts", "communicates-with"),
            limit, fromOrToId=[root_id],
        )
        components = {"adversary": {}, "capability": {}, "infrastructure": {}, "victim": {}}
        component_types = {
            "adversary": ACTORS, "capability": CAPABILITIES, "infrastructure": ("Infrastructure",),
        }
        for component, types in component_types.items():
            if entity["entity_type"] in types:
                components[component][root_id] = {
                    "id": root_id, "name": entity["name"], "entity_type": entity["entity_type"],
                    "relationship_ids": [],
                }

        for edge in edges:
            neighbor = _neighbor(edge, root_id)
            outgoing = edge["from"]["id"] == root_id
            kind, entity_type = edge["relationship_type"], neighbor["entity_type"]
            if not outgoing and kind == "targets" and entity["entity_type"] in VICTIMS:
                victim = components["victim"].setdefault(root_id, {
                    "id": root_id, "name": entity["name"], "entity_type": entity["entity_type"],
                    "relationship_ids": [],
                })
                victim["relationship_ids"].append(edge["id"])
            if entity_type in ACTORS and ((outgoing and kind == "attributed-to")
                                         or (not outgoing and kind in ("uses", "targets"))):
                component = "adversary"
            elif entity_type in CAPABILITIES and ((outgoing and kind == "uses")
                                                  or (kind in ("hosts", "communicates-with")
                                                      and entity["entity_type"] == "Infrastructure")):
                component = "capability"
            elif entity_type == "Infrastructure" and (kind in ("hosts", "communicates-with")
                                                       or (outgoing and kind == "uses")):
                component = "infrastructure"
            elif entity_type in VICTIMS and outgoing and kind == "targets":
                component = "victim"
            else:
                continue
            item = components[component].setdefault(neighbor["id"], {**neighbor, "relationship_ids": []})
            item["relationship_ids"].append(edge["id"])

        return {"data": {
            "entity_id": root_id,
            **{component: list(items.values()) for component, items in components.items()},
            "truncated": page["has_next_page"],
        }}
