from datetime import UTC, datetime, timedelta

from opencti_mcp.core.common import ToolError, text_arg
from opencti_mcp.services.cti import ACTORS, ENDPOINT_FIELDS
from opencti_mcp.services.graph import list_core_relationships


CVSS_FIELDS = (
    ("4.0", "x_opencti_cvss_v4_base_score"),
    ("3.x", "x_opencti_cvss_base_score"),
    ("2.0", "x_opencti_cvss_v2_base_score"),
)
FIELDS = """id standard_id entity_type name description created_at updated_at
    x_opencti_cvss_v4_base_score x_opencti_cvss_base_score x_opencti_cvss_v2_base_score
    x_opencti_epss_score x_opencti_epss_percentile x_opencti_cisa_kev
    externalReferences(first: 10) { edges { node { source_name external_id url } } }
"""
ENDPOINTS = ENDPOINT_FIELDS + " ... on CourseOfAction { name description }"
RELATION_FIELDS = f"""
    id relationship_type confidence
    from {{ {ENDPOINTS} }}
    to {{ {ENDPOINTS} }}
"""
RELATED = {
    "actors": (("targets", "exploits", "related-to"), ACTORS),
    "malware": (("targets", "exploits", "related-to"), ("Malware",)),
    "iocs": (("indicates", "related-to"), ("Indicator", "Stix-Cyber-Observable")),
    "ttps": (("targets", "exploits", "related-to"), ("Attack-Pattern",)),
    "mitigations": (("mitigates", "related-to"), ("Course-Of-Action",)),
}


def priority(entity):
    version, score = next(
        ((version, entity[field]) for version, field in CVSS_FIELDS if entity.get(field) is not None),
        (None, None),
    )
    kev, epss = entity.get("x_opencti_cisa_kev"), entity.get("x_opencti_epss_score")
    signals = []
    level = "unknown"
    if score is not None:
        level = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
        signals.append(f"CVSS {version} base score {score}")
    if epss is not None and epss >= 0.1 and level in ("unknown", "low", "medium"):
        level = "high"
        signals.append("EPSS score at least 0.1")
    if kev is True:
        level = "critical"
        signals.append("Listed in CISA KEV")
    return {"priority": level, "cvss_version": version, "cvss_score": score,
            "epss_score": epss, "cisa_kev": kev, "reasons": signals}


class VulnerabilityService:
    def __init__(self, factory, search):
        self.factory = factory
        self.search_service = search

    def search(self, query, updated_since, limit, cursor):
        return self.search_service.list(
            "vulnerability", limit, cursor, query=query, since=updated_since,
            orderBy="updated_at", orderMode="desc", customAttributes=FIELDS,
        )

    def recent(self, days, limit, cursor):
        if not 1 <= days <= 365:
            raise ToolError("INVALID_ARGUMENT", "days must be between 1 and 365")
        since = datetime.now(UTC) - timedelta(days=days)
        return self.search(None, since.isoformat(), limit, cursor)

    def profile(self, vulnerability_id):
        entity = self.factory.create().vulnerability.read(
            id=text_arg(vulnerability_id, "vulnerability_id", 200), customAttributes=FIELDS,
        )
        if not entity:
            raise ToolError("NOT_FOUND", "Vulnerability not found or inaccessible")
        return {"data": entity}

    def related(self, vulnerability_id, category, limit, cursor):
        entity = self.profile(vulnerability_id)["data"]
        kinds, types = RELATED[category]
        edges, page = list_core_relationships(
            self.factory, kinds, limit, cursor, RELATION_FIELDS,
            fromOrToId=[entity["id"]], elementWithTargetTypes=list(types),
        )
        return {"data": {"vulnerability_id": entity["id"], "relationships": edges},
                "pagination": page}

    def priority(self, vulnerability_id):
        entity = self.profile(vulnerability_id)["data"]
        return {"data": {"vulnerability_id": entity["id"], **priority(entity)}}
