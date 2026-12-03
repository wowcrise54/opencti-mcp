"""Bounded, read-only traversal of STIX core relationships."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict, deque
from typing import Any, Literal
from uuid import uuid4

from opencti_mcp.core.common import ToolError, text_arg, unpack_page, validate_page
from opencti_mcp.services.intelligence import parse_date

Direction = Literal["both", "incoming", "outgoing"]


def list_core_relationships(factory, kinds, limit, cursor, fields, **filters):
    """Fetch one page with the fields needed by the calling CTI projection."""
    validate_page(limit, cursor)
    raw = factory.create().stix_core_relationship.list(
        relationship_type=list(kinds),
        customAttributes=fields,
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

_RELATIONSHIPS_QUERY = """
query MCPRelationships(
  $fromOrToId: [String]
  $fromId: [String]
  $toId: [String]
  $relationship_type: [String]
  $first: Int!
  $after: ID
) {
  stixCoreRelationships(
    fromOrToId: $fromOrToId
    fromId: $fromId
    toId: $toId
    relationship_type: $relationship_type
    first: $first
    after: $after
  ) {
    edges {
      node {
        id
        standard_id
        relationship_type
        description
        confidence
        created_at
        from {
          ... on BasicObject { id entity_type }
          ... on BasicRelationship { id entity_type }
        }
        to {
          ... on BasicObject { id entity_type }
          ... on BasicRelationship { id entity_type }
        }
      }
    }
    pageInfo {
      endCursor
      hasNextPage
      globalCount
    }
  }
}
"""

def _validate_limit(
    limit: int,
    *,
    maximum: int = 100,
) -> int:
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= maximum
    ):
        raise ToolError(
            "INVALID_ARGUMENT",
            f"limit must be between 1 and {maximum}",
        )

    return limit

def _validate_types(
    values: list[str] | None,
) -> list[str] | None:
    if values is None:
        return None

    if len(values) > 20 or any(
        not isinstance(v, str) or not v.strip()
        for v in values
    ):
        raise ToolError(
            "INVALID_ARGUMENT",
            "relationship_types must contain 0..20 nonempty strings",
        )

    return list(dict.fromkeys(values)) or None

def _normalize_relationship(
    item: dict[str, Any],
) -> dict[str, Any] | None:
    source = item.get("from") or {}
    target = item.get("to") or {}

    if (
        not item.get("id")
        or not source.get("id")
        or not target.get("id")
    ):
        return None

    return {
        "id": item["id"],
        "standard_id": item.get("standard_id"),
        "relationship_type": item.get("relationship_type"),
        "source_id": source["id"],
        "source_type": source.get("entity_type"),
        "target_id": target["id"],
        "target_type": target.get("entity_type"),
        "confidence": item.get("confidence"),
        "description": item.get("description"),
        "created_at": item.get("created_at"),
    }

class GraphService:
    def __init__(
        self,
        factory: Any,
        intelligence: Any,
    ) -> None:
        self._factory = factory
        self._intelligence = intelligence

    @staticmethod
    def _page(
        client: Any,
        entity_id: str,
        *,
        direction: Direction = "both",
        relationship_types: list[str] | None = None,
        limit: int = 25,
        cursor: str | None = None,
        timeline: bool = False,
    ) -> dict[str, Any]:
        if (
            not isinstance(entity_id, str)
            or not entity_id.strip()
        ):
            raise ToolError(
                "INVALID_ARGUMENT",
                "entity_id must not be blank",
            )

        if direction not in (
            "both",
            "incoming",
            "outgoing",
        ):
            raise ToolError(
                "INVALID_ARGUMENT",
                "invalid direction",
            )

        _validate_limit(limit)
        types = _validate_types(relationship_types)

        variables = {
            "fromOrToId": (
                [entity_id]
                if direction == "both"
                else None
            ),
            "fromId": (
                [entity_id]
                if direction == "outgoing"
                else None
            ),
            "toId": (
                [entity_id]
                if direction == "incoming"
                else None
            ),
            "relationship_type": types,
            "first": limit,
            "after": cursor,
        }

        query = _RELATIONSHIPS_QUERY
        if timeline:
            query = query.replace("first: $first", "first: $first orderBy: created_at orderMode: desc")
            query = query.replace("        created_at", "        created_at\n        start_time\n        stop_time")
        response = client.query(query, variables)

        connection = (
            (response.get("data") or {})
            .get("stixCoreRelationships")
        )

        if not isinstance(connection, dict):
            raise RuntimeError(
                "OpenCTI did not return stixCoreRelationships"
            )

        edges = connection.get("edges") or []
        items = []

        for edge in edges:
            if (
                not isinstance(edge, dict)
                or not isinstance(edge.get("node"), dict)
            ):
                continue

            item = _normalize_relationship(
                edge["node"]
            )

            if item is not None:
                if timeline:
                    item.update({field: edge["node"].get(field) for field in ("start_time", "stop_time")})
                items.append(item)

        info = connection.get("pageInfo") or {}

        return {
            "items": items,
            "pagination": {
                "end_cursor": info.get("endCursor"),
                "has_next_page": bool(
                    info.get("hasNextPage")
                ),
                "global_count": info.get("globalCount"),
            },
        }

    def get_relationships(
        self,
        entity_id: str,
        direction: Direction = "both",
        relationship_types: list[str] | None = None,
        limit: int = 25,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        page = self._page(
            self._factory.create(),
            entity_id,
            direction=direction,
            relationship_types=relationship_types,
            limit=limit,
            cursor=cursor,
        )

        return {
            "data": {
                "relationships": page["items"],
            },
            "pagination": page["pagination"],
        }

    def get_related_entities(
        self,
        entity_id: str,
        direction: Direction = "both",
        relationship_types: list[str] | None = None,
        limit: int = 25,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        page = self._page(
            self._factory.create(),
            entity_id,
            direction=direction,
            relationship_types=relationship_types,
            limit=limit,
            cursor=cursor,
        )

        entities: dict[str, dict[str, Any]] = {}

        for rel in page["items"]:
            if rel["source_id"] == entity_id:
                other_id = rel["target_id"]
                other_type = rel["target_type"]
                relation = "outgoing"

            elif rel["target_id"] == entity_id:
                other_id = rel["source_id"]
                other_type = rel["source_type"]
                relation = "incoming"

            else:
                continue

            info = entities.setdefault(
                other_id,
                {
                    "id": other_id,
                    "entity_type": other_type,
                    "relationships": [],
                },
            )

            info["relationships"].append(
                {
                    "id": rel["id"],
                    "type": rel["relationship_type"],
                    "direction": relation,
                }
            )

        return {
            "data": {
                "entity_id": entity_id,
                "entities": list(entities.values()),
            },
            "pagination": page["pagination"],
        }

    def traverse_threat_graph(
        self,
        entity_id: str,
        direction: Direction = "both",
        relationship_types: list[str] | None = None,
        max_depth: int = 2,
        max_nodes: int = 50,
        max_edges: int = 100,
        max_requests: int = 20,
        page_size: int = 50,
    ) -> dict[str, Any]:
        if (
            not isinstance(entity_id, str)
            or not entity_id.strip()
        ):
            raise ToolError(
                "INVALID_ARGUMENT",
                "entity_id must not be blank",
            )

        if not 1 <= max_depth <= 3:
            raise ToolError(
                "INVALID_ARGUMENT",
                "max_depth must be 1..3",
            )

        _validate_limit(max_nodes, maximum=100)
        _validate_limit(max_edges, maximum=200)
        _validate_limit(max_requests, maximum=30)
        _validate_limit(page_size)

        if direction not in (
            "both",
            "incoming",
            "outgoing",
        ):
            raise ToolError(
                "INVALID_ARGUMENT",
                "invalid direction",
            )

        types = _validate_types(relationship_types)

        client = self._factory.create()

        nodes: dict[str, dict[str, Any]] = {
            entity_id: {
                "id": entity_id,
                "entity_type": None,
            }
        }

        edges: dict[str, dict[str, Any]] = {}

        queue: deque[tuple[str, int]] = deque(
            [(entity_id, 0)]
        )

        requests_used = 0
        max_depth_reached = 0
        truncation_reason: str | None = None

        while queue and not truncation_reason:
            current_id, depth = queue.popleft()

            max_depth_reached = max(
                max_depth_reached,
                depth,
            )

            if depth >= max_depth:
                continue

            cursor: str | None = None

            while True:
                if requests_used >= max_requests:
                    truncation_reason = "max_requests"
                    break

                if len(edges) >= max_edges:
                    truncation_reason = "max_edges"
                    break

                remaining = max_edges - len(edges)

                result = self._page(
                    client,
                    current_id,
                    direction=direction,
                    relationship_types=types,
                    limit=min(page_size, remaining),
                    cursor=cursor,
                )

                requests_used += 1

                for rel in result["items"]:
                    if rel["id"] in edges:
                        continue

                    if rel["source_id"] == current_id:
                        other_id = rel["target_id"]
                        other_type = rel["target_type"]

                    elif rel["target_id"] == current_id:
                        other_id = rel["source_id"]
                        other_type = rel["source_type"]

                    else:
                        continue

                    if (
                        other_id not in nodes
                        and len(nodes) >= max_nodes
                    ):
                        truncation_reason = "max_nodes"
                        break

                    for node_id, node_type in (
                        (
                            rel["source_id"],
                            rel["source_type"],
                        ),
                        (
                            rel["target_id"],
                            rel["target_type"],
                        ),
                    ):
                        if (
                            node_id == current_id
                            and nodes[node_id]["entity_type"] is None
                        ):
                            nodes[node_id]["entity_type"] = node_type

                    edges[rel["id"]] = rel

                    if other_id not in nodes:
                        nodes[other_id] = {
                            "id": other_id,
                            "entity_type": other_type,
                        }

                        max_depth_reached = max(
                            max_depth_reached,
                            depth + 1,
                        )

                        queue.append(
                            (other_id, depth + 1)
                        )

                    if len(edges) >= max_edges:
                        truncation_reason = "max_edges"
                        break

                if truncation_reason:
                    break

                pagination = result["pagination"]

                if not pagination["has_next_page"]:
                    break

                next_cursor = pagination["end_cursor"]

                if (
                    not next_cursor
                    or next_cursor == cursor
                ):
                    truncation_reason = "invalid_cursor"
                    break

                cursor = next_cursor

        return {
            "data": {
                "root_entity_id": entity_id,
                "nodes": list(nodes.values()),
                "edges": list(edges.values()),
                "max_depth_reached": max_depth_reached,
                "requests_used": requests_used,
                "truncated": truncation_reason is not None,
                "truncation_reason": truncation_reason,
            }
        }

    def get_investigation_context(
        self,
        entity_id: str,
        max_depth: int = 1,
        max_nodes: int = 50,
        max_edges: int = 100,
    ) -> dict[str, Any]:
        entity_result = self._intelligence.get_entity(
            entity_id
        )

        if entity_result.get("data") is None:
            raise ToolError(
                "NOT_FOUND",
                "Entity not found",
            )

        graph = self.traverse_threat_graph(
            entity_id,
            max_depth=max_depth,
            max_nodes=max_nodes,
            max_edges=max_edges,
        )["data"]

        types = Counter(
            node.get("entity_type") or "Unknown"
            for node in graph["nodes"]
        )

        relations = Counter(
            edge.get("relationship_type") or "Unknown"
            for edge in graph["edges"]
        )

        return {
            "data": {
                "entity": entity_result.get("data"),
                "graph": graph,
                "summary": {
                    "entity_count": len(graph["nodes"]),
                    "relationship_count": len(graph["edges"]),
                    "entities_by_type": dict(types),
                    "relationships_by_type": dict(relations),
                    "complete": not graph["truncated"],
                },
            }
        }

    def _resolve_id(self, entity_id: str) -> str:
        return self._intelligence.get_entity(entity_id)["data"]["id"]

    def find_relationship_path(
        self, source_id, target_id, direction="both", relationship_types=None,
        max_depth=3, max_nodes=100, max_edges=200, max_requests=30,
    ) -> dict:
        source, target = self._resolve_id(source_id), self._resolve_id(target_id)
        graph = self.traverse_threat_graph(
            source, direction, relationship_types, max_depth, max_nodes, max_edges, max_requests,
        )["data"]
        adjacency = defaultdict(list)
        for edge in graph["edges"]:
            start, end = edge["source_id"], edge["target_id"]
            if direction != "incoming":
                adjacency[start].append((end, edge))
            if direction != "outgoing":
                adjacency[end].append((start, edge))
        queue = deque([(source, [source], [])])
        visited = {source}
        path, relationships = [], []
        while queue:
            node, nodes, edges = queue.popleft()
            if node == target:
                path, relationships = nodes, edges
                break
            if len(edges) < max_depth:
                for neighbor, edge in adjacency[node]:
                    if neighbor not in visited:
                        visited.add(neighbor)
                        queue.append((neighbor, [*nodes, neighbor], [*edges, edge]))
        return {"data": {
            "source_id": source, "target_id": target, "found": bool(path),
            "node_ids": path, "relationships": relationships,
            "max_depth": max_depth, "truncated": graph["truncated"],
            "truncation_reason": graph["truncation_reason"],
        }}

    def find_common_neighbors(
        self, entity_ids, direction="both", relationship_types=None, limit=50,
        *, neighbor_types=None,
    ) -> dict:
        if not 2 <= len(entity_ids) <= 10:
            raise ToolError("INVALID_ARGUMENT", "Expected 2..10 entity IDs")
        roots = list(dict.fromkeys(self._resolve_id(value) for value in entity_ids))
        if len(roots) != len(entity_ids):
            raise ToolError("INVALID_ARGUMENT", "Expected at least two distinct entities")
        client = self._factory.create()
        neighbors = {}
        truncated = False
        for root in roots:
            page = self._page(client, root, direction=direction,
                              relationship_types=relationship_types, limit=limit)
            truncated |= page["pagination"]["has_next_page"]
            for edge in page["items"]:
                if root not in (edge["source_id"], edge["target_id"]):
                    continue
                side = "target" if edge["source_id"] == root else "source"
                entity_id, kind = edge[f"{side}_id"], edge[f"{side}_type"]
                if entity_id in roots or (neighbor_types and kind not in neighbor_types):
                    continue
                item = neighbors.setdefault(entity_id, {
                    "id": entity_id, "entity_type": kind, "relationships_by_entity": {},
                })
                item["relationships_by_entity"].setdefault(root, []).append(edge)
        shared = [item for item in neighbors.values()
                  if len(item["relationships_by_entity"]) == len(roots)]
        return {"data": {"entity_ids": roots, "items": shared, "truncated": truncated}}

    def find_shared_infrastructure(self, entity_ids, limit=50) -> dict:
        return self.find_common_neighbors(entity_ids, limit=limit, neighbor_types={
            "Infrastructure", "IPv4-Addr", "IPv6-Addr", "Domain-Name",
            "Hostname", "Url", "Autonomous-System", "X509-Certificate",
        })

    def correlate_iocs(self, iocs) -> dict:
        if not 2 <= len(iocs) <= 5:
            raise ToolError("INVALID_ARGUMENT", "Expected 2..5 IoCs")
        matches, links = [], {}
        seen = set()
        for ioc in iocs:
            value = text_arg(ioc["value"], "value")
            kind = ioc["observable_type"]
            key = (kind, value.lower() if kind in {"Domain-Name", "StixFile"} else value)
            if key in seen:
                raise ToolError("INVALID_ARGUMENT", "Expected distinct IoCs")
            seen.add(key)
            evidence = self._intelligence.get_ioc_evidence(value, kind)["data"]
            index = len(matches)
            matches.append(evidence)
            for category in ("items", "indicators", "reports"):
                for item in evidence[category]:
                    link = links.setdefault((category, item["id"]), {
                        "kind": {"items": "observable", "indicators": "indicator",
                                 "reports": "report"}[category],
                        "object": item, "ioc_indexes": set(),
                    })
                    link["ioc_indexes"].add(index)
        shared = [{**item, "ioc_indexes": sorted(item["ioc_indexes"])}
                  for item in links.values() if len(item["ioc_indexes"]) >= 2]
        return {"data": {"iocs": matches, "shared": shared,
                         "truncated": any(item["truncated"] for item in matches)}}

    def get_entity_timeline(self, entity_id, limit=25) -> dict:
        entity = self._intelligence.get_entity(entity_id, extra_fields=(
            "first_seen", "last_seen", "created", "modified", "published", "valid_from",
        ))["data"]
        entity_id = entity["id"]
        page = self._page(self._factory.create(), entity_id, limit=limit, timeline=True)
        sightings = self._intelligence.get_entity_sightings(entity_id, None, None, limit, None)
        events = []
        for kind, items, fields in (
            ("entity", [entity], ("first_seen", "last_seen", "published", "valid_from",
                                  "valid_until", "created", "modified", "created_at", "updated_at")),
            ("relationship", page["items"], ("start_time", "stop_time", "created_at")),
            ("sighting", sightings["data"]["items"], ("first_seen", "last_seen")),
        ):
            for item in items:
                for field in fields:
                    if item.get(field):
                        date = parse_date(item[field])
                        if date and item[field][:10] not in {"1970-01-01", "9999-12-31"}:
                            events.append({"kind": kind, "field": field, "date": date.isoformat(),
                                           "object": item})
        events.sort(key=lambda event: event["date"], reverse=True)
        return {"data": {
            "entity_id": entity_id, "events": events,
            "truncated": page["pagination"]["has_next_page"]
            or sightings["pagination"]["has_next_page"],
        }}

    def _relationship_detail(self, relationship_id, fields, limit=25):
        relationship_id = text_arg(relationship_id, "relationship_id", 200)
        params = {"id": relationship_id}
        limit_arg = ""
        if "$limit" in fields:
            limit_arg = ", $limit: Int!"
            params["limit"] = limit
        result = self._factory.create().query(
            f"""query RelationshipDetail($id: ID!{limit_arg}) {{
                stixCoreRelationship(id: $id) {{
                    id entity_type relationship_type is_inferred fromId toId
                    {fields}
                }}
            }}""",
            params,
        )
        item = _graphql_data(result)["stixCoreRelationship"]
        if item is None:
            raise ToolError("NOT_FOUND", "Relationship not found or inaccessible")
        return {"data": item}

    def get_relationship_evidence(self, relationship_id, limit=25) -> dict:
        _validate_limit(limit)
        return self._relationship_detail(relationship_id, """
            confidence description created start_time stop_time
            createdBy { id name }
            objectMarking { id definition }
            externalReferences(first: $limit) {
                edges { node { id source_name url external_id description } }
                pageInfo { hasNextPage }
            }
            containers(first: $limit) {
                edges { node { id entity_type representative { main } } }
                pageInfo { hasNextPage }
            }
        """, limit)

    def explain_inferred_relationship(self, relationship_id) -> dict:
        return self._relationship_detail(relationship_id, """
            x_opencti_inferences {
                rule { id name description activated }
                attributes { field value }
                explanation {
                    ... on BasicObject { id entity_type }
                    ... on BasicRelationship { id entity_type }
                    ... on StixCoreRelationship { relationship_type fromId toId }
                }
            }
        """)

    def get_container_correlations(self, container_id, limit=25, cursor=None) -> dict:
        validate_page(limit, cursor)
        result = self._factory.create().query("""
            query ContainerCorrelations($id: String!, $first: Int!, $after: ID) {
                container(id: $id) {
                    id
                    relatedContainers(first: $first, after: $after,
                        types: ["Report", "Case-Incident", "Case-Rfi", "Case-Rft"],
                        viaTypes: ["Indicator", "Stix-Cyber-Observable"]) {
                        edges { node { id entity_type representative { main } } }
                        pageInfo { hasNextPage endCursor }
                    }
                }
            }
        """, {"id": text_arg(container_id, "container_id", 200), "first": limit, "after": cursor})
        container = _graphql_data(result)["container"]
        if container is None:
            raise ToolError("NOT_FOUND", "Container not found or inaccessible")
        connection = container["relatedContainers"]
        page = connection["pageInfo"]
        return {
            "data": {"container_id": container["id"],
                     "items": [edge["node"] for edge in connection["edges"]
                               if edge["node"]["id"] != container["id"]]},
            "pagination": {"has_next_page": page["hasNextPage"],
                           "next_cursor": page["endCursor"] if page["hasNextPage"] else None},
        }

    def export_threat_graph(self, entity_id, format="json", max_depth=2,
                            max_nodes=50, max_edges=100, max_requests=20) -> dict:
        root = self._resolve_id(entity_id)
        graph = self.traverse_threat_graph(root, max_depth=max_depth, max_nodes=max_nodes,
                                           max_edges=max_edges, max_requests=max_requests)["data"]
        if format == "json":
            content = graph
        elif format == "graphml":
            content = _graphml(graph)
        elif format == "stix":
            content = self._export_stix(graph)
        else:
            raise ToolError("INVALID_ARGUMENT", "Expected json, graphml or stix")
        return {"data": {"format": format, "content": content,
                         "truncated": graph["truncated"],
                         "truncation_reason": graph["truncation_reason"]}}

    def _export_stix(self, graph):
        client = self._factory.create()
        ids = list(dict.fromkeys(item["id"] for item in graph["nodes"] + graph["edges"]))
        objects = {}
        for start in range(0, len(ids), 10):
            variables = {f"id{i}": value for i, value in enumerate(ids[start:start + 10])}
            args = ", ".join(f"${key}: String!" for key in variables)
            fields = "\n".join(f"""{key}: stixCoreObjectOrStixCoreRelationship(id: ${key}) {{
                ... on StixCoreObject {{ toStix(version: stix_2_1) }}
                ... on StixCoreRelationship {{ toStix(version: stix_2_1) }}
            }}""" for key in variables)
            result = _graphql_data(client.query(f"query GraphExport({args}) {{ {fields} }}", variables))
            for key in variables:
                raw = (result.get(key) or {}).get("toStix")
                if not raw:
                    raise ToolError("EXPORT_UNAVAILABLE", "OpenCTI did not return STIX for a graph object")
                try:
                    item = json.loads(raw)
                    objects[item["id"]] = item
                except (ValueError, KeyError, TypeError) as error:
                    raise ToolError("UPSTREAM_BAD_RESPONSE", "Invalid STIX from OpenCTI") from error
        return {"type": "bundle", "id": f"bundle--{uuid4()}", "objects": list(objects.values())}


def _graphql_data(response):
    if response.get("errors") or not isinstance(response.get("data"), dict):
        raise ToolError("UPSTREAM_BAD_RESPONSE", "OpenCTI did not return the requested graph data")
    return response["data"]


def _graphml(graph):
    doc = ET.Element("graphml", xmlns="http://graphml.graphdrawing.org/xmlns")
    ET.SubElement(doc, "key", {"id": "metadata", "for": "all",
                              "attr.name": "metadata", "attr.type": "string"})
    output = ET.SubElement(doc, "graph", edgedefault="directed")
    node_ids = {}
    for index, node in enumerate(graph["nodes"]):
        node_ids[node["id"]] = f"n{index}"
        element = ET.SubElement(output, "node", id=f"n{index}")
        ET.SubElement(element, "data", key="metadata").text = json.dumps(node)
    for index, edge in enumerate(graph["edges"]):
        element = ET.SubElement(output, "edge", id=f"e{index}",
                                source=node_ids[edge["source_id"]], target=node_ids[edge["target_id"]])
        ET.SubElement(element, "data", key="metadata").text = json.dumps(edge)
    return ET.tostring(doc, encoding="unicode")
