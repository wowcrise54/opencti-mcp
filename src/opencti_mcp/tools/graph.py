"""MCP tools for graph exploration and investigation context."""

from __future__ import annotations

from typing import Annotated, Literal

from mcp.server import MCPServer
from pydantic import BaseModel, Field

from opencti_mcp.core.common import execute
from opencti_mcp.services.graph import (
    Direction,
    GraphService,
)

EntityId = Annotated[str, Field(min_length=1, max_length=200)]
EntityIds = Annotated[list[EntityId], Field(min_length=2, max_length=10)]
PageLimit = Annotated[int, Field(ge=1, le=100)]
Depth = Annotated[int, Field(ge=1, le=3)]
EdgeLimit = Annotated[int, Field(ge=1, le=200)]
RequestLimit = Annotated[int, Field(ge=1, le=30)]


class IoC(BaseModel):
    value: Annotated[str, Field(min_length=1, max_length=2048)]
    observable_type: str


def register_graph_tools(
    mcp: MCPServer,
    graph: GraphService,
) -> None:

    @mcp.tool()
    def get_relationships(
        entity_id: Annotated[str, Field(min_length=1)],
        direction: Direction = "both",
        relationship_types: list[str] | None = None,
        limit: Annotated[int, Field(ge=1, le=100)] = 25,
        cursor: str | None = None,
    ) -> dict:
        """
        Get paginated STIX relationships for an entity.

        direction:
            both: incoming and outgoing relationships
            incoming: relationships targeting the entity
            outgoing: relationships originating from the entity
        """
        return execute(
            lambda: graph.get_relationships(
                entity_id,
                direction,
                relationship_types,
                limit,
                cursor,
            )
        )

    @mcp.tool()
    def get_related_entities(
        entity_id: Annotated[str, Field(min_length=1)],
        direction: Direction = "both",
        relationship_types: list[str] | None = None,
        limit: Annotated[int, Field(ge=1, le=100)] = 25,
        cursor: str | None = None,
    ) -> dict:
        """
        Get neighboring entities and their relationship metadata.
        """
        return execute(
            lambda: graph.get_related_entities(
                entity_id,
                direction,
                relationship_types,
                limit,
                cursor,
            )
        )

    @mcp.tool()
    def traverse_threat_graph(
        entity_id: Annotated[str, Field(min_length=1)],
        direction: Direction = "both",
        relationship_types: list[str] | None = None,
        max_depth: Annotated[int, Field(ge=1, le=3)] = 2,
        max_nodes: Annotated[int, Field(ge=1, le=100)] = 50,
        max_edges: Annotated[int, Field(ge=1, le=200)] = 100,
        max_requests: Annotated[int, Field(ge=1, le=30)] = 20,
    ) -> dict:
        """
        Traverse the OpenCTI threat graph using bounded BFS.

        Returns nodes, edges, traversal statistics
        and truncation status.
        """
        return execute(
            lambda: graph.traverse_threat_graph(
                entity_id,
                direction,
                relationship_types,
                max_depth,
                max_nodes,
                max_edges,
                max_requests,
            )
        )

    @mcp.tool()
    def get_investigation_context(
        entity_id: Annotated[str, Field(min_length=1)],
        max_depth: Annotated[int, Field(ge=1, le=3)] = 1,
        max_nodes: Annotated[int, Field(ge=1, le=100)] = 50,
        max_edges: Annotated[int, Field(ge=1, le=200)] = 100,
    ) -> dict:
        """
        Get an entity, its local threat graph and
        a structured investigation summary.
        """
        return execute(
            lambda: graph.get_investigation_context(
                entity_id,
                max_depth,
                max_nodes,
                max_edges,
            )
        )

    @mcp.tool()
    def find_relationship_path(
        source_id: EntityId,
        target_id: EntityId,
        direction: Direction = "both",
        relationship_types: list[str] | None = None,
        max_depth: Depth = 3,
        max_nodes: PageLimit = 100,
        max_edges: EdgeLimit = 200,
        max_requests: RequestLimit = 30,
    ) -> dict:
        """Find a shortest STIX core relationship path within the bounded graph."""
        return execute(lambda: graph.find_relationship_path(
            source_id, target_id, direction, relationship_types,
            max_depth, max_nodes, max_edges, max_requests,
        ))

    @mcp.tool()
    def find_common_neighbors(
        entity_ids: EntityIds,
        direction: Direction = "both",
        relationship_types: list[str] | None = None,
        limit: PageLimit = 50,
    ) -> dict:
        """Find direct neighbors shared by all supplied entities, with supporting relationships."""
        return execute(lambda: graph.find_common_neighbors(entity_ids, direction, relationship_types, limit))

    @mcp.tool()
    def correlate_iocs(iocs: Annotated[list[IoC], Field(min_length=2, max_length=5)]) -> dict:
        """Find shared OpenCTI observables, indicators and reports for multiple typed IoCs."""
        return execute(lambda: graph.correlate_iocs([ioc.model_dump() for ioc in iocs]))

    @mcp.tool()
    def find_shared_infrastructure(entity_ids: EntityIds, limit: PageLimit = 50) -> dict:
        """Find shared direct infrastructure nodes, addresses, domains, URLs, ASNs and certificates."""
        return execute(lambda: graph.find_shared_infrastructure(entity_ids, limit))

    @mcp.tool()
    def get_entity_timeline(entity_id: EntityId, limit: PageLimit = 25) -> dict:
        """List dated entity activity, core relationships and sightings, newest first."""
        return execute(lambda: graph.get_entity_timeline(entity_id, limit))

    @mcp.tool()
    def get_relationship_evidence(relationship_id: EntityId, limit: PageLimit = 25) -> dict:
        """Get a core relationship's author, markings, external references and containing analyses."""
        return execute(lambda: graph.get_relationship_evidence(relationship_id, limit))

    @mcp.tool()
    def explain_inferred_relationship(relationship_id: EntityId) -> dict:
        """Get OpenCTI inference rules, contributing objects and computed attributes for a relationship."""
        return execute(lambda: graph.explain_inferred_relationship(relationship_id))

    @mcp.tool()
    def get_container_correlations(
        container_id: EntityId, limit: PageLimit = 25, cursor: str | None = None,
    ) -> dict:
        """Find reports and cases correlated with a container via shared indicators or observables."""
        return execute(lambda: graph.get_container_correlations(container_id, limit, cursor))

    @mcp.tool()
    def export_threat_graph(
        entity_id: EntityId,
        format: Literal["json", "graphml", "stix"] = "json",
        max_depth: Depth = 2,
        max_nodes: PageLimit = 50,
        max_edges: EdgeLimit = 100,
        max_requests: RequestLimit = 20,
    ) -> dict:
        """Export a bounded STIX core relationship graph as JSON, GraphML or a STIX 2.1 bundle."""
        return execute(lambda: graph.export_threat_graph(
            entity_id, format, max_depth, max_nodes, max_edges, max_requests,
        ))
