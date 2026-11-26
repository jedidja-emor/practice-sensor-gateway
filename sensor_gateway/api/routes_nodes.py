"""Query and fleet inspection endpoints."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, TypeVar

from fastapi import APIRouter, Depends, HTTPException, Query, status

from sensor_gateway.api.dependencies import get_service
from sensor_gateway.domain.models import HealthStatus, SecurityStatus
from sensor_gateway.schemas import FleetSummary, NodeDetail, NodeSummary
from sensor_gateway.services import GatewayService

router = APIRouter(prefix="/api/v1", tags=["nodes"])

E = TypeVar("E", bound=StrEnum)

ServiceDep = Annotated[GatewayService, Depends(get_service)]


def _parse_enum(enum_cls: type[E], value: str | None, name: str) -> E | None:
    """Case-insensitive enum parsing for query filters (``?health=critical`` works).

    Raises HTTP 422 listing the allowed values on an unknown value.
    """
    if value is None:
        return None
    try:
        return enum_cls(value.strip().upper())
    except ValueError:
        allowed = ", ".join(member.value for member in enum_cls)
        raise HTTPException(
            status_code=422,  # same code FastAPI uses for other query errors
            detail=f"invalid {name} '{value}'; allowed: {allowed}",
        ) from None


@router.get("/nodes", response_model=list[NodeSummary])
def list_nodes(
    service: ServiceDep,
    health: Annotated[str | None, Query(description="HEALTHY | WARNING | CRITICAL")] = None,
    security: Annotated[str | None, Query(description="CLEAR | SUSPICIOUS | COMPROMISED")] = None,
    cluster_head: Annotated[bool | None, Query(description="true / false")] = None,
) -> list[NodeSummary]:
    """Latest state per node, sorted by node_id. Filters are combined with AND."""
    return service.list_nodes(
        health=_parse_enum(HealthStatus, health, "health"),
        security=_parse_enum(SecurityStatus, security, "security"),
        cluster_head=cluster_head,
    )


@router.get("/nodes/{node_id}", response_model=NodeDetail)
def get_node(node_id: str, service: ServiceDep) -> NodeDetail:
    """Case-insensitive lookup of one node's latest metrics, triage and recommendation."""
    node = service.get_node(node_id)
    if node is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"node '{node_id}' not found")
    return node


@router.get("/fleet/summary", response_model=FleetSummary, tags=["fleet"])
def fleet_summary(service: ServiceDep) -> FleetSummary:
    """Fleet-wide health/security counts and Anomaly_Status alignment diagnostics."""
    return service.fleet_summary()
