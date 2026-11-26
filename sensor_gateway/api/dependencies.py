"""FastAPI dependency wiring.

The service instance lives on ``app.state`` so each app (and each test
client) owns an isolated repository.
"""

from __future__ import annotations

from fastapi import Request

from sensor_gateway.services import GatewayService


def get_service(request: Request) -> GatewayService:
    """Return the ``GatewayService`` bound to the running app."""
    return request.app.state.service
