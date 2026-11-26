"""FastAPI application factory.

Run locally with::

    uvicorn sensor_gateway.api.app:app --reload

Interactive docs are then served at http://127.0.0.1:8000/docs.
"""

from __future__ import annotations

from fastapi import FastAPI

from sensor_gateway import __version__
from sensor_gateway.api import routes_ingest, routes_nodes
from sensor_gateway.services import GatewayService


def create_app(service: GatewayService | None = None) -> FastAPI:
    """Build an app with its own service instance.

    Args:
        service: inject a pre-configured service (custom thresholds, a
            persistent repository, a fixed clock in tests). Defaults to an
            in-memory service with the default thresholds.
    """
    app = FastAPI(
        title="BICbox Sensor Gateway Triage",
        version=__version__,
        description=(
            "Ingests sensor-node telemetry, quarantines malformed rows, deduplicates "
            "events and triages each node on operational health and security posture."
        ),
    )
    app.state.service = service or GatewayService()
    app.include_router(routes_ingest.router)
    app.include_router(routes_nodes.router)

    @app.get("/healthz", tags=["meta"])
    def healthz() -> dict[str, str]:
        """Liveness probe."""
        return {"status": "ok"}

    return app


#: Module-level app for ``uvicorn sensor_gateway.api.app:app``.
app = create_app()
