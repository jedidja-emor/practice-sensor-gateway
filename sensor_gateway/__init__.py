"""BICbox sensor gateway triage service.

Package layout (dependencies only point downwards):

    api/          FastAPI routes and app factory        (HTTP layer)
    services/     ingest pipeline + fleet queries       (orchestration)
    ingestion/    CSV reading + row validation          (input adapters)
    repository.py idempotent event store + latest state (persistence)
    schemas.py    Pydantic v2 models: input + responses (contracts)
    domain/       triage rules, thresholds, metrics     (pure Python, no HTTP)
"""

__version__ = "0.1.0"
