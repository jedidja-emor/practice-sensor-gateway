# BICbox Sensor Gateway Triage Service

A Python 3.11+ / FastAPI / Pydantic v2 service that ingests sensor-node
telemetry (CSV or JSON), quarantines malformed rows without failing the
batch, deduplicates and orders events by timestamp, and triages every node on
two independent axes: **operational health** and **security posture**.

Built against the Kaggle *Sensor Network Anomaly Detection Dataset*.

---

## Quick start

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"

pytest                                            # 115 tests
uvicorn sensor_gateway.api.app:app --reload       # http://127.0.0.1:8000/docs
```

Try it:

```bash
curl -F "file=@data/sensor_sample_500.csv" http://127.0.0.1:8000/api/v1/ingest/csv
curl "http://127.0.0.1:8000/api/v1/nodes?health=CRITICAL&cluster_head=true"
curl http://127.0.0.1:8000/api/v1/nodes/node_104
curl http://127.0.0.1:8000/api/v1/fleet/summary
```

CLI runner (no server):

```bash
python -m sensor_gateway.cli data/sensor_sample_500.csv --summary --show-rejected
```

Rebuild the fixture or the calibration numbers from the raw Kaggle CSV (kept
out of Git):

```bash
python scripts/build_fixture.py path/to/sensor_network_anomaly_dataset.csv
python scripts/calibrate.py     path/to/sensor_network_anomaly_dataset.csv
```

## API

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/ingest/csv` | Multipart CSV upload (Kaggle column names) |
| POST | `/api/v1/ingest/json` | JSON array of raw records (Kaggle or snake_case keys) |
| GET | `/api/v1/nodes` | Latest state per node, sorted by `node_id`; filters `health`, `security`, `cluster_head` (AND-ed, case-insensitive) |
| GET | `/api/v1/nodes/{node_id}` | Case/whitespace-insensitive lookup: metrics, both axes with reasons, operator recommendation; 404 if unknown |
| GET | `/api/v1/fleet/summary` | Fleet counts per axis + ground-truth alignment diagnostic |
| GET | `/api/v1/quarantine` | Audit trail of rejected rows (raw payload + receive time) |
| GET | `/healthz` | Liveness probe |

Ingestion always returns **HTTP 200** with
`total_rows = accepted_count + duplicate_count + rejected_count`. Only an
unreadable request (non-UTF-8 file, no CSV header, JSON body not an array)
gets a 4xx.

## Architecture

```
sensor_gateway/
  domain/            pure Python, no FastAPI/Pydantic imports (guarded by a test)
    models.py          HealthStatus, SecurityStatus, TriageResult, TelemetryLike protocol
    thresholds.py      TriageThresholds - every limit in one frozen config object
    triage.py          evaluate_health / evaluate_security / triage
    recommendations.py operator action text
    ground_truth.py    rule flags vs Anomaly_Status diagnostic
  schemas.py         Pydantic v2: TelemetryRecord (normalization + bounds), API models
  ingestion/
    csv_reader.py      file-level parsing only (bytes -> rows)
    validation.py      row-level validation -> accepted record or RejectedRow
  repository.py      TelemetryRepository protocol + thread-safe in-memory store
  services/          GatewayService: ingest, list, get, summary (transport-agnostic)
  api/               app factory, dependencies, ingest and query routers
  cli.py             same pipeline from the command line
```

Key choices:

- **Rules, not ML.** The spec asks for deterministic triage, and every
  status carries the list of rules that fired (`health_reasons`,
  `security_reasons`). An operator who has 24 hours to decide whether an
  incident is reportable under the Cbw/NIS2 needs to see *why*.
- **Two independent axes.** A healthy node can be compromised and a dying
  node can be clean; merging the axes would hide one behind the other.
- **One validation pipeline.** CSV and JSON both go through
  `validate_row`, so rules cannot drift between transports. `validate_row`
  never raises for bad data, which is what makes partial-batch handling simple.
- **Repository behind a Protocol.** The service depends on
  `TelemetryRepository`, not on the in-memory class, so a durable store is a
  drop-in (see scaling below).
- **Injected dependencies.** `create_app(service)` and
  `GatewayService(repository, thresholds, clock)` make tests isolated and
  deterministic and allow per-site thresholds.

## Validation & normalization rules

| Field | Rule |
|---|---|
| `Node_ID` | trimmed, UPPERCASE; empty / whitespace-only rejected; JSON integers accepted |
| `Sensor_Type` | trimmed, UPPERCASE, must be in allow-list `GAS, HUMIDITY, LIGHT, MOTION, PRESSURE, TEMPERATURE, VIBRATION` (all 7 values in the dataset). Unknown types are rejected so a typo cannot create a phantom category. |
| `Timestamp` | parsed to timezone-aware **UTC**; naive values (dataset format `2024-01-01 00:00:00`) are taken as UTC; offsets converted |
| `CPU_Usage`, `Memory_Usage`, `Humidity_Value` | [0, 100] |
| `Packet_Drop_Rate` | **[0, 1] fraction** (dataset range 0.01-0.50) |
| `Residual_Energy`, `Transmission_Delay_ms`, rates/counts | >= 0 |
| `Failed_Login_Attempts`, `Suspicious_Packet_Count`, `Retransmission_Count`, `Hop_Count`, `Neighbor_Count` | integers >= 0 (`2.5` rejected) |
| `Unauthorized_Access_Flag`, `Cluster_Head_Status` | `0/1`, `true/false`, `yes/no` -> `bool` |
| `Signal_Strength` | [-120, 0] dBm |
| `Temperature_Value` | [-40, 125] (industrial sensor range) |
| any numeric | NaN / infinity rejected; blank cells = missing |

Bounds are **physical limits, not the observed range**, so unusual but valid
readings are triaged instead of hidden in quarantine. Triage inputs plus
identifiers are required; descriptive metrics are optional so partial JSON
telemetry is still usable. `Isolation_Score`, `Encoded_Feature_Score` and
`Anomaly_Status` are optional (the first two are not in the Kaggle CSV).

Dedup and ordering (repository):

- Event identity = normalized `(node_id, timestamp)`. A repeat is counted in
  `duplicate_count`; the **first stored copy wins**, so replays are idempotent.
- A node's latest state is replaced only if `incoming.timestamp >= stored.timestamp`.
  Delayed events are still stored as history and counted as accepted, but
  never clobber newer telemetry.

## Triage rules

| Axis | Status | Rule (first matching severity wins) |
|---|---|---|
| Health | CRITICAL | `Packet_Drop_Rate > 0.40` or `Residual_Energy < 15` or `CPU_Usage >= 90` or `Transmission_Delay_ms > 250` |
| | WARNING | `Packet_Drop_Rate > 0.30` or `Residual_Energy < 30` or `CPU_Usage >= 75` or `Transmission_Delay_ms > 120` |
| | HEALTHY | otherwise |
| Security | COMPROMISED | `Unauthorized_Access_Flag` or `Failed_Login_Attempts >= 5` |
| | SUSPICIOUS | `1 <= Failed_Login_Attempts < 5` or `Suspicious_Packet_Count >= 10` |
| | CLEAR | otherwise |

All limits live in `TriageThresholds` (`sensor_gateway/domain/thresholds.py`);
inconsistent configs (warning stricter than critical) are rejected at
construction.

## Dataset calibration notes

Full Kaggle CSV: 6,700 rows, 25 columns, no missing values
(`scripts/calibrate.py`):

| Column | min | p50 | p60 | p80 | p90 | max |
|---|---|---|---|---|---|---|
| Packet_Drop_Rate | 0.010 | 0.257 | 0.305 | 0.406 | 0.452 | 0.500 |
| Transmission_Delay_ms | 5.0 | 259.6 | 309.8 | 404.3 | 453.2 | 500.0 |
| Residual_Energy | 10.0 | 55.0 | 64.1 | 81.8 | 91.0 | 100.0 |
| CPU_Usage | 10.0 | 52.9 | 61.3 | 77.9 | 86.3 | 95.0 |
| Signal_Strength (dBm) | -95.0 | -62.8 | -56.3 | -43.0 | -36.3 | -30.0 |
| Failed_Login_Attempts | 0 | 7 | 8 | 11 | 13 | 14 |
| Suspicious_Packet_Count | 0 | 49 | 59 | 80 | 90 | 99 |

Decisions:

- **Packet_Drop_Rate is a 0-1 fraction.** A percent threshold (`> 25`) would
  never fire; the spec example `> 0.25` sits at the median and would flag half
  the fleet. The spec leaves this limit open, so it is calibrated:
  **WARNING > 0.30 (top ~41%), CRITICAL > 0.40 (top ~21%)**.
- **All other thresholds are kept exactly as specified**, so they stay
  traceable to the requirement and to the boundary tests. Their effect on
  this dataset is documented instead of silently "fixed":

  | Spec rule | Share of rows flagged |
  |---|---|
  | `Transmission_Delay_ms > 250` (CRITICAL) | 52.3% |
  | `Transmission_Delay_ms > 120` (WARNING) | 78.1% |
  | `Failed_Login_Attempts >= 5` (COMPROMISED) | 66.2% |
  | `Unauthorized_Access_Flag` (COMPROMISED) | 50.6% |
  | `Suspicious_Packet_Count >= 10` (SUSPICIOUS) | 89.8% |
  | `CPU_Usage >= 90` / `Residual_Energy < 15` (CRITICAL) | 5.9% / 5.3% |

  Result on the full dataset: health 508 HEALTHY / 1,726 WARNING / 4,466
  CRITICAL; security 27 CLEAR / 1,103 SUSPICIOUS / 5,570 COMPROMISED. On a
  real fleet these limits would cause alert fatigue; the fix is a per-site
  `TriageThresholds`, not a code change.
- **Signal_Strength** is validated (-120 to 0 dBm) but not triaged; the spec
  defines no rule for it.

### Ground-truth diagnostic (and why it is not an accuracy score)

`/fleet/summary` compares "flagged on either axis" with
`Anomaly_Status != "Normal"`. On all 6,700 rows:

| TP | FP | TN | FN | recall | false-positive rate |
|---|---|---|---|---|---|
| 4,417 | 2,281 | 1 | 1 | 0.9998 | 0.9996 |

Recall looks perfect only because almost everything is flagged. The
per-column means are **the same for every label** (e.g. mean
`Packet_Drop_Rate` 0.25-0.27, `Failed_Login_Attempts` 6.6-7.4,
`Unauthorized_Access_Flag` 0.43-0.57 across all ten labels), so the labels
are statistically independent of the measurements; no threshold, and no ML
model, can separate them on this data. The dataset looks synthetic (uniform
ranges, one row per node, one row per minute).

In real wireless sensor networks, the labelled attacks (wormhole, sinkhole,
sybil, selective forwarding, blackhole) are routing behaviours seen across
nodes and over time, which is how benchmark datasets such as WSN-DS
(Almomani et al., 2016) are built. That is why the report exposes
**per-label detection rates and the false-positive rate**: they show where a
behavioural/ML second layer would be needed. `Isolation_Score` is accepted
and, when present, its mean over false negatives is reported; the Kaggle CSV
does not include it.

### Injected fixture rows (`data/sensor_sample_500.csv`)

First 500 Kaggle rows with 5 edge cases on top (`scripts/build_fixture.py`):

| Row | Case | Expected behaviour (tested) |
|---|---|---|
| 1 | Exact copy of node 1001 @ 2024-01-01 00:00 | the original row further down is counted as the 1 duplicate |
| 2 | Node 1001 @ 2023-12-31 23:55, CPU 99.0, after row 1 | stored as history; latest state keeps CPU 62.8 |
| 3 | `"  node_104 "`, sensor `"vibration"` | normalized to `NODE_104` / `VIBRATION`; `GET /nodes/node_104` works |
| 4 | CPU_Usage 142.5, Packet_Drop_Rate -0.4 | rejected with both errors |
| 5 | blank Node_ID, Timestamp `not-a-timestamp` | rejected, `node_id: null`, both errors |

Ingest result: 505 total, 502 accepted, 1 duplicate, 2 rejected, 501 nodes.
Re-uploading the file adds nothing (503 duplicates, 2 rejected).

## Regulatory context (Netherlands / EU)

BICbox gateways sit in NIS2-regulated operations. Design choices this drives:

- **Cyberbeveiligingswet (Cbw)**, the Dutch NIS2 law, in force since
  15 Aug 2026: duty of care, registration with the NCSC, and incident
  reporting (early warning **within 24 h**, notification within 72 h, final
  report within one month). Therefore:
  - every event stores `ingested_at` (when the gateway became aware) next to
    the event `timestamp`;
  - rejected rows are kept with their raw payload (`/api/v1/quarantine`) as
    an audit trail instead of being dropped;
  - COMPROMISED recommendations tell the operator to assess Cbw reporting.
- **Cyber Resilience Act**: vulnerability/incident reporting for products
  with digital elements applies since 11 Sep 2026.
- **Radio Equipment Directive delegated act 2022/30 / EN 18031**: cybersecurity
  requirements for wireless nodes and gateways since 1 Aug 2025.
- **EU Data Act**: users' right to their connected-product data; a telemetry
  export endpoint is a natural next step.
- **GDPR/AVG**: only counts of login attempts are processed, no usernames or IPs.

These are context, not legal advice; confirm obligations with NCSC/RDI.

## Production scaling trade-offs

| Concern | This repo | Production |
|---|---|---|
| Storage | in-memory dicts + lock, lost on restart | **PostgreSQL + TimescaleDB**: `events` hypertable with `UNIQUE (node_id, ts)` and `INSERT ... ON CONFLICT DO NOTHING` for dedup; `node_latest` table upserted with `ON CONFLICT (node_id) DO UPDATE ... WHERE excluded.ts >= node_latest.ts` so ordering is enforced atomically in the database |
| Idempotency at the edge | full key set in memory | **Redis** `SET evt:{node}:{ts} 1 NX EX <ttl>` in front of the DB; TTL sized to the maximum expected replay/delay window (e.g. 24-72 h) so memory stays bounded, the DB constraint remains the source of truth |
| Large uploads | whole file read into memory | **streaming CSV**: read the upload in chunks, validate row by row, insert in batches of ~1,000 with `COPY`; or accept the file, return `202` + job id and process asynchronously |
| Throughput | one process, sync handlers in the threadpool | stateless API replicas behind a load balancer (state is in the DB); MQTT/Kafka ingestion for continuous gateway streams |
| Fleet summary | computed per request | continuous aggregates / materialized view refreshed per minute |
| Thresholds | code default | per-site `TriageThresholds` stored in config/DB, versioned so a triage verdict can be traced to the thresholds used |
| Observability | none | structured logs per batch, metrics on rejected/duplicate rates (a spike in duplicates signals gateway retry storms) |

## Assumptions

- Naive timestamps are UTC (the dataset carries no zone).
- Equal `(node_id, timestamp)` with different payloads is treated as a
  replay (first copy wins), not a conflict; production could log it.
- `cluster_head` filter excludes nodes that never reported the flag.
- `node_id` sorting is lexicographic on the normalized string.
- Breakdowns in an ingest report count every accepted event of that batch,
  including out-of-order ones; fleet summary counts latest state per node.
