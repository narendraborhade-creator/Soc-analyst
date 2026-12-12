# Runbook — SOC Analyst Platform

## Prerequisites
Docker + Docker Compose. (Neither is installed on this dev machine, so run on any host with Docker.)

## 1. Start the stack
```bash
cd soc-platform
docker compose up -d
```
Services:
- backend API — http://localhost:8000
- frontend dashboard — http://localhost:5173
- OpenSearch — http://localhost:9200
- Postgres — 5432 | Redis — 6379 | Neo4j — 7474/7687

## 2. Seed sample data (optional, for a first look)
```bash
docker compose exec backend python -m scripts.seed
```

## 3. Feed real Wazuh alerts
Drop a Wazuh `alerts.json` (one JSON object per line) into `data/`, then restart the ingest service:
```bash
docker compose restart ingest
```
Or point `WAZUH_ALERTS_FILE` at `/var/ossec/logs/alerts/alerts.json` on a Wazuh server.

Syslog is also ingested on UDP 514 when the backend starts.

## 4. Threat-intel enrichment (free tiers)
Set optional keys in `backend/.env` (or docker environment):
- `OTX_API_KEY` — AlienVault OTX (free)
- `ABUSEIPDB_API_KEY` — AbuseIPDB (free)
- `VIRUSTOTAL_API_KEY` — VirusTotal (free)

Call `GET /api/intel/ip/<ip>` to enrich an IP.

## 5. Sigma detection rules
Drop Sigma-style YAML rules into `backend/detection/rules/`. Each rule is matched
against every ingested alert and matched rule titles are stored on the alert
under `detection`. Example rules included: SSH brute-force, suspicious
outbound connection, failed logins. Restart the backend to pick up new rules.

## 6. Graph investigation (Neo4j)
Alerts and their extracted entities (IP, domain, user, host, file, email) are
indexed into Neo4j. Analysts can pivot on an entity to see its 2-hop
neighborhood, or find the shortest path between two indicators.

- `POST /api/graph/alerts/<id>` — index an alert into the graph
- `GET /api/graph/neighborhood/<value>?hops=2` — entity neighborhood
- `GET /api/graph/path?src=<a>&dst=<b>` — shortest path between indicators

## 7. Automated response playbooks
Playbooks live in `backend/playbooks/` as YAML. Default playbooks: `critical_alert`
(enrich → isolate host → block IP → ticket → Slack, approval required) and
`low_triage` (enrich only, auto-run). Runs are logged to Postgres.

- `GET /api/playbooks` — list playbooks
- `POST /api/playbooks/<id>/run?auto_approve=true` — run a playbook against an alert
- `GET /api/playbook-runs` — run history

## 8. ML-assisted triage
A scikit-learn RandomForestRegressor scores every alert 0-100 by priority
(features: severity, source, hour, rule matches, intel score, entity count). It
trains on synthetic data out of the box; retrain on your own labeled alerts
(label field 0-100 in OpenSearch) with the train endpoint or script. Model is
persisted to /data/triage_model.pkl.

- `GET /api/triage/score?severity=critical&source=wazuh` — demo score
- `POST /api/triage/train` — retrain on labeled alerts in OpenSearch
- `docker compose exec backend python -m scripts.train_triage` — CLI retrain

## 9. API
- `GET /api/alerts?severity=critical&limit=50`
- `POST /api/alerts/ingest` (body: alert JSON)
- `POST /api/cases?title=...`
- `GET /api/cases` / `GET /api/cases/<id>`
- `POST /api/cases/<case_id>/alerts/<alert_id>`
- `GET /api/intel/ip/<ip>`

## 10. Phases remaining
- DB: Alembic migrations instead of create_all
- Ingest: Sigma rule matching, cloud/identity/email sources
- Graph: Neo4j entity linking for investigations
- Playbooks: automated response actions
- 3D UI: threat-hunting workspace layer
