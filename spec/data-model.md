# Data Model (MVP)

**alerts** — one telemetry event that needs triage
- id, source (wazuh/suricata/cloud/identity/email/custom), title, severity (low/medium/high/critical), status (new/triaged/assigned/closed), event_time, raw_event JSON, case_id

**cases** — an investigation the analyst owns
- id, title, status (open/in-progress/closed), created_at, owner

**entities** — graph nodes for investigation
- id, type (ip, domain, user, host, file, email), value

**indicators** — threat-intel hits
- id, type, value, source (misp/otx/virustotal/abuseipdb), score

Relationships: alert → case (many-to-one); entities linked to alerts/cases through the Neo4j graph.
