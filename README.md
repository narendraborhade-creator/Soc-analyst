# SOC Analyst Platform

Internal SOC analyst platform: alert triage, investigation, threat hunting, case management, automation playbooks, reporting.

## Stack (my pick)
- **Frontend**: React + TypeScript, Vite, Tailwind CSS (neon-blue theme), Three.js / React Three Fiber for futuristic 3D views
- **Backend**: FastAPI (Python) — fast to build, strong ML/libraries for triage and intel
- **Storage**: PostgreSQL (cases, users), OpenSearch (logs & alerts, free self-hosted), Neo4j (graph investigation), Redis (queue)
- **Free integrations (no payment)**: Wazuh (EDR/host logs), Suricata or Zeek (network), Sigma rules, cloud audit logs via free tiers, Microsoft Graph / Google Workspace (free tiers), IMAP email, MISP + AbuseIPDB + AlienVault OTX + VirusTotal (free tiers) for threat intel
- **Deploy**: Docker Compose locally, then Kubernetes on any cloud (AWS/GCP/Azure/Hetzner)

## Phases
1. **Weeks 1–4 (MVP)**: repo, data model, one ingestion source, alert list + case management, neon-blue dashboard
2. **Weeks 5–8**: more sources (network, cloud, identity, email), basic ML triage scoring, search
3. **Months 2–3**: Neo4j graph investigation, playbooks/automation, MISP/OTX/VirusTotal enrichment, collaborative notebooks, reporting
4. **Months 3–6**: 3D futuristic UI layer, threat-hunting workspace, auth/RBAC, hardening

See `spec/data-model.md` for the data model.
