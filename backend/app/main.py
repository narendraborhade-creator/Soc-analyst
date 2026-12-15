"""SOC Analyst Platform backend — alerts, cases, ingestion, threat intel."""

from __future__ import annotations

from typing import Generator

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from opensearchpy import OpenSearch
from sqlalchemy.orm import Session

from . import models
from .database import Base, SessionLocal, engine
from .detection.engine import load_rules, match_event
from .graph.service import get_graph
from .ml.triage import get_model
from .ingest.ingest import ALERTS_INDEX, client as os_client, ensure_index, index_alert, parse_wazuh_line
from .ingest.syslog import start_syslog_listener
from .playbooks.engine import get_playbooks, run_playbook
from .playbooks.models import Base as PlaybookBase, PlaybookRun

# Create tables on startup (dev). In prod use Alembic migrations.
try:
    Base.metadata.create_all(bind=engine)
    PlaybookBase.metadata.create_all(bind=engine)
except Exception:
    pass

app = FastAPI(title="SOC Analyst Platform")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@app.on_event("startup")
def startup() -> None:
    try:
        Base.metadata.create_all(bind=engine)
        PlaybookBase.metadata.create_all(bind=engine)
    except Exception:
        pass
    ensure_index()
    try:
        get_graph().ensure_constraints()
    except Exception:  # pragma: no cover - Neo4j optional until configured
        pass
    # Syslog listener runs in a background thread for local/dev deployments.
    try:
        start_syslog_listener()
    except Exception:  # pragma: no cover - best effort in dev
        pass


@app.on_event("shutdown")
def shutdown() -> None:
    global _graph
    if _graph is not None:
        _graph.close()


@app.get("/health")
def health():
    return {"status": "ok"}


# ---------------- Alerts ----------------

_RULES: list = load_rules()

SEVERITY_WEIGHT = {"critical": 40, "high": 25, "medium": 12, "low": 4}


_graph: GraphService | None = None


def triage_score(alert: dict) -> int:
    """Heuristic triage score (0-100). Replace with a real ML model later."""
    score = SEVERITY_WEIGHT.get((alert.get("severity") or "low").lower(), 0)
    score += min(len(match_event(alert, _RULES)) * 15, 45)
    return min(score, 100)


@app.get("/api/alerts")
def list_alerts(
    severity: str | None = Query(None),
    status: str | None = Query(None),
    limit: int = Query(50, le=200),
    db: Session = Depends(get_db),
):
    c = os_client()
    must = []
    if severity:
        must.append({"term": {"severity": severity}})
    body = {
        "query": {"bool": {"must": must}} if must else {"match_all": {}},
        "sort": [{"@timestamp": {"order": "desc"}}],
        "size": limit,
    }
    res = c.search(index=ALERTS_INDEX, body=body)
    hits = [h["_source"] for h in res["hits"]["hits"]]
    model = get_model()
    for hit in hits:
        hit["detection"] = [r.title for r in match_event(hit, _RULES)]
        hit["ml_triage_score"] = model.predict(hit)
    return {"total": res["hits"]["total"]["value"], "alerts": hits}


@app.post("/api/alerts/ingest")
def ingest_alert(alert: dict, db: Session = Depends(get_db)):
    """Push a single alert into OpenSearch (used by the ingest pipeline)."""
    parsed = parse_wazuh_line(alert.get("raw", "")) if "raw" in alert else None
    doc = parsed or {
        "@timestamp": alert.get("@timestamp"),
        "source": alert.get("source", "custom"),
        "severity": alert.get("severity", "low"),
        "description": alert.get("description", ""),
        "full_log": alert.get("full_log", ""),
        "raw": alert,
    }
    index_alert(doc)
    return {"status": "indexed"}


# ---------------- Cases ----------------

@app.post("/api/cases")
def create_case(title: str, db: Session = Depends(get_db)):
    case = models.Case(title=title)
    db.add(case)
    db.commit()
    db.refresh(case)
    return {"id": case.id, "title": case.title, "status": case.status}


@app.get("/api/cases")
def list_cases(db: Session = Depends(get_db)):
    cases = db.query(models.Case).order_by(models.Case.created_at.desc()).all()
    return [
        {"id": c.id, "title": c.title, "status": c.status, "created_at": str(c.created_at)}
        for c in cases
    ]


@app.get("/api/cases/{case_id}")
def get_case(case_id: int, db: Session = Depends(get_db)):
    case = db.query(models.Case).filter(models.Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return {
        "id": case.id,
        "title": case.title,
        "status": case.status,
        "created_at": str(case.created_at),
        "alerts": [
            {
                "id": a.id,
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "source": a.source,
            }
            for a in case.alerts
        ],
    }


@app.post("/api/cases/{case_id}/alerts/{alert_id}")
def assign_alert_to_case(case_id: int, alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    case = db.query(models.Case).filter(models.Case.id == case_id).first()
    if not alert or not case:
        raise HTTPException(status_code=404, detail="Alert or case not found")
    alert.case_id = case_id
    alert.status = "assigned"
    db.commit()
    return {"status": "assigned"}


# ---------------- Threat intel ----------------

@app.get("/api/intel/{indicator_type}/{value}")
def check_intel(indicator_type: str, value: str):
    """Check an indicator against free threat-intel sources (MISP/OTX/AbuseIPDB/VirusTotal free tiers)."""
    from .enrich.enrich import check_indicator

    return check_indicator(indicator_type, value)


# ---------------- Graph investigation ----------------

@app.post("/api/graph/alerts/{alert_id}")
def index_alert_graph(alert_id: int, db: Session = Depends(get_db)):
    """Index an existing DB alert into the Neo4j graph."""
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    doc = {
        "@timestamp": str(alert.event_time),
        "source": alert.source,
        "severity": alert.severity,
        "description": alert.title,
        "full_log": alert.raw_event,
        "raw": {},
    }
    get_graph().index_alert(alert_id, doc, alert.case_id)
    return {"status": "indexed", "alert_id": alert_id}


@app.get("/api/graph/neighborhood/{value}")
def graph_neighborhood(value: str, hops: int = Query(1, le=3)):
    try:
        return get_graph().neighborhood(value, hops)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Graph unavailable: {exc}")


@app.get("/api/graph/path")
def graph_path(src: str = Query(...), dst: str = Query(...)):
    try:
        result = get_graph().shortest_path(src, dst)
        if result is None:
            return {"source": src, "target": dst, "path": [], "hops": -1}
        return result
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Graph unavailable: {exc}")


# ---------------- Playbooks ----------------

@app.get("/api/playbooks")
def list_playbooks():
    return [p.to_dict() for p in get_playbooks()]


@app.post("/api/playbooks/{playbook_id}/run")
def run_playbook_endpoint(playbook_id: str, context: dict, auto_approve: bool = Query(False)):
    playbooks = {p.id: p for p in get_playbooks()}
    playbook = playbooks.get(playbook_id)
    if not playbook:
        raise HTTPException(status_code=404, detail="Playbook not found")
    results = run_playbook(playbook, context, SessionLocal(), auto_approve=auto_approve)
    return {"playbook": playbook_id, "results": [r.__dict__ for r in results]}


@app.get("/api/playbook-runs")
def list_playbook_runs():
    db = SessionLocal()
    try:
        runs = db.query(PlaybookRun).order_by(PlaybookRun.created_at.desc()).limit(50).all()
        return [r.to_dict() for r in runs]
    finally:
        db.close()


# ---------------- ML triage ----------------

@app.post("/api/triage/train")
def triage_train():
    """Retrain the triage model on labeled alerts in OpenSearch (label field 0-100)."""
    c = os_client()
    res = c.search(index=ALERTS_INDEX, body={"query": {"match_all": {}}, "size": 10000})
    hits = [h["_source"] for h in res["hits"]["hits"]]
    from .ml.triage import TriageModel, extract_features

    X, y = [], []
    for h in hits:
        label = h.get("label")
        if label is None:
            continue
        X.append(extract_features(h))
        y.append(float(label))
    if not X:
        return {"status": "no_labeled_data"}
    model = TriageModel()
    model.train(X, y)
    model.save()
    return {"status": "trained", "alerts": len(X)}


@app.get("/api/triage/score")
def triage_score_endpoint(severity: str = "medium", source: str = "custom"):
    """One-off ML triage score for a synthetic alert (demo)."""
    model = get_model()
    score = model.predict(
        {"severity": severity, "source": source, "detection": [], "intel_score": 0, "full_log": ""}
    )
    return {"score": round(score, 1)}
