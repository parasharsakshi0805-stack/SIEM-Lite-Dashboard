from fastapi import FastAPI, Depends, Query, HTTPException, Request , Response
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from sqlalchemy import desc, func
from typing import List, Optional
from datetime import datetime, timedelta, timezone

from database import SessionLocal, engine, Base, get_db
from schemas import LogCreate, LogResponse, Token, UserOut, AlertUpdate
from redis_client import redis_client
import log_queue
from fastapi.middleware.cors import CORSMiddleware
from models import Log, Anomaly, Incident, User
from auth import authenticate_user, create_access_token, get_current_user,verify_agent_key
from ai_assistant import summarize_incident, is_enabled, AIError

import os
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

app = FastAPI(title="SIEM-lite Dashboard API")

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=os.environ.get("CORS_ORIGINS", "http://localhost:5173").split(","),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)

def queue_logs(logs: List[LogCreate]):
    """
    ONE place that puts logs on the queue (was copy-pasted in three endpoints).
    - queue full  -> HTTP 503 + Retry-After, so agents back off instead of losing data
    - anything else -> HTTP 500 (same behaviour as before)
    """
    try:
        log_queue.enqueue(redis_client, logs)
    except log_queue.QueueFull:
        raise HTTPException(
            status_code=503,
            detail="Ingest queue is full. Retry shortly.",
            headers={"Retry-After": "5"},
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to queue logs: {str(e)}")

@app.get("/health")
def health_check():
    return {"status": "ok"}

@app.post("/auth/login", response_model=Token)
@limiter.limit("5/minute")
def login(request: Request, response: Response, form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = authenticate_user(db, form_data.username, form_data.password)
    if not user:
        raise HTTPException(
            status_code=401,
            detail="Incorrect username or password",
        )
    access_token = create_access_token(data={"sub": user.username})
    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        secure=os.environ.get("COOKIE_SECURE", "false").lower() == "true",
        samesite="lax",
        max_age=60 * 60 * 8,
        path="/",
    )
    return {"access_token": access_token, "token_type": "bearer"}

@app.post("/auth/logout")
def logout(response: Response):
    response.delete_cookie("access_token", path="/")
    return {"status": "logged out"}


@app.get("/auth/me", response_model=UserOut)
def read_me(current_user: User = Depends(get_current_user)):
    return current_user


@app.post("/logs/ingest")
def ingest_log(log: LogCreate, current_user: User = Depends(get_current_user)):
    queue_logs([log])
    return {"status": "queued"}

@app.post("/logs/ingest/batch")
def ingest_logs_batch(logs: List[LogCreate], current_user: User = Depends(get_current_user)):
    if len(logs) > 1000:
        raise HTTPException(
            status_code=413,
            detail="Batch too large. Maximum 1000 logs per request.",
        )
    queue_logs(logs)
    return {"status": "queued", "count": len(logs)}

@app.post("/agents/ingest/batch")
def agent_ingest_logs_batch(logs: List[LogCreate], _: bool = Depends(verify_agent_key)):
    """
    Same job as /logs/ingest/batch, but for machine agents instead of a
    logged-in browser session. Auth is a static API key (X-API-Key header)
    instead of a session cookie -- see auth.verify_agent_key for why.
    """
    if len(logs) > 1000:
        raise HTTPException(
            status_code=413,
            detail="Batch too large. Maximum 1000 logs per request.",
        )
    queue_logs(logs)
    return {"status": "queued", "count": len(logs)}

@app.get("/logs", response_model=List[LogResponse])
def get_logs(
    skip: int = Query(default=0, ge=0, le=10000),
    limit: int = Query(default=50, ge=1, le=500),
    severity: Optional[str] = None,
    event_type: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(Log)
    if severity:
        query = query.filter(Log.severity == severity)
    if event_type:
        query = query.filter(Log.event_type == event_type)
    logs = query.order_by(desc(Log.timestamp)).offset(skip).limit(limit).all()
    return logs


@app.get("/logs/stats")

def get_logs_stats(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    severity_counts = (
        db.query(Log.severity, func.count(Log.id))
        .group_by(Log.severity)
        .all()
    )

    event_type_counts = (
        db.query(Log.event_type, func.count(Log.id))
        .group_by(Log.event_type)
        .all()
    )

    top_ips = (
        db.query(Log.source_ip, func.count(Log.id).label("count"))
        .group_by(Log.source_ip)
        .order_by(func.count(Log.id).desc())
        .limit(10)
        .all()
    )

    total_logs = db.query(func.count(Log.id)).scalar()
    total_anomalies = db.query(func.count(Anomaly.id)).scalar()
    # NEW: "active" means still open. Acknowledged/resolved ones no longer inflate the card.
    open_anomalies = db.query(func.count(Anomaly.id)).filter(Anomaly.status == "open").scalar()
    open_incidents = db.query(func.count(Incident.id)).filter(Incident.status == "open").scalar()
    critical_count = db.query(func.count(Log.id)).filter(Log.severity == "critical").scalar()
    unique_ips = db.query(func.count(func.distinct(Log.source_ip))).scalar()

    return {
        "severity_breakdown": [{"severity": s, "count": c} for s, c in severity_counts],
        "event_type_breakdown": [{"event_type": e, "count": c} for e, c in event_type_counts],
        "top_source_ips": [{"ip": ip, "count": c} for ip, c in top_ips],
        "summary": {
            "total_logs": total_logs,
            "total_anomalies": total_anomalies,
            "open_anomalies": open_anomalies,
            "open_incidents": open_incidents,
            "critical_count": critical_count,
            "unique_ips": unique_ips,
        },
    }

@app.get("/logs/stats/timeline")
def get_logs_timeline(hours: int = Query(default=24, ge=1, le=168), db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    results = (
        db.query(
            func.date_trunc('hour', Log.timestamp).label('hour'),
            func.count(Log.id).label('count')
        )
        .filter(Log.timestamp >= since)
        .group_by('hour')
        .order_by('hour')
        .all()
    )
    return [{"hour": r.hour.isoformat(), "count": r.count} for r in results]

def anomaly_to_dict(a):
    return {
        "id": a.id,
        "log_id": a.log_id,
        "incident_id": a.incident_id,
        "source_ip": a.source_ip,
        "reason": a.reason,
        "score": a.score,
        "source": a.source,
        "severity": a.severity,
        "details": a.details,
        "status": a.status,
        "assignee": a.assignee,
        "notes": a.notes,
        "timestamp": a.timestamp,
    }


def incident_to_dict(i):
    return {
        "id": i.id,
        "entity": i.entity,
        "source_ip": i.source_ip,
        "title": i.title,
        "summary": i.summary,
        "next_steps": i.next_steps or [],
        "severity": i.severity,
        "status": i.status,
        "assignee": i.assignee,
        "notes": i.notes,
        "alert_count": i.alert_count,
        "first_seen": i.first_seen,
        "last_seen": i.last_seen,
        "enrichment": i.enrichment,     # NEW (Phase 5): {"country": ..., "asn": ..., "org": ...} or null
    }


def apply_update(item, body: AlertUpdate, username: str):
    """
    Shared by both PATCH endpoints. Changes only the fields the caller sent.
    Acknowledging or resolving with no assignee set claims it for the current user.
    """
    now = datetime.now(timezone.utc)
    if body.status is not None:
        item.status = body.status
        if body.status in ("acknowledged", "resolved") and body.assignee is None and not item.assignee:
            item.assignee = username
    if body.assignee is not None:
        item.assignee = body.assignee or None      # empty string clears the assignee
    if body.notes is not None:
        item.notes = body.notes
    item.updated_at = now


@app.get("/anomalies")
def get_anomalies(
    limit: int = Query(default=50, ge=1, le=500),
    status: Optional[str] = Query(default=None, pattern="^(open|acknowledged|resolved)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(Anomaly)
    if status:
        query = query.filter(Anomaly.status == status)
    anomalies = query.order_by(desc(Anomaly.timestamp)).limit(limit).all()
    return [anomaly_to_dict(a) for a in anomalies]


@app.patch("/anomalies/{anomaly_id}")
def update_anomaly(anomaly_id: int, body: AlertUpdate, db: Session = Depends(get_db),
                   current_user: User = Depends(get_current_user)):
    anomaly = db.get(Anomaly, anomaly_id)
    if anomaly is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    apply_update(anomaly, body, current_user.username)
    db.commit()
    return anomaly_to_dict(anomaly)


@app.get("/incidents")
def get_incidents(
    limit: int = Query(default=100, ge=1, le=500),
    status: Optional[str] = Query(default=None, pattern="^(open|acknowledged|resolved)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(Incident)
    if status:
        query = query.filter(Incident.status == status)
    incidents = query.order_by(desc(Incident.last_seen)).limit(limit).all()
    return [incident_to_dict(i) for i in incidents]


@app.get("/incidents/{incident_id}")
def get_incident(incident_id: int, db: Session = Depends(get_db),
                 current_user: User = Depends(get_current_user)):
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    alerts = (db.query(Anomaly).filter(Anomaly.incident_id == incident_id)
              .order_by(Anomaly.timestamp, Anomaly.id).all())

    # The raw evidence: the log lines around the incident, for the same IP
    # (or, for an attack on one account, the failed logins against that account).
    logs = db.query(Log)
    if incident.entity.startswith("user:"):
        logs = logs.filter(Log.username == incident.entity.split(":", 1)[1], Log.outcome == "failure")
    else:
        logs = logs.filter(Log.source_ip == incident.source_ip)
    if incident.first_seen and incident.last_seen:
        logs = logs.filter(Log.timestamp >= incident.first_seen - timedelta(minutes=10),
                           Log.timestamp <= incident.last_seen + timedelta(minutes=1))
    logs = logs.order_by(Log.timestamp, Log.id).limit(200).all()

    return {
        **incident_to_dict(incident),
        "alerts": [anomaly_to_dict(a) for a in alerts],
        "logs": [LogResponse.model_validate(l, from_attributes=True).model_dump(mode="json") for l in logs],
    }


@app.patch("/incidents/{incident_id}")
def update_incident(incident_id: int, body: AlertUpdate, db: Session = Depends(get_db),
                    current_user: User = Depends(get_current_user)):
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    apply_update(incident, body, current_user.username)

    # Changing an incident's status changes every alert inside it too.
    if body.status is not None:
        db.query(Anomaly).filter(Anomaly.incident_id == incident_id).update(
            {"status": incident.status, "updated_at": incident.updated_at},
            synchronize_session=False,
        )
    db.commit()
    return incident_to_dict(incident)

@app.get("/ai/status")
def ai_status(current_user: User = Depends(get_current_user)):
    return {"enabled": is_enabled()}


@app.post("/incidents/{incident_id}/ai-summary")
@limiter.limit("10/minute")
def incident_ai_summary(
    request: Request,
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    alerts = (
        db.query(Anomaly)
        .filter(Anomaly.incident_id == incident_id)
        .order_by(Anomaly.timestamp)
        .all()
    )
    try:
        result = summarize_incident(incident, alerts)
    except AIError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    return {**result, "ai_generated": True}