from sqlalchemy import Column, Integer, String, DateTime, Text, Boolean, JSON
from sqlalchemy.sql import func
from database import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

class Log(Base):
    __tablename__ = "logs"

    id = Column(Integer, primary_key=True, index=True)
    # The time the event HAPPENED (sent by the agent), not when the server got it.
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    source_ip = Column(String, index=True)
    event_type = Column(String, index=True)
    severity = Column(String, index=True)
    raw_message = Column(Text)
    tenant_id = Column(String, index=True, default="default")
    username = Column(String, index=True, nullable=True)
    host = Column(String, index=True, nullable=True)
    outcome = Column(String, index=True, nullable=True)   # "success" / "failure" / NULL

class Incident(Base):
    """
    NEW (Phase 2). One incident = one attack STORY, made of several alerts.
    Example: a burst + a spray + a compromise from the same IP are three alerts
    but ONE incident, so the analyst reads one card instead of three rows.
    """
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    entity = Column(String, index=True)          # who the story is about: "ip:1.2.3.4" or "user:root"
    source_ip = Column(String, index=True, nullable=True)
    title = Column(String)                       # headline, e.g. "Likely compromise from 1.2.3.4"
    summary = Column(Text)                       # the story in one paragraph
    next_steps = Column(JSON, nullable=True)     # "what should I do now" list
    severity = Column(String, index=True, default="medium")   # the worst alert inside
    status = Column(String, index=True, default="open")       # open / acknowledged / resolved
    assignee = Column(String, nullable=True)
    notes = Column(Text, nullable=True)
    alert_count = Column(Integer, default=0)
    first_seen = Column(DateTime(timezone=True))
    last_seen = Column(DateTime(timezone=True), index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=True)
    # NEW (Phase 5)
    enrichment = Column(JSON, nullable=True)                  # where the IP is from, e.g. {"country": "Germany", "asn": 24940, ...}
    notified_severity = Column(String, nullable=True)         # the severity we last messaged someone about
    notified_at = Column(DateTime(timezone=True), nullable=True)

class Anomaly(Base):
    __tablename__ = "anomalies"

    id = Column(Integer, primary_key=True, index=True)
    log_id = Column(Integer, index=True)
    source_ip = Column(String, index=True)
    reason = Column(String)
    score = Column(Integer)
    source = Column(String, default="sliding_window")
    # Now holds the time the triggering EVENT happened (was: when the alert row was written).
    timestamp = Column(DateTime(timezone=True), server_default=func.now())
    severity = Column(String, index=True, default="medium")
    details = Column(JSON, nullable=True)
    # NEW (Phase 2): lifecycle
    status = Column(String, index=True, default="open")   # open / acknowledged / resolved
    assignee = Column(String, nullable=True)
    notes = Column(Text, nullable=True)
    updated_at = Column(DateTime(timezone=True), nullable=True)
    incident_id = Column(Integer, index=True, nullable=True)   # which incident this alert belongs to
