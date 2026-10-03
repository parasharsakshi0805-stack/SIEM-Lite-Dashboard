from datetime import datetime, timedelta, timezone

import fakeredis
import pytest

import incidents
import log_queue as q
import worker
from database import SessionLocal, engine, Base
from detector import SlidingWindowDetector
from models import Anomaly, Incident
from rules import RuleEngine
from schemas import LogCreate

T0 = datetime.now(timezone.utc) - timedelta(hours=3)


@pytest.fixture
def db():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    session = SessionLocal()
    yield session
    session.close()


def add_alert(db, source="rule:spray", severity="medium", ip="9.9.9.9", minutes=0, details=None):
    """Do exactly what worker.py does for ONE alert: assign -> save -> refresh."""
    alert = {"log_id": None, "source_ip": ip, "reason": "r", "score": 50, "severity": severity,
             "source": source, "timestamp": T0 + timedelta(minutes=minutes), "details": details or {}}
    incident = incidents.assign(db, alert)
    alert["incident_id"] = incident.id if incident else None
    alert["status"] = incident.status if incident else "open"
    db.bulk_insert_mappings(Anomaly, [alert])
    if incident:
        incidents.refresh(db, incident.id)
    db.commit()
    return incident


# ------------------------------------------------------------ grouping rules

def test_alerts_about_the_same_ip_join_one_incident(db):
    a = add_alert(db, "sliding_window", "medium", minutes=0, details={"events_in_window": 12, "window_seconds": 60})
    b = add_alert(db, "rule:spray", "medium", minutes=1, details={"distinct_usernames": 6})
    c = add_alert(db, "rule:compromise", "critical", minutes=2,
                  details={"failures": 8, "success_username": "deploy", "next_steps": ["Reset it."]})
    assert a.id == b.id == c.id
    inc = db.get(Incident, a.id)
    assert inc.alert_count == 3
    assert inc.severity == "critical"                       # the worst alert wins
    assert inc.title == "Likely compromise from 9.9.9.9 (logged in as 'deploy')"
    assert "→" in inc.summary and "failed 8 times, then logged in as 'deploy'" in inc.summary
    assert inc.next_steps == ["Reset it."]


def test_different_ips_get_different_incidents(db):
    a = add_alert(db, ip="1.1.1.1")
    b = add_alert(db, ip="2.2.2.2")
    assert a.id != b.id


def test_a_long_quiet_gap_starts_a_new_incident(db):
    a = add_alert(db, minutes=0)
    b = add_alert(db, minutes=31)          # more than the 30 minute gap
    assert a.id != b.id


def test_resolved_incident_stays_closed_and_new_alert_opens_a_new_one(db):
    a = add_alert(db, minutes=0)
    db.get(Incident, a.id).status = "resolved"
    db.commit()
    b = add_alert(db, minutes=5)
    assert b.id != a.id and b.status == "open"


def test_acknowledged_incident_reopens_when_it_gets_worse(db):
    a = add_alert(db, severity="medium", minutes=0)
    inc = db.get(Incident, a.id)
    inc.status = "acknowledged"
    db.commit()
    add_alert(db, "rule:compromise", "critical", minutes=3, details={"failures": 9})
    db.refresh(inc)
    assert inc.status == "open"                              # someone must look again


def test_acknowledged_incident_stays_acknowledged_for_same_or_lower_severity(db):
    a = add_alert(db, severity="high", minutes=0)
    inc = db.get(Incident, a.id)
    inc.status = "acknowledged"
    db.commit()
    add_alert(db, severity="medium", minutes=3)
    db.refresh(inc)
    assert inc.status == "acknowledged"


def test_new_alert_inherits_the_incident_status(db):
    a = add_alert(db, severity="high", minutes=0)
    db.get(Incident, a.id).status = "acknowledged"
    db.commit()
    add_alert(db, severity="medium", minutes=2)
    newest = db.query(Anomaly).order_by(Anomaly.id.desc()).first()
    assert newest.status == "acknowledged"                    # joined an acknowledged incident


# ---------------------------------------------------------------- ML noise

def test_low_severity_ml_alert_alone_does_not_create_an_incident(db):
    assert add_alert(db, "ml", "low") is None
    assert db.query(Incident).count() == 0
    assert db.query(Anomaly).one().incident_id is None      # still saved, just standalone


def test_ml_alert_joins_an_existing_incident_and_is_summarised(db):
    a = add_alert(db, "rule:spray", "medium", minutes=0, details={"distinct_usernames": 6})
    b = add_alert(db, "ml", "low", minutes=1)
    c = add_alert(db, "ml", "low", minutes=2)
    assert a.id == b.id == c.id
    inc = db.get(Incident, a.id)
    assert inc.alert_count == 3
    assert "the ML model flagged 2 unusual events" in inc.summary
    assert inc.severity == "medium"                          # ML "low" never lowers or raises it


# ------------------------------------------------------------- distributed

def test_distributed_alert_is_about_the_username_not_the_ip(db):
    a = add_alert(db, "rule:distributed", "medium", ip="3.3.3.3",
                  details={"username": "root", "distinct_ips": 7})
    inc = db.get(Incident, a.id)
    assert inc.entity == "user:root" and inc.source_ip is None
    assert inc.title == "Distributed attack on 'root'"
    # an IP-based alert from one of those IPs is a SEPARATE story
    b = add_alert(db, "rule:spray", "medium", ip="3.3.3.3")
    assert b.id != a.id


# ------------------------------------------- the real thing, end to end

def test_whole_pipeline_turns_one_attack_into_one_incident():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    fake = fakeredis.FakeRedis(decode_responses=True)
    worker.redis_client = fake
    worker.ml_model = None
    worker.rule_engine = RuleEngine()
    worker.detector = SlidingWindowDetector(60, 10)
    q.ensure_group(fake)

    base = datetime.now(timezone.utc) - timedelta(minutes=5)
    names = ["root", "admin", "ubuntu", "test", "git", "oracle", "pi", "ftp", "guest", "postgres", "root", "admin"]
    logs = [LogCreate(source_ip="8.8.4.4", event_type="login_attempt", severity="high",
                      raw_message="f", username=n, host="web-1", outcome="failure",
                      timestamp=base + timedelta(seconds=i)) for i, n in enumerate(names)]
    logs.append(LogCreate(source_ip="8.8.4.4", event_type="login_attempt", severity="low",
                          raw_message="ok", username="deploy", host="web-1", outcome="success",
                          timestamp=base + timedelta(seconds=20)))
    q.enqueue(fake, logs)
    assert worker.consume(pending=False, block_ms=10) == 13

    db = SessionLocal()
    try:
        sources = {a.source for a in db.query(Anomaly).all()}
        assert {"sliding_window", "rule:spray", "rule:compromise"} <= sources
        assert db.query(Incident).count() == 1                      # ONE story, not three rows
        inc = db.query(Incident).one()
        assert inc.severity == "critical" and inc.alert_count >= 3
        assert inc.title.startswith("Likely compromise from 8.8.4.4")
        assert all(a.incident_id == inc.id for a in db.query(Anomaly).filter(Anomaly.source != "ml"))
        assert len(inc.next_steps) == 3
    finally:
        db.close()
