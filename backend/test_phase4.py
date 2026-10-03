"""Phase 4: the slow tier of the compromise rule, the slow-burn rule, the critical-event rule."""
from datetime import datetime, timedelta, timezone

import pytest

import incidents
from database import SessionLocal, engine, Base
from models import Anomaly, Incident
from rules import (CompromiseDetector, CriticalEventDetector, Event, RuleEngine,
                   SlowBurnDetector, SprayDetector)

T0 = datetime(2026, 10, 2, 10, 0, 0, tzinfo=timezone.utc)


def login(sec, ip, user, outcome):
    return Event(ts=T0 + timedelta(seconds=sec), source_ip=ip, event_type="login_attempt",
                 outcome=outcome, username=user, host="web-1", severity="medium")


def feed(detector, events):
    alerts = []
    for ev in events:
        alerts.extend(detector.process(ev))
    return alerts


def slow_failures(ip="9.9.9.9", count=12, gap=120, users=("root", "admin", "test")):
    return [login(i * gap, ip, users[i % len(users)], "failure") for i in range(count)]


# ------------------------------------------------- slow tier of the compromise rule

def test_slow_attack_then_success_is_a_compromise():
    events = slow_failures(count=12, gap=120) + [login(12 * 120, "9.9.9.9", "deploy", "success")]
    alerts = feed(CompromiseDetector(), events)
    assert len(alerts) == 1
    a = alerts[0]
    assert a.rule == "compromise" and a.severity == "critical"
    assert a.details["pattern"] == "slow" and a.details["failures"] == 12
    assert a.reason.startswith("Likely compromise (slow attack)")


def test_slow_tier_can_be_switched_off_to_get_the_old_behaviour():
    events = slow_failures(count=12, gap=120) + [login(12 * 120, "9.9.9.9", "deploy", "success")]
    assert feed(CompromiseDetector(slow_failure_threshold=None), events) == []


def test_a_quick_attack_is_still_reported_as_fast():
    events = [login(i * 5, "9.9.9.9", u, "failure") for i, u in enumerate(["a", "b", "c", "d", "e", "f"])]
    events.append(login(40, "9.9.9.9", "deploy", "success"))
    alerts = feed(CompromiseDetector(), events)
    assert len(alerts) == 1 and alerts[0].details["pattern"] == "fast"


def test_too_few_slow_failures_do_not_alert():
    events = slow_failures(count=8, gap=120) + [login(8 * 120, "9.9.9.9", "deploy", "success")]
    assert feed(CompromiseDetector(), events) == []


def test_fast_and_slow_tiers_do_not_double_alert():
    d = CompromiseDetector()
    events = [login(i * 5, "9.9.9.9", u, "failure") for i, u in enumerate(["a", "b", "c", "d", "e", "f", "g"])]
    events += [login(60, "9.9.9.9", "deploy", "success"), login(70, "9.9.9.9", "deploy", "success")]
    assert len(feed(d, events)) == 1


# ---------------------------------------------------------------- slow burn

def test_steady_failures_over_a_long_time_raise_a_slow_burn_alert():
    alerts = feed(SlowBurnDetector(), slow_failures(count=14, gap=120))
    assert len(alerts) == 1                                   # once, thanks to the one-hour cooldown
    a = alerts[0]
    assert a.rule == "slow_burn" and a.severity == "medium"
    assert a.details["failures"] == 10                        # fired the moment it crossed the threshold
    assert a.details["seconds_between_attempts"] == 120
    assert "Slow brute force" in a.reason
    assert any("old password" in step for step in a.details["next_steps"])   # warns about stale scripts


def test_a_fast_burst_is_not_a_slow_burn():
    """30 failures in 30 seconds is the burst detector's job, not this one's."""
    assert feed(SlowBurnDetector(), [login(i, "9.9.9.9", "root", "failure") for i in range(30)]) == []


def test_nine_slow_failures_are_not_enough():
    assert feed(SlowBurnDetector(), slow_failures(count=9, gap=120)) == []


def test_slow_burn_ignores_successes_and_other_event_types():
    d = SlowBurnDetector()
    ok = [login(i * 120, "9.9.9.9", "alice", "success") for i in range(15)]
    other = [Event(ts=T0 + timedelta(seconds=i * 120), source_ip="9.9.9.9", event_type="file_access",
                   outcome="failure") for i in range(15)]
    assert feed(d, ok + other) == []


def test_failures_are_counted_per_ip():
    events = []
    for i in range(12):
        events.append(login(i * 120, f"10.0.0.{i}", "root", "failure"))     # 12 different IPs, 1 each
    assert feed(SlowBurnDetector(), events) == []


# ----------------------------------------------------------- critical events

def critical(sec=0, ip="6.6.6.6", etype="malware_alert", severity="critical"):
    return Event(ts=T0 + timedelta(seconds=sec), source_ip=ip, event_type=etype, severity=severity, host="web-1")


def test_critical_malware_event_raises_an_alert():
    alerts = feed(CriticalEventDetector(), [critical()])
    assert len(alerts) == 1
    a = alerts[0]
    assert a.rule == "critical_event" and a.severity == "high"
    assert a.reason == "Critical malware event reported from 6.6.6.6."


@pytest.mark.parametrize("ev", [critical(severity="high"), critical(severity="low"),
                                critical(etype="file_access"), critical(etype="login_attempt")])
def test_only_critical_malware_events_count_by_default(ev):
    assert feed(CriticalEventDetector(), [ev]) == []


def test_critical_event_cooldown_and_custom_types():
    d = CriticalEventDetector()
    assert len(feed(d, [critical(0), critical(30)])) == 1                  # same IP, 30s later: deduplicated
    assert len(feed(d, [critical(60, ip="7.7.7.7")])) == 1                 # another IP: fires
    custom = CriticalEventDetector(event_types=("config_change",))
    assert len(feed(custom, [critical(etype="config_change")])) == 1


def test_default_engine_has_all_four_detectors():
    names = [type(d).__name__ for d in RuleEngine().detectors]
    assert names == ["CompromiseDetector", "SlowBurnDetector", "SprayDetector", "CriticalEventDetector"]


# ------------------------------------------------------- incident stories

@pytest.fixture
def db():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    session = SessionLocal()
    yield session
    session.close()


def add_alert(db, source, severity, minutes=0, ip="9.9.9.9", details=None):
    alert = {"log_id": None, "source_ip": ip, "reason": "r", "score": 50, "severity": severity,
             "source": source, "timestamp": T0 + timedelta(minutes=minutes), "details": details or {}}
    incident = incidents.assign(db, alert)
    alert["incident_id"] = incident.id if incident else None
    alert["status"] = incident.status if incident else "open"
    db.bulk_insert_mappings(Anomaly, [alert])
    incidents.refresh(db, incident.id)
    db.commit()
    return incident


def test_slow_burn_incident_has_a_readable_title_and_story(db):
    inc = add_alert(db, "rule:slow_burn", "medium", details={"failures": 10, "span_seconds": 1080})
    row = db.get(Incident, inc.id)
    assert row.title == "Slow brute force from 9.9.9.9"
    assert "kept failing logins slowly: 10 over 18 minutes" in row.summary


def test_critical_event_creates_its_own_incident(db):
    inc = add_alert(db, "rule:critical_event", "high", ip="6.6.6.6", details={"event_type": "malware_alert"})
    row = db.get(Incident, inc.id)
    assert row.title == "Critical malware event from 6.6.6.6"
    assert "reported a critical malware event" in row.summary


def test_a_slow_attack_that_ends_in_a_login_becomes_one_compromise_incident(db):
    a = add_alert(db, "rule:slow_burn", "medium", minutes=0, details={"failures": 10, "span_seconds": 1200})
    b = add_alert(db, "rule:compromise", "critical", minutes=22,
                  details={"failures": 18, "success_username": "deploy", "next_steps": ["Reset it."]})
    assert a.id == b.id
    row = db.get(Incident, a.id)
    assert row.title == "Likely compromise from 9.9.9.9 (logged in as 'deploy')"
    assert row.severity == "critical" and row.alert_count == 2
