"""Phase 5 end to end: queue -> worker -> database -> webhook, plus the safety properties."""
import json
from datetime import datetime, timedelta, timezone

import fakeredis
import pytest
from fastapi.testclient import TestClient

import enrichment
import evaluate
import log_queue as q
import main
import worker
from auth import get_password_hash
from database import SessionLocal, engine, Base
from detector import SlidingWindowDetector
from enrichment import GeoIP
from models import Anomaly, Incident, Log, User
from notifier import Notifier
from rules import RuleEngine
from schemas import LogCreate
from test_notifier import Webhook

GEO = GeoIP(
    country=type("R", (), {"get": lambda self, ip: {"country": {"iso_code": "DE", "names": {"en": "Germany"}}}})(),
    asn=type("R", (), {"get": lambda self, ip: {"autonomous_system_number": 24940,
                                                  "autonomous_system_organization": "Hetzner Online GmbH"}})())


@pytest.fixture
def hook():
    server = Webhook()
    yield server
    server.close()


@pytest.fixture
def world(monkeypatch):
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    fake = fakeredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(worker, "redis_client", fake)
    monkeypatch.setattr(worker, "ml_model", None)
    monkeypatch.setattr(worker, "rule_engine", RuleEngine())
    monkeypatch.setattr(worker, "detector", SlidingWindowDetector(60, 10))
    q.ensure_group(fake)
    yield fake
    enrichment.use(None)


def attack_logs(ip="83.1.2.3", start=None):
    start = start or datetime.now(timezone.utc) - timedelta(minutes=5)
    names = ["root", "admin", "ubuntu", "test", "git", "oracle", "root", "admin"]
    logs = [LogCreate(source_ip=ip, event_type="login_attempt", severity="high", raw_message="f", username=n,
                      host="web-1", outcome="failure", timestamp=start + timedelta(seconds=i * 3))
            for i, n in enumerate(names)]
    logs.append(LogCreate(source_ip=ip, event_type="login_attempt", severity="low", raw_message="ok",
                          username="deploy", host="web-1", outcome="success",
                          timestamp=start + timedelta(seconds=40)))
    return logs


def run_worker(fake, logs):
    q.enqueue(fake, logs)
    while worker.consume(pending=False, block_ms=10):
        pass


# ----------------------------------------------------- the whole journey

def test_attack_produces_exactly_one_message_with_a_story_and_a_place(world, hook, monkeypatch):
    enrichment.use(GEO)
    monkeypatch.setattr(worker, "notifier", Notifier(url=hook.url))
    run_worker(world, attack_logs())

    assert len(hook.requests) == 1                                   # many alerts, ONE message
    incident_json = hook.requests[0]["incident"]                     # a plain URL gets structured JSON
    assert hook.requests[0]["event"] == "incident.opened"
    assert incident_json["title"].startswith("Likely compromise from 83.1.2.3")
    assert incident_json["enrichment"]["country"] == "Germany" and incident_json["enrichment"]["asn"] == 24940

    db = SessionLocal()
    try:
        incident = db.query(Incident).one()
        assert incident.notified_severity == "critical"
        assert incident.enrichment["country"] == "Germany"
        tagged = [a for a in db.query(Anomaly).all() if a.source == "rule:compromise"]
        assert tagged and tagged[0].details["geo"]["asn"] == 24940   # the alert carries it too
    finally:
        db.close()


def test_more_alerts_for_the_same_incident_do_not_send_more_messages(world, hook, monkeypatch):
    monkeypatch.setattr(worker, "notifier", Notifier(url=hook.url))
    start = datetime.now(timezone.utc) - timedelta(minutes=5)
    run_worker(world, attack_logs(start=start))
    run_worker(world, [LogCreate(source_ip="83.1.2.3", event_type="port_scan", severity="high", raw_message="scan",
                                 timestamp=start + timedelta(seconds=60 + i)) for i in range(15)])
    db = SessionLocal()
    try:
        assert db.query(Incident).count() == 1                       # the scan joined the same incident
    finally:
        db.close()
    assert len(hook.requests) == 1


def test_a_dead_webhook_never_loses_logs(world, monkeypatch):
    """The key safety property: notification trouble must not touch the log pipeline."""
    monkeypatch.setattr(worker, "notifier", Notifier(url="http://127.0.0.1:9/hook", timeout=0.5))
    run_worker(world, attack_logs())
    db = SessionLocal()
    try:
        assert db.query(Log).count() == 9
        assert db.query(Incident).count() == 1
        assert db.query(Incident).one().notified_severity is None    # will be retried on a later alert
    finally:
        db.close()
    assert world.xlen(q.STREAM) == 0 and world.xpending(q.STREAM, q.GROUP)["pending"] == 0


def test_a_crashing_notifier_never_loses_logs(world, monkeypatch):
    class Exploding:
        def notify_incidents(self, *args, **kwargs):
            raise RuntimeError("boom")

    monkeypatch.setattr(worker, "notifier", Exploding())
    run_worker(world, attack_logs())
    db = SessionLocal()
    try:
        assert db.query(Log).count() == 9
    finally:
        db.close()
    assert world.xpending(q.STREAM, q.GROUP)["pending"] == 0


def test_with_no_webhook_configured_everything_still_works(world, monkeypatch):
    monkeypatch.setattr(worker, "notifier", Notifier(url=None))
    run_worker(world, attack_logs())
    db = SessionLocal()
    try:
        assert db.query(Incident).count() == 1
    finally:
        db.close()


# ------------------------------------------------- the benchmark stays safe

def test_the_benchmark_can_never_message_a_real_webhook(hook, monkeypatch):
    monkeypatch.setenv("NOTIFY_WEBHOOK_URL", hook.url)
    evaluate.run(runs=1, seed=1)
    assert hook.requests == []


# ------------------------------------------------------------ the API field

def test_api_exposes_enrichment_on_incidents():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    db = SessionLocal()
    db.add(User(username="sakshi", hashed_password=get_password_hash("password123")))
    db.add(Incident(entity="ip:83.1.2.3", source_ip="83.1.2.3", title="t", summary="s", severity="high",
                    status="open", alert_count=1, first_seen=datetime.now(timezone.utc),
                    last_seen=datetime.now(timezone.utc), next_steps=[],
                    enrichment={"country": "Germany", "asn": 24940, "org": "Hetzner Online GmbH"}))
    db.commit()
    db.close()
    main.redis_client = fakeredis.FakeRedis(decode_responses=True)
    client = TestClient(main.app)
    assert client.post("/auth/login", data={"username": "sakshi", "password": "password123"}).status_code == 200
    listed = client.get("/incidents").json()[0]
    assert listed["enrichment"]["country"] == "Germany"
    assert client.get(f"/incidents/{listed['id']}").json()["enrichment"]["asn"] == 24940
