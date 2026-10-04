"""PATCH / GET endpoints for alerts and incidents, tested through the real FastAPI app."""
from datetime import datetime, timedelta, timezone

import fakeredis
import pytest
from fastapi.testclient import TestClient

import main
from auth import get_password_hash
from database import SessionLocal, engine, Base
from models import Anomaly, Incident, Log, User

NOW = datetime.now(timezone.utc)


@pytest.fixture(scope="module")
def client():
    """Log in ONCE per module (the login endpoint is rate limited to 5/minute)."""
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    db = SessionLocal()
    db.add(User(username="sakshi", hashed_password=get_password_hash("password123")))
    db.commit()
    db.close()
    main.redis_client = fakeredis.FakeRedis(decode_responses=True)
    c = TestClient(main.app)
    assert c.post("/auth/login", data={"username": "sakshi", "password": "password123"}).status_code == 200
    return c


@pytest.fixture(autouse=True)
def clean_tables(client):
    db = SessionLocal()
    for model in (Anomaly, Incident, Log):
        db.query(model).delete()
    db.commit()
    db.close()


def make_incident(status="open", alerts=2):
    db = SessionLocal()
    inc = Incident(entity="ip:6.6.6.6", source_ip="6.6.6.6", title="Likely compromise from 6.6.6.6",
                   summary="s", severity="critical", status=status, alert_count=alerts,
                   first_seen=NOW - timedelta(minutes=5), last_seen=NOW, next_steps=["Do x"])
    db.add(inc)
    db.flush()
    for i in range(alerts):
        db.add(Anomaly(source_ip="6.6.6.6", reason=f"alert {i}", score=90, source="rule:spray",
                       severity="critical", status=status, incident_id=inc.id, timestamp=NOW))
    db.add(Log(source_ip="6.6.6.6", event_type="login_attempt", severity="high", raw_message="x",
               username="root", host="h", outcome="failure", timestamp=NOW - timedelta(minutes=2)))
    db.add(Log(source_ip="7.7.7.7", event_type="login_attempt", severity="high", raw_message="other ip",
               timestamp=NOW - timedelta(minutes=2)))
    db.commit()
    incident_id = inc.id
    db.close()
    return incident_id


def test_acknowledge_claims_the_incident_and_cascades_to_alerts(client):
    iid = make_incident()
    r = client.patch(f"/incidents/{iid}", json={"status": "acknowledged"})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "acknowledged" and body["assignee"] == "sakshi"
    detail = client.get(f"/incidents/{iid}").json()
    assert {a["status"] for a in detail["alerts"]} == {"acknowledged"}


def test_resolve_with_a_note(client):
    iid = make_incident()
    r = client.patch(f"/incidents/{iid}", json={"status": "resolved", "notes": "Blocked the IP in ufw."})
    assert r.json()["status"] == "resolved" and r.json()["notes"] == "Blocked the IP in ufw."


def test_reopen(client):
    iid = make_incident(status="resolved")
    assert client.patch(f"/incidents/{iid}", json={"status": "open"}).json()["status"] == "open"


def test_explicit_assignee_wins_and_empty_string_clears_it(client):
    iid = make_incident()
    assert client.patch(f"/incidents/{iid}", json={"status": "acknowledged", "assignee": "bob"}).json()["assignee"] == "bob"
    assert client.patch(f"/incidents/{iid}", json={"assignee": ""}).json()["assignee"] is None


def test_patch_with_no_status_does_not_touch_alert_statuses(client):
    iid = make_incident()
    client.patch(f"/incidents/{iid}", json={"notes": "just a note"})
    assert {a["status"] for a in client.get(f"/incidents/{iid}").json()["alerts"]} == {"open"}


def test_single_alert_can_be_updated(client):
    make_incident()
    alert_id = client.get("/anomalies").json()[0]["id"]
    r = client.patch(f"/anomalies/{alert_id}", json={"status": "resolved"})
    assert r.json()["status"] == "resolved" and r.json()["assignee"] == "sakshi"


def test_bad_input_is_rejected(client):
    iid = make_incident()
    assert client.patch(f"/incidents/{iid}", json={"status": "banana"}).status_code == 422
    assert client.patch("/incidents/99999", json={"status": "open"}).status_code == 404
    assert client.patch("/anomalies/99999", json={"status": "open"}).status_code == 404
    assert client.get("/incidents/99999").status_code == 404
    assert client.get("/incidents?status=banana").status_code == 422
    assert client.get("/logs?skip=10001").status_code == 422
    assert client.get("/logs?skip=-1").status_code == 422


def test_incident_detail_shows_only_that_ips_logs(client):
    iid = make_incident()
    detail = client.get(f"/incidents/{iid}").json()
    assert len(detail["alerts"]) == 2
    assert [l["source_ip"] for l in detail["logs"]] == ["6.6.6.6"]     # not 7.7.7.7
    assert detail["next_steps"] == ["Do x"]


def test_list_filters_by_status(client):
    make_incident(status="open")
    make_incident(status="resolved")
    assert len(client.get("/incidents").json()) == 2
    assert len(client.get("/incidents?status=open").json()) == 1
    assert len(client.get("/anomalies?status=resolved").json()) == 2


def test_active_card_counts_only_open_alerts(client):
    """The old 'Active Anomalies' card counted everything forever. Now resolved ones drop off."""
    iid = make_incident(alerts=3)
    assert client.get("/logs/stats").json()["summary"]["open_anomalies"] == 3
    client.patch(f"/incidents/{iid}", json={"status": "resolved"})
    summary = client.get("/logs/stats").json()["summary"]
    assert summary["open_anomalies"] == 0 and summary["open_incidents"] == 0
    assert summary["total_anomalies"] == 3                    # history is kept


def test_patch_is_allowed_by_cors(client):
    r = client.options("/incidents/1", headers={"Origin": "http://localhost:5173",
                                                "Access-Control-Request-Method": "PATCH"})
    assert "PATCH" in r.headers["access-control-allow-methods"]


def test_must_be_logged_in():
    anonymous = TestClient(main.app)
    assert anonymous.patch("/incidents/1", json={"status": "open"}).status_code == 401
    assert anonymous.get("/incidents").status_code == 401
