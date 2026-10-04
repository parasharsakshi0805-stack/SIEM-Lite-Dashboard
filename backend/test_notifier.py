"""Notifications, tested against a REAL local web server (not mocks)."""
import json
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import enrichment
import notifier as notifier_module
from database import SessionLocal, engine, Base
from models import Incident
from notifier import Notifier, detect_format

NOW = datetime(2026, 10, 4, 12, 0, 0, tzinfo=timezone.utc)


class Webhook:
    """A tiny web server that records every POST it receives."""

    def __init__(self):
        self.requests, self.status = [], 200
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                outer.requests.append(json.loads(body))
                self.send_response(outer.status)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/hook"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def hook():
    server = Webhook()
    yield server
    server.close()


@pytest.fixture
def db():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    session = SessionLocal()
    yield session
    session.close()


@pytest.fixture(autouse=True)
def no_geo():
    enrichment.use(enrichment.GeoIP())          # enrichment off unless a test turns it on
    yield
    enrichment.use(None)


def make_incident(db, severity="critical", entity="ip:6.6.6.6", ip="6.6.6.6", status="open",
                  notified=None, title="Likely compromise from 6.6.6.6 (logged in as 'deploy')"):
    incident = Incident(entity=entity, source_ip=ip, title=title, summary="6.6.6.6: failed 8 times, then logged in.",
                        next_steps=["Reset the password for 'deploy'."], severity=severity, status=status,
                        alert_count=3, first_seen=NOW, last_seen=NOW, notified_severity=notified)
    db.add(incident)
    db.commit()
    return incident


# ---------------------------------------------------------------- when to send

def test_does_nothing_without_a_url(db, hook):
    inc = make_incident(db)
    assert Notifier(url=None).notify_incidents(db, {inc.id}, now=NOW) == []
    assert hook.requests == []


def test_decide_rules(db):
    n = Notifier(url="http://x", min_severity="high")
    assert n.decide(make_incident(db, "medium")) is None                           # below the bar
    assert n.decide(make_incident(db, "high")) == "opened"
    assert n.decide(make_incident(db, "critical", notified="critical")) is None    # already told
    assert n.decide(make_incident(db, "critical", notified="high")) == "escalated"
    assert n.decide(make_incident(db, "critical", status="resolved")) is None      # closed
    assert n.decide(None) is None


def test_one_incident_is_one_message_not_many(db, hook):
    inc = make_incident(db)
    n = Notifier(url=hook.url)
    assert n.notify_incidents(db, {inc.id}, now=NOW) == [(inc.id, "opened")]
    assert n.notify_incidents(db, {inc.id}, now=NOW + timedelta(minutes=1)) == []   # more alerts joined: silence
    assert len(hook.requests) == 1
    db.refresh(inc)
    assert inc.notified_severity == "critical" and inc.notified_at is not None


def test_escalation_sends_a_second_message(db, hook):
    inc = make_incident(db, "high")
    n = Notifier(url=hook.url)
    n.notify_incidents(db, {inc.id}, now=NOW)
    inc.severity = "critical"
    db.commit()
    assert n.notify_incidents(db, {inc.id}, now=NOW + timedelta(minutes=5)) == [(inc.id, "escalated")]
    assert len(hook.requests) == 2
    assert "escalated" in json.dumps(hook.requests[1])


def test_a_failed_send_is_retried_later_not_forgotten(db, hook):
    inc = make_incident(db)
    n = Notifier(url=hook.url)
    hook.status = 500
    assert n.notify_incidents(db, {inc.id}, now=NOW) == []
    db.refresh(inc)
    assert inc.notified_severity is None                      # NOT marked as told
    hook.status = 200
    assert n.notify_incidents(db, {inc.id}, now=NOW + timedelta(minutes=1)) == [(inc.id, "opened")]


def test_an_unreachable_webhook_never_raises(db):
    inc = make_incident(db)
    n = Notifier(url="http://127.0.0.1:9/hook", timeout=0.5)  # nothing listens on port 9
    assert n.notify_incidents(db, {inc.id}, now=NOW) == []
    db.refresh(inc)
    assert inc.notified_severity is None


def test_cooldown_stops_the_same_ip_re_announcing_but_not_escalations(db, hook):
    n = Notifier(url=hook.url, cooldown_seconds=900)
    first = make_incident(db, "high")
    assert n.notify_incidents(db, {first.id}, now=NOW)
    second = make_incident(db, "high")                        # a brand-new incident, same IP
    assert n.notify_incidents(db, {second.id}, now=NOW + timedelta(minutes=5)) == []
    assert n.notify_incidents(db, {second.id}, now=NOW + timedelta(minutes=16)) == [(second.id, "opened")]
    first.severity = "critical"
    db.commit()
    assert n.notify_incidents(db, {first.id}, now=NOW + timedelta(minutes=17)) == [(first.id, "escalated")]


def test_hourly_cap_stops_floods(db, hook):
    n = Notifier(url=hook.url, max_per_hour=2)
    ids = {make_incident(db, entity=f"ip:10.0.0.{i}", ip=f"10.0.0.{i}").id for i in range(3)}
    assert len(n.notify_incidents(db, ids, now=NOW)) == 2
    assert len(hook.requests) == 2
    # an hour later the cap has reset and the third one goes out
    assert len(n.notify_incidents(db, ids, now=NOW + timedelta(hours=1, seconds=1))) == 1


# -------------------------------------------------------------- what it says

def test_slack_message_is_readable_and_cannot_ping_everyone(db):
    inc = make_incident(db, title="Likely compromise from 6.6.6.6 (logged in as '<!channel>')")
    text = Notifier(url="https://hooks.slack.com/services/T/B/X").build_payload(inc, "opened")["text"]
    assert "CRITICAL incident #" in text and "First step: Reset the password" in text
    assert "<!channel>" not in text and "&lt;!channel&gt;" in text       # injected mention is neutralised
    assert "<http://localhost:5173/incidents/" in text                    # the link survives


def test_discord_message_switches_mentions_off(db):
    inc = make_incident(db, title="logged in as '@everyone'")
    payload = Notifier(url="https://discord.com/api/webhooks/1/abc").build_payload(inc, "opened")
    assert payload["allowed_mentions"] == {"parse": []}
    assert "@everyone" in payload["content"]                              # visible, but it pings nobody


def test_generic_payload_is_structured_json(db):
    inc = make_incident(db)
    payload = Notifier(url="http://example.test/hook").build_payload(inc, "opened")
    assert payload["event"] == "incident.opened"
    assert payload["incident"]["severity"] == "critical" and payload["incident"]["url"].endswith(f"/incidents/{inc.id}")
    assert payload["incident"]["next_steps"] == ["Reset the password for 'deploy'."]


@pytest.mark.parametrize("url", ["https://hooks.slack.com/x", "https://discord.com/api/webhooks/1/a", "http://example.test/h"])
def test_minimal_detail_never_includes_usernames(db, url):
    inc = make_incident(db)
    body = json.dumps(Notifier(url=url, detail="minimal").build_payload(inc, "opened"))
    assert "deploy" not in body and "6.6.6.6" in body                     # IP and link only


def test_message_includes_where_the_ip_is_from(db):
    inc = make_incident(db)
    inc.enrichment = {"country": "Germany", "asn": 24940, "org": "Hetzner Online GmbH"}
    text = Notifier(url="https://hooks.slack.com/x").build_payload(inc, "opened")["text"]
    assert "Germany · AS24940 Hetzner Online GmbH" in text


def test_format_detection():
    assert detect_format("https://hooks.slack.com/services/a") == "slack"
    assert detect_format("https://discord.com/api/webhooks/1/a") == "discord"
    assert detect_format("https://example.org/hook") == "generic"


# ------------------------------------------------------------------ settings

def test_settings_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("NOTIFY_WEBHOOK_URL", "https://hooks.slack.com/services/T/B/X")
    monkeypatch.setenv("NOTIFY_MIN_SEVERITY", "CRITICAL")
    monkeypatch.setenv("NOTIFY_DETAIL_LEVEL", "minimal")
    monkeypatch.setenv("NOTIFY_MAX_PER_HOUR", "5")
    n = Notifier.from_env()
    assert (n.enabled, n.fmt, n.min_severity, n.detail, n.max_per_hour) == (True, "slack", "critical", "minimal", 5)


def test_only_http_urls_are_accepted(monkeypatch):
    monkeypatch.setenv("NOTIFY_WEBHOOK_URL", "file:///etc/passwd")
    assert Notifier.from_env().enabled is False


def test_a_typo_in_the_severity_setting_falls_back_to_high(monkeypatch):
    monkeypatch.setenv("NOTIFY_WEBHOOK_URL", "http://example.test/h")
    monkeypatch.setenv("NOTIFY_MIN_SEVERITY", "hgih")
    assert Notifier.from_env().min_severity == "high"


# ------------------------------------------------------- the notify_test script

def test_notify_test_script_sends_one_message(monkeypatch, hook, capsys):
    import notify_test
    monkeypatch.setenv("NOTIFY_WEBHOOK_URL", hook.url)
    assert notify_test.main() == 0
    assert len(hook.requests) == 1 and "TEST" in json.dumps(hook.requests[0])
    assert "Sent OK" in capsys.readouterr().out


def test_notify_test_script_explains_when_not_configured(monkeypatch, capsys):
    import notify_test
    monkeypatch.delenv("NOTIFY_WEBHOOK_URL", raising=False)
    assert notify_test.main() == 1
    assert "NOTIFY_WEBHOOK_URL is not set" in capsys.readouterr().out
