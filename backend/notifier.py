"""
notifier.py -- tells a human when something serious happens, without spamming them.

What triggers a message (and what does not)
-------------------------------------------
  * An incident is OPENED at or above NOTIFY_MIN_SEVERITY (default "high")   -> 1 message
  * That incident later ESCALATES to a worse severity                        -> 1 more message
  * Further alerts joining the same incident at the same severity            -> nothing
So one attack is one message, not fifty. On top of that:
  * a cooldown stops a brand-new incident about the SAME IP re-announcing within 15 minutes
  * a hard cap (default 30 messages per hour) stops any flood, whatever the cause

Where messages go: ONE webhook URL you set in NOTIFY_WEBHOOK_URL. Slack, Discord and
any generic JSON endpoint are supported. With no URL set, this module does nothing.
PRIVACY: a message contains IPs and (unless NOTIFY_DETAIL_LEVEL=minimal) usernames,
so it leaves your machine for whatever service the URL belongs to. That is the only
outbound traffic SIEM-Lite ever makes, and it is opt-in.
"""
import json
import os
import urllib.error
import urllib.request
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urlparse

import enrichment
from incidents import SEVERITY_RANK, rank
from models import Incident

EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}


def detect_format(url):
    """Pick the message style from the URL: slack, discord, or generic JSON."""
    host = urlparse(url).netloc.lower()
    if host.endswith("slack.com"):
        return "slack"
    if host.endswith("discord.com") or host.endswith("discordapp.com"):
        return "discord"
    return "generic"


def post_json(url, payload, timeout=3.0):
    """POST JSON. Returns (ok, error_text). Never raises."""
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"), method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "SIEM-Lite"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return (200 <= response.status < 300), ""
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}"
    except Exception as exc:                      # timeouts, DNS failures, refused connections...
        return False, str(exc)


def _slack_escape(text):
    # Slack treats <...> as special (e.g. <!channel> pings everyone). Usernames in
    # logs are attacker-controlled, so they must never be able to inject that.
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class Notifier:
    def __init__(self, url=None, fmt=None, min_severity="high", cooldown_seconds=900,
                 max_per_hour=30, detail="full", dashboard_url="http://localhost:5173",
                 send_fn=post_json, timeout=3.0):
        self.url = url
        self.fmt = fmt or (detect_format(url) if url else "generic")
        self.min_severity = min_severity if min_severity in SEVERITY_RANK else "high"
        self.cooldown_seconds = cooldown_seconds
        self.max_per_hour = max_per_hour
        self.detail = detail if detail in ("full", "minimal") else "full"
        self.dashboard_url = dashboard_url.rstrip("/")
        self.send_fn = send_fn
        self.timeout = timeout
        self.sent = deque(maxlen=1000)            # (incident_id, "opened"/"escalated", severity)
        self._recent_sends = deque()              # timestamps, for the hourly cap
        self._last_opened = {}                    # entity -> timestamp, for the cooldown

    @classmethod
    def from_env(cls):
        url = (os.getenv("NOTIFY_WEBHOOK_URL") or "").strip()
        if url and urlparse(url).scheme not in ("http", "https"):
            print("WARNING: NOTIFY_WEBHOOK_URL must start with http:// or https://. Notifications are off.")
            url = ""
        return cls(
            url=url or None,
            fmt=(os.getenv("NOTIFY_FORMAT") or "").strip().lower() or None,
            min_severity=(os.getenv("NOTIFY_MIN_SEVERITY") or "high").strip().lower(),
            cooldown_seconds=int(os.getenv("NOTIFY_COOLDOWN_SECONDS") or 900),
            max_per_hour=int(os.getenv("NOTIFY_MAX_PER_HOUR") or 30),
            detail=(os.getenv("NOTIFY_DETAIL_LEVEL") or "full").strip().lower(),
            dashboard_url=os.getenv("NOTIFY_DASHBOARD_URL") or "http://localhost:5173",
        )

    @property
    def enabled(self):
        return bool(self.url)

    # ------------------------------------------------------------ deciding

    def decide(self, incident):
        """'opened', 'escalated', or None (nothing to say)."""
        if incident is None or incident.status == "resolved":
            return None
        if rank(incident.severity) < rank(self.min_severity):
            return None
        if incident.notified_severity is None:
            return "opened"
        if rank(incident.severity) > rank(incident.notified_severity):
            return "escalated"
        return None

    def _allowed(self, incident, event, now):
        while self._recent_sends and (now - self._recent_sends[0]).total_seconds() >= 3600:
            self._recent_sends.popleft()
        if len(self._recent_sends) >= self.max_per_hour:
            print(f"Notification for incident #{incident.id} suppressed: hourly cap of {self.max_per_hour} reached.")
            return False
        if event == "opened":                      # escalations always get through (still capped above)
            last = self._last_opened.get(incident.entity)
            if last is not None and (now - last).total_seconds() < self.cooldown_seconds:
                return False
        return True

    # ------------------------------------------------------------- writing

    def link(self, incident):
        return f"{self.dashboard_url}/incidents/{incident.id}"

    def build_payload(self, incident, event):
        severity = (incident.severity or "medium").upper()
        emoji = EMOJI.get(incident.severity, "⚪")
        verb = "escalated" if event == "escalated" else "opened"
        where = incident.source_ip or "multiple IPs"
        url = self.link(incident)

        if self.fmt == "generic":
            body = {"id": incident.id, "severity": incident.severity, "status": incident.status,
                    "source_ip": incident.source_ip, "url": url}
            if self.detail == "full":
                body.update({"title": incident.title, "summary": incident.summary,
                             "next_steps": incident.next_steps or [], "enrichment": incident.enrichment})
            return {"event": f"incident.{verb}", "incident": body}

        if self.detail == "minimal":
            lines = [f"{emoji} {severity} incident #{incident.id} {verb}, involving {where}", url]
        else:
            geo = enrichment.describe(incident.enrichment)
            steps = incident.next_steps or []
            lines = [f"{emoji} {severity} incident #{incident.id} {verb}",
                     incident.title or "",
                     f"Source: {where}" + (f" · {geo}" if geo else ""),
                     incident.summary or ""]
            if steps:
                lines.append(f"First step: {steps[0]}")
            lines.append(url)
            lines = [line for line in lines if line]

        if self.fmt == "slack":
            return {"text": "\n".join(_slack_escape(line) if line != url else f"<{url}|Open in SIEM-Lite>"
                                      for line in lines)}
        # discord: also switch OFF @mentions, because usernames come from attacker-controlled logs
        return {"content": "\n".join(lines)[:1900], "allowed_mentions": {"parse": []}}

    # -------------------------------------------------------------- doing it

    def notify_incidents(self, db, incident_ids, now=None):
        """
        Send what needs sending for these incidents. Best effort: a failure is logged and
        the incident stays un-notified, so a later alert will try again. Never raises.
        """
        if not self.enabled:
            return []
        now = now or datetime.now(timezone.utc)
        done = []
        for incident_id in sorted(incident_ids):
            try:
                incident = db.get(Incident, incident_id)
                event = self.decide(incident)
                if event is None or not self._allowed(incident, event, now):
                    continue
                ok, error = self.send_fn(self.url, self.build_payload(incident, event), self.timeout)
                if not ok:
                    print(f"Notification for incident #{incident_id} failed: {error}")
                    continue
                incident.notified_severity = incident.severity
                incident.notified_at = now
                db.commit()
                self._recent_sends.append(now)
                if event == "opened":
                    self._last_opened[incident.entity] = now
                self.sent.append((incident_id, event, incident.severity))
                done.append((incident_id, event))
            except Exception as exc:
                db.rollback()
                print(f"Notification for incident #{incident_id} errored: {exc}")
        return done
