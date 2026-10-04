"""
incidents.py -- turns a pile of separate alerts into ONE readable attack story.

Why this file exists
--------------------
One real attack usually trips several detectors: a burst, then a spray, then a
compromise. Showing three unrelated rows makes the analyst do the connecting.
This file does the connecting:

  * assign()  -- decides which incident a new alert belongs to (or starts one)
  * refresh() -- rewrites the incident's title / story / next steps from its alerts

Grouping rule (deliberately simple, so you can explain it in one sentence):
  "Alerts about the SAME thing (same IP, or same targeted username) that happen
   within 30 minutes of each other belong to the same incident."
"""
from datetime import datetime, timedelta, timezone

from sqlalchemy import desc

import enrichment
from models import Anomaly, Incident

GROUP_GAP = timedelta(minutes=30)
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def aware(dt):
    """SQLite hands back naive datetimes, Postgres hands back aware ones. Make both aware (UTC)."""
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def rank(severity):
    return SEVERITY_RANK.get(severity, 0)


def entity_for(alert):
    """
    What is this alert ABOUT? Most alerts are about an IP. A "distributed" alert
    is different: many IPs, one victim account, so it is about the username.
    """
    if alert["source"] == "rule:distributed":
        username = (alert.get("details") or {}).get("username")
        return f"user:{username}"
    return f"ip:{alert['source_ip']}"


def assign(db, alert):
    """
    Pick (or create) the incident for `alert` (a dict that is about to be saved).
    Returns the Incident, or None if the alert should stay on its own.
    """
    entity = entity_for(alert)
    ts = aware(alert["timestamp"])

    incident = (
        db.query(Incident)
        .filter(Incident.entity == entity,
                Incident.status != "resolved",            # a resolved incident is closed for good
                Incident.last_seen >= ts - GROUP_GAP)     # ...and old ones do not get new alerts
        .order_by(desc(Incident.last_seen))
        .first()
    )

    if incident is None:
        # Low-severity alerts (ML only) are too noisy to start an incident by
        # themselves. They only JOIN an incident that something stronger started.
        if alert["severity"] == "low":
            return None
        incident = Incident(
            entity=entity,
            source_ip=None if entity.startswith("user:") else alert["source_ip"],
            title="", summary="",
            severity=alert["severity"], status="open",
            alert_count=0, first_seen=ts, last_seen=ts,
        )
        db.add(incident)
        db.flush()                                        # gives the incident its id
        return incident

    # Joining an existing incident.
    if incident.status == "acknowledged" and rank(alert["severity"]) > rank(incident.severity):
        incident.status = "open"                          # it got WORSE after someone looked: re-open it
    incident.first_seen = min(aware(incident.first_seen), ts)
    incident.last_seen = max(aware(incident.last_seen), ts)
    db.flush()                                            # so the NEXT alert's lookup sees the new last_seen
    return incident


# ------------------------------------------------------------ the story

def _step(alert):
    """One short phrase describing one alert, used to build the timeline sentence."""
    d = alert.details or {}
    if alert.source == "rule:compromise":
        who = d.get("success_username") or "an account"
        return f"failed {d.get('failures', '?')} times, then logged in as '{who}'"
    if alert.source == "rule:spray":
        return f"tried {d.get('distinct_usernames', '?')} different usernames"
    if alert.source == "rule:distributed":
        return f"{d.get('distinct_ips', '?')} different IPs attacked '{d.get('username', '?')}'"
    if alert.source == "sliding_window":
        return f"sent {d.get('events_in_window', '?')} events in {d.get('window_seconds', '?')}s (burst)"
    if alert.source == "rule:slow_burn":
        return f"kept failing logins slowly: {d.get('failures', '?')} over {int(d.get('span_seconds', 0)) // 60} minutes"
    if alert.source == "rule:critical_event":
        return f"reported a critical {str(d.get('event_type', 'event')).replace('_alert', '').replace('_', ' ')} event"
    return None   # ML alerts are summarised together, see build_story


def build_story(incident, alerts):
    """Return (title, summary, next_steps) for an incident, from its alerts in time order."""
    sources = {a.source for a in alerts}
    first = next((a for a in alerts if a.source == "rule:compromise"), None)

    # Headline: the most serious thing that happened.
    ip = incident.source_ip or "multiple IPs"
    if "rule:compromise" in sources:
        who = (first.details or {}).get("success_username")
        title = f"Likely compromise from {ip}" + (f" (logged in as '{who}')" if who else "")
    elif "rule:critical_event" in sources:
        crit = next(a for a in alerts if a.source == "rule:critical_event")
        label = str((crit.details or {}).get("event_type", "event")).replace("_alert", "").replace("_", " ")
        title = f"Critical {label} event from {ip}"
    elif "rule:distributed" in sources:
        title = f"Distributed attack on '{incident.entity.split(':', 1)[1]}'"
    elif "rule:spray" in sources:
        title = f"Credential spraying from {ip}"
    elif "rule:slow_burn" in sources:
        title = f"Slow brute force from {ip}"
    elif "sliding_window" in sources:
        title = f"Traffic burst from {ip}"
    else:
        title = f"Unusual activity from {ip}"

    # Story: what happened, in order.
    steps = [s for s in (_step(a) for a in alerts) if s]
    ml_count = sum(1 for a in alerts if a.source == "ml")
    if ml_count:
        steps.append(f"the ML model flagged {ml_count} unusual event{'s' if ml_count != 1 else ''}")
    subject = ip if incident.entity.startswith("ip:") else f"account '{incident.entity.split(':', 1)[1]}'"
    summary = (f"{subject}: " + " → ".join(steps) +
               f". {len(alerts)} alert{'s' if len(alerts) != 1 else ''}, worst severity: {incident.severity}.")

    # Next steps come from the most severe alert that has some.
    candidates = [a for a in alerts if (a.details or {}).get("next_steps")]
    if candidates:
        best = max(candidates, key=lambda a: rank(a.severity))
        next_steps = best.details["next_steps"]
    else:
        next_steps = ["Review the related logs below to decide if this is expected."]
    return title, summary, next_steps


def refresh(db, incident_id):
    """Recompute an incident's counts, severity and story from the alerts now in the database."""
    incident = db.get(Incident, incident_id)
    alerts = (db.query(Anomaly)
              .filter(Anomaly.incident_id == incident_id)
              .order_by(Anomaly.timestamp, Anomaly.id)
              .all())
    if not alerts:
        return incident
    incident.alert_count = len(alerts)
    incident.first_seen = min(aware(a.timestamp) for a in alerts)
    incident.last_seen = max(aware(a.timestamp) for a in alerts)
    incident.severity = max((a.severity for a in alerts), key=rank)
    incident.title, incident.summary, incident.next_steps = build_story(incident, alerts)
    if incident.source_ip:                                   # NEW (Phase 5): where is it from?
        incident.enrichment = enrichment.lookup(incident.source_ip)
    incident.updated_at = datetime.now(timezone.utc)
    return incident
