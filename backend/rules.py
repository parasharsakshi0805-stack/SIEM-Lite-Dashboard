"""
rules.py -- detectors that understand WHO did WHAT, not just "how many events".

Why this file exists
--------------------
The old sliding-window detector only counts events per IP. It cannot tell
"50 failed logins" from "50 normal logins", and it can never say the scariest
sentence in security: "...and then they got in".

These detectors are PURE Python: they hold their own state in memory and use the
event's own timestamp as "now" (never the wall clock). Two benefits:
  1. replaying old logs gives the same answer as live processing, and
  2. in Phase 3 the evaluation harness can replay labelled attacks through
     them at full speed to measure precision / recall.

Four detector classes:
  * CompromiseDetector    -- N failed logins from an IP, then a success from that IP.
                             (Phase 4: also a SLOW version over an hour.)
  * SlowBurnDetector      -- (Phase 4) steady failed logins from one IP over a long time.
  * SprayDetector         -- (a) one IP tries many usernames, (b) many IPs hit one username.
  * CriticalEventDetector -- (Phase 4) a single critical event that is always worth a look.
"""
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Optional


@dataclass
class Event:
    """One log line, reduced to the fields the rules need."""
    ts: datetime                      # when it HAPPENED (timezone-aware, UTC)
    source_ip: str
    event_type: str
    outcome: Optional[str] = None     # "success" / "failure" / None
    username: Optional[str] = None
    host: Optional[str] = None
    log_id: Optional[int] = None      # DB id of this log, so the alert can point at it
    severity: Optional[str] = None    # the log's own severity (the critical-event rule needs it)


@dataclass
class Alert:
    """What a detector returns. The worker turns it into an Anomaly row."""
    rule: str                         # "compromise" / "spray" / "distributed"
    severity: str                     # "medium" / "high" / "critical"
    source_ip: str
    reason: str                       # the one-sentence story
    score: int                        # rough 0-100 priority (higher = look first)
    details: dict = field(default_factory=dict)   # the evidence, for the UI
    log_id: Optional[int] = None


# ---------------------------------------------------------------- helpers

class _Window:
    """
    Remembers the last `seconds` of (timestamp, value) pairs for ONE key
    (for example: all usernames that one IP failed against).

    `counts` is kept up to date as items enter/leave, so "how many DIFFERENT
    values are in the window?" is len(counts) -- instant, instead of re-scanning
    the whole window on every event.
    """

    def __init__(self, seconds):
        self.seconds = seconds
        self.items = deque()          # oldest on the left
        self.counts = Counter()       # value -> occurrences inside the window
        self.latest = None            # newest timestamp seen (the window's "now")

    def add(self, ts, value):
        # Logs can arrive late or out of order (an agent was offline, then caught
        # up). The window logic needs `items` sorted by time, so:
        if self.latest is not None and ts < self.latest - timedelta(seconds=self.seconds):
            return                                    # too old to matter: already outside the window
        if self.items and ts < self.items[-1][0]:     # slightly late: slot it into the right place
            merged = sorted([*self.items, (ts, value)], key=lambda pair: pair[0])
            self.items = deque(merged)
        else:                                         # normal case: newest goes on the right
            self.items.append((ts, value))
        self.counts[value] += 1
        self.evict(ts)

    def evict(self, now=None):
        """Forget everything older than `seconds` before the newest time we know."""
        if now is not None and (self.latest is None or now > self.latest):
            self.latest = now
        if self.latest is None:
            return
        cutoff = self.latest - timedelta(seconds=self.seconds)
        while self.items and self.items[0][0] < cutoff:
            _, value = self.items.popleft()
            self.counts[value] -= 1
            if self.counts[value] <= 0:
                del self.counts[value]

    def __len__(self):
        return len(self.items)

    def first_time(self):
        return self.items[0][0] if self.items else None


class _Cooldown:
    """Stops the same alert firing again and again (alert fatigue is how SIEMs die)."""

    def __init__(self, seconds):
        self.seconds = seconds
        self.last = {}

    def ready(self, key, now):
        """True (and starts the cooldown) if this key has not alerted recently."""
        previous = self.last.get(key)
        if previous is not None and (now - previous).total_seconds() < self.seconds:
            return False
        self.last[key] = now
        return True

    def prune(self, now):
        for key in [k for k, t in self.last.items() if (now - t).total_seconds() >= self.seconds]:
            del self.last[key]


def _prune_windows(windows, now):
    """Delete windows that are empty, so memory does not grow forever."""
    for key in list(windows):
        windows[key].evict(now)
        if not windows[key].items:
            del windows[key]


def _fmt_duration(seconds):
    seconds = max(1, int(seconds))      # "1s", never "0s"
    if seconds < 60:
        return f"{seconds}s"
    minutes, secs = divmod(seconds, 60)
    return f"{minutes}m {secs:02d}s" if secs else f"{minutes}m"


def _fmt_time(ts):
    return ts.strftime("%H:%M:%S") + " UTC"


def _label(event_type):
    """'malware_alert' -> 'malware'  (for human-readable sentences)."""
    return event_type.replace("_alert", "").replace("_", " ")


def _names(counter, limit=3):
    """'root, admin, ubuntu +3 more' from a Counter of usernames."""
    named = [(n, c) for n, c in counter.most_common() if n]
    shown = ", ".join(n for n, _ in named[:limit])
    extra = len(named) - limit
    return shown + (f" +{extra} more" if extra > 0 else "")


# ------------------------------------------------------------ the detectors

class CompromiseDetector:
    """
    "N failures, then a success, from the same IP"  ==  probably a guessed password.

    This is the highest-signal alert in the whole product, because it means the
    attack WORKED. Everything else (bursts, sprays) is "someone is knocking".

    Two tiers, checked in this order when a login succeeds:
      fast  5+ failures in the last 5 minutes   (a noisy, quick attack)
      slow  10+ failures in the last hour       (Phase 4: a patient attacker who stays
                                                 under the radar, one try every minute or two)
    """

    def __init__(self, failure_threshold=5, window_seconds=300, cooldown_seconds=600,
                 slow_failure_threshold=10, slow_window_seconds=3600):
        self.failure_threshold = failure_threshold
        self.window_seconds = window_seconds
        self.slow_failure_threshold = slow_failure_threshold     # None switches the slow tier off
        self.slow_window_seconds = slow_window_seconds
        self.failures = {}                         # ip -> _Window (last 5 min) of usernames that failed
        self.slow_failures = {}                    # ip -> _Window (last hour)
        self.cooldown = _Cooldown(cooldown_seconds)

    def process(self, ev):
        if ev.event_type != "login_attempt" or ev.outcome is None or not ev.source_ip:
            return []

        if ev.outcome == "failure":
            self.failures.setdefault(ev.source_ip, _Window(self.window_seconds)).add(ev.ts, ev.username)
            if self.slow_failure_threshold:
                self.slow_failures.setdefault(ev.source_ip, _Window(self.slow_window_seconds)).add(ev.ts, ev.username)
            return []

        if ev.outcome != "success":
            return []

        tiers = [("fast", self.failures, self.failure_threshold, self.window_seconds)]
        if self.slow_failure_threshold:
            tiers.append(("slow", self.slow_failures, self.slow_failure_threshold, self.slow_window_seconds))

        for pattern, windows, threshold, seconds in tiers:
            window = windows.get(ev.source_ip)
            if window is None:
                continue
            window.evict(ev.ts)                      # drop failures older than this tier's window
            if len(window) < threshold:
                continue
            if not self.cooldown.ready((ev.source_ip, ev.username), ev.ts):
                return []                            # already alerted for this IP+user recently
            return [self._alert(ev, window, pattern, seconds)]
        return []

    def _alert(self, ev, window, pattern, window_seconds):
        failures = len(window)
        who = ev.username or "an unknown user"
        tried = Counter({n: c for n, c in window.counts.items() if n})
        distinct = len(tried)
        duration = (ev.ts - window.first_time()).total_seconds()
        same_account = window.counts.get(ev.username, 0) if ev.username else 0

        # One user fat-fingering their own password also looks like "failures then
        # success". If every failure was against ONE account and there were only a
        # few, say so honestly and downgrade the severity.
        could_be_typo = distinct <= 1 and failures < 10
        severity = "high" if could_be_typo else "critical"

        if distinct <= 1:
            target = f"all against '{who}'"
        else:
            target = f"{distinct} different usernames: {_names(tried)}"
        prefix = "Likely compromise (slow attack)" if pattern == "slow" else "Likely compromise"
        reason = (f"{prefix}: {ev.source_ip} failed to log in {failures} times "
                  f"({target}) over {_fmt_duration(duration)}, then succeeded as '{who}'.")
        if could_be_typo:
            reason += " This could also be the real user mistyping their password."

        host = ev.host or "the host"
        if could_be_typo:
            steps = [f"Confirm with '{who}' that this login was them.",
                     f"If not: check what '{who}' did on {host} after {_fmt_time(ev.ts)}, then reset the password.",
                     f"Consider blocking {ev.source_ip}."]
        else:
            steps = [f"Check what '{who}' did on {host} after {_fmt_time(ev.ts)} "
                     f"(shell history, new processes, new SSH keys).",
                     f"Reset the password for '{who}' and end its active sessions.",
                     f"Block {ev.source_ip}, and confirm '{who}' really logs in from there."]

        return Alert(
            rule="compromise",
            severity=severity,
            source_ip=ev.source_ip,
            reason=reason,
            score=80 if could_be_typo else 95,
            log_id=ev.log_id,
            details={
                "pattern": pattern,                  # "fast" or "slow"
                "failures": failures,
                "distinct_usernames": distinct,
                "usernames_tried": [n for n, _ in tried.most_common(5)],
                "success_username": ev.username,
                "failures_on_same_account": same_account,
                "first_failure_at": window.first_time().isoformat(),
                "success_at": ev.ts.isoformat(),
                "duration_seconds": int(duration),
                "window_seconds": window_seconds,
                "host": ev.host,
                "next_steps": steps,
            },
        )

    def prune(self, now):
        _prune_windows(self.failures, now)
        _prune_windows(self.slow_failures, now)
        self.cooldown.prune(now)


class SlowBurnDetector:
    """
    (Phase 4) A patient attacker: a failed login every minute or two, for a long
    time. No 5-minute window ever sees more than a couple, so the fast rules stay
    silent. This one looks at a whole HOUR per IP.

    It only fires when the failures are SPREAD OUT (min_span_seconds). A fast
    burst is the burst detector's job; keeping them separate stops two detectors
    shouting about the same thing.

    Honest trade-off: a misconfigured service retrying an old password every few
    minutes looks exactly the same. That is a false alarm, but one worth
    fixing, and the alert says so.
    """

    def __init__(self, failure_threshold=10, window_seconds=3600,
                 min_span_seconds=600, cooldown_seconds=3600):
        self.failure_threshold = failure_threshold
        self.window_seconds = window_seconds
        self.min_span_seconds = min_span_seconds
        self.by_ip = {}                            # ip -> _Window (last hour) of usernames
        self.cooldown = _Cooldown(cooldown_seconds)

    def process(self, ev):
        if ev.event_type != "login_attempt" or ev.outcome != "failure" or not ev.source_ip:
            return []

        window = self.by_ip.setdefault(ev.source_ip, _Window(self.window_seconds))
        window.add(ev.ts, ev.username)
        failures = len(window)
        if failures < self.failure_threshold:
            return []
        span = (window.items[-1][0] - window.first_time()).total_seconds()
        if span < self.min_span_seconds:
            return []                                # too bunched up: that is a burst, not a slow burn
        if not self.cooldown.ready(ev.source_ip, ev.ts):
            return []

        distinct = len([n for n in window.counts if n])
        gap = int(span / max(failures - 1, 1))
        return [Alert(
            rule="slow_burn",
            severity="medium",             # measured ~67% precise (a stale script looks identical), so not "high"
            source_ip=ev.source_ip,
            reason=(f"Slow brute force: {ev.source_ip} failed {failures} logins over "
                    f"{_fmt_duration(span)} (about one every {gap}s)"
                    + (f", trying {distinct} different usernames." if distinct > 1 else ".")),
            score=85,
            log_id=ev.log_id,
            details={
                "failures": failures,
                "distinct_usernames": distinct,
                "usernames_tried": [n for n, _ in window.counts.most_common(5) if n],
                "span_seconds": int(span),
                "seconds_between_attempts": gap,
                "window_seconds": self.window_seconds,
                "host": ev.host,
                "next_steps": [
                    f"Block {ev.source_ip}, and check whether it ever logged in successfully.",
                    "If the logins use ONE account at a steady rhythm, check for a script, cron job "
                    "or service still using an old password; that looks identical to an attack.",
                    "Consider rate limiting or fail2ban for repeated failures from one IP.",
                ],
            },
        )]

    def prune(self, now):
        _prune_windows(self.by_ip, now)
        self.cooldown.prune(now)


class SprayDetector:
    """
    Two patterns that a plain per-IP counter cannot see:

      spray       one IP fails against MANY different usernames
                  (each username only a few times, so no volume alarm trips)
      distributed MANY different IPs fail against ONE username
                  (each IP only a few times -- a botnet hiding in the crowd)

    NOTE: on a server exposed to the internet these two are common background
    noise (bots love 'root'), so they are only "medium" severity. The compromise
    rule is the one that should wake someone up.
    """

    def __init__(self, usernames_per_ip=5, ips_per_username=5,
                 window_seconds=300, cooldown_seconds=600):
        self.usernames_per_ip = usernames_per_ip
        self.ips_per_username = ips_per_username
        self.window_seconds = window_seconds
        self.by_ip = {}                    # ip -> _Window of usernames
        self.by_user = {}                  # username -> _Window of ips
        self.cooldown = _Cooldown(cooldown_seconds)

    def process(self, ev):
        if (ev.event_type != "login_attempt" or ev.outcome != "failure"
                or not ev.username or not ev.source_ip):
            return []

        alerts = []
        minutes = max(1, self.window_seconds // 60)

        ip_window = self.by_ip.setdefault(ev.source_ip, _Window(self.window_seconds))
        ip_window.add(ev.ts, ev.username)
        distinct_users = len(ip_window.counts)
        if (distinct_users >= self.usernames_per_ip
                and self.cooldown.ready(("spray", ev.source_ip), ev.ts)):
            alerts.append(Alert(
                rule="spray",
                severity="medium",
                source_ip=ev.source_ip,
                reason=(f"Credential spraying: {ev.source_ip} tried {distinct_users} different "
                        f"usernames ({_names(ip_window.counts)}) within {minutes} minutes."),
                score=60 + min(distinct_users, 40),
                log_id=ev.log_id,
                details={
                    "distinct_usernames": distinct_users,
                    "usernames_tried": [n for n, _ in ip_window.counts.most_common(5)],
                    "total_failures": len(ip_window),
                    "window_seconds": self.window_seconds,
                    "host": ev.host,
                    "next_steps": [
                        f"Block {ev.source_ip}.",
                        "Check that none of the tried usernames exist with weak passwords.",
                    ],
                },
            ))

        user_window = self.by_user.setdefault(ev.username, _Window(self.window_seconds))
        user_window.add(ev.ts, ev.source_ip)
        distinct_ips = len(user_window.counts)
        if (distinct_ips >= self.ips_per_username
                and self.cooldown.ready(("distributed", ev.username), ev.ts)):
            alerts.append(Alert(
                rule="distributed",
                severity="medium",
                source_ip=ev.source_ip,       # the IP that tipped it over; the full list is in details
                reason=(f"Distributed attack on account '{ev.username}': {distinct_ips} different "
                        f"IPs failed to log in as '{ev.username}' within {minutes} minutes."),
                score=60 + min(distinct_ips, 40),
                log_id=ev.log_id,
                details={
                    "username": ev.username,
                    "distinct_ips": distinct_ips,
                    "ips": [ip for ip, _ in user_window.counts.most_common(5)],
                    "total_failures": len(user_window),
                    "window_seconds": self.window_seconds,
                    "host": ev.host,
                    "next_steps": [
                        f"Require key-only login or MFA for '{ev.username}'.",
                        "Check whether ANY of these IPs later logged in successfully.",
                    ],
                },
            ))
        return alerts

    def prune(self, now):
        _prune_windows(self.by_ip, now)
        _prune_windows(self.by_user, now)
        self.cooldown.prune(now)


class CriticalEventDetector:
    """
    (Phase 4) Some single events are worth a human's attention on their own: no
    pattern needed. By default that means a CRITICAL malware alert. (Not every
    'critical' log: what counts as critical differs per system, and treating all of
    them as incidents would flood the analyst.)
    """

    def __init__(self, event_types=("malware_alert",), cooldown_seconds=600):
        self.event_types = tuple(event_types)
        self.cooldown = _Cooldown(cooldown_seconds)

    def process(self, ev):
        if ev.severity != "critical" or ev.event_type not in self.event_types or not ev.source_ip:
            return []
        if not self.cooldown.ready((ev.source_ip, ev.event_type), ev.ts):
            return []
        label = _label(ev.event_type)
        host = ev.host or "the host"
        return [Alert(
            rule="critical_event",
            severity="high",
            source_ip=ev.source_ip,
            reason=f"Critical {label} event reported from {ev.source_ip}.",
            score=90,
            log_id=ev.log_id,
            details={
                "event_type": ev.event_type,
                "host": ev.host,
                "next_steps": [
                    f"Investigate {host}: what raised this {label} alert, and is it confirmed?",
                    f"If confirmed, isolate the machine and check what {ev.source_ip} connected to.",
                    "Look for other alerts from the same IP in the last day.",
                ],
            },
        )]

    def prune(self, now):
        self.cooldown.prune(now)


class RuleEngine:
    """Runs every detector on every event and tidies memory now and then."""

    PRUNE_EVERY = 5000

    def __init__(self, detectors=None):
        self.detectors = detectors if detectors is not None else [
            CompromiseDetector(), SlowBurnDetector(), SprayDetector(), CriticalEventDetector()]
        self._seen = 0

    def process(self, ev):
        alerts = []
        for detector in self.detectors:
            alerts.extend(detector.process(ev))
        self._seen += 1
        if self._seen % self.PRUNE_EVERY == 0:
            for detector in self.detectors:
                detector.prune(ev.ts)
        return alerts
