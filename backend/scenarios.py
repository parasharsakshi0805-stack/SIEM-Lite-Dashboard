"""
scenarios.py -- builds a fake day of traffic where WE KNOW the right answer.

Why this exists
---------------
To say "our detector catches X% of attacks" you need traffic where you already
know which events are attacks. Real logs don't come with that answer key, so we
generate it: normal background traffic, plus attacks we planted on purpose, plus
"traps" (harmless behaviour that LOOKS like an attack, to test false alarms).

Everything is driven by a seed number, so the same seed always produces the same
day. That makes results reproducible: you can publish them and anyone can re-run.
"""
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

DAY_START = datetime(2026, 3, 2, 0, 0, 0, tzinfo=timezone.utc)

# Same shape of "normal" traffic as seed_data.py: busy 08:00-17:00, quiet at night.
HOUR_WEIGHTS = [1, 1, 1, 1, 1, 1, 3, 5, 8, 8, 8, 8, 8, 8, 8, 8, 8, 6, 4, 3, 2, 2, 1, 1]
EVENT_TYPES = ["login_attempt", "file_access", "port_scan", "malware_alert", "config_change"]
EVENT_WEIGHTS = [55, 25, 8, 2, 10]
SEVERITIES = ["low", "medium", "high", "critical"]
SEVERITY_WEIGHTS = [60, 25, 12, 3]
USERS = ["alice", "bob", "carol", "deploy", "dave", "erin", "frank", "grace"]
ATTACK_USERNAMES = ["root", "admin", "ubuntu", "test", "oracle", "postgres",
                    "git", "guest", "pi", "ftp", "user", "support"]

# The kinds of attack we plant. Order = order in the report.
ATTACK_KINDS = ["brute_force", "compromise", "spray", "distributed",
                "low_and_slow", "port_scan", "malware_beacon"]

ATTACK_DESCRIPTIONS = {
    "brute_force": "one IP hammers logins fast, never gets in",
    "compromise": "failures from several usernames, then a successful login",
    "spray": "one IP tries many usernames, once or twice each",
    "distributed": "many IPs each try one targeted account a couple of times",
    "low_and_slow": "one failure every ~2 minutes for ~40 minutes, then a success",
    "port_scan": "one IP fires dozens of port-scan events",
    "malware_beacon": "a single critical malware event from one IP",
}


@dataclass
class Attack:
    """A planted attack: the answer key."""
    id: int
    kind: str
    start: datetime
    end: datetime
    ips: set
    target_user: Optional[str] = None       # for attacks aimed at one account
    success_at: Optional[datetime] = None   # when the attacker got in, if they did


@dataclass
class Trap:
    """Harmless behaviour that looks suspicious. An alert here is a FALSE alarm."""
    kind: str                                # "typo", "office_rush" or "stale_credentials"
    ip: str
    start: datetime
    end: datetime


@dataclass
class Scenario:
    events: list = field(default_factory=list)    # sorted by time
    attacks: list = field(default_factory=list)
    traps: list = field(default_factory=list)


class _IpPool:
    """Hands out unique, never-repeated IP addresses."""

    def __init__(self, rng):
        self.rng = rng
        self.used = set()

    def new(self, prefixes):
        while True:
            ip = f"{self.rng.choice(prefixes)}.{self.rng.randint(0, 255)}.{self.rng.randint(1, 254)}"
            if ip not in self.used:
                self.used.add(ip)
                return ip


BENIGN_PREFIXES = ["73.14", "98.201", "24.88", "67.150", "81.2"]
ATTACKER_PREFIXES = ["185.220", "45.155", "193.32", "91.240", "5.188"]   # kept apart from benign IPs


def _event(ts, ip, event_type, severity, username=None, outcome=None, message=""):
    return {"ts": ts, "source_ip": ip, "event_type": event_type, "severity": severity,
            "username": username, "host": "web-1", "outcome": outcome,
            "raw_message": message or f"{event_type} from {ip}"}


def _at(offset_seconds):
    return DAY_START + timedelta(seconds=offset_seconds)


# ------------------------------------------------------------ normal traffic

def _background(rng, pool, regular_ips, sessions):
    """Normal activity: short 'sessions' where one visitor does 1-6 things in a minute."""
    events = []
    for _ in range(sessions):
        ip = rng.choice(regular_ips) if rng.random() < 0.8 else pool.new(BENIGN_PREFIXES)
        hour = rng.choices(range(24), weights=HOUR_WEIGHTS)[0]
        start = _at(hour * 3600 + rng.randint(0, 3599))
        for step in range(rng.choices([1, 2, 3, 4, 5, 6], weights=[40, 25, 15, 10, 6, 4])[0]):
            ts = start + timedelta(seconds=step * rng.randint(2, 9))
            kind = rng.choices(EVENT_TYPES, weights=EVENT_WEIGHTS)[0]
            if kind == "login_attempt":
                user = rng.choice(USERS)
                if rng.random() < 0.9:
                    events.append(_event(ts, ip, kind, "low", user, "success"))
                else:
                    events.append(_event(ts, ip, kind, "medium", user, "failure"))
            else:
                events.append(_event(ts, ip, kind, rng.choices(SEVERITIES, weights=SEVERITY_WEIGHTS)[0]))

    # Internet background noise: every SSH server on the internet gets a steady
    # trickle of one-off failed logins from strangers guessing usernames. This is
    # NOT a planted attack, just life. Without it, the ML model would learn
    # "a high-severity failed login is an attack" -- which is true only in a
    # fake world with no noise -- and look better than it really is.
    for _ in range(sessions // 12):
        ts = _at(rng.randint(0, 86399))
        events.append(_event(ts, pool.new(BENIGN_PREFIXES), "login_attempt", "high",
                             rng.choice(ATTACK_USERNAMES), "failure"))
    return events


# ------------------------------------------------------------------ attacks
# Each builder returns (events, Attack).

def _failures(rng, ip, start_s, count, gap, usernames, severity="high"):
    events, t = [], start_s
    for i in range(count):
        events.append(_event(_at(t), ip, "login_attempt", severity,
                             usernames[i % len(usernames)], "failure"))
        t += rng.uniform(*gap)
    return events, t


def _brute_force(rng, pool, attack_id, start_s):
    ip = pool.new(ATTACKER_PREFIXES)
    events, end = _failures(rng, ip, start_s, rng.randint(25, 40), (0.5, 1.5),
                            rng.sample(ATTACK_USERNAMES, rng.randint(1, 3)))
    return events, Attack(attack_id, "brute_force", _at(start_s), _at(end), {ip})


def _compromise(rng, pool, attack_id, start_s):
    ip = pool.new(ATTACKER_PREFIXES)
    events, t = _failures(rng, ip, start_s, rng.randint(8, 14), (5, 20),
                          rng.sample(ATTACK_USERNAMES, rng.randint(3, 5)))
    events.append(_event(_at(t), ip, "login_attempt", "low", "deploy", "success"))
    return events, Attack(attack_id, "compromise", _at(start_s), _at(t), {ip}, success_at=_at(t))


def _spray(rng, pool, attack_id, start_s):
    ip = pool.new(ATTACKER_PREFIXES)
    names = rng.sample(ATTACK_USERNAMES, rng.randint(8, 12))
    events, end = _failures(rng, ip, start_s, len(names), (10, 25), names)
    return events, Attack(attack_id, "spray", _at(start_s), _at(end), {ip})


def _distributed(rng, pool, attack_id, start_s):
    target = rng.choice(["root", "admin", "ubuntu"])
    ips = {pool.new(ATTACKER_PREFIXES) for _ in range(rng.randint(8, 12))}
    events, end = [], start_s
    for ip in sorted(ips):
        for _ in range(rng.randint(1, 2)):
            t = start_s + rng.uniform(0, 180)
            end = max(end, t)
            events.append(_event(_at(t), ip, "login_attempt", "medium", target, "failure"))
    return events, Attack(attack_id, "distributed", _at(start_s), _at(end), ips, target_user=target)


def _low_and_slow(rng, pool, attack_id, start_s):
    ip = pool.new(ATTACKER_PREFIXES)
    events, t = _failures(rng, ip, start_s, 20, (90, 150), rng.sample(ATTACK_USERNAMES, 4))
    events.append(_event(_at(t), ip, "login_attempt", "low", "deploy", "success"))
    return events, Attack(attack_id, "low_and_slow", _at(start_s), _at(t), {ip}, success_at=_at(t))


def _port_scan(rng, pool, attack_id, start_s):
    ip = pool.new(ATTACKER_PREFIXES)
    count, t, events = rng.randint(40, 80), start_s, []
    for _ in range(count):
        events.append(_event(_at(t), ip, "port_scan", "high"))
        t += rng.uniform(0.2, 0.5)
    return events, Attack(attack_id, "port_scan", _at(start_s), _at(t), {ip})


def _malware_beacon(rng, pool, attack_id, start_s):
    ip = pool.new(ATTACKER_PREFIXES)
    return [_event(_at(start_s), ip, "malware_alert", "critical")], \
        Attack(attack_id, "malware_beacon", _at(start_s), _at(start_s), {ip})


_BUILDERS = {
    "brute_force": _brute_force, "compromise": _compromise, "spray": _spray,
    "distributed": _distributed, "low_and_slow": _low_and_slow,
    "port_scan": _port_scan, "malware_beacon": _malware_beacon,
}


# -------------------------------------------------------------------- traps

def _typo(rng, regular_ips, start_s):
    """A real user mistypes their password a few times, then gets in. NOT an attack."""
    ip = rng.choice(regular_ips)
    attempts = rng.choices([2, 3, 4, 5, 6], weights=[35, 30, 20, 10, 5])[0]
    events, t = _failures(rng, ip, start_s, attempts, (8, 20), ["alice"], severity="medium")
    events.append(_event(_at(t), ip, "login_attempt", "low", "alice", "success"))
    return events, Trap("typo", ip, _at(start_s), _at(t))


def _stale_credentials(rng, regular_ips, start_s):
    """
    A misconfigured service (cron job, backup script) keeps retrying an OLD password
    every ~5 minutes for an hour or two. Not an attacker, but to a slow-burn detector
    it looks identical. Included so the benchmark shows what that rule really costs.
    """
    ip = rng.choice(regular_ips)
    events, t = _failures(rng, ip, start_s, rng.randint(12, 24), (280, 320), ["deploy"], severity="medium")
    return events, Trap("stale_credentials", ip, _at(start_s), _at(t))


def _office_rush(rng, regular_ips):
    """9am: a whole office behind ONE shared IP logs in within a minute or two. NOT an attack."""
    ip = rng.choice(regular_ips)
    start_s, t, events = 9 * 3600, 9 * 3600, []
    for i in range(rng.randint(20, 30)):
        events.append(_event(_at(t), ip, "login_attempt", "low", f"staff{i}", "success"))
        t += rng.uniform(1.5, 3.5)
    return events, Trap("office_rush", ip, _at(start_s), _at(t))


# ----------------------------------------------------------------- the day

def build_baseline(seed, sessions=550):
    """A normal day with NO attacks and NO traps. Used to train the ML model."""
    rng = random.Random(seed)
    pool = _IpPool(rng)
    regular = [pool.new(BENIGN_PREFIXES) for _ in range(40)]
    events = _background(rng, pool, regular, sessions)
    events.sort(key=lambda e: e["ts"])
    return Scenario(events=events)


def build_scenario(seed, attacks_per_kind=2, typo_traps=2, stale_traps=1, sessions=550):
    """A normal day + planted attacks + traps, all with the answer key attached."""
    rng = random.Random(seed)
    pool = _IpPool(rng)
    regular = [pool.new(BENIGN_PREFIXES) for _ in range(40)]
    scenario = Scenario(events=_background(rng, pool, regular, sessions))

    attack_id = 0
    for kind in ATTACK_KINDS:
        for _ in range(attacks_per_kind):
            attack_id += 1
            latest_start = 20 * 3600 if kind == "low_and_slow" else 22 * 3600   # leave room to finish
            events, attack = _BUILDERS[kind](rng, pool, attack_id, rng.randint(3600, latest_start))
            scenario.events.extend(events)
            scenario.attacks.append(attack)

    for _ in range(typo_traps):
        events, trap = _typo(rng, regular, rng.randint(3600, 22 * 3600))
        scenario.events.extend(events)
        scenario.traps.append(trap)
    for _ in range(stale_traps):
        events, trap = _stale_credentials(rng, regular, rng.randint(3600, 20 * 3600))
        scenario.events.extend(events)
        scenario.traps.append(trap)
    events, trap = _office_rush(rng, regular)
    scenario.events.extend(events)
    scenario.traps.append(trap)

    scenario.events.sort(key=lambda e: e["ts"])
    return scenario
