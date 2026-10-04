#!/usr/bin/env python3
"""
evaluate.py -- measures how well SIEM-Lite actually detects attacks.

  python evaluate.py                      # 5 simulated days, prints + writes evaluation_report.md
  python evaluate.py --runs 10 --seed 7   # more days, different seed

How it works (plain English)
----------------------------
1. scenarios.py builds a fake day of traffic with planted attacks (the answer key).
2. This script feeds that traffic through the REAL worker code (the same function
   production uses: sliding window + rules + ML + incident grouping), at full speed.
3. It compares the alerts that came out against the answer key and reports:
     precision      of the alerts raised, how many were about a real attack?
     recall         of the real attacks, how many did it catch?
     time-to-detect how long after the attack started did the first alert appear?

SAFETY: it uses its own throw-away SQLite file. It NEVER touches your real database.
"""
import argparse
import contextlib
import io
import os
import statistics
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import timedelta

# Only so that importing worker.py does not crash when no .env is present.
# The harness never uses this database (see SAFETY above).
os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/0")

import pandas as pd                                    # noqa: E402
from sklearn.ensemble import IsolationForest           # noqa: E402
from sqlalchemy import create_engine                   # noqa: E402
from sqlalchemy.orm import sessionmaker                # noqa: E402

with contextlib.redirect_stdout(io.StringIO()):        # worker prints an "ML model" notice on import
    import worker                                      # noqa: E402

import scenarios                                       # noqa: E402
from database import Base                              # noqa: E402
from detector import SlidingWindowDetector             # noqa: E402
from incidents import aware, rank                      # noqa: E402
from ml_features import DEFAULT_CONTAMINATION, add_ip_rate, build_features   # noqa: E402
from models import Anomaly, Incident                   # noqa: E402
from notifier import Notifier                          # noqa: E402
from rules import CompromiseDetector, RuleEngine, SprayDetector              # noqa: E402

DETECTORS = ["sliding_window", "rule:compromise", "rule:slow_burn", "rule:spray",
             "rule:distributed", "rule:critical_event", "ml"]
NAMES = {"sliding_window": "Burst detector", "rule:compromise": "Compromise rule",
         "rule:slow_burn": "Slow-burn rule", "rule:spray": "Spray rule",
         "rule:distributed": "Distributed rule", "rule:critical_event": "Critical-event rule",
         "ml": "ML model"}
# Which set of rules to run. "phase3" is EXACTLY what shipped before Phase 4, kept so
# the benchmark can show an honest before/after on the SAME simulated days.
RULE_SETS = {
    "current": lambda: RuleEngine(),
    "phase3": lambda: RuleEngine([CompromiseDetector(slow_failure_threshold=None), SprayDetector()]),
}
SEVERITIES = ["low", "medium", "high", "critical"]
BEFORE_PHASE_1 = {"sliding_window", "ml"}              # what the product had at the very start
GRACE = timedelta(minutes=10)                          # an alert this long after an attack still counts
BATCH = 50                                             # same batch size the real worker reads


# ------------------------------------------------------------------ running

def train_ml(seed, contamination=DEFAULT_CONTAMINATION):
    """Train the ML model on a clean normal day (same settings as train_model.py)."""
    base = scenarios.build_baseline(seed)
    df = pd.DataFrame([{"timestamp": e["ts"], "source_ip": e["source_ip"],
                        "event_type": e["event_type"], "severity": e["severity"]} for e in base.events])
    model = IsolationForest(n_estimators=100, contamination=contamination, random_state=42)
    model.fit(build_features(add_ip_rate(df)))
    return model


def replay(scenario, model, engine, Session, rules="current"):
    """Push the whole day through the real worker code and return what it raised."""
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    # Fresh detector memory, exactly as a freshly started worker would have.
    worker.detector = SlidingWindowDetector(window_seconds=60, threshold=10)
    worker.rule_engine = RULE_SETS[rules]()
    worker.ml_model = model

    rows = [{"source_ip": e["source_ip"], "event_type": e["event_type"], "severity": e["severity"],
             "raw_message": e["raw_message"], "tenant_id": "default", "username": e["username"],
             "host": e["host"], "outcome": e["outcome"], "timestamp": e["ts"]}
            for e in scenario.events]

    # The notifier runs with its DEFAULT settings (not your .env) and a send function that
    # only records. The benchmark can therefore never message a real Slack or Discord.
    notifier = Notifier(url="benchmark://recording", send_fn=lambda url, payload, timeout: (True, ""))

    with contextlib.redirect_stdout(io.StringIO()):    # silence "Saved 50 logs..." lines
        for i in range(0, len(rows), BATCH):
            batch = rows[i:i + BATCH]
            db = Session()
            try:
                touched = worker.process_rows(db, batch)
                # the notifier's clock is the traffic's clock, not the wall clock
                notifier.notify_incidents(db, touched, now=max(r["timestamp"] for r in batch))
            finally:
                db.close()

    db = Session()
    try:
        alerts = [{"source": a.source, "severity": a.severity, "source_ip": a.source_ip,
                   "ts": aware(a.timestamp), "details": a.details or {}, "incident_id": a.incident_id}
                  for a in db.query(Anomaly).order_by(Anomaly.id)]
    finally:
        db.close()
    return alerts, list(notifier.sent)


# ---------------------------------------------------------------- the answer key

def match_attack(alert, attacks):
    """Which planted attack (if any) is this alert about?"""
    for attack in attacks:
        if not (attack.start - timedelta(seconds=2) <= alert["ts"] <= attack.end + GRACE):
            continue
        if alert["source_ip"] in attack.ips:
            return attack
        if (alert["source"] == "rule:distributed" and attack.target_user
                and alert["details"].get("username") == attack.target_user):
            return attack
    return None


def match_trap(alert, traps):
    for trap in traps:
        if alert["source_ip"] == trap.ip and trap.start - timedelta(seconds=2) <= alert["ts"] <= trap.end + GRACE:
            return trap
    return None


class Totals:
    """Counts pooled across all simulated days."""

    def __init__(self):
        self.runs = 0
        self.events = 0
        self.attacks = Counter()          # kind -> planted
        self.traps = Counter()            # kind -> planted
        self.alerts = Counter()           # detector -> raw alerts raised
        self.flagged = Counter()          # label -> distinct IPs flagged (see flag_counts)
        self.real_ips = Counter()         # label -> of those, how many were attacker IPs
        self.fp = Counter()               # (detector, cause) -> false alarms (alerts)
        self.detected = Counter()         # (kind, detector) -> attacks caught
        self.visible = Counter()          # kind -> attacks that ended up inside an incident
        self.any_caught = Counter()       # kind -> caught by anything
        self.hits = []                    # per attack: (kind, set of detectors that caught it)
        self.ttd = defaultdict(list)      # detector or "any" / "no_ml" -> seconds to first alert
        self.got_in = 0                   # attacks where the attacker logged in
        self.warned_before = 0            # ...and a non-ML detector alerted BEFORE that login
        self.incidents = 0
        self.incidents_real = 0
        self.incident_fp = Counter()      # cause -> false incidents
        self.alerts_in_incidents = 0
        self.notifications = 0            # chat messages the default settings would send
        self.notifications_real = 0       # ...of which about a real attack
        self.notified_events = Counter()  # "opened" / "escalated"


def analyze(scenario, alerts, totals, notified=()):
    totals.runs += 1
    totals.events += len(scenario.events)
    for trap in scenario.traps:
        totals.traps[trap.kind] += 1

    for a in alerts:
        a["attack"] = match_attack(a, scenario.attacks)
        totals.alerts[a["source"]] += 1
        if not a["attack"]:
            trap = match_trap(a, scenario.traps)
            totals.fp[(a["source"], trap.kind if trap else "background")] += 1

    # PRECISION IS MEASURED PER DISTINCT IP, NOT PER ALERT. One port scan makes 60
    # events and a noisy detector would raise 60 alerts for it, counting as "60 real
    # alerts". Counting each IP once stops a detector earning credit for being noisy.
    labels = {d: (lambda a, d=d: a["source"] == d) for d in DETECTORS}
    labels["before"] = lambda a: a["source"] in BEFORE_PHASE_1
    labels["all"] = lambda a: True
    for floor in SEVERITIES:
        labels[f"sev:{floor}"] = lambda a, floor=floor: rank(a["severity"]) >= rank(floor)
    for label, keep in labels.items():
        flagged = {a["source_ip"] for a in alerts if keep(a)}
        real = {a["source_ip"] for a in alerts if keep(a) and a["attack"]}
        totals.flagged[label] += len(flagged)
        totals.real_ips[label] += len(real)

    for attack in scenario.attacks:
        totals.attacks[attack.kind] += 1
        mine = [a for a in alerts if a["attack"] is attack]
        by_detector = defaultdict(list)
        for a in mine:
            by_detector[a["source"]].append(a)
        for detector, found in by_detector.items():
            totals.detected[(attack.kind, detector)] += 1
            totals.ttd[detector].append((min(x["ts"] for x in found) - attack.start).total_seconds())
        totals.hits.append((attack.kind, set(by_detector)))

        if mine:
            totals.any_caught[attack.kind] += 1
            totals.ttd["any"].append((min(x["ts"] for x in mine) - attack.start).total_seconds())
        no_ml = [a for a in mine if a["source"] != "ml"]
        if no_ml:
            totals.ttd["no_ml"].append((min(x["ts"] for x in no_ml) - attack.start).total_seconds())
        if any(a["incident_id"] for a in mine):
            totals.visible[attack.kind] += 1
        if attack.success_at:
            totals.got_in += 1
            if no_ml and min(x["ts"] for x in no_ml) < attack.success_at:
                totals.warned_before += 1

    incidents = defaultdict(list)
    for a in alerts:
        if a["incident_id"]:
            incidents[a["incident_id"]].append(a)
            totals.alerts_in_incidents += 1
    real_ids = {iid for iid, members in incidents.items() if any(a["attack"] for a in members)}
    for incident_id, event, _severity in notified:
        totals.notifications += 1
        totals.notified_events[event] += 1
        if incident_id in real_ids:
            totals.notifications_real += 1
    for members in incidents.values():
        totals.incidents += 1
        if any(a["attack"] for a in members):
            totals.incidents_real += 1
        else:
            trap = match_trap(members[0], scenario.traps)
            totals.incident_fp[trap.kind if trap else "background"] += 1


# ----------------------------------------------------------------- the report

def pct(n, d):
    return "n/a" if d == 0 else f"{100 * n / d:.0f}%"


def secs(values):
    if not values:
        return "n/a"
    s = int(statistics.median(values))
    if s < 60:
        return f"{max(s, 0)}s"
    return f"{s // 60}m {s % 60:02d}s"


def table(header, rows):
    out = ["| " + " | ".join(header) + " |", "|" + "|".join(["---"] * len(header)) + "|"]
    out += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return "\n".join(out)


def render(t, seed):
    n_attacks = sum(t.attacks.values())
    lines = [f"# SIEM-Lite detection quality report", "",
             f"Measured on **{t.runs} simulated days** (seeds {seed} to {seed + t.runs - 1}): "
             f"{t.events:,} events, **{n_attacks} planted attacks** across {len(t.attacks)} attack types, "
             f"plus {sum(t.traps.values())} harmless look-alikes (mistyped passwords, a whole office "
             f"logging in at 9am, a service retrying an old password) to test false alarms. Re-run it yourself: `python evaluate.py --seed {seed} "
             f"--runs {t.runs}` gives identical numbers.", ""]

    # ---- headline
    def system_row(label, key, detectors):
        caught = sum(1 for _, hit in t.hits if hit & detectors)
        bad = t.flagged[key] - t.real_ips[key]
        return [label, f"{caught}/{n_attacks} ({pct(caught, n_attacks)})", t.flagged[key],
                pct(t.real_ips[key], t.flagged[key]), f"{bad / t.runs:.1f}"]

    lines += ["## Headline", "", table(
        ["System", "Attacks caught", "IPs flagged", "Precision (real attackers / IPs flagged)", "False alarms per day"],
        [system_row("Before: burst detector + ML only", "before", BEFORE_PHASE_1),
         system_row("Now: all detectors", "all", set(DETECTORS))]), ""]
    seen = sum(t.visible.values())
    lines += [table(
        ["What the analyst actually reads", "Value"],
        [["Raw alerts (all detectors)", sum(t.alerts.values())],
         ["Grouped into incidents", f"{t.incidents} incidents (covering {t.alerts_in_incidents} alerts)"],
         ["Incidents that were a real attack", f"{t.incidents_real}/{t.incidents} ({pct(t.incidents_real, t.incidents)})"],
         ["False incidents per day", f"{(t.incidents - t.incidents_real) / t.runs:.1f}"],
         ["Chat messages (default: high or worse)",
          f"{t.notifications} total, {t.notifications / t.runs:.1f} per day; "
          f"{pct(t.notifications_real, t.notifications)} about a real attack "
          f"({t.notified_events['opened']} opened, {t.notified_events['escalated']} escalated)"],
         ["Real attacks that appeared in an incident", f"{seen}/{n_attacks} ({pct(seen, n_attacks)})"]]), ""]

    # ---- per detector
    rows = []
    for d in DETECTORS:
        bad = t.flagged[d] - t.real_ips[d]
        rows.append([NAMES[d], t.alerts[d], t.flagged[d], pct(t.real_ips[d], t.flagged[d]), f"{bad / t.runs:.1f}",
                     sum(1 for _, hit in t.hits if d in hit), secs(t.ttd[d])])
    bad = t.flagged["all"] - t.real_ips["all"]
    rows.append(["**Any detector**", sum(t.alerts.values()), t.flagged["all"], pct(t.real_ips["all"], t.flagged["all"]),
                 f"{bad / t.runs:.1f}", sum(t.any_caught.values()), secs(t.ttd["any"])])
    rows.append(["Any detector except ML", "", "", "", "", sum(1 for _, hit in t.hits if hit - {"ml"}), secs(t.ttd["no_ml"])])
    lines += ["## Each detector on its own", "", table(
        ["Detector", "Raw alerts", "IPs flagged", "Precision", "False alarms per day", "Attacks caught",
         "Median time to detect*"], rows), "",
        "*Time from the attack's first event to the detector's first alert, measured in event time. "
        "Precision counts each flagged IP once, so a detector gets no credit for repeating itself.", ""]

    # ---- matrix
    rows = []
    for kind in scenarios.ATTACK_KINDS:
        n = t.attacks[kind]
        rows.append([f"**{kind}**<br>{scenarios.ATTACK_DESCRIPTIONS[kind]}"] +
                    [pct(t.detected[(kind, d)], n) for d in DETECTORS] +
                    [pct(t.any_caught[kind], n), pct(t.visible[kind], n)])
    lines += ["## Which detector catches which attack", "",
              "Percent of that attack type caught (higher is better). The last column is the one that matters to a "
              "person: did the attack show up in an incident they would read?", "",
              table(["Attack type"] + [NAMES[d] for d in DETECTORS] + ["Any", "Seen in an incident"], rows), ""]

    # ---- severity
    rows = []
    for floor in SEVERITIES:
        key = f"sev:{floor}"
        bad = t.flagged[key] - t.real_ips[key]
        rows.append([f"{floor} or worse" if floor != "critical" else "critical only", t.flagged[key],
                     pct(t.real_ips[key], t.flagged[key]), f"{bad / t.runs:.1f}"])
    lines += ["## Does severity mean anything?", "",
              "If severity is meaningful, precision should rise as you filter to higher severities.", "",
              table(["Alerts at", "IPs flagged", "Precision", "False alarms per day"], rows), ""]

    # ---- false alarms
    rows = [[NAMES[d], cause, n] for (d, cause), n in sorted(t.fp.items(), key=lambda kv: (DETECTORS.index(kv[0][0]), kv[0][1]))]
    causes = {"typo": "a real user mistyping their password",
              "office_rush": "a whole office behind one IP logging in at 9am",
              "stale_credentials": "a misconfigured service retrying an old password every 5 minutes",
              "background": "ordinary background traffic"}
    lines += ["## Where the false alarms came from", "", table(["Detector", "Cause", "False alarms"], rows), "",
              "Causes: " + "; ".join(f"`{k}` = {v}" for k, v in causes.items()) + ".", ""]

    # ---- early warning
    lines += ["## Early warning", "",
              f"In {t.got_in} planted attacks the attacker eventually logged in. A non-ML detector had already "
              f"alerted **before** the successful login in {t.warned_before} of them ({pct(t.warned_before, t.got_in)}).", ""]

    # ---- gaps (generated from the numbers, not hand-written)
    gaps = []
    for kind in scenarios.ATTACK_KINDS:
        n = t.attacks[kind]
        if t.visible[kind] < n:
            gaps.append(f"- **{kind}** ({scenarios.ATTACK_DESCRIPTIONS[kind]}): caught by some detector "
                        f"{pct(t.any_caught[kind], n)}, shown to the analyst in an incident {pct(t.visible[kind], n)}.")
    for d in DETECTORS:
        if t.flagged[d] and t.real_ips[d] / t.flagged[d] < 0.5:
            gaps.append(f"- **{NAMES[d]}** precision is {pct(t.real_ips[d], t.flagged[d])} "
                        f"(about {(t.flagged[d] - t.real_ips[d]) / t.runs:.0f} false alarms per day): "
                        f"most of the IPs it flags are not attackers.")
    ml_only = Counter(kind for kind, hit in t.hits if hit == {"ml"})
    if ml_only:
        gaps.append("- The ML model was the **only** thing that noticed: " +
                    ", ".join(f"{k} ({n})" for k, n in ml_only.items()) + ".")
    lines += ["## Known gaps (found by this report)", "", "\n".join(gaps) if gaps else "None found in this run.", ""]

    lines += ["## How this was measured", "",
              "- An attack counts as **caught** if any alert about its IP (or targeted account) fires between its "
              "first event and 10 minutes after its last.",
              "- An alert is a **false alarm** if it matches no planted attack.",
              "- The ML model is trained on a separate, attack-free simulated day, then tested on a different day.",
              "- The traffic is simulated, so these numbers show how the detectors behave on these attack patterns, "
              "not how they will behave on your network. Treat them as a regression benchmark and a way to find gaps.",
              "- Assumption: 15% of mistyped-password sessions reach 5 or more attempts.",
              "- False-alarm rates scale with how often the harmless look-alikes occur. Here that is, per day, "
              "about 2 mistyped-password sessions, 1 office rush and 1 misconfigured service. Change those and "
              "the false-alarm numbers change with them.",
              "- The simulated normal traffic includes about one random *critical malware* event per day. The "
              "benchmark counts an alert on it as a false alarm; on a real network such an alert would deserve a look."]
    return "\n".join(lines) + "\n"


# ------------------------------------------------------- running the benchmark

def run(runs=5, seed=1, rules="current", contamination=DEFAULT_CONTAMINATION):
    tmp = os.path.join(tempfile.mkdtemp(prefix="siem_eval_"), "eval.db")
    engine = create_engine(f"sqlite:///{tmp}")
    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    totals = Totals()
    saved = (worker.detector, worker.rule_engine, worker.ml_model)
    try:
        for i in range(runs):
            model = train_ml(seed + i + 10_000, contamination)      # a different, clean day
            scenario = scenarios.build_scenario(seed + i)
            alerts, notified = replay(scenario, model, engine, Session, rules)
            analyze(scenario, alerts, totals, notified)
    finally:
        worker.detector, worker.rule_engine, worker.ml_model = saved
        engine.dispose()
    return totals


def render_comparison(before, after):
    """Same simulated days, two rule sets: what did Phase 4 actually change?"""
    def row(label, b, a):
        return [label, b, a]

    n = sum(after.attacks.values())
    early = lambda t: f"{t.warned_before}/{t.got_in} ({pct(t.warned_before, t.got_in)})"
    seen = lambda t: f"{sum(t.visible.values())}/{n} ({pct(sum(t.visible.values()), n)})"
    inc_prec = lambda t: pct(t.incidents_real, t.incidents)
    fpd = lambda t: f"{(t.incidents - t.incidents_real) / t.runs:.1f}"
    lines = ["# Before vs after Phase 4", "",
             f"Both columns replay the **same {after.runs} simulated days** ({n} planted attacks).", "",
             table(["", "Before (Phase 3 rules)", "After (Phase 4 rules)"], [
                 row("Real attacks that reached an incident", seen(before), seen(after)),
                 row("Incidents that were a real attack", inc_prec(before), inc_prec(after)),
                 row("False incidents per day", fpd(before), fpd(after)),
                 row("Attacker logged in, and we warned BEFORE it", early(before), early(after)),
                 row("Incidents the analyst reads", before.incidents, after.incidents)]), "",
             "### Per attack type: shown to the analyst in an incident", ""]
    rows = []
    for kind in scenarios.ATTACK_KINDS:
        k = after.attacks[kind]
        b, a = pct(before.visible[kind], k), pct(after.visible[kind], k)
        rows.append([kind, b, a, "" if b == a else "**changed**"])
    lines += [table(["Attack type", "Before", "After", ""], rows), ""]
    if after.incident_fp != before.incident_fp:
        rows = []
        for cause in sorted(set(before.incident_fp) | set(after.incident_fp)):
            rows.append([cause, before.incident_fp[cause], after.incident_fp[cause]])
        lines += ["### What the new rules cost: false incidents by cause", "",
                  table(["Cause", "Before", "After"], rows), ""]
    return "\n".join(lines) + "\n"


def render_ml_sweep(results):
    """Does turning the ML threshold down help? results = [(contamination, Totals), ...]"""
    rows = []
    for contamination, t in results:
        bad = t.flagged["ml"] - t.real_ips["ml"]
        only_ml = sum(1 for _, hit in t.hits if hit == {"ml"})
        caught = sum(1 for _, hit in t.hits if "ml" in hit)
        rows.append([contamination, t.flagged["ml"], pct(t.real_ips["ml"], t.flagged["ml"]),
                     f"{bad / t.runs:.1f}", f"{caught}/{sum(t.attacks.values())}", only_ml])
    return ("# ML threshold sweep\n\n"
            "`contamination` is the share of events the ML model treats as unusual. Lower means fewer false "
            "alarms but also fewer catches. 'Only ML' = attacks that NO other detector noticed.\n\n" +
            table(["contamination", "IPs flagged", "Precision", "False alarms per day",
                   "Attacks ML caught", "Caught ONLY by ML"], rows) + "\n")


def main():
    parser = argparse.ArgumentParser(description="Measure SIEM-Lite detection quality on simulated attacks.")
    parser.add_argument("--runs", type=int, default=5, help="how many simulated days (default 5)")
    parser.add_argument("--seed", type=int, default=1, help="first seed (default 1)")
    parser.add_argument("--out", default="evaluation_report.md", help="where to write the markdown report")
    parser.add_argument("--contamination", type=float, default=DEFAULT_CONTAMINATION,
                        help="ML threshold: share of events treated as unusual")
    parser.add_argument("--compare", action="store_true",
                        help="also run the pre-Phase-4 rules on the same days and show before/after")
    parser.add_argument("--sweep-ml", action="store_true",
                        help="try several ML thresholds and print a table (does NOT write the report)")
    args = parser.parse_args()

    if args.sweep_ml:
        print("Trying several ML thresholds (about a minute)...", file=sys.stderr)
        results = [(c, run(args.runs, args.seed, "current", c)) for c in (0.05, 0.02, 0.01, 0.005, 0.001)]
        print(render_ml_sweep(results))
        return

    print(f"Simulating {args.runs} days of traffic through the real worker code...", file=sys.stderr)
    after = run(args.runs, args.seed, "current", args.contamination)
    report = render(after, args.seed)
    if args.compare:
        before = run(args.runs, args.seed, "phase3", args.contamination)
        report = render_comparison(before, after) + "\n---\n\n" + report
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(report)
    print(report)
    print(f"(also saved to {args.out})", file=sys.stderr)


if __name__ == "__main__":
    main()
