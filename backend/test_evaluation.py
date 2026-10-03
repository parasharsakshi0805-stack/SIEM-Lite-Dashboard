"""
Tests for the evaluation harness, and QUALITY GATES for the detectors.

The quality gates fail the build if someone changes a detector and it stops
catching an attack it used to catch. The two xfail tests document KNOWN gaps:
when you fix a gap they start passing, the test run flags it ("strict"), and you
update the test and the docs.
"""
import pytest

import evaluate
import scenarios
from database import SessionLocal, engine, Base
from models import Log


# ------------------------------------------------------------ the answer key

def test_same_seed_gives_the_same_day():
    a, b = scenarios.build_scenario(7), scenarios.build_scenario(7)
    assert [(e["ts"], e["source_ip"]) for e in a.events] == [(e["ts"], e["source_ip"]) for e in b.events]
    assert [x.kind for x in a.attacks] == [x.kind for x in b.attacks]


def test_every_attack_kind_is_planted():
    kinds = [a.kind for a in scenarios.build_scenario(1, attacks_per_kind=2).attacks]
    assert sorted(set(kinds)) == sorted(scenarios.ATTACK_KINDS)
    assert all(kinds.count(k) == 2 for k in scenarios.ATTACK_KINDS)


def test_attacker_ips_only_appear_inside_their_own_attack():
    """If this broke, the answer key would be wrong and every metric would be meaningless."""
    s = scenarios.build_scenario(3)
    for attack in s.attacks:
        for e in s.events:
            if e["source_ip"] in attack.ips:
                assert attack.start <= e["ts"] <= attack.end, (attack.kind, e)


def test_events_are_sorted_by_time():
    s = scenarios.build_scenario(2)
    assert [e["ts"] for e in s.events] == sorted(e["ts"] for e in s.events)


# -------------------------------------------------------------------- safety

def test_harness_never_touches_the_configured_database():
    """The harness must use its own throw-away database, never yours."""
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    db = SessionLocal()
    db.add(Log(source_ip="1.1.1.1", event_type="x", severity="low", raw_message="keep me"))
    db.commit()
    db.close()

    evaluate.run(runs=1, seed=1)

    db = SessionLocal()
    try:
        assert [l.raw_message for l in db.query(Log).all()] == ["keep me"]   # tables survived, nothing added
    finally:
        db.close()


# ------------------------------------------------------------- quality gates

@pytest.fixture(scope="module")
def totals():
    return evaluate.run(runs=3, seed=1)


@pytest.mark.parametrize("kind", ["brute_force", "compromise", "spray", "distributed", "port_scan"])
def test_these_attacks_always_reach_an_incident(totals, kind):
    assert totals.attacks[kind] == 6
    assert totals.visible[kind] == totals.attacks[kind], f"{kind} is no longer reaching the analyst"


def test_compromise_is_caught_by_the_compromise_rule(totals):
    assert totals.detected[("compromise", "rule:compromise")] == totals.attacks["compromise"]


def test_critical_alerts_are_trustworthy(totals):
    flagged, real = totals.flagged["sev:critical"], totals.real_ips["sev:critical"]
    assert flagged > 0 and real / flagged >= 0.9


def test_severity_is_meaningful(totals):
    """Precision must not get WORSE when you filter to higher severities."""
    def precision(label):
        return totals.real_ips[label] / totals.flagged[label]
    assert precision("sev:medium") > precision("sev:low")
    assert precision("sev:high") >= precision("sev:medium") - 0.05


def test_the_analyst_is_not_buried_in_false_incidents(totals):
    assert (totals.incidents - totals.incidents_real) / totals.runs <= 3


def test_report_renders_every_section(totals):
    report = evaluate.render(totals, seed=1)
    for heading in ["## Headline", "## Each detector on its own", "## Which detector catches which attack",
                    "## Does severity mean anything?", "## Where the false alarms came from",
                    "## Early warning", "## Known gaps", "## How this was measured"]:
        assert heading in report


# --------------------------------------------------------------- known gaps

@pytest.mark.xfail(strict=True, reason="KNOWN GAP: one failure every ~2 min never reaches 5 failures in the "
                                       "5-minute window. Needs a long-window (hours) detector.")
def test_low_and_slow_attacks_are_caught(totals):
    assert totals.visible["low_and_slow"] == totals.attacks["low_and_slow"]


@pytest.mark.xfail(strict=True, reason="KNOWN GAP: a lone critical malware event only reaches the ML model, "
                                       "which is 'low' severity and never opens an incident.")
def test_a_lone_malware_alert_reaches_the_analyst(totals):
    assert totals.visible["malware_beacon"] == totals.attacks["malware_beacon"]
