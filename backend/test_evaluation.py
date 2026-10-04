"""
Tests for the evaluation harness, and QUALITY GATES for the detectors.

The quality gates fail the build if someone changes a detector and it stops
catching an attack it used to catch. The xfail test documents a KNOWN trade-off: when it is fixed it starts passing, the
test run flags it ("strict"), and you update the test and the docs.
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
    """
    Critical must be the most trustworthy tier, and medium must beat low.

    Deliberately NOT asserted: "high is more precise than medium". The high tier mixes
    rules of different confidence, and how often each is wrong depends on how often the
    simulation produces harmless look-alikes (a stale script, a random critical malware
    event). Those frequencies are assumptions, so a tight margin there would be false
    precision.
    """
    def precision(label):
        return totals.real_ips[label] / totals.flagged[label]
    assert precision("sev:critical") >= 0.9
    assert precision("sev:critical") >= precision("sev:medium") > precision("sev:low")


def test_the_analyst_is_not_buried_in_false_incidents(totals):
    assert (totals.incidents - totals.incidents_real) / totals.runs <= 5


def test_chat_messages_are_few_and_mostly_about_real_attacks(totals):
    """Alert fatigue gate: at default settings, a handful of messages a day and most of them real."""
    per_day = totals.notifications / totals.runs
    assert 0 < per_day <= 15
    assert totals.notifications_real / totals.notifications >= 0.6


def test_report_renders_every_section(totals):
    report = evaluate.render(totals, seed=1)
    for heading in ["## Headline", "## Each detector on its own", "## Which detector catches which attack",
                    "## Does severity mean anything?", "## Where the false alarms came from",
                    "## Early warning", "## Known gaps", "## How this was measured"]:
        assert heading in report


# ----------------------------------------------- gaps that Phase 4 closed

def test_low_and_slow_attacks_are_caught(totals):
    assert totals.visible["low_and_slow"] == totals.attacks["low_and_slow"]


def test_a_lone_malware_alert_reaches_the_analyst(totals):
    assert totals.visible["malware_beacon"] == totals.attacks["malware_beacon"]


def test_phase4_fixed_exactly_those_two_gaps_on_the_same_days():
    """Same simulated days, old rules vs new rules."""
    before = evaluate.run(runs=2, seed=1, rules="phase3")
    after = evaluate.run(runs=2, seed=1, rules="current")
    assert before.visible["low_and_slow"] == 0 and before.visible["malware_beacon"] == 0   # the old gaps
    assert after.visible["low_and_slow"] == after.attacks["low_and_slow"]
    assert after.visible["malware_beacon"] == after.attacks["malware_beacon"]
    for kind in ("brute_force", "compromise", "spray", "distributed", "port_scan"):          # nothing got worse
        assert after.visible[kind] >= before.visible[kind]
    assert after.warned_before > before.warned_before                                       # earlier warnings


def test_ml_threshold_is_defined_in_exactly_one_place():
    import ml_features
    assert evaluate.DEFAULT_CONTAMINATION is ml_features.DEFAULT_CONTAMINATION


# ------------------------------------------------------------ known trade-off

@pytest.mark.xfail(strict=True, reason="KNOWN TRADE-OFF: a misconfigured service retrying an old password every "
                                       "5 minutes looks identical to a slow brute force, so the slow-burn rule "
                                       "raises a false incident for it.")
def test_stale_credentials_do_not_raise_false_incidents(totals):
    assert totals.incident_fp["stale_credentials"] == 0
