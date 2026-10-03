# Before vs after Phase 4

Both columns replay the **same 5 simulated days** (70 planted attacks).

|  | Before (Phase 3 rules) | After (Phase 4 rules) |
|---|---|---|
| Real attacks that reached an incident | 50/70 (71%) | 70/70 (100%) |
| Incidents that were a real attack | 89% | 79% |
| False incidents per day | 1.2 | 3.8 |
| Attacker logged in, and we warned BEFORE it | 2/20 (10%) | 12/20 (60%) |
| Incidents the analyst reads | 56 | 89 |

### Per attack type: shown to the analyst in an incident

| Attack type | Before | After |  |
|---|---|---|---|
| brute_force | 100% | 100% |  |
| compromise | 100% | 100% |  |
| spray | 100% | 100% |  |
| distributed | 100% | 100% |  |
| low_and_slow | 0% | 100% | **changed** |
| port_scan | 100% | 100% |  |
| malware_beacon | 0% | 100% | **changed** |

### What the new rules cost: false incidents by cause

| Cause | Before | After |
|---|---|---|
| background | 0 | 6 |
| office_rush | 5 | 5 |
| stale_credentials | 0 | 7 |
| typo | 1 | 1 |


---

# SIEM-Lite detection quality report

Measured on **5 simulated days** (seeds 1 to 5): 8,313 events, **70 planted attacks** across 7 attack types, plus 20 harmless look-alikes (mistyped passwords, a whole office logging in at 9am, a service retrying an old password) to test false alarms. Re-run it yourself: `python evaluate.py --seed 1 --runs 5` gives identical numbers.

## Headline

| System | Attacks caught | IPs flagged | Precision (real attackers / IPs flagged) | False alarms per day |
|---|---|---|---|---|
| Before: burst detector + ML only | 33/70 (47%) | 92 | 36% | 11.8 |
| Now: all detectors | 70/70 (100%) | 131 | 53% | 12.2 |

| What the analyst actually reads | Value |
|---|---|
| Raw alerts (all detectors) | 853 |
| Grouped into incidents | 89 incidents (covering 710 alerts) |
| Incidents that were a real attack | 70/89 (79%) |
| False incidents per day | 3.8 |
| Real attacks that appeared in an incident | 70/70 (100%) |

## Each detector on its own

| Detector | Raw alerts | IPs flagged | Precision | False alarms per day | Attacks caught | Median time to detect* |
|---|---|---|---|---|---|---|
| Burst detector | 25 | 25 | 80% | 1.0 | 20 | 6s |
| Compromise rule | 22 | 22 | 91% | 0.4 | 20 | 19m 52s |
| Slow-burn rule | 16 | 15 | 67% | 1.0 | 10 | 17m 06s |
| Spray rule | 12 | 12 | 100% | 0.0 | 12 | 1m 05s |
| Distributed rule | 10 | 10 | 100% | 0.0 | 10 | 1m 02s |
| Critical-event rule | 16 | 16 | 62% | 1.2 | 10 | 0s |
| ML model | 752 | 83 | 35% | 10.8 | 29 | 1s |
| **Any detector** | 853 | 131 | 53% | 12.2 | 70 | 56s |
| Any detector except ML |  |  |  |  | 70 | 58s |

*Time from the attack's first event to the detector's first alert, measured in event time. Precision counts each flagged IP once, so a detector gets no credit for repeating itself.

## Which detector catches which attack

Percent of that attack type caught (higher is better). The last column is the one that matters to a person: did the attack show up in an incident they would read?

| Attack type | Burst detector | Compromise rule | Slow-burn rule | Spray rule | Distributed rule | Critical-event rule | ML model | Any | Seen in an incident |
|---|---|---|---|---|---|---|---|---|---|
| **brute_force**<br>one IP hammers logins fast, never gets in | 100% | 0% | 0% | 0% | 0% | 0% | 70% | 100% | 100% |
| **compromise**<br>failures from several usernames, then a successful login | 0% | 100% | 0% | 20% | 0% | 0% | 20% | 100% | 100% |
| **spray**<br>one IP tries many usernames, once or twice each | 0% | 0% | 0% | 100% | 0% | 0% | 10% | 100% | 100% |
| **distributed**<br>many IPs each try one targeted account a couple of times | 0% | 0% | 0% | 0% | 100% | 0% | 0% | 100% | 100% |
| **low_and_slow**<br>one failure every ~2 minutes for ~40 minutes, then a success | 0% | 100% | 100% | 0% | 0% | 0% | 0% | 100% | 100% |
| **port_scan**<br>one IP fires dozens of port-scan events | 100% | 0% | 0% | 0% | 0% | 0% | 90% | 100% | 100% |
| **malware_beacon**<br>a single critical malware event from one IP | 0% | 0% | 0% | 0% | 0% | 100% | 100% | 100% | 100% |

## Does severity mean anything?

If severity is meaningful, precision should rise as you filter to higher severities.

| Alerts at | IPs flagged | Precision | False alarms per day |
|---|---|---|---|
| low or worse | 131 | 53% | 12.2 |
| medium or worse | 85 | 82% | 3.0 |
| high or worse | 38 | 79% | 1.6 |
| critical only | 21 | 95% | 0.2 |

## Where the false alarms came from

| Detector | Cause | False alarms |
|---|---|---|
| Burst detector | office_rush | 5 |
| Compromise rule | stale_credentials | 1 |
| Compromise rule | typo | 1 |
| Slow-burn rule | stale_credentials | 6 |
| Critical-event rule | background | 6 |
| ML model | background | 63 |

Causes: `typo` = a real user mistyping their password; `office_rush` = a whole office behind one IP logging in at 9am; `stale_credentials` = a misconfigured service retrying an old password every 5 minutes; `background` = ordinary background traffic.

## Early warning

In 20 planted attacks the attacker eventually logged in. A non-ML detector had already alerted **before** the successful login in 12 of them (60%).

## Known gaps (found by this report)

- **ML model** precision is 35% (about 11 false alarms per day): most of the IPs it flags are not attackers.

## How this was measured

- An attack counts as **caught** if any alert about its IP (or targeted account) fires between its first event and 10 minutes after its last.
- An alert is a **false alarm** if it matches no planted attack.
- The ML model is trained on a separate, attack-free simulated day, then tested on a different day.
- The traffic is simulated, so these numbers show how the detectors behave on these attack patterns, not how they will behave on your network. Treat them as a regression benchmark and a way to find gaps.
- Assumption: 15% of mistyped-password sessions reach 5 or more attempts.
- False-alarm rates scale with how often the harmless look-alikes occur. Here that is, per day, about 2 mistyped-password sessions, 1 office rush and 1 misconfigured service. Change those and the false-alarm numbers change with them.
- The simulated normal traffic includes about one random *critical malware* event per day. The benchmark counts an alert on it as a false alarm; on a real network such an alert would deserve a look.
