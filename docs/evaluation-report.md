# SIEM-Lite detection quality report

Measured on **5 simulated days** (seeds 1 to 5): 8,218 events, **70 planted attacks** across 7 attack types, plus 15 harmless look-alikes (mistyped passwords, a whole office logging in at 9am) to test false alarms. Re-run it yourself: `python evaluate.py --seed 1 --runs 5` gives identical numbers.

## Headline

| System | Attacks caught | IPs flagged | Precision (real attackers / IPs flagged) | False alarms per day |
|---|---|---|---|---|
| Before: burst detector + ML only | 46/70 (66%) | 248 | 19% | 40.4 |
| Now: all detectors | 60/70 (86%) | 263 | 23% | 40.6 |

| What the analyst actually reads | Value |
|---|---|
| Raw alerts (all detectors) | 1405 |
| Grouped into incidents | 56 incidents (covering 847 alerts) |
| Incidents that were a real attack | 50/56 (89%) |
| False incidents per day | 1.2 |
| Real attacks that appeared in an incident | 50/70 (71%) |

## Each detector on its own

| Detector | Raw alerts | IPs flagged | Precision | False alarms per day | Attacks caught | Median time to detect* |
|---|---|---|---|---|---|---|
| Burst detector | 25 | 25 | 80% | 1.0 | 20 | 6s |
| Compromise rule | 11 | 11 | 91% | 0.2 | 10 | 2m 21s |
| Spray rule | 12 | 12 | 100% | 0.0 | 12 | 1m 05s |
| Distributed rule | 10 | 10 | 100% | 0.0 | 10 | 1m 02s |
| ML model | 1347 | 246 | 19% | 40.0 | 46 | 2s |
| **Any detector** | 1405 | 263 | 23% | 40.6 | 60 | 11s |
| Any detector except ML |  |  |  |  | 50 | 58s |

*Time from the attack's first event to the detector's first alert, measured in event time. Precision counts each flagged IP once, so a detector gets no credit for repeating itself.

## Which detector catches which attack

Percent of that attack type caught (higher is better). The last column is the one that matters to a person: did the attack show up in an incident they would read?

| Attack type | Burst detector | Compromise rule | Spray rule | Distributed rule | ML model | Any | Seen in an incident |
|---|---|---|---|---|---|---|---|
| **brute_force**<br>one IP hammers logins fast, never gets in | 100% | 0% | 0% | 0% | 100% | 100% | 100% |
| **compromise**<br>failures from several usernames, then a successful login | 0% | 100% | 20% | 0% | 90% | 100% | 100% |
| **spray**<br>one IP tries many usernames, once or twice each | 0% | 0% | 100% | 0% | 70% | 100% | 100% |
| **distributed**<br>many IPs each try one targeted account a couple of times | 0% | 0% | 0% | 100% | 0% | 100% | 100% |
| **low_and_slow**<br>one failure every ~2 minutes for ~40 minutes, then a success | 0% | 0% | 0% | 0% | 0% | 0% | 0% |
| **port_scan**<br>one IP fires dozens of port-scan events | 100% | 0% | 0% | 0% | 100% | 100% | 100% |
| **malware_beacon**<br>a single critical malware event from one IP | 0% | 0% | 0% | 0% | 100% | 100% | 0% |

## Does severity mean anything?

If severity is meaningful, precision should rise as you filter to higher severities.

| Alerts at | IPs flagged | Precision | False alarms per day |
|---|---|---|---|
| low or worse | 263 | 23% | 40.6 |
| medium or worse | 56 | 89% | 1.2 |
| high or worse | 11 | 91% | 0.2 |
| critical only | 10 | 100% | 0.0 |

## Where the false alarms came from

| Detector | Cause | False alarms |
|---|---|---|
| Burst detector | office_rush | 5 |
| Compromise rule | typo | 1 |
| ML model | background | 342 |
| ML model | office_rush | 19 |
| ML model | typo | 2 |

Causes: `typo` = a real user mistyping their password; `office_rush` = a whole office behind one IP logging in at 9am; `background` = ordinary background traffic.

## Early warning

In 20 planted attacks the attacker eventually logged in. A non-ML detector had already alerted **before** the successful login in 2 of them (10%).

## Known gaps (found by this report)

- **low_and_slow** (one failure every ~2 minutes for ~40 minutes, then a success): caught by some detector 0%, shown to the analyst in an incident 0%.
- **malware_beacon** (a single critical malware event from one IP): caught by some detector 100%, shown to the analyst in an incident 0%.
- **ML model** precision is 19% (about 40 false alarms per day): most of the IPs it flags are not attackers.
- The ML model was the **only** thing that noticed: malware_beacon (10).

## How this was measured

- An attack counts as **caught** if any alert about its IP (or targeted account) fires between its first event and 10 minutes after its last.
- An alert is a **false alarm** if it matches no planted attack.
- The ML model is trained on a separate, attack-free simulated day, then tested on a different day.
- The traffic is simulated, so these numbers show how the detectors behave on these attack patterns, not how they will behave on your network. Treat them as a regression benchmark and a way to find gaps.
- Assumption: 15% of mistyped-password sessions reach 5 or more attempts.
