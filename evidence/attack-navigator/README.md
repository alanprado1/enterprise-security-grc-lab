# ATT&CK Navigator layer

[`lab-coverage-layer.json`](lab-coverage-layer.json) shows the techniques I simulated in this lab and how far I proved detection for each one. It's mapped to ATT&CK v20.1 (Enterprise), the current release in December 2026.

## Open it

1. Go to the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).
2. Choose **Open Existing Layer**, then **Upload from local** (or **Load from URL** with the raw GitHub link to the JSON).
3. Hover a technique to read the comment and the evidence screenshots behind it.

## How I scored it

I scored on evidence, not on what a rule is meant to catch. A rule that exists but never fired on the simulated behaviour doesn't earn a higher score.

| Score | Meaning | Techniques |
|---|---|---|
| 3 | Simulated, detected by a Sentinel analytics rule, incident raised and enriched by the SOAR script | T1110, T1110.001 |
| 2 | Simulated and an incident raised, but the rule fired on a narrower stimulus than the full technique | T1595, T1046 |
| 1 | Simulated and evidenced in screenshots, no Sentinel detection | T1686, T1686.002 |

- **T1595 / T1046 score 2** because Rule 4 counts Cowrie `session.connect` events. It only sees ports Cowrie listens on, and the incident in screenshot 32 came from a 20-connection loop rather than the Nmap scan itself.
- **T1686.002 scores 1** because the firewall-failure scenario (screenshots 33 to 36) was observed, not detected. pfSense only logs blocked traffic by default, and Rule 5 watches Cowrie `direct-tcpip` events, which is a different behaviour. This is finding AAR-02 in the [after-action report](../../docs/tabletop-and-after-action-report.md).

## Why T1686 and not T1562

ATT&CK v19 (April 2026) split defence evasion into **Stealth** and a new **Defense Impairment** tactic (TA0112). T1562 Impair Defenses and all its sub-techniques were revoked:

| Used in the phase docs and rule export | Current ID |
|---|---|
| T1562 Impair Defenses | T1685 Disable or Modify Tools (revoked-by target) |
| T1562.004 Disable or Modify System Firewall | T1686 Disable or Modify System Firewall |
| (best fit for a pfSense rule change) | T1686.002 Network Device Firewall |

I mapped the egress scenario to T1686.002 because the control I disabled lives on a network firewall appliance, not on the Cowrie host. The Sentinel rule export in [`configs/sentinel-analytics-rules/`](../../configs/sentinel-analytics-rules/) still carries T1562, because that's what the live rule holds.
