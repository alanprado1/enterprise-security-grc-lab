# Playbook 01 - SSH Brute Force Response

| | |
|---|---|
| **Trigger** | Sentinel incident from Rule 1 *Cowrie SSH Brute Force Detection* (5+ `cowrie.login.failed` from one IP in 1 minute) or Rule 2 *Cowrie Honeypot Successful Login* |
| **ATT&CK** | T1110 Brute Force, T1110.001 Password Guessing |
| **ISO 27001** | A.5.24-A.5.27 (incident management), A.8.16 (monitoring activities) |
| **Severity** | High |
| **Automation** | `soar-response.py` acknowledges the incident and adds OTX + AbuseIPDB context within one cron cycle (5 minutes) |
| **Validated** | Scenario A, Phase 3 (Hydra from Kali, 14 Dec 2026 re-run after the Logs Ingestion API migration) |

## Why this playbook exists

A brute force against the honeypot is not a threat to the lab: Cowrie is built to absorb it. The value is in the response discipline. The same steps apply to a brute force against a real SSH or RDP service, where the stakes are a compromised account. Running them against the honeypot proves the pipeline end to end and keeps the analyst muscle memory honest.

## 1. Detect (automated)

1. Cowrie logs every attempt to `cowrie.json`.
2. The forwarder ships new lines to `CowrieLogs_CL` every minute.
3. Rule 1 runs every 5 minutes over the last 10 minutes and creates an incident with the attacker IP mapped as an entity.

## 2. Triage (analyst, target under 15 minutes)

1. Open the incident in Sentinel and read the SOAR comment first. It already holds the attacker IP, OTX pulse count and AbuseIPDB confidence score, so you don't repeat the lookups.
2. Confirm the volume and the credentials tried:

   ```kql
   CowrieLogs_CL
   | where TimeGenerated > ago(1h)
   | where src_ip_s == "<attacker IP>"
   | summarize Attempts = count(), Users = make_set(username_s, 20) by eventid_s
   ```

3. Check whether the attacker got in. A `cowrie.login.success` means they are now inside the fake shell (Rule 2 will also fire):

   ```kql
   CowrieLogs_CL
   | where src_ip_s == "<attacker IP>"
   | where eventid_s in ("cowrie.login.success", "cowrie.command.input", "cowrie.session.file_download", "cowrie.direct-tcpip.request")
   | project TimeGenerated, eventid_s, username_s, input_s, session_s
   | order by TimeGenerated asc
   ```

4. Check whether the same IP touched anything real. In this lab that is the Windows Server:

   ```kql
   WindowsSecurityEvents_CL
   | where TimeGenerated > ago(24h)
   | where EventId_d in (4624, 4625, 4648)
   | where Message has "<attacker IP>"
   | project TimeGenerated, EventId_d, MachineName_s, Message
   ```

   The forwarder ships the full event text in `Message`, so the source address is matched there rather than in a dedicated column.

   *Why:* a honeypot hit on its own is low risk. The same IP against a production asset is a real incident and moves severity up.

## 3. Contain

| Finding | Action |
|---|---|
| Failures only, honeypot only | No containment needed. The honeypot is doing its job. Record the IP as an IOC. |
| Login success on the honeypot | Review the session (commands, downloads). Confirm pfSense still blocks all DMZ egress (Rule 5 and the pfSense log). |
| Same IP against a real asset | Block the IP on pfSense (alias + block rule on the SIMINTERNET interface), disable or reset any account with a 4624 from that IP, and escalate to Playbook 01 at production severity. |

## 4. Eradicate and recover

- Rotate any credential that appeared in a successful login on a real asset.
- If Cowrie captured downloaded files, hash them and submit to threat intel. Do not execute them.
- Confirm the forwarder log still shows HTTP 204 and the table is still receiving data, so the next attack is seen.

## 5. Close and learn

1. Set the incident classification: *True Positive - Suspicious Activity* for honeypot-only activity.
2. Add a closing comment with the IOC, what was checked and the outcome.
3. Record MTTD (attack start to incident created) and MTTR (incident created to SOAR comment / closure) for the KPI baseline.
4. If the rule was noisy or slow, tune the threshold or lookback and record the change.

## Evidence

- June 2026: Hydra run, incidents, incident detail and SOAR comments, screenshots [24](../../evidence/screenshots/24-kali-hydra-brute-force.png) to [27](../../evidence/screenshots/27-soar-automated-comments-verified.png)
- Threat intel enrichment: screenshot [37](../../evidence/screenshots/37-soar-threat-intel-enrichment.png)
- December 2026 re-run on the Logs Ingestion API: screenshots [41](../../evidence/screenshots/41-sentinel-rule1-query-hydra-rerun.png) to [43](../../evidence/screenshots/43-soar-response-log-enrichment.png)
