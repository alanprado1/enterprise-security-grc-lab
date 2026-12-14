# Evidence index

Screenshots are numbered in the order they were taken. 01 to 37 come from the original build (June 2026). 38 to 43 come from the December 2026 re-validation after the migration to the Logs Ingestion API ([ADR-06](../docs/adrs/adr-06-logs-ingestion-api.md)).

**Redaction:** account email, tenant ID, subscription ID and the pfSense device ID are blacked out. Lab addresses (10.0.0.0/24, 192.168.x.0/24) are private RFC 1918 ranges and are left visible because the detections depend on them. Everything else is unedited.

**ATT&CK coverage:** the validated techniques are scored in an ATT&CK Navigator layer, see [`attack-navigator/`](attack-navigator/README.md).

| # | Stage | What it shows |
|---|---|---|
| [01](screenshots/01-pfsense-interfaces-status.png) | Phase 2 build | pfSense interfaces up with one gateway per zone |
| [02](screenshots/02-pfsense-dashboard.png) | Phase 2 build | pfSense 2.8.1 system information (device ID redacted) |
| [03](screenshots/03-pfsense-rules-DMZ.png) | Phase 2 build | DMZ rules: inbound SSH/Telnet only, zero egress, block to INTERNAL |
| [04a](screenshots/04a-pfsense-rules-INTERNAL-initial.png) | Phase 2 build | INTERNAL rules, initial |
| [04b](screenshots/04b-pfsense-rules-INTERNAL-updated.png) | Phase 2 build | INTERNAL rules, updated (DNS + HTTPS out, block to DMZ) |
| [05](screenshots/05-pfsense-rules-MGMT.png) | Phase 2 build | MGMT rules |
| [06](screenshots/06-pfsense-rules-SIMINTERNET.png) | Phase 2 build | SIMINTERNET rules: Kali reaches Cowrie 22/23 only |
| [07](screenshots/07-cowrie-running-status.png) | Phase 2 build | Cowrie running, listening on 2222 |
| [08](screenshots/08-cowrie-systemd-service-running.png) | Phase 2 build | Cowrie systemd service enabled and active |
| [09](screenshots/09-winserver-dashboard-initial.png) | Phase 2 build | Windows Server 2025 Server Manager |
| [10](screenshots/10-winserver-defender-active.png) | Phase 2 build | Defender: all protections on (ISO A.8.7) |
| [11](screenshots/11-winserver-winrm-running.png) | Phase 2 build | WinRM enabled |
| [12](screenshots/12-winserver-auditpol-configured.png) | Phase 2 build | Audit policy: Success and Failure on logon, privilege use, tracking |
| [13](screenshots/13-winserver-single-adapter-internal.png) | Phase 2 build | Windows Server single NIC on INTERNAL |
| [14](screenshots/14-winserver-azure-connectivity-confirmed.png) | Phase 2 build | Windows Server reaches Azure on 443 |
| [15](screenshots/15-kali-ssh-connected-to-cowrie.png) | Phase 2 build | Kali SSH session into the honeypot |
| [16](screenshots/16-cowrie-json-logs-session.png) | Phase 2 build | Cowrie JSON session log |
| [17](screenshots/17-shuffle-dashboard-initial.png) | Phase 2 build | Shuffle SOAR dashboard |
| [18](screenshots/18-sentinel-dashboard-initial.png) | Phase 3 pipeline | Sentinel workspace created (account redacted) |
| [19](screenshots/19-sentinel-cowrie-logs-ingested.png) | Phase 3 pipeline | CowrieLogs_CL ingested |
| [20](screenshots/20-sentinel-cowrie-logs-parsed.png) | Phase 3 pipeline | Parsed Cowrie fields (tenant ID redacted) |
| [21](screenshots/21-sentinel-cowrie-realtime-logs.png) | Phase 3 pipeline | Attacker commands and file download captured |
| [22](screenshots/22-sentinel-windows-events-ingested.png) | Phase 3 pipeline | WindowsSecurityEvents_CL ingested |
| [23](screenshots/23-sentinel-analytics-rules.png) | Phase 3 pipeline | Analytics rules active |
| [24](screenshots/24-kali-hydra-brute-force.png) | Scenario A brute force | Hydra brute force (T1110.001) |
| [25](screenshots/25-sentinel-incidents-populated.png) | Scenario A brute force | Brute force incidents in Sentinel |
| [26](screenshots/26-sentinel-incident-detail.png) | Scenario A brute force | Incident detail |
| [27](screenshots/27-soar-automated-comments-verified.png) | Scenario A brute force | SOAR comments posted to incidents |
| [28](screenshots/28-shuffle-workflow-design.png) | Phase 3 pipeline | Shuffle workflow design (parked, ADR-04) |
| [29](screenshots/29-kali-nmap-reconnaissance.png) | Scenario B recon | Nmap recon (T1595/T1046) |
| [30](screenshots/30-cowrie-nmap-scan-logged.png) | Scenario B recon | Cowrie logged the scan |
| [31](screenshots/31-sentinel-port-scan-rule-deployed-cli.png) | Scenario B recon | Port scan rule deployed via REST (subscription redacted) |
| [32](screenshots/32-sentinel-port-scan-incident-created.png) | Scenario B recon | Port scan incident created |
| [33](screenshots/33-cowrie-zero-egress-baseline-blocks-kali.png) | Scenario C egress failure | Zero egress baseline: Cowrie cannot reach Kali |
| [34](screenshots/34-pfsense-egress-failure-misconfigured.png) | Scenario C egress failure | Misconfiguration: zero-egress rule disabled, temp ICMP allow |
| [35](screenshots/35-cowrie-egress-breach-confirmed.png) | Scenario C egress failure | Breach confirmed: Cowrie reaches Kali |
| [36](screenshots/36-cowrie-zero-egress-restored.png) | Scenario C egress failure | Remediated: egress blocked again |
| [37](screenshots/37-soar-threat-intel-enrichment.png) | Scenario A brute force | Threat intel enrichment (OTX + AbuseIPDB) |
| [38](screenshots/38-tables-migrated-to-dcr-based.png) | ADR-06 re-validation | Dec 2026: both tables migrated to DCR-based |
| [39](screenshots/39-sentinel-cowrie-logs-ingestion-api.png) | ADR-06 re-validation | Dec 2026: Cowrie events arriving via Logs Ingestion API |
| [40](screenshots/40-sentinel-windows-events-ingestion-api.png) | ADR-06 re-validation | Dec 2026: Windows events arriving via Logs Ingestion API |
| [41](screenshots/41-sentinel-rule1-query-hydra-rerun.png) | ADR-06 re-validation | Dec 2026: Hydra re-run, Rule 1 query sees 8 failures in 1 minute |
| [42](screenshots/42-sentinel-securityalert-brute-force.png) | ADR-06 re-validation | Dec 2026: SecurityAlert raised with attacker IP entity |
| [43](screenshots/43-soar-response-log-enrichment.png) | ADR-06 re-validation | Dec 2026: SOAR enrichment for the new incidents |
