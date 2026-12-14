# Playbook 02 - Firewall Egress Failure Response

| | |
|---|---|
| **Trigger** | Sentinel incident from Rule 5 *Honeypot Egress Violation* (`cowrie.direct-tcpip.*` events), a pfSense change to the DMZ rule set, or any traffic seen leaving the DMZ |
| **ATT&CK** | T1562 Impair Defenses, T1562.004 Disable or Modify System Firewall |
| **ISO 27001** | A.8.20 (network security), A.8.22 (segregation of networks), A.8.32 (change management), A.5.24-A.5.27 (incident management) |
| **Severity** | High |
| **Validated** | Scenario C, Phase 3 (zero-egress rule disabled and restored) |

## Why this playbook exists

The honeypot is safe only because the DMZ has zero egress. If that rule is disabled, by mistake or by an attacker, the honeypot becomes a pivot point into the rest of the lab or a relay to the internet. This is the single control whose failure turns a deception asset into a liability, so it gets its own playbook.

## 1. Detect

- **Sentinel Rule 5** fires when an attacker inside Cowrie tries to tunnel out (SSH port forwarding produces `direct-tcpip` events).
- **pfSense** logs blocked traffic by default. A sudden *drop* in DMZ block entries while the honeypot is busy is itself a signal that the block rule is no longer matching.
- **Change review:** any change to the DMZ rule set outside an approved change is treated as this incident.

## 2. Triage (target under 10 minutes)

1. In pfSense, open *Firewall > Rules > DMZ* and confirm the zero-egress block rule exists, is enabled and is above any allow rule. Rules are evaluated top down, first match wins.
2. Look for temporary or unexplained allow rules on the DMZ interface.
3. Check *Diagnostics > Backup & Restore > Config History* to see when the rule set last changed and by whom.
4. Test from Cowrie (logged in as `labadmin` over the management path):

   ```bash
   ping -c 3 -I ens33 10.0.0.10        # Kali, should fail
   ping -c 3 -I ens33 192.168.20.10    # Windows Server, should fail
   ```

   *Why `-I ens33`:* Cowrie also has the VMnet8 NIC (ens34) for log forwarding. Forcing the DMZ NIC tests the path pfSense actually controls.

5. In Sentinel, check what the honeypot tried to reach while the control was down:

   ```kql
   CowrieLogs_CL
   | where TimeGenerated > ago(24h)
   | where eventid_s startswith "cowrie.direct-tcpip"
   | project TimeGenerated, src_ip_s, dst_ip_s, dst_port_d, session_s
   ```

## 3. Contain

1. Re-enable the zero-egress block rule, delete any temporary allow rule, and apply changes.
2. Re-run the ping tests above. Both must fail.
3. If any session shows outbound connections to a real host, isolate the Cowrie VM (disconnect its DMZ NIC in VMware) until reviewed.

## 4. Eradicate and recover

- Review every host the honeypot reached during the exposure window. In this lab that means checking Windows Server for logons (4624/4625/4648) from 192.168.10.10.
- If Cowrie itself may be compromised beyond the emulated shell, revert to a known-good snapshot.
- Export the pfSense config and compare with the last known-good export in `configs/`.

## 5. Close and learn

1. Record the exposure window (rule disabled to rule restored) and what crossed it.
2. Root cause: human error, missing change control, or attacker action.
3. Corrective actions, for example: require a change ticket for DMZ rule edits, enable logging on the DMZ block rule so its hit count is visible, and add a scheduled reachability test.
4. Update the risk register entry R-01 if residual risk changed.

## Evidence

- Baseline blocked, misconfigured reachable, remediated blocked: screenshots [33](../../evidence/screenshots/33-cowrie-zero-egress-baseline-blocks-kali.png), [34](../../evidence/screenshots/34-pfsense-egress-failure-misconfigured.png), [35](../../evidence/screenshots/35-cowrie-egress-breach-confirmed.png), [36](../../evidence/screenshots/36-cowrie-zero-egress-restored.png)
- Known gap: Cowrie's second NIC (ens34, VMware NAT) is outside pfSense, so this playbook covers the DMZ path only. See finding AAR-01 in the [after-action report](../tabletop-and-after-action-report.md).
