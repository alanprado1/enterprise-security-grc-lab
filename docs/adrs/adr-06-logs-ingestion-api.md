# ADR-06 - Migrate log forwarding to the Azure Monitor Logs Ingestion API

**Date:** 14 December 2026 (Phase 3 revisited)  
**Status:** Accepted. Supersedes the ingestion choice in Phase 3.

## Context

Both forwarders (`cowrie-sentinel.py` and `winserver-sentinel.ps1`) originally used the HTTP Data Collector API, authenticating with the workspace shared key (HMAC-SHA256 `SharedKey` header). Microsoft retired that API for custom log ingestion on 14 September 2026 and points customers to the Logs Ingestion API.

When I resumed the lab in December I checked before assuming. A live test event from Cowrie still landed in `CowrieLogs_CL` through the legacy endpoint, three months after the retirement date. In practice "retired" meant *unsupported*, not *switched off*. That is worse than an outage in one respect: an unsupported endpoint can stop with no notice, and nothing on the VM would show it, because the forwarder only checked for an HTTP 200.

The original reason for avoiding Data Collection Rules (the Azure Monitor Agent needing Azure Arc, and portal validation errors with a personal account) does not apply to the Logs Ingestion API. That API is a plain REST call, and DCRs can be created from the CLI.

## Options considered

**Stay on the HTTP Data Collector API.** Zero work today, but unsupported, still built on a workspace-wide shared key, and a poor look in a portfolio meant to show current Microsoft-stack practice.

**Azure Monitor Agent + Azure Arc.** Microsoft's agent-based path. It adds Arc onboarding, an agent on each VM and Arc cost for a single-host lab. Same objection as in the original Phase 3.

**Logs Ingestion API from the existing scripts.** Keep the lightweight script-and-scheduler design. Swap SharedKey for an Entra ID OAuth token and post to a Data Collection Rule.

## Decision

**Logs Ingestion API**, with these design choices:

1. **Migrate the existing tables, don't create new ones.** `az monitor log-analytics workspace table migrate` converted `CowrieLogs_CL` and `WindowsSecurityEvents_CL` from Classic to DCR-based, keeping names, columns and history. Analytics rules and the SOAR script needed no changes. The conversion is one-way, which is fine because Classic only exists for the retired API.
2. **No Data Collection Endpoint.** The DCRs are created with `"kind": "Direct"`, which gives each DCR its own ingestion URL. One less resource to create, secure and pay for.
3. **Two identities, two DCRs.** `sp-ingest-cowrie` and `sp-ingest-winserver` each hold **Monitoring Metrics Publisher on their own DCR only**. The honeypot is the machine most likely to be compromised. If its secret leaks, the attacker can push Cowrie-shaped data into `CowrieLogs_CL` and nothing else: no reads, no Windows events, no rule changes. The old shared key gave write access to every table in the workspace.
4. **Secrets live outside the scripts.** `/etc/cowrie-sentinel.env` (root, mode 600) and `C:\Scripts\winserver-sentinel.env` (ACL: SYSTEM and Administrators). Both files were created locked-down *before* the secret was written. The scripts themselves are in this repo unchanged.
5. **Success means HTTP 204, and state only moves after it.** Both forwarders advance their offset (Cowrie byte position, Windows EventRecordID) only after Azure accepts a batch, so a failed run is retried, not skipped. Batches stay under the API's 1 MB limit. Log lines now carry UTC timestamps.
6. **The Windows task runs as SYSTEM**, not as the local admin account. No stored password to break on a reset, and no human credential in Task Scheduler.

## Validation

- Cowrie: test logins (`migtest`) and a Hydra run from Kali landed in `CowrieLogs_CL` with all mapped columns populated (`src_ip_s`, `src_port_d`, `session_s`, `uuid_g`).
- Windows: a forced failed logon (Event 4625) landed in `WindowsSecurityEvents_CL` with `RecordId_d` above the cut-over bookmark.
- End to end: Hydra (8 failures in 5 seconds from 10.0.0.10) → *Cowrie SSH Brute Force Detection* alert → incident → `soar-response.py` OTX/AbuseIPDB comment.

## Problems found along the way

- **DCR type check caught a mapping bug.** The legacy API had auto-typed `uuid` and `hassh` as GUID columns (`_g`). The DCR rejected string output for them until the transform used `toguid()`. `hassh_g` is now stored with dashes. To match against MD5 threat feeds, use `replace_string(hassh_g, "-", "")`.
- **Windows PowerShell 5.1 `ConvertTo-Json`** throws "Argument types do not match" on `[ordered]` objects and generic `List[object]`. The script uses typed `[pscustomobject]` rows and serialises `ToArray()`.
- **VMnet8 gateway conflict.** The VMware NAT gateway had been set to `192.168.153.1`, the same address as the host's VMnet8 adapter, so egress from Cowrie and pfSense's WAN worked intermittently. Moved back to the VMware default `.2`. Cowrie's DMZ NIC also had public DNS servers configured, which can never answer through a zero-egress zone. They were removed.
- **Analytics rule hygiene.** A leftover `Test Rule` (`CowrieLogs_CL | take 1`) was raising an incident every 5 minutes and was disabled. Rule 1 had a 5-hour lookback, which would have re-alerted on the same burst for hours. It is now 10 minutes. Re-saving the rule after the table migration is what got it firing again.

## Consequences

- Two client secrets to rotate. They expire about **December 2027**. An expired secret fails loudly (`AADSTS7000215` / `AADSTS7000222` in the forwarder logs), but only if someone reads the logs. A Sentinel rule on ingestion gaps is the obvious next control.
- The workspace shared key is no longer used by anything in the lab and should be regenerated, so the copies in the `.legacy` script backups are worthless.
- The Logs Ingestion API caps calls at 1 MB, against 30 MB for the old API. Irrelevant at lab volumes, and handled by batching anyway.
- **Production equivalent:** managed identities via Azure Arc (no secrets at all), or certificate credentials instead of client secrets, with DCRs and role assignments in Terraform/Bicep alongside the workspace.
