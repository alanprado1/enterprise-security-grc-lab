# Enterprise Security Lab: Tabletop Exercise and After-Action Report

Drafted: 15 October 2026

## Document status and source basis

This package contains a proposed tabletop exercise and a retrospective review of the tests described in the repository. A facilitated tabletop has not been evidenced. Do not present the exercise as completed or the retrospective as an observed tabletop outcome.

Sources: [architecture](https://github.com/alanprado1/enterprise-security-grc-lab/blob/main/docs/phase-1-architecture.md), [build](https://github.com/alanprado1/enterprise-security-grc-lab/blob/main/docs/phase-2-build.md), [detection](https://github.com/alanprado1/enterprise-security-grc-lab/blob/main/docs/phase-3-detection.md), and [GRC mapping](https://github.com/alanprado1/enterprise-security-grc-lab/blob/main/docs/phase-4-grc.md).

> **Update, 14 December 2026:** the playbooks now exist ([Playbook 01](playbooks/playbook-01-brute-force.md), [Playbook 02](playbooks/playbook-02-firewall-failure.md)), the forwarder scripts, the sanitised pfSense configuration and two of the five rule exports are in the repository (part of AAR-06; `soar-response.py` and the other three rule exports are still to be added), and the brute-force scenario was re-run end to end on the Logs Ingestion API with timestamped evidence (screenshots 38 to 43). The tabletop itself has still not been run. The other findings remain open.

---

# Part 1: Tabletop Exercise

## Purpose

Practise the decisions needed to investigate an SSH brute-force incident, assess a suspected firewall containment failure, preserve evidence, and restore a known configuration. Use the exercise to identify where the documented controls need further technical validation.

## Scope and boundaries

Use the existing VMware lab: Kali at `10.0.0.10`, Cowrie at `192.168.10.10`, Windows Server at `192.168.20.10`, Shuffle at `192.168.30.10`, pfSense, and Microsoft Sentinel.

Run this as a discussion exercise. Injects represent hypothetical developments, not new observations. Do not disable firewall rules, generate attack traffic, query external reputation services, or alter Azure resources as part of this tabletop. Schedule any resulting technical tests separately.

## Roles and timing

Allow approximately 60 minutes: 5 minutes for briefing, 40 for injects, and 15 for review. Alan may perform this as a solo walkthrough, recording each decision before reading the expected response. A solo walkthrough must not be described as a multi-participant exercise.

| Role | Responsibility |
|---|---|
| Facilitator | Present injects and distinguish scenario assumptions from actual evidence |
| SOC analyst | Correlate alerts, logs, sessions, and incident entities |
| Network responder | Assess all routes, containment options, firewall states, and recovery |
| Incident lead and recorder | Record decisions, evidence gaps, risk ownership, and closure criteria |

## Starting conditions

Assume the services described in Phase 3 are running for the discussion. Treat their present operational status as unverified. The historical build includes an additional NAT-connected adapter on Cowrie; consider that route whenever discussing isolation.

## Exercise injects

The offsets below are exercise timing, not measured detection or response times.

| Offset | Inject | Discussion prompts | Expected decision or evidence |
|---|---|---|---|
| 0 minutes | Sentinel reports repeated failed SSH logins against Cowrie from `10.0.0.10` | Which raw events support the incident? Is the source an authorised lab asset? | Correlate incident ID, event times, source IP, sensor, and session IDs. Classify it as an authorised simulation if confirmed, while still testing the response process. |
| 8 minutes | A successful Cowrie login follows the failures | Does a fake shell login establish compromise of the Ubuntu host? What additional evidence is needed? | Preserve session JSON and available TTY recordings. Distinguish access to Cowrie's emulated shell from host compromise. Review executed commands and relevant host telemetry. |
| 16 minutes | An automated Sentinel comment appears with reputation results for the private source IP | Does a comment mean the incident was contained? How useful is external reputation for this source? | Verify the actual incident status separately. Do not treat a comment as containment. Skip external reputation checks for private addresses and record that enrichment is not applicable. |
| 24 minutes | A responder reports that the honeypot can ping Kali following a firewall change | What does this prove? Would the current tunnelling rule detect it? | Treat successful ICMP as evidence of reachability on the tested path only. Cowrie direct-tcpip events do not establish detection of host ICMP or pfSense configuration changes. Request the rule change record, routes, firewall logs, and test results. |
| 32 minutes | Review identifies Cowrie's second adapter on VMware NAT | Can pfSense enforce restrictions on traffic bypassing it? How should containment preserve evidence? | Consider both adapters and every route. Record a containment decision, such as disconnecting Cowrie's virtual adapters through VMware, with its effect on evidence collection and log forwarding. Avoid assuming the NAT adapter is restricted to telemetry. |
| 38 minutes | The incorrect firewall rule has been restored and the incident is proposed for closure | Which checks establish recovery? Who accepts unresolved limitations? | Require repeat isolation checks on every interface, telemetry verification, evidence preservation, and an explicit decision on residual risk before closure. |

## Evaluation criteria

Mark each criterion Pass, Partial, Fail, or Not evaluated. Record the reason and supporting evidence. A discussion pass demonstrates an appropriate decision, not that a technical control has passed a live test.

| Criterion | Required outcome |
|---|---|
| Triage | Link the incident to supporting raw events and the authorised scenario |
| Scope | Separate emulated-shell activity from confirmed host compromise |
| Containment | Consider all Cowrie adapters, routes, and existing sessions |
| Detection | Recognise the difference between a tunnelling request and successful network egress |
| Automation | Separate commenting, status changes, enrichment, and containment |
| Recovery | Specify isolation and telemetry checks before resuming simulations |
| Governance | Assign an owner and acceptance condition to unresolved risks |

## Evidence and decision record

For each inject, record the exercise time, decision, rationale, evidence requested, responsible role, and unresolved issue. Preserve identifiers and UTC timestamps where available. Redact secrets and unnecessary personal information from public copies.

Record these execution fields when the exercise is actually performed:

- Execution date and timezone: not yet recorded.
- Participants and roles: not yet recorded.
- Format: proposed; solo or facilitated format not yet selected.
- Inject decisions and evaluation results: not yet recorded.
- Corrective actions and owner acceptance: not yet recorded.

## Closure

Complete the decision log and hold a short review. Identify what worked, which decisions lacked evidence, and which technical tests must follow. Update the after-action report with actual outcomes only after execution.

---

# Part 2: After-Action Report

## Status and scope

**Draft retrospective of documented lab tests. No completed tabletop is claimed.**

This report reviews the attack scenarios and implementation described in the four phase documents. Historical outcomes below are reported by those documents. Raw logs, incident timestamps, VM state, and screenshot contents were not independently validated for this report. No new attack simulations or live configuration changes were performed during this review.

## Executive assessment

The documentation describes a functioning path from Cowrie activity to Sentinel incidents and automated comments. It also describes a reversible firewall-failure demonstration. These provide a useful foundation for a security engineering portfolio.

The strongest remaining issue is the scope of the isolation claim. Phase 2 documents a second Cowrie interface with NAT internet access. A pfSense policy cannot by itself establish zero-egress across a separate route. The documented ICMP test also does not validate the Sentinel rule that looks for Cowrie SSH tunnelling events.

## Documented scenario outcomes

| Scenario | Outcome reported in Phase 3 | Assessment limitation |
|---|---|---|
| SSH brute force | Cowrie recorded attempts, Sentinel created an incident, and automation posted a comment | Correlated raw timestamps and automation records are needed to verify elapsed times and exact response actions |
| Reconnaissance | Nmap identified the SSH service; a separate rapid connection loop triggered the detection threshold | The connection loop result does not prove detection of arbitrary Nmap scans or activity against ports Cowrie does not monitor |
| Firewall egress failure | ICMP to Kali was blocked, permitted during a temporary rule change, then blocked after restoration | This demonstrates the tested pfSense path. It does not establish containment across the NAT adapter or detection by the direct-tcpip rule |

## What the documented tests support

- Cowrie JSON events provide a structured basis for KQL detection and session correlation.
- Sentinel analytics and automated incident comments are described with concrete rules and a sample response.
- The firewall scenario includes a baseline, deliberate deviation, and restoration step.
- The phase structure and ADRs explain implementation choices and provide a basis for recording corrective decisions.

## Findings and improvement actions

Priorities below are proposed lab remediation priorities, not formal vulnerability scores. Alan is the proposed owner; assignment and completion remain unconfirmed.

| ID | Finding | Action | Priority | Acceptance evidence |
|---|---|---|---|---|
| AAR-01 | Cowrie's NAT adapter falls outside the stated pfSense zero-egress boundary | Document every interface and route. Select and implement an architecture that constrains telemetry access and prevents unintended access through alternative routes. Update the isolation claim to match the tested result. | High | Updated diagram, adapter inventory, effective policy, and permitted/blocked connectivity tests across all interfaces |
| AAR-02 | The ICMP scenario and the direct-tcpip detection rule observe different behaviours | Define separate tests for SSH tunnelling requests and actual firewall-policy failure. Add suitable firewall or host telemetry for the latter if detection is required. | High | Each test links its stimulus, source event, query result, and incident outcome |
| AAR-03 | The documented SOAR sequence establishes commenting but does not demonstrate containment | Describe automation actions precisely. Verify any claimed incident status update separately and document who performs containment. | Medium | Sanitised execution record, incident state history, and explicit action boundaries |
| AAR-04 | External reputation enrichment is applied to a private lab address | Exclude private and other non-public addresses from external lookups. Record enrichment as not applicable for the Kali source. | Medium | A private-address test produces no outbound enrichment call; a controlled public-address test verifies error handling and result attachment |
| AAR-05 | Detection and response timing claims lack correlated timestamps in the reviewed evidence | Define measurement boundaries and record event, ingestion, incident creation, and automation timestamps. Use acknowledgement time for comments and reserve recovery time for verified restoration. | Medium | Reproducible timeline with UTC timestamps, sample count, and measured intervals |
| AAR-06 | Referenced response playbooks and several implementation artifacts are missing from the reviewed repository | Recover the original files where possible. Publish sanitised scripts, playbooks, rule exports, and evidence, preserving accurate provenance. | Medium | Resolvable documentation links and reviewed artifacts without credentials |
| AAR-07 | GRC claims exceed what the described tests demonstrate | Qualify guarantees about containment, log integrity, and compliance. Reconcile contradictory statements about raw-log ingestion and cost controls. | Medium | Consistent architecture, risk register, control mapping, and evidence index with limitations stated |

## Timing assessment

Phase 3 reports detection and response in under five minutes. Those figures remain historical claims pending timestamp evidence. A five-minute scheduled rule or cron interval does not alone prove a five-minute end-to-end bound: forwarding, ingestion, scheduling, and execution can introduce delay.

Use these definitions in the next validation run:

| Measure | Start | End |
|---|---|---|
| Detection latency | Chosen attack event timestamp | Sentinel incident creation timestamp |
| Automated acknowledgement latency | Incident creation timestamp | Successful comment or explicitly defined acknowledgement timestamp |
| Recovery duration | Agreed incident start point | Verified restoration of the required controls |

For repeated runs, report individual values and the sample count before calculating a mean. Do not treat an automated comment as recovery.

## Governance implications

The findings affect the evidence supporting the lab's network security and monitoring mappings, particularly A.8.20 and A.8.16 as used in Phase 4. The project demonstrates selected technical controls; it does not establish organisational ISO 27001 conformity or certification. The Windows Defender evidence addresses a separate part of the lab and does not resolve the honeypot's network-isolation limitation.

## Follow-up sequence

1. Recover the missing playbooks and scripts and reconcile them with the phase documents.
2. Resolve the Cowrie network boundary and record the chosen design and remaining limitations.
3. Run the proposed tabletop and record actual decisions and evaluation results.
4. Execute separately authorised technical checks for containment, tunnelling detection, and automation behaviour.
5. Attach sanitised evidence and measured timelines, then update this draft with confirmed outcomes.

## Final disposition

The documented build supports further validation, but the project should not yet claim fully demonstrated zero-egress containment or a completed tabletop exercise. This report remains a draft until the evidence is reviewed and the exercise outcomes are recorded.
