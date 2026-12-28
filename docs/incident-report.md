# Sanitized Incident Report — Controlled Persistence Simulation

**Case:** LAB-IR-001  
**Disposition:** Authorized test activity; no compromise identified  
**Affected endpoint:** `WS-001` (generic lab label)  
**Source:** Wazuh custom detection rules, Windows event logs  
**Scope:** One virtual Windows workstation in an isolated homelab

## Executive summary

A controlled PowerShell script decoded a Base64-encoded task-registration script and executed it. That script registered a scheduled task configured to run a harmless encoded PowerShell `Write-Output` action at a future date. The scheduled task action was **not executed** as part of the simulation.

Wazuh logged the PowerShell execution behavior (custom rule `100206`) and the scheduled task's encoded PowerShell action (custom rule `100204`). A Python process correlated both detections on the same agent within a 60-second window and wrote a single incident record to SQLite.

## Detection timeline — sanitized representative test

| Relative time | Evidence | Interpretation |
| --- | --- | --- |
| T+0.000s | PowerShell Event 4104 / rule `100206` | Script-block telemetry matched Base64 decoding plus dynamic execution |
| T+1.122s | Security Event 4698 / rule `100204` | A new scheduled task was registered with an encoded PowerShell action |
| Later, after correlator restart | Python journal entry and SQLite record | Historical replay recovered and recorded the incident |

The **1.122-second** interval was observed in the tested lab. Relative times intentionally replace host-specific metadata and event record identifiers.

## Evidence and validation

- The two alert rule IDs appeared for the same Wazuh agent.
- The correlator generated **one** composite incident for the matching pair.
- SQLite recorded an incident and kept the total count across a service restart.
- In a separate downtime test, Wazuh recorded the alerts while the correlator was stopped; restarting the correlator replayed the still-active log and recovered the incident.
- The test scheduled task was subsequently removed from the lab endpoint.

**Caution:** Temporal proximity and a matching endpoint do not prove that events have a causal relationship. For a real incident, additional process-lineage, user-context, and host evidence would be required.

## Investigation checklist

1. Confirm both events refer to the same endpoint and validate their event timestamps.
2. Review the PowerShell script-block content for intent and execution context.
3. Inspect the registered scheduled task's name, action, trigger, and security principal.
4. Compare Sysmon process creation records and process identifiers when available.
5. Check for other affected endpoints, related account activity, and repeat behavior.
6. Determine whether the activity was authorized before considering containment.

## Outcome

**Expected lab behavior detected.** The test demonstrated detection engineering, event correlation, and historical replay from the active Wazuh log. No claim is made that malware executed, a real attacker obtained persistence, or a scheduled-task payload ran.

## Limitations

- No validated causal process chain between the two custom-rule matches.
- No guaranteed recovery after archived-log rotation.
- Out-of-order or late delivery of the two rules is not yet supported.
- No automatic Discord incident notification in this project version.
