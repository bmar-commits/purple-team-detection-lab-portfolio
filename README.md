# Purple Team Detection Engineering & Incident Response Lab

**Status:** Initial lab implementation complete · **Environment:** Isolated homelab · **Focus:** Windows telemetry, detection engineering, event correlation, and incident investigation

> **Privacy note:** This repository uses generic host labels and omits real IP addresses, personal domains, account names, credentials, and webhook URLs. A sanitized, reconstructed correlator and synthetic test data are included. One cropped screenshot is included; other original screenshots and raw logs are omitted from this public edition.

## Overview

I built a small Purple Team lab to simulate suspicious Windows activity and verify that my monitoring system could detect it. The project extends a Wazuh security monitoring homelab with custom detection rules and a Python incident correlator.

I deployed and tested the correlation script; I am not presenting it as code I wrote from scratch.

Rather than treating every alert as an independent incident, the correlator combines two related observations on the **same Wazuh agent** within **60 seconds**:

1. A PowerShell script block decoding Base64 content and executing it dynamically.
2. Registration of a scheduled task whose configured action uses encoded PowerShell.

The resulting incident is recorded in SQLite. A systemd service runs the correlator without requiring an interactive SSH session. The lab demonstrates **behavioral correlation**, not proof of attacker intent or direct causation between events.

## Architecture

```mermaid
flowchart TD
    subgraph WIN["Isolated Windows lab"]
        DC["DC01<br/>Windows Server / Active Directory"]
        WS1["WS-001<br/>Sysmon, PowerShell and Security logs"]
        WS2["WS-002<br/>Windows endpoint"]
    end
    DC -->|"Wazuh agent"| WZ["Wazuh manager / detection rules"]
    WS1 -->|"Wazuh agent"| WZ
    WS2 -->|"Wazuh agent"| WZ
    WZ -->|"JSON alerts"| LOG["alerts.json"]
    LOG -->|"Follow/replay"| PY["Python correlator<br/>systemd service"]
    PY --> DB[("SQLite<br/>processed events + incidents")]
    PY --> J["systemd journal<br/>correlated incident summary"]
```

| Component | Purpose |
| --- | --- |
| Windows Server / Active Directory | Provides a domain-based test environment |
| Windows workstations | Generate controlled endpoint security events |
| Sysmon | Adds detailed process-creation telemetry |
| Windows Security / PowerShell logs | Capture scheduled-task registration and script-block activity |
| Wazuh | Centralizes telemetry and applies custom detection rules |
| Python | Correlates selected alerts by endpoint and time window |
| SQLite | Persists processed-event and incident identifiers across restarts |
| systemd | Keeps the correlator running and records its output |

**Relevant telemetry:** Sysmon Event ID **1**, Windows Security Event ID **4698**, and PowerShell Operational Event ID **4104**. Collection was configured and validated on the test endpoint.

## Custom detection rules

Six custom Wazuh rules were developed and tested:

| Rule ID | What it detects |
| --- | --- |
| `100201` | Sysmon process creation involving `powershell.exe -EncodedCommand` |
| `100202` | `schtasks.exe /Create` process activity |
| `100203` | Windows Security event 4698: a scheduled task was registered |
| `100204` | A task-registration event containing an encoded PowerShell action |
| `100205` | A PowerShell 4104 script-block test marker used to verify collection |
| `100206` | A PowerShell script block containing Base64 decoding and dynamic execution (`Invoke-Expression` or `IEX`) |

The correlator specifically uses **`100206` followed by `100204` on the same agent within 60 seconds**. Rules for other behaviors provide additional visibility but do not automatically produce this composite incident.

These are behavioral lab detections. Encoded PowerShell and scheduled tasks can also be used legitimately, so a match requires investigation rather than automatic attribution.

## Safe simulation and validation

All simulations were conducted on authorized lab virtual machines. A test PowerShell script decoded and invoked a **task-registration script**; the newly registered scheduled task was scheduled for a future date and configured to run a harmless `Write-Output` action. The test **did not execute the scheduled task's action**.

Validation steps:

1. Enable and verify Windows Security, Sysmon, and PowerShell logging.
2. Run the controlled test on `WS-001`.
3. Confirm Wazuh generates `100206` and `100204` events.
4. Verify Python emits one correlated incident for the matching pair.
5. Confirm the incident is stored in SQLite and not re-created on a replay.
6. Stop only the correlator, generate another lab event, and restart it to demonstrate recovery from alerts still in the active log.

### Observed results

| Test | Observed result |
| --- | --- |
| Live correlation | Matched PowerShell and task-registration alerts approximately **1.084 seconds** apart |
| Duplicate replay | A previously processed incident was not inserted again after a new Python process started |
| Service startup | Correlator v2 started successfully under systemd |
| Downtime replay | Recovered a test incident with a **1.122-second** event interval after the correlator restarted |
| SQLite verification | **7 correlated incident records** retained during the final test; these were controlled lab events, not seven real compromises |

A sanitized example and investigation notes are available in [docs/incident-report.md](docs/incident-report.md).

## Evidence summary

Wazuh custom detections 100204 and 100206 were observed, and PowerShell Script Block Logging was enabled on the test endpoint. The measured journal and SQLite outcomes are documented above.

![Wazuh events for custom rules 100204 and 100206 on WS-001](screenshots/wazuh-detection-pair.png)

This image is cropped to the relevant rows and rendered in black and white. Other original screenshots are retained privately.

## Operational design and limitations

- The service uses a dedicated Linux account with read access to the Wazuh alert log. The account is not an administrator.
- SQLite persists processed-event keys and reported incident identifiers, preventing repeated inserts of the same observed events across script restarts.
- The current service replays the **active** `alerts.json` on startup and follows new writes. This can recover alerts missed during a short correlator outage **if they remain in that file**.
- Full recovery across Wazuh log rotation is **not yet verified**. Log replay does not necessarily recover records already moved to archived files.
- The current correlation approach assumes the PowerShell alert is processed before the task alert. Late or out-of-order events may be missed.
- The 60-second same-host correlation is a useful investigation lead, **not proof that the two activities were caused by the same process or actor**.

## Lessons learned

**Detection quality depends on telemetry.** A rule cannot work unless the relevant Windows event channel is enabled and actually forwarded to Wazuh.

**Multiple alerts need context.** A PowerShell alert alone is less informative than two closely timed detections on the same endpoint; correlation improves triage but does not replace investigation.

**Persistence changes the reliability of an automation.** Moving from in-memory event tracking to SQLite prevented previously processed incidents from being reinserted after restart.

**Service permissions matter.** Running as a dedicated least-privilege account was preferable to running Python as root. Access to log directories and log files must both be considered.

**Testing edge cases matters.** Restarts, duplicate events, historical backfills, and log rotation behave differently from straightforward real-time alert monitoring.

## Repository contents

- `README.md` — project summary, architecture, detections, results, limitations, and roadmap
- `scripts/purple_team_correlator_v2.py` — sanitized reconstruction of the tested Python correlator logic
- `tests/synthetic_alerts.txt` and `tests/README.md` — invented example events and duplicate-suppression test instructions
- `detections/README.md` — the six rule IDs, event sources, and the rationale for withholding unreviewed XML
- `docs/incident-report.md` — sanitized example investigation
- `screenshots/wazuh-detection-pair.png` — cropped Wazuh event view of the two correlated rules
- `.gitignore` — safeguards against accidental inclusion of local logs, databases, and secrets

**Not included:** an original export of the production correlator, raw custom-rule XML, or unredacted screenshots. The Python example was reconstructed from the tested lab workflow and should not be assumed byte-for-byte identical to the deployed file. This repository documents a completed **local lab**, not a turnkey deployment package.

## Future improvements

These enhancements are **planned, not implemented**:

- [ ] Send one consolidated Discord incident notification, clearly distinguishing historical replay from new activity.
- [ ] Add rotation-safe log reading and file-position tracking.
- [ ] Handle delayed or out-of-order alert delivery.
- [ ] Add a dashboard for endpoint, detection, incident status, and timeline.
- [ ] Map individual detections to relevant MITRE ATT&CK techniques and document detection coverage.
- [ ] Expand controlled attack simulations and incident-response exercises in the isolated lab.
- [ ] Compare this reconstructed Python example with the deployed server script and publish reviewed rule XML and additional redacted screenshots.

## Responsible use and publication

This project is for defensive learning and authorized testing. Test scripts should only run on systems where the operator has permission. When updating this public edition, do not upload real secrets, live incident logs, identifying infrastructure details, or unreviewed screenshots.
