# Detection rules

The local lab used six custom Wazuh rules:

| Rule ID | Source | Intended signal |
| --- | --- | --- |
| 100201 | Sysmon process creation | PowerShell command with `-EncodedCommand` |
| 100202 | Sysmon process creation | `schtasks.exe /Create` |
| 100203 | Windows Security Event 4698 | Scheduled-task registration |
| 100204 | Windows Security Event 4698 | Task registration with an encoded PowerShell action |
| 100205 | PowerShell Operational Event 4104 | Lab marker to validate script-block collection |
| 100206 | PowerShell Operational Event 4104 | Base64 decoding and dynamic PowerShell invocation |

The correlator uses rules **100206 + 100204** (same agent, 60 seconds).

## Why the XML is not included yet

The custom-rule XML exists on the private Wazuh server, but a reviewed source export was **not provided to this repository**. This document records the verified rule IDs and purposes rather than inventing XML and misrepresenting it as deployed code.

To add original rule XML later:

1. Make a working copy of the relevant rule file from the lab server.
2. Remove or replace usernames, domains, IP addresses, webhook details, and other identifying or sensitive information.
3. Compare the sanitized copy against the running rules for functional consistency.
4. Review the full changes and Git history before making the repository public.

Detection is a triage aid, not proof of a compromise. False positives are possible.
