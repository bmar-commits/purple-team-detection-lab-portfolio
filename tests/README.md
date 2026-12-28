# Synthetic correlator test

The test fixture in `synthetic_alerts.txt` contains **invented** event IDs, a generic agent ID, and artificial timestamps. It is not a copied Wazuh production alert.

From the repository root:

```bash
PT_DB_PATH=/tmp/purple-team-demo.db \
  python3 -u scripts/purple_team_correlator_v2.py < tests/synthetic_alerts.txt
```

On the first run, expect one correlation with a **1.122-second** interval.

Run the same command a second time using the **same** SQLite file. Expect only `Purple Team Correlator v2 started`, with **no additional incident**, because the event IDs have already been stored.

Optionally remove the local test database afterwards:

```bash
rm -f /tmp/purple-team-demo.db
```

## What this test does and does not verify

- It verifies the basic expected order, correlation window, and SQLite duplicate suppression for these synthetic inputs.
- It does **not** test Windows logging setup, custom Wazuh rules, systemd, rotating production files, or delayed/out-of-order messages.
- It does not generate or execute a Windows scheduled task.

Do not replace this fixture with raw Wazuh alerts that contain real usernames, addresses, or command lines.
