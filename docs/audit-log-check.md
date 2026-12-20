# Checking the audit log

The activity log is a chain: every entry carries a keyed hash (HMAC-SHA256, derived from
`HMAC_KEY`) that also covers the entry before it. Editing or deleting an old entry breaks the
chain, and nobody can repair it without the key. SQLite triggers also refuse `UPDATE` and `DELETE`.

## Check it by hand

```bash
flask verify-chain
```

- `OK: N log entries, chain intact.` and exit code 0: nothing was changed inside the chain.
- `TAMPERING DETECTED: first broken entry is id N.` and exit code 1: that entry (or the one
  before it) was changed.

## The anchor: catching deleted newest entries

A chain cannot show that the **newest** entries were cut off. For that, keep an anchor: a small file
that remembers the log's head between runs.

```bash
flask verify-chain --anchor /path/to/anchor.txt
```

The first run creates the file. Every later run checks that the entry saved there is still in the
log, then updates it. If entries were removed or rewritten, it prints `TAMPERING DETECTED` and exits
with code 1 **without** overwriting the anchor. You can also set `AUDIT_ANCHOR=/path/to/anchor.txt`
in `.env` instead of typing the option.

Keep the anchor where a person with access to the database cannot also edit it, ideally on another
machine.

## Running it on a schedule (alerting)

`verify-chain` exits with code 1 on tampering, so a scheduler can alert on it. Example cron line
(every hour), edit the paths and the address:

```cron
0 * * * * cd /path/to/IS-Contribution-Tracker && /path/to/venv/bin/flask verify-chain --anchor /safe/place/anchor.txt || echo "Audit log tampering detected" | mail -s "ALERT: tracker audit log" admin@example.com
```

## What this does not stop

Someone who holds both the database and `HMAC_KEY` can rebuild the chain. Keep `HMAC_KEY` in `.env`
or a secret store, never in the database, in backups or in git. The anchor still exposes changes to
anything older than its last update.

## After upgrading from an older version

The hash formula changed (plain SHA-256 to keyed HMAC), so a log written by the old version will
not verify. For a development database run `flask init-db --demo --yes` (this deletes all data).
