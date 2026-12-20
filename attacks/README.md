# Attack scripts

We attack our own app, on purpose, to see which defences hold. Each script maps to one
OWASP Top 10:2025 item.

| Script | OWASP item | What it tries |
|---|---|---|
| `01_idor.py` | A01 Broken Access Control | Change group and record ids in URLs, act above your role, read private notes, sneak extra form fields, forge requests without a CSRF token, open redirects |
| `02_sql_injection.py` | A05 Injection | 12 SQL injection payloads on login, injection in every other input, huge ids in URLs |
| `03_xss.py` | A05 Injection | Stored XSS in summaries, notes, task text, group names and file names; hostile uploads; template injection |
| `04_evidence_swap.py` | A08 Software or Data Integrity Failures | Swap or corrupt evidence files on disk, edit database rows by hand |
| `05_log_tampering.py` | A09 Security Logging and Alerting Failures | Edit, delete and forge audit log entries |

## Run them

From the repository root, with your virtual environment active:

```bash
python attacks/run_all.py          # all five, one summary table (about 35 seconds)
python attacks/01_idor.py          # or one at a time
```

Nothing here touches your real database or `.env`. Each script builds a throwaway copy of
the app: a temporary database, a temporary uploads folder and fresh random keys, and it
deletes them when it ends. Add `--keep` to a script to keep the lab folder and inspect it.

CSRF protection stays switched on during the attacks. The login rate limit is switched off,
because the scripts send many logins in a row (the lockout and the rate limit are tested in
`tests/test_security.py`).

## How to read the output

| Tag | Meaning |
|---|---|
| `[HELD ]` | the defence stopped the attack |
| `[BROKE]` | the attack worked: this is a bug, it has a GitHub issue |
| `[BEFORE]` | control experiment: what a naive app would do (not our code) |
| `[LIMIT]` | a known limit of the design, explained in `docs/report/attacks.md` |
| `[INFO ]` | extra information |

Exit code `0` means every defence held. Exit code `1` means at least one attack worked.
When a bug is fixed, rerun the script: its `[BROKE]` line should turn into `[HELD ]`.

## Files

- `common.py`: builds the lab (6 users, 2 groups, 3 contributions, 2 evidence files), a browser
  that handles cookies and CSRF tokens, and the report printer.
- `run_all.py`: runs all five scripts and prints the table.

These scripts only attack a local throwaway copy. Do not point attack tools at systems you
do not own.
