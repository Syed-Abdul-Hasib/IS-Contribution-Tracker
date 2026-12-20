"""Run every attack script and print one summary table.

    python attacks/run_all.py

Exit code 0 means every defence held. Exit code 1 means at least one attack worked
(see the lines marked [BROKE]); those are the bugs listed in docs/report/attacks.md.
"""
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = [
    ("01_idor.py", "A01  Broken Access Control"),
    ("02_sql_injection.py", "A05  Injection (SQL)"),
    ("03_xss.py", "A05  Injection (XSS, templates, files)"),
    ("04_evidence_swap.py", "A08  Software or Data Integrity Failures"),
    ("05_log_tampering.py", "A09  Security Logging and Alerting Failures"),
]


def main():
    rows, worst = [], 0
    for script, title in SCRIPTS:
        started = time.time()
        done = subprocess.run([sys.executable, str(HERE / script)], capture_output=True, text=True)
        out = done.stdout
        held = len(re.findall(r"\[HELD \]", out))
        broke = len(re.findall(r"\[BROKE\]", out))
        limits = len(re.findall(r"\[LIMIT\]", out))
        if done.returncode not in (0, 1):
            print(f"{script} crashed:\n{done.stderr[-1500:]}")
            broke += 1000
        rows.append((script, title, held, broke, limits, time.time() - started))
        worst = max(worst, 1 if broke else 0)
        print(f"ran {script}")

    print()
    print(f"{'script':<22}{'OWASP item':<46}{'held':>5}{'broke':>7}{'limit':>7}{'secs':>6}")
    print("-" * 93)
    for script, title, held, broke, limits, secs in rows:
        print(f"{script:<22}{title:<46}{held:>5}{broke:>7}{limits:>7}{secs:>6.0f}")
    print("-" * 93)
    print(f"{'TOTAL':<68}{sum(r[2] for r in rows):>5}{sum(r[3] for r in rows):>7}{sum(r[4] for r in rows):>7}")
    print("\n'broke' = an attack that worked (a bug to report). 'limit' = a known design limit.")
    return worst


if __name__ == "__main__":
    raise SystemExit(main())
