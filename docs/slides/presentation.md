# Final presentation

- Deck: `slides.pptx` (PowerPoint, with these notes on each slide), `slides.pdf`, or `slides.html`
- 23 slides, about 13 minutes including the live demo (`../demo.md`)

To rebuild the PDF after editing the HTML:

```bash
google-chrome --headless=new --no-pdf-header-footer --allow-file-access-from-files \
  --print-to-pdf=docs/slides/slides.pdf docs/slides/slides.html
```

## Speaker notes

| # | Slide | Who | What to say |
|---|---|---|---|
| 1 | Title | Hasib | Name the project and the three of us. |
| 2 | Project Members | Hasib | Who built which part. |
| 3 | Motivation of the project | Hasib | Shared sheets can be rewritten by anyone; the main attacker is a group member. |
| 4 | Objectives/Features | Huzaifa | Groups, tasks, versions, evidence, report; and the security objective. |
| 5 | Security Services | Zainab | Each service and what provides it. The log is accountability, not legal non-repudiation. |
| 6 | Security Architecture | Huzaifa | Request path: HTTPS, login, CSRF, group and role check; then signed, encrypted storage. Name the stack. |
| 7 | Mechanisms: login and web | Zainab | bcrypt, lockout, rate limit, cookie flags, CSRF, CSP, HTTPS. |
| 8 | Mechanisms: access control | Huzaifa | Queries filtered by group; 403 and 404 are both logged; only the leader marks done. |
| 9 | Mechanisms: cryptography | Zainab | One tool per job. Keys live only in `.env`. |
| 10 | Mechanisms: activity log | Zainab | Keyed chain, triggers, anchor file, the two verify commands. |
| 11 | OWASP: assets and attackers | Hasib | What we protect and from whom; server compromise is out of scope. |
| 12 | OWASP: Top 10:2025 items | Zainab | The four items we chose, the threat and defence for each, attacks per script. |
| 13 | OWASP: results | Zainab | 151 stopped, 0 worked, 2 limits that need the key; 7 problems found and fixed. |
| 14 | OWASP: what the attacks found | Huzaifa | Each finding became an issue and a fix; all are closed. |
| 15 | Testing | Zainab | 157 tests and what each group of tests proves. |
| 16 | STRIDE | Huzaifa | One real threat per letter and the defence that answers it. |
| 17 | Demo | All | Switch to the browser and follow `docs/demo.md`. |
| 18 | Demo: new version | Hasib | Backup if the live demo fails: two signed versions. |
| 19 | Demo: row changed | Hasib | One UPDATE in SQLite and the signature fails. |
| 20 | Demo: version deleted | Hasib | One DELETE; the log still says it was saved. |
| 21 | Demo: report | Huzaifa | Points count only for done tasks; both tampered members are flagged. |
| 22 | Conclusions | Hasib | What it catches, and the honest limits. |
| 23 | Questions | All | Each of us must be able to explain any slide. |

## Likely questions

- **Why HMAC and not a digital signature?** Only the server signs and checks, so a shared
  secret is enough and much simpler. Signatures would matter if outsiders had to verify.
- **Why bcrypt and not SHA-256 for passwords?** SHA-256 is fast, so guessing is fast. bcrypt is
  slow on purpose and salted.
- **What if the attacker deletes the log too?** The triggers block it inside SQLite; deleting
  the file is noticed with the anchor kept elsewhere (`flask verify-chain --anchor`).
- **Why GCM?** It encrypts and authenticates in one step, so a changed ciphertext fails to
  decrypt instead of giving garbage.
