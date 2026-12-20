# Final presentation

- Deck: `slides.html` (open in Chrome, press F11) or `slides.pdf`
- 15 slides, about 10 minutes plus the live demo (`../demo.md`)

To rebuild the PDF after editing the HTML:

```bash
google-chrome --headless=new --no-pdf-header-footer --allow-file-access-from-files \
  --print-to-pdf=docs/slides/slides.pdf docs/slides/slides.html
```

## Speaker notes

| # | Slide | Who | What to say |
|---|---|---|---|
| 1 | Cover | Hasib | Name the project and the three of us. |
| 2 | "I did that part." | Hasib | Everyone has had this argument at the end of a group project. |
| 3 | The problem | Hasib | Shared sheets and chats can be edited by anyone, and nothing shows the edit. |
| 4 | Three promises | Hasib | Private, unaltered, attributable: confidentiality, integrity, and accountability. |
| 5 | What it looks like | Huzaifa | Dashboard, then a contribution: edits add versions, old ones stay. |
| 6 | How it works | Huzaifa | Checks on every request (HTTPS, login, CSRF, role), then signed and encrypted storage. |
| 7 | The cryptography | Zainab | One tool per job, and why each one fits. Keys live only in `.env`. |
| 8 | Live demo | All | Switch to the browser and follow `docs/demo.md`. |
| 9 | Change one row | Hasib | Show the red cards from the demo again if the demo ran short. |
| 10 | We attacked ours | Zainab | Five scripts, one per OWASP item, all against a throwaway copy. |
| 11 | Results | Zainab | 150 stopped, 0 worked. The 2 limits need the server's secret key. |
| 12 | Seven fixes | Huzaifa | Each finding became an issue and a fix; all are closed. |
| 13 | Honest limits | Hasib | What a stolen key or a wiped server can still do, and the mitigation. |
| 14 | Who did what | All | Nine turns, each a branch and a pull request in the history. |
| 15 | Close | Hasib | Repository link, questions. |

## Likely questions

- **Why HMAC and not a digital signature?** Only the server signs and checks, so a shared
  secret is enough and much simpler. Signatures would matter if outsiders had to verify.
- **Why bcrypt and not SHA-256 for passwords?** SHA-256 is fast, so guessing is fast. bcrypt is
  slow on purpose and salted.
- **What if the attacker deletes the log too?** The triggers block it inside SQLite; deleting
  the file is noticed with the anchor kept elsewhere (`flask verify-chain --anchor`).
- **Why GCM?** It encrypts and authenticates in one step, so a changed ciphertext fails to
  decrypt instead of giving garbage.
