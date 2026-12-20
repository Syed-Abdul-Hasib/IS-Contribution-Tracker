# Report

- `report.pdf`: the final report (11 pages). Source: `report.html`.
- `attacks.md`: the full attack and defence write-up (section 6 of the report summarises it).

To rebuild the PDF after editing the HTML, from the repository root:

```bash
google-chrome --headless=new --no-pdf-header-footer --allow-file-access-from-files \
  --print-to-pdf=docs/report/report.pdf docs/report/report.html
```
