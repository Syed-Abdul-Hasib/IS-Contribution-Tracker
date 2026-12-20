"""A05:2025 Injection (part 2): stored XSS and template injection.

Run from the repo root:   python attacks/03_xss.py
"""
from html.parser import HTMLParser

from jinja2 import Template
from markupsafe import escape

from common import Lab, Report

lab = Lab()
r = Report("A05:2025 Injection: stored XSS and template injection", "A05-XSS")

PAYLOADS = [
    "<script>alert('XSS-1')</script>",
    "<img src=x onerror=alert('XSS-2')>",
    "\"><svg/onload=alert('XSS-3')>",
    "<a href=\"javascript:alert('XSS-4')\">click me</a>",
    "'><iframe src=//evil.example></iframe>",
]


class Scanner(HTMLParser):
    """Counts the things an injected script would need: script tags, on* handlers,
    iframes and javascript: links."""

    def __init__(self):
        super().__init__()
        self.scripts = self.handlers = self.frames = self.js_links = 0

    def handle_starttag(self, tag, attrs):
        self.scripts += tag == "script"
        self.frames += tag in ("iframe", "object", "embed")
        for name, value in attrs:
            self.handlers += name.lower().startswith("on")
            self.js_links += (value or "").strip().lower().startswith("javascript:")


def scan(html):
    scanner = Scanner()
    scanner.feed(html)
    return scanner


# ---------------------------------------------------------------- before
r.section("Control experiment: the same payload with template escaping switched off")
unsafe = Template("<p>{{ summary }}</p>", autoescape=False).render(summary=PAYLOADS[0])
r.before(f"Naive page: {unsafe}",
         "-> a real <script> element reaches the browser and runs in every viewer's session.")
safe = Template("<p>{{ summary }}</p>", autoescape=True).render(summary=PAYLOADS[0])
r.info(f"Same payload, escaping on: {safe}")

# ------------------------------------------------ plant the payloads
r.section("1. Planting payloads as the attacker (alice, a member of group 1)")
alice, bob, leader = lab.browser("alice"), lab.browser("bob"), lab.browser("leader")
instructor = lab.browser("instructor")
planted = []
planted_ids = []
for index, payload in enumerate(PAYLOADS):
    response = lab.log_work(alice, 1, 1, payload[:200], "note " + payload)
    planted.append(response.status_code == 302)
    planted_ids.append(lab.sql("SELECT MAX(id) FROM contributions")[0][0])
r.check(f"{len(PAYLOADS)} contributions with script payloads in summary and note were saved",
        all(planted), "the app accepts the text, it just must never run it")

for payload in PAYLOADS[:3]:  # the leader plants payloads in task fields
    leader.post("/groups/1/tasks/assign", {
        "title": payload[:120], "description": payload, "points": "2",
        "assigned_to": str(lab.ids["user_bob"]),
    })
boss = lab.browser("boss")
boss.post("/groups/create", {"name": PAYLOADS[1]})   # a group named with a payload

# the evidence file name is attacker controlled too
evil_name = "\"><img src=x onerror=alert('FILE')>.txt"
lab.log_work(alice, 1, 1, "file name attack", "", (evil_name, b"harmless text"))

# ------------------------------------------------ look at what victims get
r.section("2. What each victim's browser receives")
victims = {"bob (member)": bob, "leader": leader, "instructor": instructor, "alice (author)": alice}
pages = {}
for who, browser in victims.items():
    for url in ["/", "/groups/1"] + [f"/groups/1/contributions/{i}" for i in planted_ids]:
        response = browser.get(url)
        if response.status_code == 200:
            pages[(who, url)] = response.get_data(as_text=True)

r.info(f"{len(pages)} pages fetched across 4 victims")
bad = {key: scan(html) for key, html in pages.items()}
total_scripts = sum(s.scripts for s in bad.values())
total_handlers = sum(s.handlers for s in bad.values())
total_frames = sum(s.frames for s in bad.values())
total_js = sum(s.js_links for s in bad.values())
r.check("No <script> element on any page", total_scripts == 0, f"found {total_scripts}")
r.check("No onerror / onload / onclick style attribute on any page", total_handlers == 0,
        f"found {total_handlers}")
r.check("No <iframe>, <object> or <embed> on any page", total_frames == 0, f"found {total_frames}")
r.check("No javascript: link on any page", total_js == 0, f"found {total_js}")

raw_leaks = [(key, p) for key, html in pages.items() for p in PAYLOADS if p in html]
r.check("No payload appears in a page in its raw, unescaped form", not raw_leaks,
        f"raw copies found: {len(raw_leaks)}")

for number, payload in enumerate(PAYLOADS):
    page = pages[("bob (member)", f"/groups/1/contributions/{planted_ids[number]}")]
    r.check(f"Payload {number + 1} in a summary is shown as visible text, escaped",
            str(escape(payload)) in page and payload not in page)
r.info("Escaped form in the page: " + str(escape(PAYLOADS[1])))

for number, payload in enumerate(PAYLOADS):
    page = pages[("alice (author)", f"/groups/1/contributions/{planted_ids[number]}")]
    note = "note " + payload
    r.check(f"Payload {number + 1} in the author's private note is escaped too",
            note not in page and str(escape(note)) in page)

group_page = pages[("bob (member)", "/groups/1")]
r.check("Task title and description planted by the leader are escaped on the group page",
        PAYLOADS[0] not in group_page and str(escape(PAYLOADS[0])) in group_page)
dashboard = boss.get("/").get_data(as_text=True)
r.check("A group named with a payload is escaped on the dashboard",
        PAYLOADS[1] not in dashboard and str(escape(PAYLOADS[1])) in dashboard)

# ------------------------------------------------- the second layer
r.section("3. Second layer: browser rules sent with every page")
headers = bob.get("/groups/1").headers
csp = headers.get("Content-Security-Policy", "")
r.check("Content-Security-Policy is set", bool(csp), csp)
r.check("Inline scripts are not allowed (default-src 'self', no 'unsafe-inline')",
        "default-src 'self'" in csp and "unsafe-inline" not in csp and "script-src *" not in csp)
r.check("Pages cannot be framed (X-Frame-Options: DENY, frame-ancestors 'none')",
        headers.get("X-Frame-Options") == "DENY" and "frame-ancestors 'none'" in csp)
r.check("X-Content-Type-Options: nosniff",
        headers.get("X-Content-Type-Options") == "nosniff")
r.check("Private pages are not cached (Cache-Control: no-store)",
        headers.get("Cache-Control") == "no-store")

# ------------------------------------------------ hostile files
r.section("4. Hostile files and file names")
for name, content, text in [
    ("evil.html", b"<script>alert(1)</script>", "an .html file"),
    ("evil.svg", b"<svg onload=alert(1)>", "an .svg file"),
    ("evil.exe", b"MZ\x90\x00", "an .exe file"),
    ("evil.php", b"<?php system($_GET['c']); ?>", "a .php file"),
]:
    response = lab.log_work(alice, 1, 1, "upload test", "", (name, content))
    r.check(f"Upload {text}: refused", response.status_code == 400, f"status {response.status_code}")

response = lab.log_work(alice, 1, 1, "disguised", "", ("report.txt", b"%PDF-1.4 not really"))
r.check("A .pdf-looking file renamed .txt is stored but served as plain text",
        response.status_code == 302)
response = lab.log_work(alice, 1, 1, "disguised png", "", ("photo.png", b"<script>alert(1)</script>"))
r.check("A script renamed to .png is refused (contents do not match)", response.status_code == 400,
        f"status {response.status_code}")

response = lab.log_work(alice, 1, 1, "html in txt", "", ("notes.txt", b"<html><script>alert('F')</script></html>"))
file_id = lab.sql("SELECT MAX(id) FROM evidence_files")[0][0]
download = bob.get(f"/groups/1/evidence/{file_id}")
r.check("An HTML document uploaded as .txt downloads as an attachment, as text/plain",
        download.status_code == 200
        and download.headers.get("Content-Disposition", "").startswith("attachment")
        and download.headers.get("Content-Type", "").startswith("text/plain")
        and download.headers.get("X-Content-Type-Options") == "nosniff",
        f"{download.headers.get('Content-Type')}; {download.headers.get('Content-Disposition')}")
names = [row[0] for row in lab.sql("SELECT original_name FROM evidence_files")]
r.check("The attacker's file name was cleaned before it was stored",
        all("<" not in name and ">" not in name and '"' not in name for name in names),
        f"stored as: {[n for n in names if 'onerror' in n or 'img' in n]}")
r.check("Files are stored under random names, not the uploaded name",
        all(len(n) == 32 and n.isalnum() for n in lab.stored_names()))

# ------------------------------------------------ template injection
r.section("5. Template injection (server-side)")
for payload in ("{{7*7}}", "{{config.SECRET_KEY}}", "{% for x in ().__class__.__mro__ %}{{x}}{% endfor %}"):
    lab.log_work(alice, 1, 1, payload, "")
    newest = lab.sql("SELECT MAX(id) FROM contributions")[0][0]
    page = alice.get(f"/groups/1/contributions/{newest}").get_data(as_text=True)
    r.check(f"Summary {payload!r} is printed literally, not evaluated",
            str(escape(payload)) in page and '<p class="summary">49</p>' not in page
            and "SECRET_KEY" not in page.replace(str(escape(payload)), ""))

raise SystemExit(r.summary())
