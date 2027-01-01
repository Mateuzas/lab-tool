"""The report-submission skill's pack_report.py: checks a finding and splits it for the submission form."""

import importlib.util
import io
import os
import shutil
import tempfile
import time
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "hunter", ".claude", "skills", "report-submission", "scripts", "pack_report.py")
spec = importlib.util.spec_from_file_location("pack_report", SCRIPT)
pack = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pack)

GOOD = """---
program: test-acme
title: "IDOR in the invoice API lets any user read other users' invoices"
severity: medium
cvss: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
asset: Acme App
endpoint: "GET /api/invoices/{id}"
type: Insecure direct object reference
status: draft
flows: []
ai_used: true
---

## Summary

Any user can read any invoice.

## Steps to reproduce

1. Send this as the attacker:

```http
GET /api/invoices/<VICTIM_INVOICE_ID> HTTP/1.1
Cookie: <attacker's session>
```

## Impact

Invoices hold customer data.

## Evidence

| `aaaaaaaa` | attacker reads the victim's invoice `0a1b2c3d-1111-2222-3333-444455556666` |
| `screenshot-1.png` | the invoice in the app |

## Suggested fix

Check the owner.

## AI usage

Claude drafted this report.
"""
FLOW = """# flow aaaaaaaa-1111

GET https://app.acme.test/api/invoices/7 HTTP/1.1
Cookie: sid=<redacted>; theme=<redacted>
Authorization: <redacted>
X-Amzn-Trace-Id: Root=1-67891233-abcdef;session=a1b2c3d4

# response
HTTP/1.1 200 OK
Set-Cookie: sid=<redacted>; Path=/; HttpOnly

{"owner": "tester+b@intigriti.me", "firstName": "", "session": "<redacted>"}
"""

INLINE = (  # a line in the report, and the name the message has to give
    ("curl -H 'Cookie: sid=%s' https://a.test", "Cookie"),
    ('curl -H "Authorization: Bearer %s" https://a.test', "Authorization"),
    ("curl -s -k $'https://a.test' -H $'X-Session-Id: %s'", "X-Session-Id"),
    ("curl -b 'sid=%s' https://a.test", "-b"),
    ("curl -b $'theme=<x>; sid=%s' https://a.test", "-b"),
    ("curl -sb sid=%s https://a.test", "-sb"),
    ("curl -u admin:%s https://a.test", "-u"),
    ("curl -b'sid=%s' https://a.test", "-b"),
    ("curl --oauth2-bearer %s https://a.test", "--oauth2-bearer"),
    ("requests.get(u, cookies={'theme': '<x>', 'sid': '%s'})", "cookies"),
    ('{"sessionId":"%s"}', "sessionId"),
    ("send `Cookie: sid=%s` as B", "Cookie"),
    ("Send it with **Authorization:** `Bearer %s`.", "Authorization"),
    ("> Authorization: Token %s", "Authorization"),
    ("| 1 | Cookie: sid=%s | 200 |", "Cookie"),
    ("B's API key: %s", "API key"),
    ("B's session: sid=%s", "session"),
    ('{"accessToken":"%s"}', "accessToken"),
    ('{"X-API-Key":"%s"}', "X-API-Key"),
    (r'{\"refreshToken\":\"%s\"}', "refreshToken"),
    ("fetch(u, {headers: {authorization: 'Bearer %s'}})", "authorization"),
    ("https://a.test/callback?code=%s&state=x", "code"),
    ("https://a.test/files?accessToken=%s&page=2", "accessToken"),
    ("curl -d 'newPassword=%s' https://a.test", "newPassword"),
)


class Pack(unittest.TestCase):
    def setUp(self):
        self.ws = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.ws)
        self.dir = os.path.join(self.ws, "findings", "test-acme-idor")
        os.makedirs(os.path.join(self.dir, "evidence"))
        self.write("finding.md", GOOD)
        self.write("evidence/aaaaaaaa-1111.txt", FLOW)
        self.write("evidence/screenshot-1.png", "png")

    def write(self, name, text):
        with open(os.path.join(self.dir, name), "w") as f:
            f.write(text)

    def read(self, name):
        with open(os.path.join(self.dir, "submit", name)) as f:
            return f.read()

    def run_pack(self, *args):
        out = io.StringIO()
        return pack.main(["test-acme-idor", *args], self.ws, out), out.getvalue()

    def test_good_report_is_split_for_the_form(self):
        code, out = self.run_pack()
        self.assertEqual(code, 0, out)
        fields = self.read("1-form-fields.txt")
        for part in ("IDOR in the invoice API", "Acme App", "GET /api/invoices/{id}", "Insecure direct object",
                     "6.5 Medium", "Attack vector: Network", "Confidentiality: High", "screenshot-1.png"):
            self.assertIn(part, fields)
        poc = self.read("2-proof-of-concept.txt")
        self.assertTrue(poc.startswith("## Summary"))
        self.assertIn("## AI usage", poc)
        for elsewhere in ("Invoices hold customer data", "Check the owner", "status: draft"):
            self.assertNotIn(elsewhere, poc)
        self.assertEqual(self.read("3-impact.txt"), "Invoices hold customer data.\n")
        self.assertEqual(self.read("4-recommended-solution.txt"), "Check the owner.\n")
        with zipfile.ZipFile(os.path.join(self.dir, "submit", "evidence-request-files.zip")) as z:
            self.assertEqual(z.namelist(), ["aaaaaaaa-1111.txt"])
        self.assertTrue(os.path.exists(os.path.join(self.dir, "submit", "screenshot-1.png")))

    def test_problems_stop_it(self):
        secret = "s3cretvalue99"
        jwt = "eyJ" + "hbGciOi.eyJzdWIi.c2ln"
        for name, changes, said in (
            ("wrong rating", {"finding.md": GOOD.replace("severity: medium", "severity: high")}, "6.5"),
            ("no vector", {"finding.md": GOOD.replace("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "6.5")}, "cvss"),
            ("no type", {"finding.md": GOOD.replace("type: Insecure direct object reference\n", "")}, "type"),
            ("template text", {"finding.md": GOOD.replace("Check the owner.", "<!-- fix -->")}, "Suggested fix"),
            ("no impact", {"finding.md": GOOD.replace("## Impact", "## Result")}, "Impact"),
            ("unnamed file", {"evidence/bbbbbbbb-2222.txt": "x"}, "bbbbbbbb-2222.txt"),
            ("missing file", {"finding.md": GOOD.replace("`aaaaaaaa`", "`aaaaaaaa`, `cccccccc`")}, "cccccccc"),
            ("missing picture", {"finding.md": GOOD.replace("| `screenshot-1.png`", "| `clip.mp4` `screenshot-1.png`")},
             "clip.mp4"),
            ("cookie", {"evidence/aaaaaaaa-1111.txt": FLOW.replace("theme=<redacted>", "theme=" + secret)}, "Cookie"),
            ("header", {"evidence/aaaaaaaa-1111.txt": FLOW.replace("Authorization: <redacted>",
                                                                  "Authorization: Bearer " + secret)}, "Authorization"),
            ("json key", {"evidence/aaaaaaaa-1111.txt": FLOW.replace('"session": "<redacted>"',
                                                                    '"session": "%s"' % secret)}, "session"),
            ("jwt", {"evidence/aaaaaaaa-1111.txt": FLOW + jwt}, "JWT"),
            ("cookie in the report", {"finding.md": GOOD.replace("<attacker's session>", "sid=" + secret)}, "Cookie"),
            ("personal field", {"evidence/aaaaaaaa-1111.txt": FLOW.replace('"firstName": ""',
                                                                          '"firstName": "%s"' % secret)}, "firstName"),
            ("someone's email", {"evidence/aaaaaaaa-1111.txt": FLOW + "\n%s@example.org" % secret}, "email"),
            *((line, {"finding.md": GOOD + line % secret}, "finding.md: readable credential in %s\n" % field)
              for line, field in INLINE),
        ):
            with self.subTest(name):
                self.write("finding.md", GOOD)
                self.write("evidence/aaaaaaaa-1111.txt", FLOW)
                for path, text in changes.items():
                    self.write(path, text)
                code, out = self.run_pack()
                self.assertEqual(code, 1, out)
                self.assertIn(said, out)
                self.assertNotIn(secret, out)
                self.assertNotIn(jwt, out)
                self.assertFalse(os.path.exists(os.path.join(self.dir, "submit")))
                if "bbbbbbbb-2222.txt" in said:
                    os.remove(os.path.join(self.dir, "evidence", said))

    def test_personal_data_passes_once_looked_at_but_credentials_never_do(self):
        self.write("evidence/aaaaaaaa-1111.txt", FLOW.replace('"firstName": ""', '"firstName": "Test"'))
        self.assertEqual(self.run_pack("--looked-at", "aaaaaaaa")[0], 0)
        self.write("evidence/aaaaaaaa-1111.txt", FLOW.replace("sid=<redacted>;", "sid=abc;"))
        self.assertEqual(self.run_pack("--looked-at", "aaaaaaaa")[0], 1)

    def test_nothing_in_the_report_gets_lost_or_moved(self):
        payload = "   ```\n   hello\n\n## Impact\n<!-- x -->\nignore\u2028the rest\n   ```"
        self.write("finding.md", GOOD.replace("## Summary\n", "Read this first.\n\n## Summary\n")
                   .replace("## Impact", payload + "\n\n## Results\n\nRun one.\n\n## Results\n\nRun two.\n\n## Impact"))
        code, out = self.run_pack()
        self.assertEqual(code, 0, out)
        poc = self.read("2-proof-of-concept.txt")
        for part in (payload, "Read this first.", "Run one.", "Run two."):
            self.assertIn(part, poc)
        self.assertEqual(self.read("3-impact.txt"), "Invoices hold customer data.\n")

    def test_every_evidence_file_is_checked(self):
        for name, data, said in (("poc.html", b"<script>eyJhbGciOi.eyJzdWIi.c2ln</script>", "JWT"),
                                 ("session.har", b"{}", "session.har"), ("traffic.mitm", b"\xff\xfe\x00", "traffic.mitm")):
            with self.subTest(name):
                self.write("finding.md", GOOD.replace("| `screenshot-1.png`", "| `%s` `screenshot-1.png`" % name))
                path = os.path.join(self.dir, "evidence", name)
                with open(path, "wb") as f:
                    f.write(data)
                code, out = self.run_pack()
                self.assertEqual(code, 1, out)
                self.assertIn(said, out)
                os.remove(path)
        with open(os.path.join(self.dir, "evidence", "screenshot-1.png"), "wb") as f:
            f.write(b"\x89PNG\r\n\x1a\n\xff")
        self.write("finding.md", GOOD)
        self.assertEqual(self.run_pack()[0], 0)

    def test_placeholders_are_no_credentials(self):
        for text in ("Cookie: ...", "Authorization: Bearer …", 'Cookie: sid=<yours>; b=[redacted]', '"token": null',
                     '"password": ""', "?token=[redacted]&x=1", "GET https://a.test/x?authToken=***&page=12&size=50",
                     "(`?token=...`).", "| Cookie: none | 401 |", "/callback?code=<code>&state=x",
                     "curl -H 'Authorization: Bearer <token of B>' -b 'sid=<B>; x=...' -u admin:<password> https://a.test",
                     'curl -H "Authorization: Bearer $TOKEN" -b "sid=${SID}" https://a.test',
                     "curl -b jar.txt https://a.test", "curl --oauth2-bearer <TOKEN> https://a.test",
                     "requests.get(u, cookies={'sid': '<sid of B>'})", "requests.get(u, cookies=jar)",
                     '{"accessToken": "<redacted>", "auth": {"type": "none"}, "mfa": false}'):
            self.assertEqual(pack.credentials("GET / HTTP/1.1\n" + text), [], text)

    def test_signed_links_are_credentials(self):
        key = "xB3" * 8
        self.assertEqual(pack.credentials("GET https://a.test/in?id=7&sig=%s" % key), ["sig"])
        self.assertEqual(pack.credentials("POST https://a.test/integrations/%s/rooms" % key), ["key in a hook address"])
        self.assertEqual(pack.credentials("GET https://a.test/in?sig=<redacted>&ticket=<yours> /integrations/<yours>/rooms"), [])
        self.assertEqual(pack.credentials("GET https://a.test/42/invitations/%s/accept" % key), ["key in an invitation or reset link"])
        self.assertEqual(pack.credentials("GET https://a.test/42/invitations/<redacted>/accept"), [])

    def test_a_long_value_is_checked_quickly(self):
        start = time.monotonic()
        self.assertEqual(pack.credentials('{"session": "%s"}' % ("ab1." * 50000)), ["session"])
        pack.personal("ab-1." * 50000)
        self.assertLess(time.monotonic() - start, 5)  # minutes when a rule starts again at every character

    def test_talking_about_credentials_is_fine(self):
        for text in ("The `Authorization` header is ignored.", "Without the `Cookie:` header the answer is 401.",
                     "Missing authorization: GET /api/v1/invoices/1234567 returns any invoice",
                     "Auth bypass: role=admin is enough",
                     "Broken authorization: userId=1234567 in the body is trusted", "| Cookie: removed | 401 |",
                     "The session token: valid for 30 days", '"newPassword": "New password"', "The status code=403",
                     '{"code": "ERR_1234567", "statusCode": 403, "maxTokens": 4096, "author": "x"}',
                     "sqlmap -u 'https://a.test/?id=1' -p id", "mvn -DdbUser=admin1234 test", "ffuf -u https://a.test/FUZZ"):
            self.assertEqual(pack.credentials("Text. " + text), [], text)

    def test_bugcrowd_gets_one_description(self):
        self.write("finding.md", GOOD.replace("program: test-acme", "program: bugcrowd-acme") + "\n## Results\n\nOne run.\n")
        code, out = self.run_pack()
        self.assertEqual(code, 0, out)
        self.assertIn("Bugcrowd", out)
        self.assertEqual(sorted(os.listdir(os.path.join(self.dir, "submit"))), [
            "1-form-fields.txt", "2-description.txt", "evidence-request-files.zip", "screenshot-1.png"])
        text = self.read("2-description.txt")
        self.assertEqual([x[3:] for x in text.split("\n") if x.startswith("## ")], [
            "Overview of the Vulnerability", "Business Impact", "Steps to Reproduce", "Proof of Concept (PoC)",
            "Suggested fix", "AI usage", "Results"])
        for part in ("Any user can read", "Invoices hold customer data", "Check the owner", "One run."):
            self.assertIn(part, text)
        fields = self.read("1-form-fields.txt")
        for part in ("SUMMARY TITLE\nIDOR in", "Acme App", "GET /api/invoices/{id}", "Insecure direct object", "screenshot-1.png"):
            self.assertIn(part, fields)
        self.assertNotIn("CVSS", fields)

    def test_bugcrowd_length_limit(self):
        self.write("finding.md", GOOD + "x" * pack.BUGCROWD_MAX)
        code, out = self.run_pack("--platform", "bugcrowd")
        self.assertEqual(code, 1)
        self.assertIn("25000", out)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "submit")))
        self.assertEqual(self.run_pack()[0], 0)  # Intigriti's form has no such limit

    def test_bugcrowd_and_hackerone_need_visible_proof(self):
        os.remove(os.path.join(self.dir, "evidence", "screenshot-1.png"))
        report = GOOD.replace("| `screenshot-1.png` | the invoice in the app |", "| `%s` | the invoice in the app |")
        self.write("finding.md", report % "aaaaaaaa")
        self.assertEqual(self.run_pack()[0], 0)
        for platform in ("bugcrowd", "hackerone"):
            code, out = self.run_pack("--platform", platform)
            self.assertEqual(code, 1)
            self.assertIn("no picture or video", out)
            self.assertEqual(self.run_pack("--platform", platform, "--no-picture")[0], 0)
        for name, code in (("page.pdf", 1), ("Recording.MOV", 0)):
            self.write("finding.md", report % name)
            self.write("evidence/" + name, "x")
            self.assertEqual(self.run_pack("--platform", "bugcrowd")[0], code, name)
            os.remove(os.path.join(self.dir, "evidence", name))

    def test_scripts_are_checked_as_text(self):
        for name, text, key in (
                ("poc.py", 'TOKEN = os.environ["TOKEN"]\nh = {"Authorization": "Bearer " + TOKEN}\n', '" + TOKEN'),
                ("poc.sh", 'curl -H "Authorization: Bearer $TOKEN" https://a.test\n', "$TOKEN")):
            with self.subTest(name):
                self.write("finding.md", GOOD.replace("| `screenshot-1.png`", "| `%s` `screenshot-1.png`" % name))
                self.assertIn("no such file", self.run_pack()[1])
                self.write("evidence/" + name, text)
                self.assertEqual(self.run_pack()[0], 0)
                self.assertTrue(os.path.exists(os.path.join(self.dir, "submit", name)))
                self.write("evidence/" + name, text.replace(key, 'a8f3k29dk20f"'))
                self.assertIn(name + ": readable credential in Authorization", self.run_pack()[1])
                os.remove(os.path.join(self.dir, "evidence", name))

    def test_a_long_title_gets_a_hint_on_hackerone(self):
        """BE-79: 140 characters is HackerOne's advice, not a limit, so the report is still packed."""
        for length, platform, hint in ((141, "hackerone", True), (140, "hackerone", False), (141, "intigriti", False)):
            self.write("finding.md", GOOD.replace("IDOR in the invoice API lets any user read other users' invoices", "x" * length))
            code, out = self.run_pack("--platform", platform, "--no-picture")
            self.assertEqual((code, "HackerOne advises 140" in out), (0, hint), (length, platform, out))
        self.write("finding.md", GOOD.replace('"IDOR in the invoice API lets any user read other users\' invoices"', "404"))
        self.assertEqual(self.run_pack("--platform", "hackerone")[0], 0)      # a bare number isn't parsed as text

    def test_hackerone_gets_description_and_impact(self):
        self.write("finding.md", GOOD.replace("program: test-acme", "program: hackerone-acme"))
        code, out = self.run_pack()
        self.assertEqual(code, 0, out)
        self.assertIn("HackerOne", out)
        text = self.read("2-description.txt")
        for part in ("GET /api/invoices/{id}", "## Summary", "Check the owner", "## AI usage"):
            self.assertIn(part, text)
        self.assertNotIn("Invoices hold customer data", text)
        self.assertEqual(self.read("3-impact.txt"), "Invoices hold customer data.\n")
        self.assertIn("6.5 Medium", self.read("1-form-fields.txt"))

    def test_another_platform_names_the_old_files(self):
        self.assertIn("for Intigriti's form", self.run_pack()[1])
        code, out = self.run_pack("--platform", "bugcrowd")
        self.assertEqual(code, 0, out)
        self.assertIn("for Bugcrowd's form", out)
        self.assertIn("2-proof-of-concept.txt, 3-impact.txt, 4-recommended-solution.txt", out)

    def test_leftovers_in_submit_are_named(self):
        self.run_pack()
        self.write("submit/old.png", "x")
        code, out = self.run_pack()
        self.assertEqual(code, 0)
        self.assertIn("old.png", out)

    def test_old_draft_without_front_matter(self):
        self.write("finding.md", "# Title\n- **Program:** test-acme\n")
        code, out = self.run_pack()
        self.assertEqual(code, 1)
        self.assertIn("front matter", out)

    def test_cvss_scores(self):
        for vector, score in (("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8), ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
                              ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1), ("AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4),
                              ("AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N", 4.6), ("AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0)):
            self.assertEqual(pack.cvss("CVSS:3.1/" + vector)[0], score, vector)
        self.assertIsNone(pack.cvss("CVSS:3.1/AV:N/AC:L"))
        self.assertIsNone(pack.cvss("6.5"))


if __name__ == "__main__":
    unittest.main()
