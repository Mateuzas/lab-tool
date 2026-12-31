"""`program load` for HackerOne (CONTRACTS §2.6). Made-up programs and answers, shaped like its API documentation's."""

import base64
import io
import json
import os
import shutil
import tempfile
import unittest
import urllib.parse
from unittest import mock

from bounty import cli, guard, hackerone, page, scope
from bounty.intigriti import Response
from bounty.util import BountyError, read_json, write_json

LINK = "https://hackerone.com/acme_anvils?type=team"


def asset(id_, kind, value, **kw):
    return {"id": str(id_), "type": "structured-scope", "attributes": dict(
        {"asset_type": kind, "asset_identifier": value, "eligible_for_bounty": True, "eligible_for_submission": True, "instruction": None,
         "max_severity": "critical", "updated_at": "2026-12-01T00:00:00Z"}, **kw)}


ASSETS = [asset(3, "WILDCARD", "*.acme.test"), asset(4, "URL", "https://pay.acme.test/v2", eligible_for_bounty=False, max_severity="medium", instruction="At most 3 requests per second here."),
          asset(5, "GOOGLE_PLAY_APP_ID", "com.acme.app"), asset(7, "OTHER", "forge.acme-iron.test"), asset(8, "WILDCARD", "api-*.acme.test"),
          asset(9, "CIDR", "192.0.2.0/28"), asset(11, "SOURCE_CODE", "https://git.acme-code.test/anvil"),
          asset(12, "URL", "blog.acme.test, help.acme.test", eligible_for_submission=False, instruction="Hosted elsewhere"),
          asset(13, "OTHER", "Shop floor robots", eligible_for_submission=False)]
PROGRAM = {"id": 9, "type": "program", "attributes": {
    "handle": "acme_anvils", "name": "Acme Anvils", "currency": "usd", "policy": "Send `X-Bug-Bounty: hackerone-<your H1 handle>` with every request.",
    "submission_state": "open", "state": "public_mode", "offers_bounties": True, "open_scope": True, "gold_standard_safe_harbor": True,
    "introduction": "We make anvils.", "credential_instructions": "Sign up with your alias.", "disclosure_declaration": "Standard",
    "platform_standards_exclusions": [{"platform_standard": "IDOR", "justification": "Ids are public."}], "exemplary_standards_exclusions": []},
    "relationships": {"attachments": {"data": [{"attributes": {"file_name": "guide.pdf", "content_type": "application/pdf"}},
                                               {"attributes": {"file_name": "anvil.png", "content_type": "image/png"}}]}}}
MORE = {"scope_exclusions": {"data": [{"attributes": {"category": "Dents", "details": "Small dents"}}]},
        "bounty_table": {"data": {"attributes": {}, "relationships": {"bounty_table_rows": {"data": [{"attributes": {
            "name": "Core", "description": "The shop", "low": 100, "low_minimum": 50, "critical": 5000.0, "critical_minimum": None}}]}}}},
        "updates": {"data": [{"attributes": {"title": "New anvil", "message": "Now 900 requests per second.", "created_at": "2026-12-20T00:00:00Z"}}]}}


class HackerOne(unittest.TestCase):
    def setUp(self):
        self.ws = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.ws)
        env = mock.patch.dict(os.environ, {"CLAUDECODE": "", "BOUNTY_WORKSPACE": self.ws})
        env.start()
        self.addCleanup(env.stop)
        self.seen, self.program, self.assets, self.more = [], PROGRAM, ASSETS, MORE

    def transport(self, method, url, headers):
        u = urllib.parse.urlsplit(url)
        self.seen.append((u.path.rsplit("/", 1)[1], dict(urllib.parse.parse_qsl(u.query)), headers["Authorization"]))
        name, q = self.seen[-1][:2]
        self.assertEqual(u.netloc, "api.hackerone.com")
        if name == "acme_anvils":
            body = {"data": self.program}
        elif name == "structured_scopes":   # two a page, whatever was asked for: a short page isn't the last one
            body = {"data": [x for x in self.assets if int(x["id"]) > int(q.get("filter[id__gt]", 0))][:2]}
        else:
            body = self.more.get(name)
        return Response(200, json.dumps(body).encode()) if body else Response(404, b'{"errors": []}')

    def load(self, link=LINK, as_json=False):
        out = io.StringIO()
        hackerone.load(self.ws, link, as_json, out, hackerone.Client("ada", "s3cret", transport=self.transport, sleep=lambda s: None))
        return out.getvalue()

    def profile(self):
        return read_json(os.path.join(self.ws, "programs", "hackerone-acme-anvils", "program.json"))

    def test_loads_a_program_the_guard_can_use(self):
        out, p = self.load(), self.profile()
        self.assertEqual([(e["type"], e["value"]) for e in p["scope"]["in"]],
                         [("wildcard", "*.acme.test"), ("url", "https://pay.acme.test/v2"), ("android", "com.acme.app"), ("other", "forge.acme-iron.test"),
                          ("other", "api-*.acme.test"), ("cidr", "192.0.2.0/28"), ("source", "https://git.acme-code.test/anvil")])
        self.assertEqual([(e["type"], e["value"]) for e in p["scope"]["out"]],   # one row, two addresses: both are blocked
                         [("domain", "blog.acme.test"), ("domain", "help.acme.test"), ("other", "Shop floor robots")])
        self.assertEqual(p["scope"]["in"][1]["description"], "No bounty.\nSeverity at most medium.\nAt most 3 requests per second here.")
        r = p["rules"]
        self.assertEqual((r["request_header"], r["rate_limit_rps"], r["automation"], r["safe_harbour"]), ("X-Bug-Bounty: hackerone-{username}", 3, "unknown", True))
        self.assertEqual((p["bounty"]["min"], p["bounty"]["max"], p["bounty"]["currency"], p["url"]), (50, 5000, "USD", "https://hackerone.com/acme_anvils"))
        pol = guard._policy_module().Policy(p, "ada", None, p["handle"])
        for host, path, ok in (("shop.acme.test", "/", True), ("pay.acme.test", "/v2/x", True), ("192.0.2.4", "/", True), ("com.acme.app", "/", False),
                               ("forge.acme-iron.test", "/", False), ("git.acme-code.test", "/anvil", False), ("help.acme.test", "/", False)):
            self.assertEqual(pol.scope_decision(host, "https", 443, path)[0] is None, ok, host)
        for note in ("3 of 7 targets are hosts the guard can open, 3 out of scope", "isn't listed as one: forge.acme-iron.test; api-*.acme.test\n",
                     "can block: Shop floor robots", "open it on HackerOne: guide.pdf", "(open scope)"):
            self.assertIn(note, out)
        self.assertNotIn("anvil.png", out)
        self.assertEqual([s["host"] for s in scope.from_text(p)], ["forge.acme-iron.test"])   # you can approve it with l

    def test_asks_for_every_scope_page(self):
        self.load()
        self.assertEqual([q.get("filter[id__gt]") for name, q, _ in self.seen if name == "structured_scopes"], [None, "4", "7", "9", "12", "13"])
        self.assertEqual({auth for *_, auth in self.seen}, {"Basic " + base64.b64encode(b"ada:s3cret").decode()})
        with mock.patch.object(hackerone.Client, "read", return_value={"data": ASSETS[:1]}), self.assertRaises(BountyError) as e:
            hackerone.Client("a", "b").scopes("/x/")   # an ignored filter must not loop forever
        self.assertIn("repeats itself", e.exception.message)

    def test_the_page_is_the_apis_text(self):
        self.load()
        out = io.StringIO()
        page.run(self.ws, "hackerone-acme-anvils", out=out)
        for part in ("We make anvils.", "Sign up with your alias.", "Dents: Small dents", "IDOR: Ids are public.", "Core: low 50–100, critical 5000 USD\nThe shop",
                     "guide.pdf", "# Disclosure\nStandard", "# Update 2026-12-20: New anvil", "complete"):
            self.assertEqual(out.getvalue().count(part), 1, part)
        with self.assertRaises(BountyError) as e:
            page.run(self.ws, "hackerone-acme-anvils", save=True, stdin=io.StringIO("x"), out=out)
        self.assertIn("HackerOne's API has the whole page", e.exception.message)

    def test_a_small_program(self):
        self.program = {"id": 9, "attributes": {"handle": "acme_anvils", "name": "Acme Anvils", "submission_state": "open", "policy": "Be kind."}}
        self.assets, self.more = ASSETS[:1], {}
        got = json.loads(self.load(as_json=True))
        self.assertEqual((got["handle"], got["enforced"], got["notes"]), ("hackerone-acme-anvils", 1, []))
        self.assertEqual((self.profile()["bounty"]["max"], self.profile()["rules"]["safe_harbour"]), (None, None))

    def test_a_missing_scope_list_saves_nothing(self):
        self.assets = None
        with mock.patch.object(hackerone.Client, "scopes", side_effect=BountyError("api", "HackerOne answered HTTP 404", 3)), self.assertRaises(BountyError):
            self.load()
        self.assertIsNone(self.profile())

    def test_refuses_what_it_cannot_load(self):
        for link in ("https://hackerone.com.evil.test/acme", "https://hackerone.com/reports/123", "https://hackerone.com/", "http://hackerone.com/a b"):
            self.assertIsNone(hackerone.LINK.match(link), link)
        for link in ("hackerone.com/acme", "https://hackerone.com/acme/policy_scopes", "https://www.hackerone.com/acme/?type=team"):
            self.assertEqual(hackerone.LINK.match(link)[1], "acme", link)
        with self.assertRaises(BountyError) as e:
            self.program = None
            self.load()
        self.assertIn("no program acme_anvils", e.exception.message)
        with mock.patch.dict(os.environ, {"CLAUDECODE": "1"}), self.assertRaises(BountyError):
            self.load()

    def test_a_paused_program_you_loaded_is_not_activated(self):
        self.load()
        self.program = dict(PROGRAM, attributes=dict(PROGRAM["attributes"], submission_state="paused"))
        with self.assertRaises(BountyError) as e:
            self.load()
        self.assertIn("Acme Anvils isn't open on HackerOne (paused)", e.exception.message)
        self.assertEqual(self.profile()["status"], "suspended")
        with mock.patch.dict(os.environ, {"HACKERONE_USERNAME": "ada"}), self.assertRaises(BountyError) as e:
            guard.program_use(self.ws, "hackerone-acme-anvils", out=io.StringIO())
        self.assertIn("isn't open on HackerOne", e.exception.message)

    def test_the_link_picks_the_platform_and_its_own_key(self):
        with mock.patch.dict(os.environ, {"BUGCROWD_TOKEN": "Token a:b"}):
            for k in ("HACKERONE_TOKEN", "HACKERONE_USERNAME"):
                os.environ.pop(k, None)
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                self.assertEqual(cli.main(["program", "load", LINK]), 2)
        self.assertIn("HACKERONE_TOKEN not set (run via scripts/secrets.sh exec hackerone", err.getvalue())
        with mock.patch.dict(os.environ, {"HACKERONE_TOKEN": "s3cret"}):
            self.assertEqual(cli._scrub("bad s3cret"), "bad ***")

    def test_the_guard_gets_your_hackerone_name(self):
        self.load()
        with mock.patch.dict(os.environ, {"INTIGRITI_USERNAME": "ada-inti"}), self.assertRaises(BountyError) as e:
            os.environ.pop("HACKERONE_USERNAME", None)
            guard.program_use(self.ws, "hackerone-acme-anvils", out=io.StringIO())
        self.assertEqual((e.exception.exit_code, "exec hackerone" in e.exception.message), (2, True))
        write_json(os.path.join(self.ws, "programs", "intigriti-x", "program.json"), dict(self.profile(), handle="intigriti-x", platform="intigriti"))
        with open(os.path.join(self.ws, "active"), "w") as f:
            f.write("hackerone-acme-anvils\n")
        with mock.patch.dict(os.environ), self.assertRaises(BountyError) as e:   # the guard would keep the HackerOne name
            os.environ.pop("INTIGRITI_USERNAME", None)
            guard.program_use(self.ws, "intigriti-x", out=io.StringIO())
        self.assertEqual(e.exception.exit_code, 2)


if __name__ == "__main__":
    unittest.main()
