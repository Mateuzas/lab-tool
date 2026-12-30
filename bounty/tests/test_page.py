"""`program page` (CONTRACTS §2.4): the pasted program page, its date and what's missing. Made-up program."""

import datetime
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from bounty import cli, page, show
from bounty.intigriti import Response
from bounty.util import BountyError, append_jsonl, iso, read_json, utcnow, write_json

# laid out like a copied page: excluded assets carry an "Out of scope" label above the real headings
TOP = "Detail\nDescription\nWe make anvils.\nBounties\nRules of engagement\nBe nice.\nAssets\nstatus.acme.test\nOut of scope\n"
REST = "In scope\nThe anvil API.\nOut of scope\nKnown issues\nSeverity assessment\nFAQ\nHow do I sign up?\nActivity\n"

STATS = ("Overall stats\nsubmissions received\n1,414\naverage payout\n€578\naccepted submissions\n112\ntotal payouts\n€53,143\n"
         "Activity\nada\ncreated a submission\n12/30\nacme\nclosed a submission\n12/30\nbob\ncreated a submission\n12/27\n")
HTML = ("<html><head><title>x</title></head><body><nav><h3>FAQ</h3>menu</nav><main><lib-box><div>Description</div><p>We make <b>anvils</b>"
        " &amp; more.</p></lib-box><script>var a='</div>'</script><button>Follow</button><div>Rules of engagement</div><div>In scope</div>"
        "<ul><li>api.acme.test</li></ul><div>Out of scope</div><div>Severity assessment</div><div>Bounties</div><div>FAQ</div>"
        "<div>Researchers</div><div>last contributors</div><div>carol</div>"
        + "".join("<div>%s</div>" % x.replace("ed a", "ed </span><span> a") for x in STATS.split("\n")) + "</main><footer>Useful links</footer></body></html>")


class Page(unittest.TestCase):
    def setUp(self):
        self.ws = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.ws)
        env = mock.patch.dict(os.environ, {"CLAUDECODE": "", "BOUNTY_WORKSPACE": self.ws})
        env.start()
        self.addCleanup(env.stop)
        self.profile({"handle": "test-acme", "name": "Acme", "platform": "intigriti", "status": "open", "detail": "ok",
                      "synced_at": "2026-12-30T10:00:00Z",
                      "scope": {"version": "s1", "in": [{"type": "url", "value": "api.acme.test", "tier": "tier-1",
                                                         "description": "The \x1b[31manvil API"}],
                                "out": [{"type": "url", "value": "status.acme.test"}]},
                      "rules": {"version": "r1", "rate_limit_rps": 2, "automation": "allowed",
                                "ai_use": "allowed-disclosed", "text": "Be nice."}})
        self.profile({"handle": "manual-friend", "name": "Friend", "platform": "manual"})

    def profile(self, p):
        write_json(os.path.join(self.ws, "programs", p["handle"], "program.json"), p)

    def run_page(self, text=None, handle="test-acme", **kw):
        out = io.StringIO()
        page.run(self.ws, handle, save=text is not None, stdin=io.StringIO(text or ""), out=out, **kw)
        return out.getvalue()

    def test_missing_parts(self):
        self.assertEqual(page.missing(TOP + REST), [])
        self.assertEqual(page.missing(TOP), ["In scope", "Out of scope", "Severity assessment", "FAQ", "Activity"])
        self.assertEqual(page.missing("## FAQ:\r\n**Activity**"), list(page.PARTS[:6]))
        self.assertEqual(page.missing(""), list(page.PARTS))

    def test_prints_every_saved_part_and_names_the_rest(self):
        before = self.run_page()
        for part in ("NOT SAVED", "2026-12-30T10:00:00Z", "api.acme.test (tier-1)\nThe [31manvil API",
                     "out url status.acme.test", "Be nice."):
            self.assertIn(part, before)
        self.assertNotIn("\x1b", before)
        self.assertIn("not in it: Activity", self.run_page(TOP + REST.replace("Activity\n", "")))
        self.assertIn("complete", self.run_page(TOP + REST))
        after = self.run_page()
        self.assertIn("How do I sign up?", after)
        self.assertNotIn("OLDER", after)

    def test_older_than_the_rules(self):
        self.run_page(TOP + REST)
        p = read_json(os.path.join(self.ws, "programs", "test-acme", "program.json"))
        p["rules"]["version"] = "r2"
        self.profile(p)
        self.assertIn("OLDER", self.run_page())
        self.assertTrue(json.loads(self.run_page(as_json=True))["outdated"])

    def test_program_show_and_rank_say_it(self):
        def shown(handle):
            out = io.StringIO()
            show.show(self.ws, handle, out=out)
            return out.getvalue()
        self.assertIn("page: NOT SAVED", shown("test-acme"))
        self.run_page(TOP + REST)
        self.assertIn("complete", shown("test-acme"))
        self.assertNotIn("page:", shown("manual-friend"))
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(cli.main(["programs", "rank", "--json", "--include-no-bounty"]), 0)
        row, = json.loads(out.getvalue())
        self.assertEqual((row["page"]["missing"], row["page"]["outdated"], "text" in row["page"]), ([], False, False))

    def test_program_that_keeps_opening_and_closing(self):
        self.assertIn("\nstatus at the last sync: open\n", self.run_page())
        def rank():
            with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                self.assertEqual(cli.main(["programs", "rank", "--json", "--include-no-bounty"]), 0)
            row, = json.loads(out.getvalue())
            return row["inputs"]["openings"], row["flags"]
        def seen(days_ago, kind, to):
            ts = iso(utcnow() - datetime.timedelta(days=days_ago))
            append_jsonl(os.path.join(self.ws, "programs", "test-acme", "history.jsonl"), [{"ts": ts, "kind": kind, "detail": {"to": to}}])
            return ts
        for d in (70, 30, 20):   # the first one is too long ago to count
            seen(d + 1, "program-closed", "suspended")
            seen(d, "program-reopened", "open")
        self.assertEqual(rank(), (2, []))
        seen(11, "program-closed", "suspended")
        opened = seen(10, "program-reopened", "open")
        seen(9, "rules-changed", None)
        self.assertEqual(rank(), (3, ["on-off"]))
        self.assertIn("status at the last sync: open since %s, reopened 3× in 60 days\n" % opened, self.run_page())
        p = read_json(os.path.join(self.ws, "programs", "test-acme", "program.json"))
        self.profile(dict(p, status="suspended"))   # synced, but `programs changes` hasn't run yet
        s = json.loads(self.run_page(as_json=True))
        self.assertEqual((s["status"], s["status_since"], s["openings"]), ("suspended", None, 3))
        closed = seen(0, "program-closed", "suspended")
        self.assertEqual(json.loads(self.run_page(as_json=True))["status_since"], closed)

    def test_refusals_keep_the_saved_page(self):
        self.run_page(TOP + REST)
        for text, handle in ((" \n", "test-acme"), ("x" * (page.MAX + 1), "test-acme"), ("x", "manual-friend"),
                             ("x", "test-nobody"), ("x", "../test-acme")):
            with self.subTest(handle=handle, size=len(text)), self.assertRaises(BountyError) as e:
                self.run_page(text, handle)
            self.assertEqual(e.exception.exit_code, 64)
        with mock.patch.dict(os.environ, {"CLAUDECODE": "1"}):
            with self.assertRaises(BountyError):
                self.run_page("planted")
            self.assertIn("How do I sign up?", self.run_page())   # reading is fine

    def load(self, body=HTML, status=200, handle="test-acme"):
        out = io.StringIO()
        with mock.patch.object(page, "_urllib_transport", return_value=Response(status, body.encode(), {})) as self.get:
            page.run(self.ws, handle, load=True, as_json=True, out=out)
        return json.loads(out.getvalue())

    def public(self, **kw):
        p = read_json(os.path.join(self.ws, "programs", "test-acme", "program.json"))
        self.profile(dict(p, confidentiality="public",
                          url="https://app.intigriti.com/auth/dashboard?redirect=/programs/acme/vdp/detail", **kw))

    def test_load_a_public_page(self):
        self.public()
        s = self.load()
        (method, url, headers), _ = self.get.call_args
        self.assertEqual((self.get.call_count, method, url), (1, "GET", "https://app.intigriti.com/programs/acme/vdp/detail"))
        self.assertNotIn("Authorization", headers)
        self.assertEqual(s["missing"], [])
        self.assertIn("We make anvils & more.\n", s["text"])
        for gone in ("menu", "var a", "Follow", "Useful links", "carol", "ada", "bob"):   # researchers' names stay out
            self.assertNotIn(gone, s["text"])
        self.assertEqual((s["stats"]["received"], s["stats"]["accepted"], s["stats"]["average_payout"]), (1414, 112, "€578"))
        self.assertIsNotNone(s["stats"]["new_per_day"])
        self.assertIn("We make anvils", self.run_page())

    def test_load_refusals(self):
        with self.assertRaises(BountyError):
            self.load()                       # not a public program
        self.get.assert_not_called()
        self.public()
        self.run_page(TOP + REST)
        for body, status in (("<main>Sign in</main>", 200), (HTML, 403), (HTML.replace("<div>FAQ</div>", ""), 200)):
            with self.subTest(status=status), self.assertRaises(BountyError):
                self.load(body, status)       # never replaces a page that has more
        with mock.patch.dict(os.environ, {"CLAUDECODE": "1"}), self.assertRaises(BountyError):
            self.load()
        self.get.assert_not_called()
        self.assertIn("How do I sign up?", self.run_page())

    def test_stats(self):
        self.assertEqual(page.stats(STATS, "2026-12-30T15:00:00Z"),
                         {"received": 1414, "accepted": 112, "average_payout": "€578", "new_per_day": 0.5})
        self.assertEqual(page.stats(STATS, "2027-01-02T09:00:00Z")["new_per_day"], 0.3)   # 7 days, over New Year
        self.assertEqual(page.stats("FAQ\nActivity\n", "2026-12-30T15:00:00Z"),
                         {"received": None, "accepted": None, "average_payout": None, "new_per_day": None})


if __name__ == "__main__":
    unittest.main()
