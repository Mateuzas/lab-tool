"""`program page` (CONTRACTS §2.4): the pasted program page, its date and what's missing. Made-up program."""

import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from bounty import cli, page, show
from bounty.util import BountyError, read_json, write_json

# laid out like a copied page: excluded assets carry an "Out of scope" label above the real headings
TOP = "Detail\nDescription\nWe make anvils.\nBounties\nRules of engagement\nBe nice.\nAssets\nstatus.acme.test\nOut of scope\n"
REST = "In scope\nThe anvil API.\nOut of scope\nKnown issues\nSeverity assessment\nFAQ\nHow do I sign up?\nActivity\n"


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


if __name__ == "__main__":
    unittest.main()
