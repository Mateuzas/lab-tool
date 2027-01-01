import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from bounty import cli, guard, manual
from bounty.util import BountyError


class TestClassify(unittest.TestCase):
    def test_types(self):
        self.assertEqual(manual.classify("*.example.com")["type"], "wildcard")
        self.assertEqual(manual.classify("example.com")["type"], "domain")
        self.assertEqual(manual.classify("https://a.example.com/app")["type"], "url")
        self.assertEqual(manual.classify("a.example.com/app")["type"], "url")
        self.assertEqual(manual.classify("10.0.0.0/24")["type"], "cidr")
        self.assertEqual(manual.classify("10.0.0.5")["value"], "10.0.0.5/32")
        self.assertEqual(manual.classify("EXAMPLE.com")["value"], "example.com")

    def test_empty(self):
        with self.assertRaises(Exception):
            manual.classify("  ")


class TestProfile(unittest.TestCase):
    def test_enforceable_by_the_guard(self):
        gp = guard._policy_module()
        prof = manual.build_profile("Friend Site", ["*.friend.test", "https://app.friend.test/x"],
                                    ["beta.friend.test"], 3.0, "X-Auth: me", "Jane", None, None)
        self.assertEqual(prof["handle"], "manual-friend-site")
        self.assertEqual(prof["platform"], "manual")
        self.assertEqual(prof["legal_basis"], "authorization")
        pol = gp.Policy(prof, "me", None, prof["handle"])  # must not raise
        self.assertEqual(pol.rps, 3.0)
        # in scope allowed, out-of-scope host refused, unrelated refused
        self.assertEqual(pol.host_decision("x.friend.test")[0], None)
        self.assertEqual(pol.host_decision("beta.friend.test")[0], "out-of-scope")
        self.assertEqual(pol.host_decision("evil.test")[0], "not-in-scope")

    def test_needs_scope(self):
        with self.assertRaises(Exception):
            manual.build_profile("x", [], [], 5.0, None, None, None, None)

    def test_rate_zero_forbids_automation(self):
        prof = manual.build_profile("x", ["*.x.test"], [], 0, None, None, None, None)
        self.assertEqual(prof["rules"]["automation"], "forbidden")

    def test_no_scanners(self):
        """BE-77: an older guard reads only `automation`, so that must say forbidden."""
        for argv, want in (((), ("allowed", False)), (("--no-scanners",), ("forbidden", True)), (("--no-scanners", "--rate=0"), ("forbidden", False))):
            self.ws = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, self.ws)
            self._add("x", "--scope=a.test", *argv)
            with open(os.path.join(self.ws, "programs", "manual-x", "program.json"), encoding="utf-8") as f:
                rules = json.load(f)["rules"]
            self.assertEqual((rules["automation"], rules["claude_single"]), want, argv)

    def _add(self, *argv, **env):
        out = io.StringIO()
        with mock.patch.dict(os.environ, dict({"CLAUDECODE": ""}, **env)):
            manual.add(self.ws, cli.build_parser().parse_args(["manual", "add", *argv]), out)
        return out.getvalue()

    def test_add(self):
        """BE-68: what the app's form runs."""
        self.ws = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.ws)
        ok = ("--json", "--scope=a.test", "--out=x.a.test", "--rate=3", "--header=X-Who: me", "--", "-Acme staging")
        self.assertEqual(json.loads(self._add(*ok)), {"handle": "manual-acme-staging", "scope_in": 1, "scope_out": 1})
        path = os.path.join(self.ws, "programs", "manual-acme-staging", "program.json")
        for argv, why in ((ok, "already exists"), (("x", "--scope=a.test", "--scope=*.b.test (all)"), "(all)"), (("x", "--scope=a.test", "--out=*.b.test (all)"), "(all)"),
                          (("x", "--scope=a.test", "--out=10.0.0.0/99"), "/99"), (("x", "--scope=a.test", "--scope=*.com"), "*.com"),
                          (("x", "--scope=a.test", "--rate=nan"), "requests per second"), (("x", "--scope=a.test", "--auth-note=/no/such"), "no file at"),
                          (("x", "--scope=a.test", "--header=me"), "header"), (("x",), "--scope")):
            with self.assertRaises(BountyError) as e:
                self._add(*argv)
            self.assertIn(why, e.exception.message)
        with self.assertRaises(BountyError):
            self._add("--force", *ok, CLAUDECODE="1")
        self.assertEqual(os.listdir(os.path.dirname(os.path.dirname(path))), ["manual-acme-staging"])
        self._add("--force", "--rate=1", "--scope=b.test", "Acme staging")
        with open(path, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["rules"]["rate_limit_rps"], 1)


if __name__ == "__main__":
    unittest.main()
