"""BE-39: one scope parser for recon and the guard, scope suggestions, approve/reject/review."""

import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from bounty import browse, recon, scope, show
from bounty.util import BountyError

gp = recon._policy_module()

# form, type, value -> (recon: wildcard bases, exact hosts), guard: [(host, path, port, allowed)]
FORMS = [
    ("wildcard", "wildcard", "*.X.com.", ["x.com"], [], [("a.x.com", "/", 443, True), ("x.com", "/", 443, False)]),
    ("apex", "domain", "X.com.", [], ["x.com"], [("x.com", "/any", 443, True), ("a.x.com", "/", 443, False)]),
    ("host/*", "url", "x.com/*", [], ["x.com"], [("x.com", "/", 443, True), ("x.com", "/deep/x", 443, True)]),
    ("host/* typed wildcard", "wildcard", "www.x.com/*", [], ["www.x.com"], [("www.x.com", "/a", 443, True)]),
    ("host/path/*", "url", "x.com/api/*", [], ["x.com"],
     [("x.com", "/api/v1", 443, True), ("x.com", "/api", 443, True), ("x.com", "/apix", 443, False),
      ("x.com", "/", 443, False), ("x.com", "/api/%2e%2e/admin", 443, False)]),
    ("host/path/* typed wildcard", "wildcard", "search.x.com/api/*", [], ["search.x.com"],
     [("search.x.com", "/api/q", 443, True), ("search.x.com", "/admin", 443, False)]),
    ("https url path", "url", "https://X.com./app", [], ["x.com"],
     [("x.com", "/app/1", 443, True), ("x.com", "/other", 443, False)]),
    ("host:port", "domain", "x.com:8443", [], ["x.com"], [("x.com", "/", 8443, True), ("x.com", "/", 443, False)]),
    ("host:port typed wildcard", "wildcard", "x.com:8443", [], ["x.com"], [("x.com", "/", 8443, True), ("x.com", "/", 443, False)]),
    ("http url port path/*", "url", "http://x.com:8080/path/*", [], ["x.com"],
     [("x.com", "/path/a", 8080, True), ("x.com", "/path/a", 9090, False), ("x.com", "/", 8080, False)]),
    ("wildcard + path", "wildcard", "*.x.com/api/*", ["x.com"], [], [("a.x.com", "/api/1", 443, True), ("a.x.com", "/", 443, False)]),
]


def prof(ins, outs=(), text="", scope_version="s1"):
    return {"schema": 1, "handle": "test-acme", "detail": "ok", "status": "open", "platform": "intigriti",
            "scope": {"version": scope_version, "in": list(ins), "out": list(outs)},
            "rules": {"version": "r1", "rate_limit_rps": 2, "automation": "allowed", "text": text}}


def scheme_for(port):
    return "http" if port in (80, 8080) else "https"


class Forms(unittest.TestCase):
    def test_recon_and_guard_agree(self):
        for name, typ, value, bases, hosts, checks in FORMS:
            p = prof([{"type": typ, "value": value}])
            self.assertEqual(recon.passive_domains(p), bases, name)
            self.assertEqual(recon.scope_hosts(p), hosts, name)
            pol = gp.Policy(p, "u", None, "test-acme")
            for host in hosts:   # every host recon maps is a host the guard lets through (at some path)
                self.assertIsNone(pol.host_decision(host)[0], name)
            for host, path, port, ok in checks:
                d = gp.decide(pol, host, host, host, True, scheme_for(port), port, path, "tool:httpx-toolkit", None)
                self.assertEqual(d.allowed, ok, "%s: %s%s:%s" % (name, host, path, port))

    def test_out_path_wildcard_excludes_the_prefix(self):
        pol = gp.Policy(prof([{"type": "domain", "value": "x.com"}], [{"type": "url", "value": "x.com/admin/*"}]),
                        "u", None, "test-acme")
        self.assertEqual(pol.scope_decision("x.com", "https", 443, "/admin/users")[0], "out-of-scope")
        self.assertIsNone(pol.scope_decision("x.com", "https", 443, "/shop")[0])


class Suggestions(unittest.TestCase):
    def setUp(self):
        self.ws = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.ws)
        os.makedirs(os.path.join(self.ws, "programs", "test-acme"))
        self.write(prof(
            [{"type": "wildcard", "value": "*.shop.x.com", "description":
              "The API endpoints under `search-bff.x.com/api/*` are in scope too. Mail security@mail.x.com."},
             {"type": "domain", "value": "x.com", "description": "See www.intigriti.com, app.js and 10.0.0.1."}],
            [{"type": "domain", "value": "legacy.x.com"}],
            text="Do not test legacy.x.com. Our login is at https://login.x.com/ and docs at a.shop.x.com."))
        self.env = mock.patch.dict(os.environ, {"CLAUDECODE": ""})
        self.env.start()
        self.addCleanup(self.env.stop)

    def write(self, p):
        with open(os.path.join(self.ws, "programs", "test-acme", "program.json"), "w") as f:
            json.dump(p, f)

    def profile(self):
        return recon.load_profile(self.ws, "test-acme")[0]

    def test_from_text_with_filters(self):
        got = {s["host"]: s for s in scope.from_text(self.profile())}
        self.assertEqual(sorted(got), ["login.x.com", "search-bff.x.com"])   # not in/out of scope, mail, platform, files, IPs
        s = got["search-bff.x.com"]
        self.assertEqual(s["entry"], {"type": "url", "value": "search-bff.x.com/api/*"})
        self.assertIn("API endpoints under", s["quote"])
        self.assertEqual(s["source"], "scope: *.shop.x.com")
        self.assertTrue(s["off_pattern"])   # BE-61: named in that entry's note, but *.shop.x.com doesn't cover it
        self.assertEqual(got["login.x.com"]["entry"], {"type": "domain", "value": "login.x.com"})

    def test_app_names_and_reading_links_are_no_gaps(self):
        p = prof([{"type": "wildcard", "value": "*.acme.test"}, {"type": "other", "value": "Anvil.app"},
                  {"type": "other", "value": "com.acme.forge (desktop)"}, {"type": "other", "value": "forge.app"}],
                 text="Get Anvil.app, com.acme.forge or anvil.msi.\nThe forge runs on https://forge.app/ too.\n"
                      "See https://github.com/acme/anvil, https://apps.apple.com/app/id1 and https://news.smith.test/2026/anvils.\n"
                      "Pay at till.smith-pay.test.")
        self.assertEqual([s["host"] for s in sorted(scope.from_text(p), key=scope.rank)],
                         ["forge.app", "till.smith-pay.test", "news.smith.test"])   # a page elsewhere comes last
        p["scope"]["in"].append({"type": "url", "value": "https://github.com/acme"})   # its own domain is no reading link
        p["rules"]["text"] = "Our gists are on gist.github.com."
        self.assertEqual([s["host"] for s in scope.from_text(p)], ["gist.github.com"])

    def test_hosts_under_an_out_of_scope_heading(self):
        text = ("## Anvils\nThe forge is forge.smith.test.\n### Out of scope\n- `stats.smith.test`, stats.acme.test\n"
                "- mail.smith.test/cal/\n#### Partners\n- till.smith.test\n## More\nmail.smith.test and stats.smith.test are ours.\n"
                "**Out of scope:**\n\n* blog.smith.test\n\nAsk at desk.smith.test.")
        p = prof([{"type": "wildcard", "value": "*.acme.test"}], text=text)
        self.assertEqual(sorted(s["host"] for s in scope.from_text(p)), ["desk.smith.test", "forge.smith.test", "mail.smith.test"])
        self.assertEqual(scope.named_out(p), {("stats.smith.test", ""), ("stats.acme.test", ""), ("mail.smith.test", "/cal"),
                                              ("till.smith.test", ""), ("blog.smith.test", "")})
        p["scope"]["in"] = [{"type": "domain", "value": "acme.test"}]   # nothing else may bring one back
        self.write(p)
        rec = {"decision": "allowed", "category": "target", "status": 302, "url": "https://acme.test/", "host": "acme.test"}
        d = scope.suggestions(self.ws, "test-acme", records=[dict(rec, location="https://stats.acme.test/"),
                                                             dict(rec, location="https://www.acme.test/")])["suggestions"]
        self.assertEqual(sorted(s["host"] for s in d if s.get("evidence")), ["www.acme.test"])

    def test_whole_host_mention_beats_a_path_and_applies_without_a_sync(self):
        p = prof([{"type": "other", "value": "Web app", "description":
                   "Keys: https://www.x.com/dashboard/keys. Everything on `https://www.x.com`: see www.x.com/docs. API: api.x.com/v1."}])
        p["scope_suggestions"] = []   # the sync copy is older than the code or your approvals
        self.write(p)
        d = scope.suggestions(self.ws, "test-acme", records=[])["suggestions"]
        self.assertEqual([(s["entry"]["type"], s["entry"]["value"]) for s in d], [("url", "api.x.com/v1"), ("domain", "www.x.com")])
        self.assertIn("Everything on", d[1]["quote"])   # the sentence that names the whole host

    def test_from_redirects(self):
        recs = [
            {"decision": "allowed", "category": "target", "status": 301, "url": "https://x.com/", "host": "x.com",
             "location": "https://www.x.com/", "ts": "t1"},
            {"decision": "allowed", "category": "target", "status": 302, "url": "https://x.com/a", "host": "x.com",
             "location": "https://other.test/", "ts": "t2"},       # another organisation
            {"decision": "allowed", "category": "target", "status": 302, "url": "https://x.com/b", "host": "x.com",
             "location": "/c", "ts": "t3"},                         # same host
            {"decision": "allowed", "category": "target", "status": 302, "url": "https://x.com/d", "host": "x.com",
             "location": "https://legacy.x.com/", "ts": "t4"},     # out of scope
            {"decision": "allowed", "category": "target", "status": 200, "url": "https://x.com/e", "host": "x.com",
             "location": "https://api.x.com/", "ts": "t5"},        # not a redirect
        ]
        got = scope.from_redirects(self.profile(), recs)
        self.assertEqual([(s["host"], s["evidence"]["status"], s["evidence"]["from"]) for s in got],
                         [("www.x.com", 301, "https://x.com/")])

    def test_from_calls_and_js(self):
        recs = [
            {"decision": "refused", "reason": "not-in-scope", "actor": "human", "host": "leadapi.x.com",
             "url": "https://leadapi.x.com/v1", "referer": "https://x.com/page", "ts": "t1"},
            {"decision": "refused", "reason": "not-in-scope", "actor": "human", "host": "kyc.x.com",
             "url": "https://kyc.x.com/", "dest": "empty", "ts": "t2"},
            {"decision": "refused", "reason": "not-in-scope", "actor": "human", "host": "img.x.com",
             "url": "https://img.x.com/", "dest": "document", "referer": "https://evil.test/", "ts": "t3"},
            {"decision": "refused", "reason": "not-in-scope", "actor": "tool:katana", "host": "t.x.com", "dest": "empty"},
        ]
        self.assertEqual(sorted(s["host"] for s in scope.from_calls(self.profile(), recs)), ["kyc.x.com", "leadapi.x.com"])
        d = os.path.join(self.ws, "work", "test-acme", "js", "x.com", "static")
        os.makedirs(d)
        with open(os.path.join(d, "env-prod.js"), "w") as f:
            f.write('window.env={\n api:"https://hasura.x.com/v1/graphql",\n cdn:"https://cdn.other.test",\n'
                    ' self:"https://x.com",\n old:"legacy.x.com"};\n')
        got = scope.from_js(self.profile(), os.path.join(self.ws, "work", "test-acme", "js"))
        self.assertEqual([(s["host"], s["evidence"]) for s in got],
                         [("hasura.x.com", {"file": "x.com/static/env-prod.js", "line": 2})])

    def test_from_js_ordinary_scripts(self):
        # BE-46: a URL in any script of an in-scope host; weaker than a config script, which wins for its host
        js = os.path.join(self.ws, "work", "test-acme", "js")
        for path, text in (
                ("x.com/a/chunk.js", 'x;\nfetch("https://api.x.com/v1");a="https:\\/\\/esc.x.com\\/q";b="https://hasura.x.com";'
                                     'c="bare.x.com";d="https://cdn.other.test";e="https://x.com.evil.test";f="https://x.com/"'),
                ("x.com/z/env.js", 'u="https://hasura.x.com"'),
                ("x.com/src/node_modules/lib/i.js", 'u="https://lib.x.com"'),
                ("elsewhere.x.com/main.js", 'u="https://fromoutside.x.com"')):
            os.makedirs(os.path.join(js, os.path.dirname(path)), exist_ok=True)
            with open(os.path.join(js, path), "w") as f:
                f.write(text)
        got = {s["host"]: s["evidence"] for s in scope.from_js(self.profile(), js)}
        self.assertEqual(sorted(got), ["api.x.com", "esc.x.com", "hasura.x.com"])
        self.assertEqual(got["hasura.x.com"], {"file": "x.com/z/env.js", "line": 1})
        self.assertEqual((got["api.x.com"]["file"], got["api.x.com"]["line"]), ("x.com/a/chunk.js", 2))
        self.assertIn('fetch("https://api.x.com/v1")', got["api.x.com"]["excerpt"])
        shown = lambda: [s["host"] for s in scope.suggestions(self.ws, "test-acme", records=[])["suggestions"]]  # noqa: E731
        self.assertEqual(shown()[-3:], ["hasura.x.com", "api.x.com", "esc.x.com"])
        scope.decide(self.ws, "api.x.com", False, "test-acme", io.StringIO(), records=[])
        self.assertNotIn("api.x.com", shown())
        out = io.StringIO()
        scope.list_cmd(self.ws, "test-acme", out=out, records=[])
        self.assertIn("chunk.js line 2 (recon js): …", out.getvalue())

    def test_order_and_vendor_quote(self):
        # BE-41: redirect, quoted (text or a vendor label), page call, js; alphabetical within a group
        p = self.profile()
        p["rules"]["text"] += " The backend is provided through Clerk."
        p.pop("browse", None)
        self.write(p)
        recs = [
            {"decision": "allowed", "category": "target", "status": 301, "url": "https://x.com/", "host": "x.com",
             "location": "https://www.x.com/", "ts": "t1"},
            {"decision": "refused", "reason": "not-in-scope", "actor": "human", "host": "kyc.x.com", "dest": "empty",
             "url": "https://kyc.x.com/", "ts": "t2"},
            {"decision": "refused", "reason": "not-in-scope", "actor": "human", "host": "clerk.x.com",
             "dest": "document", "url": "https://clerk.x.com/", "ts": "t3"},   # not XHR: kept for its vendor quote
            {"decision": "refused", "reason": "not-in-scope", "actor": "human", "host": "search.x.com",
             "dest": "document", "url": "https://search.x.com/", "ts": "t4"},  # "search" is only part of a host name
        ]
        d = os.path.join(self.ws, "work", "test-acme", "js")
        os.makedirs(d)
        with open(os.path.join(d, "config.js"), "w") as f:
            f.write('a="https://aaa.x.com"')
        got = scope.suggestions(self.ws, "test-acme", records=recs)["suggestions"]
        self.assertEqual([s["host"] for s in got],
                         ["www.x.com", "clerk.x.com", "login.x.com", "search-bff.x.com", "kyc.x.com", "aaa.x.com"])
        self.assertEqual((got[1]["vendor"], got[1]["quote"], got[1]["source"]),
                         ("clerk", "The backend is provided through Clerk.", "rules"))
        out = io.StringIO()
        scope.list_cmd(self.ws, "test-acme", out=out, records=recs)
        self.assertIn("(rules; names clerk)", out.getvalue())

    def test_approve_reject_review_and_out_wins(self):
        out = io.StringIO()
        scope.list_cmd(self.ws, "test-acme", True, out=out, records=[])
        self.assertEqual([s["host"] for s in json.loads(out.getvalue())["suggestions"]], ["login.x.com", "search-bff.x.com"])
        with self.assertRaises(BountyError):
            scope.decide(self.ws, "random.x.com", True, "test-acme", io.StringIO(), records=[])   # never suggested
        browse.allow(self.ws, ["cdn.other.test"], handle="test-acme", out=io.StringIO())
        scope.decide(self.ws, "search-bff.x.com", True, "test-acme", io.StringIO(), records=[])
        scope.decide(self.ws, "login.x.com", False, "test-acme", io.StringIO(), records=[])
        self.assertIn("cdn.other.test", browse.load(self.ws, "test-acme"))   # browse hosts kept
        pol = recon.load_profile(self.ws, "test-acme")[1]
        ok = lambda h, path: gp.decide(pol, h, h, h, True, "https", 443, path, "tool:x", None).allowed  # noqa: E731
        self.assertTrue(ok("search-bff.x.com", "/api/q"))
        self.assertFalse(ok("search-bff.x.com", "/admin"))      # path-limited like the quote
        self.assertFalse(ok("login.x.com", "/"))                # rejected: still refused
        self.assertIn("search-bff.x.com", recon.scope_hosts(self.profile()))
        with open(os.path.join(self.ws, "programs", "test-acme", "history.jsonl")) as f:
            hist = [json.loads(x) for x in f]
        self.assertEqual([h["kind"] for h in hist], ["scope-approved", "scope-rejected"])
        self.assertIn("API endpoints", hist[0]["detail"]["quote"])
        d = scope.suggestions(self.ws, "test-acme", records=[])
        self.assertEqual((d["suggestions"], d["approved"][0]["review"]), ([], None))

        # re-sync: the sentence is gone from a newer scope -> review, still approved
        p = self.profile()
        p.pop("browse")
        p["scope"]["in"][0]["description"] = ""
        p["scope"]["version"] = "s2"
        self.write(p)
        d = scope.suggestions(self.ws, "test-acme", records=[])
        self.assertEqual(d["approved"][0]["review"], "the program's text no longer says this")
        self.assertEqual(show.summary(self.ws, "test-acme")["scope_additions"][0]["review"], d["approved"][0]["review"])
        scope.decide(self.ws, "search-bff.x.com", True, "test-acme", io.StringIO(), records=[])   # confirm
        self.assertIsNone(scope.suggestions(self.ws, "test-acme", records=[])["approved"][0]["review"])

        # the program puts it out of scope: review, and the guard refuses it (scope.out wins)
        p["scope"]["out"].append({"type": "wildcard", "value": "*.search-bff.x.com"})
        p["scope"]["out"].append({"type": "domain", "value": "search-bff.x.com"})
        self.write(p)
        self.assertEqual(scope.suggestions(self.ws, "test-acme", records=[])["approved"][0]["review"], "now out of scope")
        pol = recon.load_profile(self.ws, "test-acme")[1]
        self.assertEqual(pol.scope_decision("search-bff.x.com", "https", 443, "/api/q")[0], "out-of-scope")
        with self.assertRaises(BountyError):
            scope.decide(self.ws, "search-bff.x.com", True, "test-acme", io.StringIO(), records=[])

    def test_https_side_of_a_host_listed_with_http_only(self):
        """BE-81: refused as written, so you are asked; nothing opens before you approve it."""
        url = lambda *values: [{"type": "url", "value": v} for v in values]  # noqa: E731
        p = prof(url("http://pay.x.com", "http://shop.x.com/app", "http://both.x.com", "https://both.x.com", "http://port.x.com:8080",
                     "http://*.y.com", "http://old.x.com", "http://a.z.com") + [{"type": "wildcard", "value": "*.z.com"}], url("old.x.com"))
        self.write(p)
        d = scope.suggestions(self.ws, "test-acme", records=[])["suggestions"]
        self.assertEqual([(s["entry"], s["quote"]) for s in d], [({"type": "domain", "value": "pay.x.com"}, "http://pay.x.com"),
                                                                ({"type": "url", "value": "shop.x.com/app"}, "http://shop.x.com/app")])
        self.assertIn("only http", d[0]["source"])
        ok = lambda h, path: gp.decide(recon.load_profile(self.ws, "test-acme")[1], h, h, h, True, "https", 443, path, "tool:x", None).allowed  # noqa: E731
        self.assertFalse(ok("pay.x.com", "/") or ok("shop.x.com", "/app"))
        for host in ("pay.x.com", "shop.x.com"):
            scope.decide(self.ws, host, True, "test-acme", io.StringIO(), records=[])
        self.assertEqual([ok("pay.x.com", "/"), ok("shop.x.com", "/app/1"), ok("shop.x.com", "/admin")], [True, True, False])
        self.assertEqual(recon.scope_hosts(self.profile()).count("pay.x.com"), 1)
        p["scope"]["version"] = "s2"     # a newer scope that still lists it, then one that doesn't
        self.write(p)
        self.assertEqual([a["review"] for a in scope.suggestions(self.ws, "test-acme", records=[])["approved"]], [None, None])
        p["scope"]["in"].pop(0)
        self.write(p)
        self.assertEqual([a["review"] for a in scope.suggestions(self.ws, "test-acme", records=[])["approved"]],
                         ["the program's text no longer says this", None])

    def test_first_approval_when_nothing_in_scope_is_enforceable(self):
        self.write(prof([{"type": "other", "value": "Web app", "description": "The API is at https://api.x.com/v0."}],
                        [{"type": "domain", "value": "old.x.com"}]))
        with self.assertRaises(BountyError):   # the guard keeps refusing the program
            self.profile()
        self.assertEqual([s["host"] for s in scope.suggestions(self.ws, "test-acme", records=[])["suggestions"]], ["api.x.com"])
        for host in ("old.x.com", "random.x.com"):   # out of scope, never suggested
            with self.assertRaises(BountyError):
                scope.decide(self.ws, host, True, "test-acme", io.StringIO(), records=[])
        out = io.StringIO()
        scope.decide(self.ws, "api.x.com", True, "test-acme", out, records=[])
        self.assertIn("picks it up", out.getvalue())
        pol = recon.load_profile(self.ws, "test-acme")[1]   # enforceable now: that host and path, nothing else
        self.assertIsNone(pol.scope_decision("api.x.com", "https", 443, "/v0/runs")[0])
        self.assertEqual(pol.scope_decision("api.x.com", "https", 443, "/admin")[0], "not-in-scope")
        self.assertEqual(pol.host_decision("www.x.com")[0], "not-in-scope")

    def test_approval_says_when_the_guard_still_refuses_the_program(self):
        self.write(prof([{"type": "other", "value": "API", "description": "API: api.x.com"}],
                        [{"type": "cidr", "value": "192.0.2.1 - 192.0.2.9"}]))
        out = io.StringIO()
        scope.decide(self.ws, "api.x.com", True, "test-acme", out, records=[])
        self.assertIn("still refuses", out.getvalue())
        self.assertNotIn("picks it up", out.getvalue())

    def test_program_without_scope_says_join(self):
        self.write(dict(prof([]), scope=None, detail="needs-join"))
        with self.assertRaises(BountyError) as e:
            scope.suggestions(self.ws, "test-acme", records=[])
        self.assertIn("needs-join", e.exception.message)

    def test_exception_add_list_review_remove(self):
        note = "Reading public data only. Private projects are in scope."
        outs = [{"type": "wildcard", "value": "https://www.x.com/api/projects/*", "description": note},
                {"type": "domain", "value": "old.x.com", "description": "Retired."}, {"type": "url", "value": "www.x.com/forum/users"}]
        self.write(prof([{"type": "domain", "value": "www.x.com"}], outs))
        url, out = "https://www.x.com/api/projects/alice/", io.StringIO()
        ok = lambda: recon.load_profile(self.ws, "test-acme")[1].scope_decision("www.x.com", "https", 443, "/api/projects/alice/p")[0] is None  # noqa: E731
        with mock.patch.dict(os.environ, {"CLAUDECODE": "1"}):
            with self.assertRaises(BountyError):
                scope.exception(self.ws, url, True, "test-acme", out)
        for bad in ("https://www.x.com/api/projects/", "https://www.x.com/shop", "https://old.x.com/a", "https://www.x.com/forum/users/a",
                    "https://www.x.com/api/projects/alice?x=1", "https://www.x.com:8443/api/projects/alice", "nope", "https://["):
            with self.assertRaises(BountyError):
                scope.exception(self.ws, bad, True, "test-acme", out)
        self.assertEqual(scope._load(self.ws, "test-acme"), {})
        self.assertFalse(ok())
        browse.allow(self.ws, ["cdn.other.test"], handle="test-acme", out=io.StringIO())
        scope.exception(self.ws, url, True, "test-acme", out)
        self.assertTrue(ok())
        self.assertIn(note, out.getvalue())
        self.assertIn("cdn.other.test", browse.load(self.ws, "test-acme"))
        e = scope.suggestions(self.ws, "test-acme", records=[])["exceptions"]
        self.assertEqual([(x["path"], x["of"], x["review"]) for x in e], [("www.x.com/api/projects/alice", outs[0]["value"], None)])
        self.assertEqual(show.summary(self.ws, "test-acme")["scope_exceptions"], e)
        outs[0]["description"] = "All of it is out."   # the program changed its mind: closed, and said so
        self.write(prof([{"type": "domain", "value": "www.x.com"}], outs))
        self.assertFalse(ok())
        listed = io.StringIO()
        scope.list_cmd(self.ws, "test-acme", out=listed, records=[])
        self.assertIn("NOT APPLIED: the program changed", listed.getvalue())
        scope.exception(self.ws, url, False, "test-acme", out)
        self.assertEqual(scope.suggestions(self.ws, "test-acme", records=[])["exceptions"], [])
        with self.assertRaises(BountyError):
            scope.exception(self.ws, url, False, "test-acme", out)   # nothing to remove
        with open(os.path.join(self.ws, "programs", "test-acme", "history.jsonl")) as f:
            self.assertEqual([json.loads(x)["kind"] for x in f], ["scope-exception-added", "scope-exception-removed"])

    def test_copilot_refused(self):
        with mock.patch.dict(os.environ, {"CLAUDECODE": "1"}):
            with self.assertRaises(BountyError):
                scope.decide(self.ws, "login.x.com", True, "test-acme", io.StringIO(), records=[])
        self.assertEqual(scope._load(self.ws, "test-acme"), {})

    def test_malformed_approvals_dropped(self):
        over = {"scope": {"a.test": {"status": "approved", "entry": {"type": "wildcard", "value": "*.test"}},
                          "b.x.com": {"status": "approved", "entry": {"type": "domain", "value": "c.x.com"}},
                          "10.0.0.1": {"status": "approved", "entry": {"type": "domain", "value": "10.0.0.1"}},
                          "d.x.com": {"status": "rejected", "entry": {"type": "domain", "value": "d.x.com"}},
                          "e.x.com": "x"}}
        self.assertEqual(gp.approved_additions(over), [])


if __name__ == "__main__":
    unittest.main()
