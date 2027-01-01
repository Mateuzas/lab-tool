"""`program load` (CONTRACTS §2.5): one Bugcrowd program through its API. Made-up programs and answers."""

import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from bounty import bugcrowd, cli, guard, page, scope, show
from bounty.intigriti import Response
from bounty.util import BountyError, read_json, write_json

LINK = "https://bugcrowd.com/engagements/Acme-mbb-og"
ROWS = [{"id": "id-%s" % code, "attributes": dict({"code": code, "name": code.title(), "state": "in_progress", "paused_reason": None,
                                                   "industry": "Anvils", "safe_harbor_status": "full"}, **more)}
        for code, more in (("other", {}), ("Acme-mbb-og", {}), ("nap", {"state": "in_progress_paused", "paused_reason": "Back in May.\nPlease stop testing."}),
                           ("closed-door", {}))]
RANGE = {"p1": {"min_cents": 250000, "max_cents": 500050}, "p5": {"min_cents": None, "max_cents": None}}


def target(value, kind="website", **kw):
    return dict({"id": "t", "type": kind, "value": value, "description": None, "target_group_name": "Core", "target_group_description": "The anvil shop.",
                 "categories": [], "reward_range": RANGE}, **kw)


SCOPE = {"last_updated_at": "2026-12-01T00:00:00Z", "vrt_exclusions": [],
         "in_scope": [target("https://app.acme.test/"), target("*.acme.test", "api"), target("Acme for Android", "android"),
                      target("https://github.com/acme/anvil", "other"), target("The anvil fitting service", "other", target_group_name="Shops", target_group_description=None, reward_range=None)],
         "out_of_scope": [{"type": "website", "value": "blog.acme.test", "reason": "Hosted elsewhere"},
                          {"type": "website", "value": "https://help.acme.test (Website)", "reason": None},
                          {"type": "other", "value": "Contact forms", "reason": None}]}
BRIEF = {"version_id": "v7", "published_at": "2026-11-01T00:00:00Z", "tagline": "Anvils.", "description": "We make \x1b[31manvils.",
         "targets_overview": "Send at most **5 requests per second**.", "additional_information": "Set the header `X-Bug-Bounty:<bugcrowdusername>`",
         "resources": [{"name": "Excluded%20anvils.xlsx", "file_type": "application/x"}, {"name": "anvil.png", "file_type": "image/png"}],
         "disclosure": {"coordinated_disclosure": False}}
NEWS = {"data": [{"attributes": {"title": "New anvil", "body": "Out now, 900 requests per second.", "published_at": "2026-12-20T00:00:00Z"}}]}


def transport(method, url, headers):
    transport.seen.append((url, headers["Authorization"]))
    path = url.split("/v1", 1)[1]
    if path.startswith("/engagements?"):
        at = int(path.rsplit("offset=", 1)[1])
        body = {"data": ROWS[at:at + 2], "pagination": {"has_more": at + 2 < len(ROWS)}}
    elif path.startswith("/engagements/id-Acme-mbb-og/"):
        body = {"scope": SCOPE, "brief": BRIEF}.get(path.rsplit("/", 1)[1], NEWS)
    else:
        return Response(404, b'{"errors": []}')
    return Response(200, json.dumps(body).encode())


class Bugcrowd(unittest.TestCase):
    def setUp(self):
        self.ws = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.ws)
        env = mock.patch.dict(os.environ, {"CLAUDECODE": "", "BOUNTY_WORKSPACE": self.ws})
        env.start()
        self.addCleanup(env.stop)
        transport.seen = []

    def load(self, link=LINK, **kw):
        out = io.StringIO()
        bugcrowd.load(self.ws, link, out=out, client=bugcrowd.Client("Token id:secret", transport=transport, sleep=lambda s: None), **kw)
        return out.getvalue()

    def profile(self, handle="bugcrowd-acme-mbb-og"):
        return read_json(os.path.join(self.ws, "programs", handle, "program.json"))

    def fails(self, code, *words, **kw):
        with self.assertRaises(BountyError) as e:
            self.load(**kw)
        self.assertEqual(e.exception.exit_code, code)
        for w in words:
            self.assertIn(w, e.exception.message)

    def test_loads_a_program_the_guard_can_use(self):
        out = self.load("bugcrowd.com/acme-MBB-og?preview=1")
        self.assertEqual({a for _, a in transport.seen}, {"Token id:secret"})
        self.assertTrue(all(u.startswith("https://hacker-api.bugcrowd.com/v1/") for u, _ in transport.seen))
        p = self.profile()
        self.assertEqual((p["platform"], p["url"], p["status"], p["bounty"]["max"], p["bounty"]["currency"]), ("bugcrowd", LINK, "open", 5000.5, "USD"))
        self.assertEqual([(e["type"], e["value"]) for e in p["scope"]["in"]],
                         [("url", "https://app.acme.test/"), ("wildcard", "*.acme.test"), ("android", "Acme for Android"),
                          ("source", "https://github.com/acme/anvil"), ("other", "The anvil fitting service")])
        self.assertEqual([e["type"] for e in p["scope"]["out"]], ["domain", "url", "other"])
        r = p["rules"]
        self.assertEqual((r["rate_limit_rps"], r["automation"], r["request_header"], r["user_agent"], r["ai_use"], r["safe_harbour"]),
                         (5, "unknown", "X-Bug-Bounty: {username}", None, "unknown", True))   # not the announcement's 900
        gp = guard._policy_module()
        pol = gp.Policy(p, "ada", None, p["handle"])
        self.assertEqual(pol.ident.headers("x"), {"X-Bug-Bounty": "ada"})
        for host, ok in (("app.acme.test", True), ("blog.acme.test", False), ("help.acme.test", False), ("github.com", False)):
            self.assertEqual(pol.scope_decision(host, "https", 443, "/acme/anvil")[0] is None, ok, host)
        self.assertIn("2 of 5 targets are hosts the guard can open, 3 out of scope", out)
        self.assertIn("rate rule: Send at most 5 requests per second", out)
        self.assertIn("CHECK, out of scope but not a host the guard can block: Contact forms", out)
        self.assertIn("open it on Bugcrowd: Excluded anvils.xlsx", out)
        self.assertNotIn("anvil.png", out)
        self.assertIn("anvil.png", r["text"])

    def test_the_page_is_the_apis_text(self):
        self.load()
        out = io.StringIO()
        page.run(self.ws, "bugcrowd-acme-mbb-og", out=out)
        text = out.getvalue()
        for part in ("We make [31manvils.", "Rewards: P1 $2500–$5000.5", "The anvil shop.", "Announcement 2026-12-20: New anvil", "complete"):
            self.assertEqual(text.count(part), 1, part)
        self.assertEqual(show.summary(self.ws, "bugcrowd-acme-mbb-og")["page"]["missing"], [])
        with self.assertRaises(BountyError):
            page.run(self.ws, "bugcrowd-acme-mbb-og", save=True, stdin=io.StringIO("x"), out=out)

    def test_loading_again_keeps_your_ai_tag_and_first_date(self):
        self.load()
        p = self.profile()
        p["rules"]["ai_use"], p["first_seen_at"] = "forbidden", "2026-01-01T00:00:00Z"
        write_json(os.path.join(self.ws, "programs", p["handle"], "program.json"), p)
        got = json.loads(self.load(as_json=True))
        self.assertEqual((got["handle"], got["enforced"], got["scope_in"], got["scope_out"]), ("bugcrowd-acme-mbb-og", 2, 5, 3))
        self.assertEqual((self.profile()["rules"]["ai_use"], self.profile()["first_seen_at"]), ("forbidden", "2026-01-01T00:00:00Z"))

    def test_no_scanners_is_your_choice_for_each_load(self):
        """BE-77: a ban blocks Claude too until you load it with "No scanners"; loading it again without puts that back."""
        with mock.patch.dict(BRIEF, additional_information="Do not use automated anvil scanners."):
            for chosen in (False, True, False):
                out, r = self.load(no_scanners=chosen), self.profile()["rules"]
                self.assertEqual((r["automation"], r["claude_single"]), ("forbidden", chosen))
                self.assertEqual(("CHECK, this rule stops Claude too" in out, "no automated tools: Do not use" in out), (not chosen, True))
        self.load(no_scanners=True)      # no ban on the page: your choice only makes it stricter
        self.assertEqual(self.profile()["rules"]["automation"], "forbidden")

    def test_refuses_what_it_cannot_load(self):
        for link in ("https://bugcrowd.com.evil.test/engagements/acme", "https://hackerone.com/acme", "http://bugcrowd.com/a b", ""):
            self.fails(64, "isn't a Bugcrowd or HackerOne program link", link=link)
        self.assertEqual(transport.seen, [])
        self.fails(64, "no program nope", link="bugcrowd.com/engagements/nope")
        self.fails(64, "join the program", link="bugcrowd.com/engagements/closed-door")
        self.fails(64, "in progress paused", "Back in May. Please stop testing. Don't test it", link="bugcrowd.com/engagements/nap")
        self.assertIsNone(self.profile("bugcrowd-nap"))
        with mock.patch.dict(os.environ, {"CLAUDECODE": "1"}):
            self.fails(64, "only you can load")

    def test_a_paused_program_you_loaded_is_not_activated(self):
        write_json(os.path.join(self.ws, "programs", "bugcrowd-nap", "program.json"), dict(self.nap(), status="open"))
        self.fails(64, "paused", link="bugcrowd.com/engagements/nap")
        self.assertEqual(self.profile("bugcrowd-nap")["status"], "suspended")
        with mock.patch.dict(os.environ, {"BUGCROWD_USERNAME": "ada"}), self.assertRaises(BountyError) as e:
            guard.program_use(self.ws, "bugcrowd-nap", out=io.StringIO())
        self.assertIn("isn't open on Bugcrowd", e.exception.message)

    @staticmethod
    def nap():
        return {"handle": "bugcrowd-nap", "platform": "bugcrowd", "name": "Nap", "status": "open", "scope": {"in": [{"type": "domain", "value": "nap.test"}], "out": []},
                "rules": {"rate_limit_rps": None, "request_header": "X-Bug-Bounty: {username}"}}

    def test_nothing_to_enforce_is_saved_but_says_so(self):
        with mock.patch.dict(SCOPE, in_scope=[target("Acme web app", "other")]):
            self.assertIn("CHECK, the guard can't use this yet: bugcrowd-acme-mbb-og has no enforceable in-scope web entry", self.load())

    def test_rules_in_an_exclusions_note(self):
        note = "Do not use anvil scanners here. Hand-made scripts and fuzzing must stay targeted. " + "Mind the anvils. " * 5
        with mock.patch.dict(SCOPE, out_of_scope=[{"type": "other", "value": v, "reason": note} for v in ("Forge", "Cellar")]):
            out = self.load()
        self.assertEqual(self.profile()["rules"]["automation"], "forbidden")
        self.assertEqual((out.count("no automated tools: Do not use"), out.count("CHECK, maybe a rule about tools: Hand-made scripts")), (1, 1))
        self.assertEqual(page.state(self.ws, self.profile())["text"].count(note.strip()), 1)
        self.assertIn("# Out of scope: Forge, Cellar\nDo not use", page.state(self.ws, self.profile())["text"])
        out = io.StringIO()
        page.run(self.ws, "bugcrowd-acme-mbb-og", out=out)
        self.assertEqual((out.getvalue().count("Do not use anvil"), out.getvalue().count("(the same note as above)")), (1, 1))

    def test_short_links(self):
        for url, name, short in (("https://acm.es/anvil", "Acmes: Bug Bounty", True), ("https://bit.ly/anvil", "Acme", True), ("bit.ly", "Acme", False),
                                 ("https://acme.test/shop", "Acme", False), ("https://acme.com/shop", "acme.com", False), ("https://acm.es/*", "Acmes", False)):
            self.assertEqual(bugcrowd._short(url, name), short, url)

    def test_scope_entries(self):
        for value, kind, got in (("https://api.acme.test/*", "api", ("url", "https://api.acme.test/*")),
                                 ("api.acme.test/v2/users", "api", ("url", "api.acme.test/v2/users")),
                                 ("API.Acme.test (static files)", "website", ("domain", "api.acme.test")),
                                 ("https://acme.test (except /blog)", "website", ("other", "https://acme.test (except /blog)")),
                                 ("192.0.2.0/24", "network", ("cidr", "192.0.2.0/24")),
                                 ("192.0.2.1 - 192.0.2.9", "network", ("other", "192.0.2.1 - 192.0.2.9")),
                                 ("*acme*", "website", ("other", "*acme*")),
                                 ("Anvils - https://marketplace.atlassian.com/apps/1", "other", ("other", "Anvils - https://marketplace.atlassian.com/apps/1")),
                                 ("https://play.google.com/store/apps/details?id=test.acme", "other", ("android", "https://play.google.com/store/apps/details?id=test.acme")),
                                 ("https://bitbucket.org", "website", ("url", "https://bitbucket.org")),
                                 # an app opens nothing: com.acme.app is a host name somebody can own
                                 ("com.acme.app", "android", ("android", "com.acme.app")), ("com.acme.app", "ios", ("ios", "com.acme.app")),
                                 ("https://files.test/acme.apk", "android", ("android", "https://files.test/acme.apk"))):
            e = bugcrowd.entry(target(value, kind))
            self.assertEqual((e["type"], e["value"]), got)
        self.assertEqual(bugcrowd.entry(target("m.acme.test", "ios"), True)["type"], "domain")   # out of scope it still blocks

    def test_an_app_name_is_not_suggested_as_a_host(self):
        with mock.patch.dict(SCOPE, in_scope=[target("*.acme.test"), target("com.acme.app", "android"), target("shop.acme-pay.test", "other")]):
            self.load()
        self.assertEqual([s["host"] for s in scope.from_text(self.profile())], [])

    def test_rules_from_sentences(self):
        for line, field, want in (
                ("Put \"**anvil-<BugcrowdUsername>**\" behind the user agent you browse with.", "user_agent", "anvil-{username} {useragent}"),
                ("* We only answer a User-Agent with acmetester[yourbugcrowdusername] in it.", "user_agent", "acmetester{username} {useragent}"),
                ("**X-Acme-Test: hunter-<username>**", "request_header", "X-Acme-Test: hunter-{username}"),
                ("Our anvils bear 300 requests per minute, no more.", "rate_limit_rps", 5),
                ("Cap your tools at 10 rps, or 2 requests/second at night", "rate_limit_rps", 2),
                ("Always send less than 5 requests per second.", "rate_limit_rps", 4),
                ("Bring fewer than one request per second", "rate_limit_rps", 0.5),
                ("Our anvils bear less than nine requests per second.", "rate_limit_rps", 2),   # words never speed it up
                ("The shop closes after 10,800 requests per hour.", "rate_limit_rps", 3),
                ("Our automated defenses bite. Throwing anvils is prohibited.", "automation", "unknown"),
                ("Hammers are fine. Do not use automated anvil scanners.", "automation", "forbidden"),
                ("2. Run scanners unless expressly permitted by the smith.", "automation", "forbidden"),
                ("No automated scans without our written approval", "automation", "forbidden"),
                ("+ Scanners of any kind are forbidden here", "automation", "forbidden"),
                ("- Reports from automated scanners are not allowed", "automation", "unknown"),
                ("+ X-Frame-Options.", "request_header", None)):
            found, notes = bugcrowd.rules_from(line)
            self.assertEqual(found[field], want, line)
            self.assertEqual(bool(notes), want not in (None, "unknown"), line)
        for line in ("Please add a custom header with your Bugcrowd name", "Automated scanners are fine on the test forge",
                     "Your own scripts are allowed when you aim them well", "Reports written by AI must say so", "AI agents are prohibited"):
            self.assertEqual([n[:12] for n in bugcrowd.rules_from(line)[1]], ["CHECK, maybe"], line)
        self.assertEqual(bugcrowd.rules_from("No Automated Scans.")[0]["automation"], "forbidden")
        self.assertEqual(bugcrowd.rules_from("Please limit automated scanning to 1qps.")[0]["rate_limit_rps"], 1)
        self.assertEqual(bugcrowd.rules_from("Our AI chatbot answers questions about anvils.")[1], [])

    def test_rules_under_a_heading(self):
        for text, want in (("## Disqualifiers\n\n* Automated scanning, spam or automated attacks", "forbidden"),
                           ("## Prohibited\n### Tools\n- Automated anvil testing", "forbidden"),
                           ("**Prohibited**\n- Automated anvil testing", "forbidden"),
                           ("**Prohibited**\n- Spam\n### Tools\nAutomated testing is welcome", "unknown"),
                           ("Please do not use:\n- vulnerability scanners", "forbidden"),
                           ("## Disqualifiers\n* Scanner output without a proof", "unknown"),
                           ("## Disqualifiers\n* Spam\n## Tools\nAutomated testing is welcome", "unknown"),
                           ("Never bring:\n- spam\n\nAutomated testing is welcome", "unknown")):
            found, notes = bugcrowd.rules_from(text)
            self.assertEqual(found["automation"], want, text)
            self.assertEqual(any("listed under" in n for n in notes), want == "forbidden", text)
        self.assertIn('no automated tools, listed under "Disqualifiers": Automated scanning', bugcrowd.rules_from("# Disqualifiers\nAutomated scanning")[1][0])

    def test_rules_about_test_accounts(self):
        for line in ("Accounts you create must have Bugcrowd in the email address.", "Sign up with your @wearehackerone.com alias only."):
            self.assertEqual([n[:35] for n in bugcrowd.rules_from(line)[1]], ["CHECK, maybe a rule about test acco"], line)
        self.assertEqual(bugcrowd.rules_from("Bugcrowd pays into your account.")[1], [])

    def test_says_what_the_guard_opens_against_the_page(self):
        with mock.patch.dict(BRIEF, additional_information="### Out of scope\n- stats.acme.test, blog.acme.test\n- app.acme.test/old/*"):
            out = self.load()
        self.assertIn("the page names these under an out-of-scope heading, but the guard opens them: "
                      "app.acme.test/old (through *.acme.test), stats.acme.test (through *.acme.test)\n", out)
        self.assertNotIn("out-of-scope heading", self.load())

    def test_token_errors_never_show_it(self):
        with mock.patch.dict(os.environ, {"BUGCROWD_TOKEN": "Token id:secret"}):
            self.assertEqual(cli._scrub("bad Token id:secret, id:secret"), "bad Token ***, ***")
        with self.assertRaises(BountyError) as e:
            bugcrowd.Client("Token id:secret", transport=lambda *a: Response(401, b"")).find("x")
        self.assertEqual((e.exception.exit_code, "secret" in e.exception.message), (2, False))

    def test_the_guard_gets_the_platforms_own_username(self):
        for h, plat in (("bugcrowd-nap", "bugcrowd"), ("intigriti-acme", "intigriti")):
            write_json(os.path.join(self.ws, "programs", h, "program.json"), dict(self.nap(), handle=h, platform=plat))
        calls = []

        def docker(args, env=None, **kw):
            calls.append((args, env["INTIGRITI_USERNAME"]))
            return 0, "", ""

        def use(h, **env):
            with mock.patch.dict(os.environ, env), mock.patch.object(guard, "_docker", side_effect=docker), \
                    mock.patch.object(guard, "running", return_value=True):
                for k in {"INTIGRITI_USERNAME", "BUGCROWD_USERNAME"} - set(env):
                    os.environ.pop(k, None)
                guard.program_use(self.ws, h, out=io.StringIO())

        use("bugcrowd-nap", BUGCROWD_USERNAME="ada-bc", INTIGRITI_USERNAME="ada")
        self.assertEqual((calls[-1][1], "ada-bc" in " ".join(calls[-1][0])), ("ada-bc", False))
        for h, env in (("bugcrowd-nap", {"INTIGRITI_USERNAME": "ada"}), ("intigriti-acme", {"BUGCROWD_USERNAME": "ada-bc"})):
            with self.assertRaises(BountyError) as e:   # never the other platform's name
                use(h, **env)
            self.assertEqual(e.exception.exit_code, 2)
        use("intigriti-acme", INTIGRITI_USERNAME="ada")
        self.assertEqual((calls[-1][1], len(calls)), ("ada", 2))


if __name__ == "__main__":
    unittest.main()
