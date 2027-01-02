"""BE-19 (CONTRACTS §13): access-control check logic (ac_core, by path) and the Mac-side gates."""

import errno
import hashlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from bounty import ac, cli
from bounty.util import BountyError

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _core():
    sys.path.insert(0, os.path.join(ROOT, "container", "share", "bounty"))   # ac_core imports redact_core
    p = os.path.join(ROOT, "container", "share", "bounty", "ac_core.py")
    spec = importlib.util.spec_from_file_location("ac_core", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


core = _core()


def _guard_policy():
    p = os.path.join(ROOT, "container", "share", "bounty", "guard_policy.py")
    spec = importlib.util.spec_from_file_location("guard_policy", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m
A = [["Cookie", "sid=aaaaaaaaaaaaaaaaaaaa; theme=dark"], ["X-Csrf", "tokA"]]
B = [["Cookie", "sid=bbbbbbbbbbbbbbbbbbbb"], ["X-Csrf", "tokB"]]


class Session(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(core.parse_session("# A\nCookie: sid=x\n\nAuthorization:  Bearer abc \n"),
                         [["Cookie", "sid=x"], ["Authorization", "Bearer abc"]])

    def test_parse_refuses(self):
        for bad in ("", "\n# only a comment\n", "not a header", "Host: a.test", "Content-Length: 3", "X-Empty:"):
            with self.assertRaises(core.SessionError, msg=bad):
                core.parse_session(bad)

    def test_parse_keeps_only_session_headers(self):
        text = ("Host: a.test\nCookie: sid=x\nUser-Agent: Mozilla/5.0\nConnection: keep-alive\n:authority: a.test\n"
                "https://a.test/api/me\nX-Csrf-Token: c1\nX-Auth-Token: t1\nAccept: */*\nCookie: two=2;\n")
        self.assertEqual(core.parse_session(text), [["Cookie", "sid=x; two=2"], ["X-Csrf-Token", "c1"], ["X-Auth-Token", "t1"]])

    def test_parse_curl_bash(self):
        text = ("curl 'https://app.a.test/api/me?x=1' \\\n  -H 'accept: */*' \\\n  -H 'authorization: Bearer abc.def' \\\n"
                "  -b 'sid=aaaaaaaaaaaaaaaaaaaa; theme=dark' \\\n  -H $'x-xsrf-token: t\\'k' \\\n"
                "  --data-raw $'{\"a\":\"\\u00e9\\'\"}' \\\n  --compressed")
        self.assertEqual(core.parse_session(text), [["Cookie", "sid=aaaaaaaaaaaaaaaaaaaa; theme=dark"],
                                                    ["authorization", "Bearer abc.def"], ["x-xsrf-token", "t'k"]])
        # Burp's "Copy as curl command", --header=/--cookie= forms, a cookie file is skipped
        burp = "curl -i -s -k -X $'GET' -H $'Host: a.test' -H $'Cookie: s=1' -b $'p=2' -b jar.txt --header=X-Csrf-Token:\\ c $'https://a.test/'"
        self.assertEqual(core.parse_session(burp), [["Cookie", "s=1; p=2"], ["X-Csrf-Token", "c"]])

    def test_parse_curl_cmd_and_powershell(self):
        cmd = ('curl ^"https://app.a.test/api/me^" ^\n  -H ^"accept: */*^" ^\n'
               '  -H ^"cookie: sid=aaaa^%^20b; t=^\\^"q^\\^"^" ^\n  -H ^"X-Csrf-Token: zz^" ^\n'
               '  --data-raw ^"^{^\\^"a^\\^":1^}^"')
        self.assertEqual(core.parse_session(cmd), [["Cookie", 'sid=aaaa%20b; t="q"'], ["X-Csrf-Token", "zz"]])
        ps = 'curl.exe "https://a.test/" `\n -H "Authorization: Bearer q" `\n --cookie "s=1" `\n -H "Accept: x"'
        self.assertEqual(core.parse_session(ps), [["Cookie", "s=1"], ["Authorization", "Bearer q"]])

    def test_parse_raw_request(self):
        raw = ("GET /api/me HTTP/2\r\nHost: a.test\r\nCookie: s=1\r\nAuthorization: Bearer z\r\nContent-Length: 13\r\n\r\n"
               "Cookie: nope=1")
        self.assertEqual(core.parse_session(raw), [["Cookie", "s=1"], ["Authorization", "Bearer z"]])
        self.assertEqual(core.parse_session("\nPOST /x HTTP/1.1\nHost: a\nX-Csrf-Token: q\n\n{\"a\":1}"), [["X-Csrf-Token", "q"]])

    def test_parse_nothing_left(self):
        for bad in ("curl 'https://a.test/' -H 'Accept: */*'", "GET / HTTP/1.1\nHost: a.test\n\nCookie: x=1",
                    "curl -b cookies.txt https://a.test/", "User-Agent: x\nHost: y"):
            with self.assertRaises(core.SessionError, msg=bad) as cm:
                core.parse_session(bad)
            self.assertIn("no session headers found", str(cm.exception))
        with self.assertRaises(core.SessionError) as cm:
            core.parse_session("curl 'https://a.test/ -H 'Cookie: sid=SECRET")
        self.assertNotIn("SECRET", str(cm.exception))


class FromFlows(unittest.TestCase):
    """BE-37: ac session --from-flows takes the newest human request whose answer shows the identifier."""
    def fl(self, ts, sid, body, extra=()):
        return {"ts": ts, "headers": [["Host", "a.test"], ["Cookie", "sid=%s" % sid]] + list(extra), "body": body}

    def test_newest_match_wins(self):
        flows = [self.fl("2026-12-19T10:00:00", "a" * 20, b'{"email":"Alice@a.test"}'),
                 self.fl("2026-12-19T11:00:00", "c" * 20, b'{"email":"alice@a.test"}', [["X-Csrf-Token", "t"], ["Accept", "*/*"]]),
                 self.fl("2026-12-19T12:00:00", "d" * 20, b'{"email":"bob@b.test"}')]
        fl, sess = core.pick_session(flows, "alice@a.test")
        self.assertEqual(fl["ts"], "2026-12-19T11:00:00")
        self.assertEqual(sess, [["Cookie", "sid=" + "c" * 20], ["X-Csrf-Token", "t"]])

    def test_other_account_and_sessionless_skipped(self):
        b = [["Cookie", "sid=" + "b" * 20]]
        flows = [self.fl("2026-12-19T10:00:00", "a" * 20, b"alice@a.test"),
                 self.fl("2026-12-19T12:00:00", "b" * 20, b"shared with alice@a.test"),     # B's page shows A
                 {"ts": "2026-12-19T13:00:00", "headers": [["Host", "a.test"]], "body": b"alice@a.test"}]
        self.assertEqual(core.pick_session(flows, "alice@a.test", (b,))[0]["ts"], "2026-12-19T10:00:00")

    def test_no_match(self):
        self.assertIsNone(core.pick_session([self.fl("t", "a" * 20, b"bob")], "alice@a.test"))
        self.assertIsNone(core.pick_session([self.fl("t", "a" * 20, b"x")], ""))


    def test_shows_whole_word(self):
        for text, body in (("alice", b'{"username":"Alice"}'), ("alice", b"/users/alice/, alice."), ("7654321", b'{"id":7654321}'),
                           ("alice@a.test", b"<alice@a.test>"), ("@a.test", b"alice@a.test"), ("j\u00f6rg", "J\u00f6rg!".encode())):
            self.assertTrue(core.shows(text, body), (text, body))
            self.assertTrue(core.shows(text, body.decode()), (text, body))
        for text, body in (("alice", b"alicex"), ("alice", b"malice"), ("alice", b"alice2 alice-2 alice_2"), ("alice", b"my.alice"),
                           ("alice", b"alice+b@a.test"), ("alice", b"alice%2Bb alice\\u002bb"), ("alice", b"alice@b.test"),
                           ("alice@a.test", b"m.alice@a.test"), ("alice@a.test", b"alice@a.test.org"), ("alice", "alice\u00e9".encode()),
                           ("765432", b"7654321"), ("", b"x"), (None, b"x"), ("alice", None)):
            self.assertFalse(core.shows(text, body), (text, body))


def _jwt(sub, n):
    """A fake unsigned JWT, built at runtime (secret scanners)."""
    enc = lambda o: core.base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    return ".".join([enc({"alg": "none"}), enc({"sub": sub, "n": n}), "sig"])


class AsSession(unittest.TestCase):
    """BE-43/BE-44: bounty-run --as takes the newest flows for the account, following refreshed JWTs by sub."""
    def fl(self, ts, tok, body=b"{}", host="a.test", cookie=None):
        h = [["Host", host]] + ([["Authorization", "Bearer " + tok]] if tok else []) + ([["Cookie", cookie]] if cookie else [])
        return {"ts": ts, "host": host, "headers": h, "body": body}

    def near(self, target):
        gp = _guard_policy()
        return lambda h: 2 if h == target else int(gp.registrable_domain(h or "") == gp.registrable_domain(target))

    def test_follows_refreshed_jwt(self):
        flows = [self.fl("10", _jwt("alice", 1), b"alice@a.test"), self.fl("11", _jwt("alice", 2)),
                 self.fl("12", _jwt("bob", 3)), self.fl("09", _jwt("alice", 0))]
        sess, src = core.as_session(flows, "alice@a.test", None)
        self.assertEqual(sess, [["Authorization", "Bearer " + _jwt("alice", 2)]])
        self.assertEqual(src["Authorization"]["ts"], "11")

    def test_cookie_jwt_sub_picks_bearer_on_other_host(self):
        """The BE-44 repro: the identified request has only cookies (one a JWT for the sub); a newer
        request to another host carries a Bearer for the same sub: it wins, merged with the cookies."""
        cookie = "__session=%s; __client=%s" % (_jwt("user_a", 1), "c" * 24)
        clerk = self.fl("18:03:30.882", None, b'{"identifier":"alice@a.test"}', "clerk.x.test", cookie)
        bff = self.fl("18:03:31.410", _jwt("user_a", 2), b"[]", "search-bff.x.test")
        for near in (None, self.near("search-bff.x.test")):
            sess, src = core.as_session([clerk, bff], "alice@a.test", None, near=near)
            self.assertEqual(sess, [["Cookie", cookie], ["Authorization", "Bearer " + _jwt("user_a", 2)]])
            self.assertEqual({n: f["host"] for n, f in src.items()},
                             {"Cookie": "clerk.x.test", "Authorization": "search-bff.x.test"})

    def test_newer_cookies_of_the_account_win(self):
        """Cookie from the identified request or a later one of the account, never an older one."""
        c1, c2, c3 = ("__session=%s; sid=%s" % (_jwt("user_a", n), ch * 20) for n, ch in ((1, "c"), (3, "d"), (0, "e")))
        flows = [self.fl("10", None, b"alice@a.test", "clerk.x.test", c1), self.fl("09", None, b"{}", "x.test", c3),
                 self.fl("11", _jwt("user_a", 2), b"[]", "api.x.test"), self.fl("12", None, b"{}", "www.x.test", c2)]
        sess, src = core.as_session(flows, "alice@a.test", None, near=self.near("x.test"))
        self.assertEqual((sess[0], src["Cookie"]["ts"], src["Authorization"]["ts"]), (["Cookie", c2], "12", "11"))

    def test_different_sub_never_used(self):
        """A token for another sub is never used; a cookie holding another sub's JWT is dropped (rule c)."""
        cookie = "__session=%s" % _jwt("user_a", 1)
        flows = [self.fl("10", None, b"alice@a.test", "clerk.x.test", cookie),
                 self.fl("11", _jwt("user_b", 2), b"[]", "search-bff.x.test"),
                 self.fl("12", _jwt("user_a", 3), b"[]", "search-bff.x.test", "__session=%s; t=1" % _jwt("user_b", 4)),
                 self.fl("13", _jwt("user_b", 5), b"[]", "search-bff.x.test", cookie)]
        sess, src = core.as_session(flows, "alice@a.test", None, near=self.near("search-bff.x.test"))
        self.assertEqual(sess, [["Cookie", "t=1"], ["Authorization", "Bearer " + _jwt("user_a", 3)]])

    def test_post_with_bearer_beats_newer_cookie_only(self):
        """Any method counts; an identified request with a token beats a newer cookie-only one."""
        post = dict(self.fl("10", _jwt("user_a", 1), b'{"email":"alice@a.test"}', "api.x.test"), method="POST")
        client = self.fl("11", None, b'["alice@a.test","bob@a.test"]', "clerk.x.test", "__client=" + "c" * 24)
        self.assertEqual(core.pick_session([post, client], "alice@a.test")[0]["ts"], "10")
        sess, src = core.as_session([post, client], "alice@a.test", None)
        self.assertEqual(sess, [["Authorization", "Bearer " + _jwt("user_a", 1)]])

    def test_one_browser_both_accounts(self):
        """Clerk multi-session: __client shared, __session follows the active account; the sub decides."""
        cl = "__client=" + "c" * 24
        ses = lambda sub, n: "%s; __session=%s" % (cl, _jwt(sub, n))
        flows = [self.fl("10", None, b'["alice@a.test","bob@a.test"]', "clerk.x.test", ses("user_b", 0)),
                 self.fl("11", _jwt("user_a", 1), b'{"email":"alice@a.test"}', "api.x.test", ses("user_b", 0)),
                 self.fl("12", _jwt("user_b", 2), b'{"email":"bob@a.test"}', "api.x.test", ses("user_b", 2)),
                 self.fl("13", _jwt("user_a", 3), b"[]", "api.x.test", ses("user_a", 3)),
                 self.fl("14", None, b"{}", "clerk.x.test", ses("user_b", 4))]
        stored = {"a": [["Cookie", ses("user_a", 1)]], "b": [["Cookie", ses("user_b", 2)]]}
        ids = {"a": "alice@a.test", "b": "bob@a.test"}
        for who, other, want, sub in (("a", "b", 3, "user_a"), ("b", "a", 2, "user_b")):
            others = (core.distinct(stored[other], stored[who]),)
            osubs = core.account_subs(flows, ids[other], stored[other], (core.distinct(stored[who], stored[other]),))[1]
            sess, src = core.as_session(flows, ids[who], stored[who], others, other_subs=osubs)
            self.assertEqual(dict(sess)["Authorization"], "Bearer " + _jwt(sub, want), who)
            self.assertEqual(core.jwt_subs(sess), {sub}, who)   # no cookie of the other account
        # B set before A has a stored session: the shared __client must not hide B's own flows.
        osubs = core.account_subs(flows, ids["a"], stored["a"])[1]
        sess, _ = core.as_session(flows, ids["b"], None, (core.distinct(stored["a"], None),), other_subs=osubs)
        self.assertEqual(dict(sess)["Authorization"], "Bearer " + _jwt("user_b", 2))

    def test_same_sub_for_both_refused(self):
        flows = [self.fl("10", _jwt("user_a", 1), b'["alice@a.test","bob@a.test"]', "api.x.test")]
        self.assertEqual(core.account_subs(flows, "bob@a.test", None)[1], {"user_a"})
        with self.assertRaises(core.SessionError):
            core.as_session(flows, "alice@a.test", None, other_subs={"user_a"})

    def test_cookie_account_keeps_other_session_exclusion(self):
        b = [["Cookie", "sid=" + "b" * 20]]
        flows = [self.fl("10", None, b"alice@a.test", "x.test", "sid=" + "a" * 20),
                 self.fl("11", None, b"shared with alice@a.test", "x.test", "sid=" + "b" * 20)]
        self.assertEqual(core.as_session(flows, "alice@a.test", None, (b,), other_subs={"user_b"})[1]["Cookie"]["ts"], "10")

    def test_distinct(self):
        mine = [["Cookie", "__client=%s; theme=dark" % ("c" * 24)]]
        other = [["Cookie", "__client=%s; __session=%s; sid=%s" % ("c" * 24, _jwt("user_b", 1), "b" * 20)], ["X-Csrf-Token", "t"]]
        self.assertEqual(core.distinct(other, mine), [["Cookie", "sid=" + "b" * 20], ["X-Csrf-Token", "t"]])

    def test_name_inside_the_other_accounts_name(self):
        """BE-58: A is "alice", B "alicex": --as a must not take B's newer request."""
        flows = [self.fl("10", None, b'{"username":"alice"}', cookie="sid=" + "a" * 20),
                 self.fl("11", None, b'{"username":"alicex"}', cookie="sid=" + "b" * 20)]
        self.assertEqual(core.as_session(flows, "alice", None)[1]["Cookie"]["ts"], "10")
        self.assertIsNone(core.as_session(flows[1:], "alice", None))

    def test_answer_showing_both_accounts_decides_nothing(self):
        """BE-58: a page naming both can be either's; only a request with JWT subs still counts."""
        flows = [self.fl("10", None, b"alice@a.test", cookie="sid=" + "a" * 20),
                 self.fl("11", None, b"alice@a.test shared with bob@a.test", cookie="sid=" + "c" * 20)]
        self.assertEqual(core.as_session(flows, "alice@a.test", None, other_ident="bob@a.test")[1]["Cookie"]["ts"], "10")
        flows.append(self.fl("12", _jwt("user_a", 1), flows[1]["body"]))
        self.assertEqual(core.as_session(flows, "alice@a.test", None, other_ident="bob@a.test")[1]["Authorization"]["ts"], "12")

    def test_common(self):
        me = lambda ts, who, cookie, **kw: dict(self.fl(ts, None, who + b"@a.test", cookie=cookie), method="GET", url="https://a.test/me", **kw)
        a, b = "sid=%s; consent=%s" % ("a" * 20, "k" * 20), "sid=%s; consent=%s" % ("b" * 20, "k" * 20)
        ids = ("bob@a.test", "alice@a.test")
        self.assertEqual(core.common([me("1", b"alice", a), me("2", b"bob", b)], *ids), [["Cookie", "consent=" + "k" * 20]])
        # an older login of A's, from before the consent cookie, doesn't hide that the two share it
        self.assertEqual(core.common([me("0", b"alice", "sid=" + "o" * 20), me("1", b"alice", a), me("2", b"bob", b)], *ids), [["Cookie", "consent=" + "k" * 20]])
        # A's own page once showed only bob at that address: B's request shares less, so sid stays A's
        self.assertEqual(core.common([me("1", b"alice", a), me("2", b"bob", a), me("3", b"bob", b)], *ids), [["Cookie", "consent=" + "k" * 20]])
        for flows in ([me("1", b"alice", a)], [me("1", b"alice", a), dict(me("2", b"bob", b), url="https://a.test/other")],
                      [me("1", b"alice", a), dict(me("2", b"bob", b), method="POST")], [me("1", b"alice", a), me("2", b"alice@a.test bob", b)]):
            self.assertEqual(core.common(flows, *ids), [])
        token = [["X-App-Token", "public"]]
        for f in (x := [me("1", b"alice", a), me("2", b"bob", b)]):
            f["headers"] += token
        self.assertIn(token[0], core.common(x, *ids))
        self.assertEqual(core.distinct([["Cookie", a]] + token, core.common(x, *ids)), [["Cookie", "sid=" + "a" * 20]])

    def test_same_host_then_domain_preferred(self):
        cookie = "__session=%s" % _jwt("user_a", 1)
        flows = [self.fl("10", None, b"alice@a.test", "clerk.x.test", cookie),
                 self.fl("11", _jwt("user_a", 2), b"[]", "search-bff.x.test"),
                 self.fl("12", _jwt("user_a", 3), b"[]", "api.x.test"),
                 self.fl("13", _jwt("user_a", 4), b"[]", "api.y.test")]
        auth = lambda target: core.as_session(flows, "alice@a.test", None, near=self.near(target))[1]["Authorization"]["ts"]
        self.assertEqual([auth("search-bff.x.test"), auth("new.x.test"), auth("other.z.test")], ["11", "12", "13"])
        self.assertEqual(core.as_session(flows, "alice@a.test", None)[1]["Authorization"]["ts"], "13")

    def test_stored_session_without_identifier(self):
        stored = [["Authorization", "Bearer " + _jwt("alice", 0)]]
        self.assertEqual(core.as_session([self.fl("11", _jwt("alice", 5))], None, stored)[1]["Authorization"]["ts"], "11")
        self.assertIsNone(core.as_session([self.fl("11", _jwt("bob", 5))], None, stored))
        self.assertIsNone(core.as_session([self.fl("11", _jwt("bob", 5))], None, [["Cookie", "sid=" + "a" * 20]]))

    def test_other_account_skipped(self):
        other = [["Authorization", "Bearer " + _jwt("alice", 2)]]
        flows = [self.fl("10", _jwt("alice", 1), b"alice@a.test"), self.fl("11", _jwt("alice", 2))]
        self.assertEqual(core.as_session(flows, "alice@a.test", None, (other,))[1]["Authorization"]["ts"], "10")
        b = [["Cookie", "sid=" + "b" * 20]]
        flows = [self.fl("10", None, b"alice@a.test", "clerk.x.test", "__session=" + _jwt("user_a", 1)),
                 self.fl("11", _jwt("user_a", 2), b"[]", "search-bff.x.test", "sid=" + "b" * 20)]
        self.assertEqual(set(core.as_session(flows, "alice@a.test", None, (b,))[1]), {"Cookie"})

    def test_session_values(self):
        got = core.session_values([["Authorization", "Bearer abc.def"], ["Cookie", "sid=xyz; theme=dark"]])
        self.assertEqual(got, ["Bearer abc.def", "abc.def", "sid=xyz; theme=dark", "xyz", "dark"])


class ApiKey(unittest.TestCase):
    """BE-57: an account's API key, only on the hosts you name."""
    KEY = "k" * 12

    def parse(self, name="X-API-Key", value=KEY, hosts=("api.acme.test",)):
        return core.parse_key(name, value, list(hosts), lambda h: h.endswith(".acme.test"))

    def test_parse(self):
        self.assertEqual(self.parse(hosts=("b.acme.test", "a.acme.test", "a.acme.test")),
                         {"name": "X-API-Key", "value": self.KEY, "hosts": ["a.acme.test", "b.acme.test"]})
        for bad in ({"name": "Cookie"}, {"name": "X-Custom"}, {"name": "X-Api-Key\r\nHost"}, {"value": "short"},
                    {"value": "X-API-Key: " + self.KEY}, {"value": self.KEY + "\r\nX: y"}, {"value": self.KEY + "\u00e9"},
                    {"hosts": ()}, {"hosts": ("other.test",)}, {"hosts": ("*.acme.test",)}, {"hosts": ("https://api.acme.test",)}):
            with self.assertRaises(core.SessionError) as e:
                self.parse(**bad)
            self.assertNotIn(self.KEY, str(e.exception))

    def test_authorization_keys(self):
        """BE-67: a Bearer key, or an ID and a secret as Basic."""
        k = self.parse(name="Authorization: Bearer")
        self.assertEqual(core.grant_key({"key": k}, "api.acme.test", "https"), [["Authorization", "Bearer " + self.KEY]])
        k = self.parse(name="Authorization: Basic", value="id-1\r\n" + self.KEY + "\n")
        sent = core.grant_key({"key": k}, "api.acme.test", "https")
        b64 = core.base64.b64encode(("id-1:" + self.KEY).encode()).decode()
        self.assertEqual(sent, [["Authorization", "Basic " + b64]])
        self.assertIsNone(core.grant_key({"key": k}, "www.acme.test", "https"))
        self.assertLessEqual({b64, b64.rstrip("="), "id-1:" + self.KEY, self.KEY}, set(core.session_values(sent)))
        self.assertEqual(core.session_values([["Authorization", "Basic a"]]), ["Basic a", "a"])
        for name, value in (("Authorization", self.KEY), ("Authorization: Digest", self.KEY), ("Authorization: Bearer", "Bearer " + self.KEY),
                            ("Authorization: Basic", self.KEY), ("Authorization: Basic", "i:d\n" + self.KEY), ("Authorization: Basic", "id\nshort"),
                            ("Authorization: Basic", "\n" + self.KEY), ("Authorization: Basic", "id\n%s\n%s" % (self.KEY, self.KEY))):
            with self.assertRaises(core.SessionError) as e:
                self.parse(name=name, value=value)
            self.assertNotIn(self.KEY, str(e.exception))

    def test_only_its_hosts_over_https(self):
        g = {"key": self.parse()}
        self.assertEqual(core.grant_key(g, "api.acme.test", "https"), [["X-API-Key", self.KEY]])
        for grant, host, scheme in ((g, "www.acme.test", "https"), (g, "x.api.acme.test", "https"), (g, "api.acme.test", "http"),
                                    ({"key": None}, "api.acme.test", "https"), (None, "api.acme.test", "https")):
            self.assertIsNone(core.grant_key(grant, host, scheme))


def _tok(sub, iat, exp, sid=None):
    """A fake unsigned JWT with iat/exp (and sid), built at runtime (secret scanners)."""
    enc = lambda o: core.base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    c = {k: v for k, v in (("sub", sub), ("iat", iat), ("exp", exp), ("sid", sid)) if v is not None}
    return ".".join([enc({"alg": "none"}), enc(c), "sig"])


class Renewal(unittest.TestCase):
    """BE-45: fresh tokens taken from your browser's token-renewal answers."""
    NOW = 1000000

    def pick(self, toks, subs={"user_a"}, host="api.x.test", hosts={"api.x.test"}):
        return core.pick_token(toks, subs, host, hosts, self.NOW, _guard_policy().registrable_domain)

    def test_harvest(self):
        a = _tok("user_a", 1, 2, "sess_a")
        body = json.dumps({"object": "token", "jwt": a, "deep": [{"access_token": _tok("user_b", 1, 2)}],
                           "other": _tok("user_c", 1, 2), "token": "not-a-jwt", "id_token": _tok(None, 1, 2)}).encode()
        got = core.harvest(body)
        self.assertEqual([(t["sub"], t["sid"], t["exp"]) for t in got], [("user_a", "sess_a", 2), ("user_b", None, 2)])
        self.assertEqual(core.harvest(b"<html>" + a.encode()), [])          # not JSON
        deep = {"jwt": a}
        for _ in range(40):
            deep = {"x": deep}
        self.assertEqual(core.harvest(json.dumps(deep).encode()), [])        # bounded depth

    def t(self, sub="user_a", iat=10, exp=None, ts="t"):
        return {"jwt": "j%s%s%s" % (sub, iat, ts), "sub": sub, "iat": iat, "exp": self.NOW + 60 if exp is None else exp, "ts": ts}

    def test_limits(self):
        ok = self.t()
        self.assertEqual(self.pick([ok]), ok)
        self.assertIsNone(self.pick([self.t(exp=self.NOW + 3)]), "expired (within the margin)")
        self.assertIsNone(self.pick([dict(ok, exp=None)]), "no exp")
        self.assertIsNone(self.pick([self.t("user_b")]), "other sub")
        self.assertIsNone(self.pick([ok], hosts=set()), "the account never sent a Bearer")
        self.assertIsNone(self.pick([ok], host="api.other.test"), "other registrable domain")
        self.assertEqual(self.pick([ok], host="www.x.test"), ok)            # same registrable domain
        self.assertEqual(self.pick([ok], host=None), ok)

    def test_newest(self):
        old, new = self.t(iat=10), self.t(iat=20)
        self.assertEqual(self.pick([new, old]), new)
        a, b = self.t(iat=None, ts="1"), self.t(iat=None, ts="2")
        self.assertEqual(self.pick([b, a]), b)

    def test_bearer_hosts(self):
        fl = lambda host, auth: {"host": host, "headers": [["Authorization", auth]]}
        flows = [fl("api.x.test", "Bearer " + _tok("user_a", 1, 2)), fl("b.x.test", "Bearer " + _tok("user_b", 1, 2)),
                 fl("c.x.test", "Basic " + _tok("user_a", 1, 2))]
        self.assertEqual(core.bearer_hosts(flows, {"user_a"}), {"api.x.test"})

    def client(self):
        """A Clerk-like /v1/client answer listing both accounts of one browser."""
        sess = lambda who, n: {"object": "session", "id": "sess_" + who, "last_active_token": {"jwt": _tok("user_" + who, 1, 2, "sess_" + who)},
                               "user": {"id": "user_" + who, "email_addresses": [{"id": "idn_%d" % n, "email_address": who + "@x.test"}]}}
        body = json.dumps({"response": {"sessions": [sess("a", 1), sess("b", 2)]}}).encode()
        return {"ts": "10", "host": "clerk.x.test", "headers": [["Cookie", "__client=" + "c" * 24]], "body": body}

    def test_multi_session_identify(self):
        flows = [self.client()]
        self.assertEqual(core.resolve_subs(flows, "a@x.test"), {"user_a"})
        self.assertEqual(core.resolve_subs(flows, "b@x.test"), {"user_b"})
        self.assertEqual(core.resolve_subs(flows, "user_b"), {"user_b"})        # the user id itself
        # linked by the session id only (no JWT in the object): a token's sid claim
        body = json.dumps([{"session": "sess_b", "email": "b@x.test"}]).encode()
        renew = {"ts": "11", "host": "clerk.x.test", "headers": [], "body": json.dumps({"jwt": _tok("user_b", 3, 4, "sess_b")}).encode()}
        self.assertEqual(core.resolve_subs([renew, dict(self.client(), body=body)], "b@x.test"), {"user_b"})
        # a JWT whose claims hold the text
        claim = {"ts": "12", "host": "x.test", "headers": [], "body": json.dumps({"t": "x", "jwt": _jwt_email("user_e", "e@x.test")}).encode()}
        self.assertEqual(core.resolve_subs([claim], "e@x.test"), {"user_e"})

    def test_ambiguous_identify_refused(self):
        with self.assertRaises(core.SessionError) as cm:
            core.resolve_subs([self.client()], "@x.test")
        self.assertIn("matches 2 different users", str(cm.exception))
        self.assertNotIn("user_", str(cm.exception))

    def test_as_session_uses_resolved_subs(self):
        """One browser, both accounts: the list answer identifies each; the Bearer requests decide the session."""
        api = lambda who, n: {"ts": "2%d" % n, "host": "api.x.test", "headers": [["Authorization", "Bearer " + _tok("user_" + who, n, n + 1)]], "body": b"[]"}
        flows = [self.client(), api("a", 1), api("b", 2)]
        for who in "ab":
            sess, _ = core.as_session(flows, who + "@x.test", None, other_subs={"user_" + ("b" if who == "a" else "a")})
            self.assertEqual(core.jwt_subs(sess), {"user_" + who})
        with self.assertRaises(core.SessionError):
            core.as_session(flows, "a@x.test", None, other_subs={"user_a"})


def _jwt_email(sub, email):
    enc = lambda o: core.base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    return ".".join([enc({"alg": "none"}), enc({"sub": sub, "email": email}), "sig"])


def _helper_module():
    """container/bin/bounty-ac, imported by path (its mitmproxy reads are replaced in the test)."""
    import importlib.machinery
    with mock.patch.dict(os.environ, {"BOUNTY_SHARE": os.path.join(ROOT, "container", "share", "bounty")}):
        loader = importlib.machinery.SourceFileLoader("bounty_ac_helper", os.path.join(ROOT, "container", "bin", "bounty-ac"))
        spec = importlib.util.spec_from_loader("bounty_ac_helper", loader)
        m = importlib.util.module_from_spec(spec)
        loader.exec_module(m)
    return m


class FromFlowsHelper(unittest.TestCase):
    """The helper's selection over the flow log: human actor, this program only, clear error."""
    def setUp(self):
        self.h = _helper_module()
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.h.FLOWS, self.h.SESS = os.path.join(self.dir, "flows"), os.path.join(self.dir, "shm")
        self.fake = {}
        now = self.h.datetime.datetime.now(self.h.datetime.timezone.utc)
        ts = lambda m: (now - self.h.datetime.timedelta(minutes=m)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        for prog, fid, mins, actor, sid in (("test-acme", "f-old", 30, "human", "a" * 20),
                                            ("test-acme", "f-new", 10, "human", "c" * 20),
                                            ("test-acme", "f-claude", 5, "claude", "e" * 20),
                                            ("test-acme", "f-tool", 4, "tool:ac-check", "f" * 20),
                                            ("other-prog", "f-other", 1, "human", "d" * 20)):
            d = os.path.join(self.h.FLOWS, prog)
            os.makedirs(d, exist_ok=True)
            self.add(prog, fid, ts(mins), actor, self._flow(sid))
        self.ts = ts

    def add(self, prog, fid, ts, actor, flow):
        with open(os.path.join(self.h.FLOWS, prog, "x.jsonl"), "a") as f:
            f.write(json.dumps({"ts": ts, "flow_id": fid, "decision": "allowed", "category": "target",
                                "status": 200, "actor": actor}) + "\n")
        self.fake[fid] = flow

    def _flow(self, sid, body=b'{"email":"alice@acme.test"}', path="me?token=zz"):
        class Msg:
            def __init__(self, headers, body=b""):
                self.headers = mock.Mock(items=lambda multi=True: headers)
                self.method, self.pretty_url, self.raw_content = "GET", "https://app.acme.test/" + path, body
                self.status_code = 200

            def get_content(self, strict=False):
                return self.raw_content
        fl = mock.Mock()
        fl.request = Msg([("Host", "app.acme.test"), ("Cookie", "sid=" + sid)])
        fl.response = Msg([], body)
        return fl

    def reading(self):
        read = lambda handle, wanted, since=None: {k: v for k, v in self.fake.items() if k in wanted}
        return mock.patch.object(self.h, "read_flows", side_effect=read)

    def pick(self, who="a", ident="alice@acme.test"):
        with self.reading():
            return self.h.session_from_flows("test-acme", who, ident, 24.0)

    def test_the_source_is_kept_for_status(self):
        """BE-76: where and when the session came from, never a value; a pasted one has none."""
        def run(fn, stdin="", **kw):
            with self.reading(), mock.patch("sys.stdin", io.StringIO(stdin)), mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                fn(mock.Mock(handle="test-acme", who="a", since=24.0, **kw))
            return json.loads(out.getvalue())
        src = run(self.h.cmd_session_set, '{"identify": "alice@acme.test"}', from_flows=True)["from"]
        st = run(self.h.cmd_status)
        self.assertEqual((st["a"]["from"], src["url"]), (src, "https://app.acme.test/me?token=***"))
        self.assertNotIn("c" * 20, json.dumps(st))
        run(self.h.cmd_session_set, json.dumps({"headers": "Cookie: sid=" + "a" * 20}), from_flows=False)
        self.assertIsNone(run(self.h.cmd_status)["a"]["from"])

    def test_js_flows_takes_only_script_urls_from_pages(self):
        """BE-64: any actor's page names its scripts; its text, a token and a host outside the scope stay in the store."""
        h, stage = self.h, os.path.join(self.dir, "stage")
        h.JS_STAGE, h.PROGRAMS = stage, os.path.join(self.dir, "programs")
        os.makedirs(os.path.join(h.PROGRAMS, "test-acme"))
        with open(os.path.join(h.PROGRAMS, "test-acme", "program.json"), "w") as f:
            json.dump({"handle": "test-acme", "status": "open", "scope": {"in": [{"type": "wildcard", "value": "*.acme.test"}], "out": []},
                       "rules": {}}, f)
        html = (b'<p>alice@acme.test</p><script src="/main.js?v=1"></script><script src="/a.js?token=zz"></script>'
                b'<script src="https://cdn.test/x.js"></script><script src="/api/me"></script><script src="http://[/b.js"></script>')
        js = "application/javascript"
        for fid, actor, path, ctype, body in (("s0", "human", "human.js", js, b"var old=1"), ("p1", "claude", "docs", "text/html; charset=utf-8", html),
                                              ("p2", "human", "me", "application/json", html),
                                              ("s1", "human", "human.js", js, b"var a=1"), ("s2", "claude", "claude.js", js, b"var b=1")):
            fl = self._flow("a" * 20, body, path)
            fl.response.headers = {"content-type": ctype}
            self.fake[fid] = fl
            with open(os.path.join(h.FLOWS, "test-acme", "x.jsonl"), "a") as f:
                f.write(json.dumps({"ts": self.ts(2 if fid == "s0" else 1), "flow_id": fid, "decision": "allowed", "category": "target",
                                    "status": 200, "method": "GET", "actor": actor, "url": "https://app.acme.test/" + path}) + "\n")
        def run(*hosts):
            with self.reading(), mock.patch.object(h, "drop_to_hunter"), mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                h.cmd_js_flows(mock.Mock(handle="test-acme", since=24.0, host=list(hosts)))
            return json.loads(out.getvalue())
        named = ["https://app.acme.test/main.js?v=1"]
        for hosts in ((), ("App.acme.test",)):
            self.assertEqual(run(*hosts), {"staged": 1, "named": named})
            with open(os.path.join(stage, "test-acme", "index.json")) as f:
                self.assertEqual(json.load(f), {"https://app.acme.test/human.js": hashlib.sha256(b"var a=1").hexdigest()})
        with mock.patch.object(h.jc, "flow_body", wraps=h.jc.flow_body) as cleaned:
            run()
        self.assertEqual(cleaned.call_count, 1)      # BE-83: a script loaded again and again is cleaned once, the newest
        self.assertEqual(run("www.acme.test"), {"staged": 0, "named": named})    # BE-82: only --host's scripts, any host's pages
        with mock.patch.object(h.json, "dump", side_effect=OSError(errno.ENOSPC, "full")), self.assertRaises(OSError):
            run()
        self.assertFalse(os.path.exists(os.path.join(stage, "test-acme")))       # a failed copy doesn't keep the drive full

    def test_a_full_drive_is_named(self):
        for e, want in ((OSError(errno.ENOSPC, "x"), "no space left"), (OSError(errno.EACCES, "secret"), "internal: PermissionError")):
            with mock.patch.object(self.h, "cmd_as_grant", side_effect=e), mock.patch.object(self.h.os, "geteuid", return_value=0), \
                    mock.patch("sys.stderr", new_callable=io.StringIO) as err:
                self.assertEqual(self.h.main(["as-grant", "--handle", "test-acme", "--who", "a", "--id", "0" * 32, "--pid", "1"]), 70)
            self.assertIn(want, err.getvalue())
            self.assertNotIn("secret", err.getvalue())

    def test_first_time_b_sharing_a_constant_cookie_with_a(self):
        """BE-58: a consent cookie equal in both browsers doesn't make B's requests A's."""
        k, bob = "; consent=" + "k" * 20, b'{"email":"bob@acme.test"}'
        self.add("test-acme", "f-a", self.ts(3), "human", self._flow("a" * 20 + k))
        self.h.save_session("test-acme", "a", {"headers": self.pick()[0], "identify": "alice@acme.test"})
        # A's own page naming only bob is never B's, and the error says why
        self.add("test-acme", "f-share", self.ts(1), "human", self._flow("a" * 20 + k, bob, "share?with=bob"))
        with self.assertRaises(self.h.Usage) as cm:
            self.pick("b", "bob@acme.test")
        self.assertIn("1 answer(s) in the last 24 h show 'bob@acme.test', but they look like account A's", str(cm.exception))
        self.assertNotIn("k" * 20, str(cm.exception))
        self.add("test-acme", "f-b", self.ts(2), "human", self._flow("b" * 20 + k, bob))
        b = self.pick("b", "bob@acme.test")[0]
        self.assertEqual(b, [["Cookie", "sid=" + "b" * 20 + k]])
        os.unlink(self.h.sess_path("test-acme", "a"))     # the other way round: B set first, then A
        self.h.save_session("test-acme", "b", {"headers": b, "identify": "bob@acme.test"})
        self.assertEqual(self.pick()[0], [["Cookie", "sid=" + "a" * 20 + k]])
        with self.reading():
            got = self.h.candidates("test-acme", 24.0, [["Cookie", "sid=" + "a" * 20 + k]], b)
            self.assertEqual({r["flow_id"] for r in got}, {"f-a", "f-share"})
            self.assertEqual({r["flow_id"] for r in self.h.candidates("test-acme", 24.0, [["Cookie", "sid=" + "a" * 20]], None)}, {"f-a", "f-share"})

    def test_a_new_login_of_b_sharing_a_time_zone_with_a(self):
        """BE-76: B was saved before its time zone cookie existed; that cookie must not make B's new login look like A's.
        A's page that shows bob stays A's, also when one of A's cookies was renewed since."""
        bob, zone = b'{"email":"bob@acme.test"}', "; tz=Europe%2FVilnius"
        self.h.save_session("test-acme", "a", {"headers": [["Cookie", "sid=" + "a" * 20 + "; csrf=" + "x" * 20 + zone]], "identify": "alice@acme.test"})
        self.h.save_session("test-acme", "b", {"headers": [["Cookie", "sid=" + "b" * 20]], "identify": "bob@acme.test"})
        login = self._flow("", bob, "login")
        login.request.headers.items = lambda multi=True: [("Cookie", "idp=" + "i" * 20)]
        self.add("test-acme", "f-login", self.ts(9), "human", login)
        self.assertTrue(self.pick("b", "bob@acme.test")[1]["unsure"])     # A's login there isn't known: it may be A's
        self.add("test-acme", "f-b", self.ts(3), "human", self._flow("d" * 20 + "; csrf=" + "y" * 20 + zone, bob, "app"))
        self.add("test-acme", "f-share", self.ts(1), "human", self._flow("a" * 20 + "; csrf=" + "z" * 20 + zone, bob, "people"))
        src = self.pick("b", "bob@acme.test")[1]
        self.assertEqual((src["url"], src["unsure"]), ("https://app.acme.test/app", False))
        with self.reading():
            got = self.h.candidates("test-acme", 24.0, *(self.h.load_session("test-acme", w)["headers"] for w in "ab"))
        self.assertNotIn("f-b", {r["flow_id"] for r in got})
        self.assertIn("f-share", {r["flow_id"] for r in got})

    def test_newest_human_in_this_program(self):
        sess, src, subs = self.pick()
        self.assertEqual(subs, [])
        self.assertEqual(sess, [["Cookie", "sid=" + "c" * 20]])          # not other-prog's, claude's or the tool's
        self.assertEqual((src["method"], src["url"]), ("GET", "https://app.acme.test/me?token=***"))

    def test_no_match_is_a_clear_usage_error(self):
        with self.assertRaises(self.h.Usage) as cm:
            self.pick(ident="nobody@acme.test")
        self.assertIn("shows 'nobody@acme.test'", str(cm.exception))
        with self.assertRaises(self.h.Usage):
            self.pick(ident="ab")


class Expiry(unittest.TestCase):
    def test_session_expired(self):
        e = core.session_expired
        self.assertTrue(e(200, 401))
        self.assertTrue(e(200, 302, "https://a.test/login?next=/x"))
        self.assertTrue(e(204, 303, "/users/sign_in"))
        self.assertTrue(e(200, 302, "https://sso.a.test/oauth2/authorize?client_id=1"))
        self.assertFalse(e(200, 302, "/dashboard"))
        self.assertFalse(e(200, 403))
        self.assertFalse(e(200, 404))
        self.assertFalse(e(401, 401))       # never worked: not an expiry
        self.assertFalse(e(200, None))

    def test_matches(self):
        req = [["Host", "a.test"], ["Cookie", "theme=dark; sid=aaaaaaaaaaaaaaaaaaaa"]]
        self.assertTrue(core.matches(A, req))
        self.assertFalse(core.matches(B, req))
        self.assertFalse(core.matches(A, [["Cookie", "theme=dark"]]))      # short cookie isn't a session
        self.assertTrue(core.matches([["Authorization", "Bearer t"]], [["authorization", "Bearer t"]]))
        self.assertFalse(core.matches([["Authorization", "Bearer t"]], [["Authorization", "Bearer u"]]))
        for zone in ("Europe%2FVilnius", "Europe/Bratislava", "America%2FArgentina%2FBuenos_Aires", "America/Port-au-Prince"):   # BE-76
            self.assertFalse(core.matches([["Cookie", "tz=%s; sid=%s" % (zone, "a" * 20)]], [["Cookie", "tz=%s; sid=%s" % (zone, "b" * 20)]]), zone)
        for login in ("aBcDeFgH/iJkLmNoPq", "Abcdefgh/Ijklmno1", "kkkkkkkkkkkkkkkk"):
            self.assertTrue(core.matches([["Cookie", "sid=" + login]], [["Cookie", "sid=" + login]]), login)

    def test_told_apart(self):
        """BE-76: only a login of the same name with another value shows that a session isn't the other account's."""
        c = lambda text: [["Cookie", text]]
        a = c("sid=%s; csrf=%s; tz=Europe%%2FVilnius; theme=dark" % ("a" * 20, "x" * 20))
        for mine, want in ((c("sid=" + "b" * 20), True),
                           (c("idp=" + "i" * 20), False),                          # a shared login host: A has no login there
                           (c("idp=%s; csrf=%s; tz=America%%2FNew_York; theme=light" % ("i" * 20, "y" * 20)), False)):
            self.assertEqual(core.told_apart(mine, a), want, mine)
        bearer = lambda t: [["Authorization", "Bearer " + t]]
        self.assertTrue(core.told_apart(bearer("t1"), bearer("t2")))
        self.assertFalse(core.told_apart(bearer("t1"), a))
        self.assertTrue(core.told_apart(bearer(_jwt("user_b", 1)), c("__session=" + _jwt("user_a", 1))))

    def test_rewrite_swaps_sessions(self):
        req = [["Host", "a.test"], ["Cookie", "sid=aaaaaaaaaaaaaaaaaaaa"], ["X-Csrf", "tokA"],
               ["Accept-Encoding", "gzip"], ["Connection", "keep-alive"], ["X-Bounty-Actor", "human"], ["Accept", "*/*"]]
        as_b = core.rewrite(req, (A, B), B)
        self.assertEqual(as_b, [["Host", "a.test"], ["Accept", "*/*"], ["Cookie", "sid=bbbbbbbbbbbbbbbbbbbb"],
                                ["X-Csrf", "tokB"], ["Accept-Encoding", "identity"]])
        anon = core.rewrite(req, (A, B), None)
        self.assertFalse(any(k.lower() in ("cookie", "x-csrf") for k, _ in anon))
        self.assertNotIn("aaaaaaaa", json.dumps(anon))


class Judge(unittest.TestCase):
    A_BODY = b'{"owner":"alice@a.test","id":"123456789","uuid":"0f8fad5b-d9cb-469f-a165-70867728950e","doc":"secret plans"}'

    def test_verdicts(self):
        j = core.judge
        url = "https://a.test/doc/42"
        self.assertEqual(j(200, self.A_BODY, url, [], 403, b"no")["verdict"], "blocked")
        self.assertEqual(j(200, self.A_BODY, url, [], 302, b"")["verdict"], "blocked")
        self.assertEqual(j(200, self.A_BODY, url, [], 500, b"err")["verdict"], "blocked")
        self.assertEqual(j(200, self.A_BODY, url, [], 200, self.A_BODY)["verdict"], "same-as-a")
        self.assertEqual(j(200, self.A_BODY, url, ["alice@a.test"], 200, b'{"x":"alice@a.test"}')["verdict"], "leak")
        self.assertEqual(j(200, self.A_BODY, url, [], 200, b'{"ref":"123456789","other":"zzzz"}')["verdict"], "a-data")
        self.assertEqual(j(200, self.A_BODY, url, [], 200, b'{"owner":"bob@b.test","doc":"his"}')["verdict"], "differs")
        r = j(200, self.A_BODY, url, [], None, b"", refused="out-of-scope")
        self.assertEqual((r["verdict"], r["refused"]), ("refused", "out-of-scope"))
        self.assertEqual(j(200, self.A_BODY, url, [], None, b"")["verdict"], "error")

    def test_ids_in_url_dont_count(self):
        body = b'{"doc":"42424242"}'
        self.assertEqual(core.a_ids(body, "https://a.test/doc/42424242", body), 0)

    def test_record_keeps_no_body(self):
        r = core.judge(200, self.A_BODY, "https://a.test/x", [], 200, self.A_BODY)
        self.assertEqual(set(r), {"status", "length", "similarity", "markers", "a_ids", "verdict"})
        self.assertNotIn("alice", json.dumps(r))

    def test_hint(self):
        self.assertEqual(core.hint("same-as-a", "blocked"), "likely-broken-access")
        self.assertEqual(core.hint("a-data", "differs"), "likely-broken-access")
        self.assertEqual(core.hint("same-as-a", "same-as-a"), "public")
        self.assertEqual(core.hint("blocked", "blocked"), "none")
        self.assertEqual(core.hint("differs", "blocked"), "none")
        self.assertEqual(core.hint("inconclusive", "inconclusive"), "none")

    def test_helpers(self):
        self.assertTrue(core.is_safe("get") and core.is_safe("HEAD") and not core.is_safe("POST"))
        self.assertTrue(core.is_static("https://a.test/app.js?v=1") and not core.is_static("https://a.test/api/me"))
        self.assertEqual(core.redact_url("https://a.test/x?id=7&access_token=abc&sig=zz"),
                         "https://a.test/x?id=7&access_token=***&sig=***")
        self.assertEqual(core.redact_url("https://a.test/x"), "https://a.test/x")
        self.assertEqual(core.similarity(b"", b""), 1.0)


class Writes(unittest.TestCase):
    """BE-29: PostgREST writes are judged by the rows they changed; tiny answers aren't comparable."""
    URL = "https://x.supabase.co/rest/v1/notes?id=eq.42"

    def test_postgrest_rule(self):
        self.assertTrue(core.is_postgrest(self.URL, []))
        self.assertTrue(core.is_postgrest("https://api.x.test/notes", [["Server", "postgrest/12.2.3"]]))
        self.assertTrue(core.is_postgrest("https://api.x.test/notes", [["Content-Range", "*/0"]]))
        self.assertTrue(core.is_postgrest("https://api.x.test/notes", [["content-range", "0-24/*"]]))
        self.assertFalse(core.is_postgrest("https://x.test/file", [["Content-Range", "bytes 0-99/1000"]]))
        self.assertFalse(core.is_postgrest("https://x.test/api/notes", [["Server", "nginx"]]))
        self.assertFalse(core.is_postgrest("https://x.supabase.co/rest/v1/rpc/accept_staff_invites", []))
        self.assertFalse(core.is_postgrest("https://api.x.test/rpc/f", [["Server", "postgrest/12"]]))
        self.assertTrue(core.counts_rows("patch", self.URL, []))
        self.assertTrue(core.counts_rows("DELETE", self.URL, []) and core.counts_rows("POST", self.URL, []))
        self.assertFalse(core.counts_rows("GET", self.URL, []))

    def test_prefer_merge(self):
        wr = core.with_representation
        self.assertEqual(wr([["Host", "x"]]), [["Host", "x"], ["Prefer", "return=representation, count=exact"]])
        self.assertEqual(wr([["Host", "x"], ["prefer", "return=minimal, missing=default"], ["Accept", "*/*"]]),
                         [["Host", "x"], ["Prefer", "missing=default, return=representation, count=exact"], ["Accept", "*/*"]])
        two = wr([["Prefer", "tx=commit"], ["Prefer", "count=planned,tx=commit"], ["Prefer", "return=representation"]])
        self.assertEqual(two, [["Prefer", "tx=commit, return=representation, count=exact"]])

    def test_count_rows(self):
        self.assertEqual(core.count_rows(b"[]"), 0)
        self.assertEqual(core.count_rows(b'[{"id":1},{"id":2}]'), 2)
        self.assertEqual(core.count_rows(b'{"id":1}'), 1)
        self.assertEqual(core.count_rows(b"", "*/3"), 3)
        self.assertIsNone(core.count_rows(b"", "*/*"))
        self.assertIsNone(core.count_rows(b""))
        self.assertIsNone(core.count_rows(b"<html>"))

    def test_204_empty_is_inconclusive(self):
        r = core.judge(204, b"", self.URL, [], 204, b"")
        self.assertEqual((r["verdict"], r["reason"]), ("inconclusive", "both answers are empty"))
        # counted, but the server ignored Prefer: still nothing to judge
        r = core.judge(204, b"", self.URL, [], 204, b"", count=True)
        self.assertEqual(r["verdict"], "inconclusive")
        self.assertNotIn("rows", r)
        self.assertEqual(core.hint(r["verdict"], r["verdict"]), "none")

    def test_representation_empty_is_no_effect(self):
        r = core.judge(204, b"", self.URL, [], 200, b"[]", count=True, content_range="*/0")
        self.assertEqual((r["verdict"], r["rows"]), ("no-effect", 0))
        self.assertNotIn("reason", r)
        self.assertEqual(core.hint("no-effect", "no-effect"), "none")

    def test_representation_rows_is_wrote(self):
        body = b'[{"id":42,"owner":"alice@a.test","title":"x"}]'
        r = core.judge(204, b"", self.URL, ["alice@a.test"], 200, body, count=True)
        self.assertEqual((r["verdict"], r["rows"], r["markers"]), ("wrote", 1, 1))
        self.assertEqual(core.hint("wrote", "no-effect"), "likely-broken-access")
        self.assertEqual(core.hint("wrote", "wrote"), "public")
        self.assertEqual(core.judge(204, b"", self.URL, [], 403, b'{"code":"42501"}', count=True)["verdict"], "blocked")
        self.assertNotIn("alice", json.dumps(r))

    def test_tiny_bodies_are_inconclusive(self):
        url = "https://x.supabase.co/rest/v1/rpc/accept_staff_invites"
        r = core.judge(200, b"1", url, [], 200, b"1")
        self.assertEqual((r["verdict"], r["reason"]), ("inconclusive", "both answers are 8 bytes or less"))
        self.assertEqual(core.hint(r["verdict"], "blocked"), "none")
        self.assertEqual(core.judge(200, b"[]", url, [], 200, b"[]\n")["verdict"], "inconclusive")
        self.assertEqual(core.judge(200, b'{"ok":1}', url, ["ok"], 200, b'{"ok":1}')["verdict"], "leak")
        # one side big, one tiny: comparable
        self.assertEqual(core.judge(200, Judge.A_BODY, url, [], 200, b"[]")["verdict"], "differs")


class MacSide(unittest.TestCase):
    def setUp(self):
        self.ws = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.ws)

    def profile(self, rps=2, automation="allowed"):
        d = os.path.join(self.ws, "programs", "test-acme")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "program.json"), "w") as f:
            json.dump({"schema": 1, "handle": "test-acme", "platform": "manual", "status": "open", "detail": "ok",
                       "scope": {"in": [{"type": "wildcard", "value": "*.acme.test"}], "out": []},
                       "rules": {"rate_limit_rps": rps, "automation": automation}}, f)

    def test_guard_down_3_no_program_5(self):
        with mock.patch.object(ac.guard, "running", return_value=False):
            with self.assertRaises(BountyError) as cm:
                ac.status(self.ws, out=io.StringIO())
        self.assertEqual(cm.exception.exit_code, 3)
        with mock.patch.object(ac.guard, "running", return_value=True), \
                mock.patch.object(ac.shell, "active_program", return_value=None):
            with self.assertRaises(BountyError) as cm:
                ac.status(self.ws, out=io.StringIO())
        self.assertEqual(cm.exception.exit_code, 5)

    def test_session_values_only_on_stdin(self):
        calls = []

        def fake(args, check=False, capture=True, env=None, input_text=None):
            calls.append((args, input_text))
            return 0, '{"names": ["Cookie"], "markers": 1}', ""
        with mock.patch.object(ac.guard, "running", return_value=True), \
                mock.patch.object(ac.shell, "active_program", return_value="test-acme"), \
                mock.patch.object(ac.guard, "_docker", side_effect=fake):
            out = io.StringIO()
            ac.session(self.ws, "a", ["alice@a.test"], stdin=io.StringIO("Cookie: sid=SECRETVALUE1234567\n"), out=out)
        args, stdin = calls[0]
        self.assertIn("-i", args)
        self.assertNotIn("SECRETVALUE1234567", " ".join(args))
        self.assertIn("SECRETVALUE1234567", stdin)
        self.assertNotIn("SECRETVALUE", out.getvalue())
        self.assertIn("Cookie", out.getvalue())

    def test_api_key_only_on_stdin(self):
        calls = []

        def fake(args, check=False, capture=True, env=None, input_text=None):
            calls.append((args, input_text))
            return 0, '{"who": "a", "name": "X-API-Key", "hosts": ["api.acme.test"]}', ""
        r, p = self._active()
        with r, p, mock.patch.object(ac.guard, "_docker", side_effect=fake):
            out = io.StringIO()
            ac.key(self.ws, "a", hosts=["api.acme.test"], stdin=io.StringIO("SECRETVALUE1234567\n"), out=out)
        self.assertNotIn("SECRETVALUE", " ".join(calls[0][0]) + out.getvalue())
        self.assertIn("SECRETVALUE1234567", calls[0][1])
        tty = mock.Mock(isatty=lambda: True)
        with r, p, mock.patch.object(ac.guard, "_docker", side_effect=fake), mock.patch.object(ac.getpass, "getpass", side_effect=["id-1", "SECRET2"]):
            ac.key(self.ws, "a", ac.BASIC, ["api.acme.test"], stdin=tty, out=out)
        self.assertEqual(json.loads(calls[1][1]), {"name": "Authorization: Basic", "value": "id-1\nSECRET2", "hosts": ["api.acme.test"]})
        flags = lambda *a: cli.build_parser().parse_args(["ac", "key", "a", *a]).header
        self.assertEqual([flags(), flags("--basic"), flags("--bearer"), flags("--header", "X-Token")],
                         ["X-API-Key", ac.BASIC, "Authorization: Bearer", "X-Token"])

    def _active(self):
        return (mock.patch.object(ac.guard, "running", return_value=True),
                mock.patch.object(ac.shell, "active_program", return_value="test-acme"))

    def test_from_flows_identifier_on_stdin(self):
        calls = []

        def fake(args, check=False, capture=True, env=None, input_text=None):
            calls.append((args, input_text))
            return 0, json.dumps({"names": ["Cookie"], "markers": 1, "from": {"ts": "2026-12-19T10:00:00.000Z", "method": "GET", "url": "https://a/me"}}), ""
        r, p = self._active()
        with r, p, mock.patch.object(ac.guard, "_docker", side_effect=fake):
            out = io.StringIO()
            ac.session(self.ws, "a", from_flows=True, identify=" alice@a.test ", out=out,
                       stdin=io.StringIO("must not be read"))
        args, stdin = calls[0]
        self.assertEqual(args[-3:], ["--who", "a", "--from-flows"])
        self.assertNotIn("alice@a.test", " ".join(args))
        self.assertEqual(json.loads(stdin), {"identify": "alice@a.test", "markers": []})
        self.assertIn("from GET https://a/me", out.getvalue())

    def test_an_old_login_says_so(self):
        """BE-76: saved now, but from a request of before a newer login: the age and a question; in `ac status` too."""
        now = ac.datetime.datetime.now(ac.datetime.timezone.utc)
        r, p = self._active()
        for minutes, asked in ((0, False), (32, True)):
            src = {"ts": (now - ac.datetime.timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.000Z"), "method": "GET", "url": "https://login.acme.test/me"}
            with r, p, mock.patch.object(ac.guard, "_docker", return_value=(0, json.dumps({"names": ["Cookie"], "from": src}), "")):
                out = io.StringIO()
                ac.session(self.ws, "b", from_flows=True, identify="bob@acme.test", out=out)
            self.assertIn("at %s, %d min ago)" % (src["ts"], minutes), out.getvalue())
            self.assertEqual("Logged in again since? Open a page that shows bob@acme.test" in out.getvalue(), asked)
        st = {"b": {"names": ["Cookie"], "markers": 0, "set_at": "2026-12-19T10:32:00.000Z", "from": dict(src, ts="2026-12-19T10:00:00.000Z")}}
        with r, p, mock.patch.object(ac.guard, "_docker", return_value=(0, json.dumps(st), "")):
            out = io.StringIO()
            ac.status(self.ws, out=out)
        self.assertIn("set 2026-12-19T10:32:00.000Z, taken from login.acme.test 2026-12-19T10:00:00.000Z)", out.getvalue())

    def test_from_flows_needs_identify(self):
        for kw in ({"from_flows": True}, {"identify": "x@y.z"}):
            with self.assertRaises(BountyError) as cm:
                ac.session(self.ws, "a", out=io.StringIO(), **kw)
            self.assertEqual(cm.exception.exit_code, 64)

    def test_status_marks_b_expired(self):
        d = os.path.join(self.ws, "work", "test-acme", "ac")
        os.makedirs(d)
        rows = [{"ts": "2026-12-19T09:00:00Z", "b": {"status": 401, "expired": True}},     # before B was set
                {"ts": "2026-12-19T10:00:01Z", "b": {"status": 200}},
                {"ts": "2026-12-19T10:00:02Z", "b": {"status": 401, "expired": True}}]
        with open(os.path.join(d, "results.jsonl"), "w") as f:
            f.write("".join(json.dumps(r) + "\n" for r in rows))
        st = {"a": {"names": ["Cookie"], "markers": 0, "set_at": "2026-12-19T08:00:00Z"},
              "b": {"names": ["Cookie"], "markers": 0, "set_at": "2026-12-19T10:00:00Z"}}
        r, p = self._active()
        with r, p, mock.patch.object(ac.guard, "_docker", return_value=(0, json.dumps(st), "")):
            out = io.StringIO()
            ac.status(self.ws, True, out=out)
            got = json.loads(out.getvalue())
            self.assertTrue(got["b"]["expired"])
            self.assertNotIn("expired", got["a"])
            out = io.StringIO()
            ac.status(self.ws, False, out=out)
            self.assertIn("expired?", out.getvalue())
        st["b"]["set_at"] = "2026-12-19T11:00:00Z"        # set again: no replay since
        with r, p, mock.patch.object(ac.guard, "_docker", return_value=(0, json.dumps(st), "")):
            out = io.StringIO()
            ac.status(self.ws, True, out=out)
            self.assertFalse(json.loads(out.getvalue())["b"]["expired"])

    def test_replay_refused_when_automation_forbidden(self):
        self.profile(rps=0, automation="forbidden")
        with mock.patch.object(ac.guard, "running", return_value=True), \
                mock.patch.object(ac.shell, "active_program", return_value="test-acme"), \
                mock.patch.object(ac.guard, "_docker", side_effect=AssertionError("no docker")):
            with self.assertRaises(BountyError) as cm:
                ac.replay(self.ws, ["x"], run=lambda *a, **k: self.fail("must not run"))
        self.assertEqual(cm.exception.exit_code, 6)

    def test_replay_args(self):
        self.profile()
        ran = []

        class R:
            returncode = 0
            stdout = b"[]"
        with mock.patch.object(ac.guard, "running", return_value=True), \
                mock.patch.object(ac.shell, "active_program", return_value="test-acme"), \
                mock.patch.object(ac.guard, "_docker", return_value=(0, "", "")):
            ac.replay(self.ws, ["f1", "f2"], ["f2"], run=lambda a, **k: ran.append(a) or R(), out=io.StringIO())
        self.assertEqual(ran[0][-6:], ["--handle", "test-acme", "--ids", "f1,f2", "--unsafe", "f2"])
        self.assertNotIn("bounty-run", ran[0])     # root helper; it drops to hunter itself

    def test_results_flagged_first(self):
        d = os.path.join(self.ws, "work", "test-acme", "ac")
        os.makedirs(d)
        with open(os.path.join(d, "results.jsonl"), "w") as f:
            for i, h in enumerate(("none", "likely-broken-access", "public")):
                f.write(json.dumps({"ts": "2026-11-18T00:00:0%dZ" % i, "hint": h, "method": "GET", "url": "u%d" % i,
                                    "a": {"status": 200}, "b": {}, "none": {}}) + "\n")
        out = io.StringIO()
        ac.results(self.ws, "test-acme", True, out=out)
        self.assertEqual([r["hint"] for r in json.loads(out.getvalue())], ["likely-broken-access", "public", "none"])

    def test_results_text_rows_and_new_verdicts(self):
        d = os.path.join(self.ws, "work", "test-acme", "ac")
        os.makedirs(d)
        rows = [{"ts": "t1", "hint": "likely-broken-access", "method": "PATCH", "url": "https://x/rest/v1/n?id=eq.1",
                 "a": {"status": 204}, "b": {"status": 200, "verdict": "wrote", "rows": 1, "similarity": 0.0},
                 "none": {"status": 200, "verdict": "no-effect", "rows": 0, "similarity": 0.0}},
                {"ts": "t0", "hint": "none", "method": "POST", "url": "https://x/rest/v1/rpc/f",
                 "a": {"status": 200}, "b": {"status": 200, "verdict": "inconclusive", "reason": "both answers are 8 bytes or less",
                                            "similarity": 1.0}, "none": {"status": 401, "verdict": "blocked"}}]
        with open(os.path.join(d, "results.jsonl"), "w") as f:
            f.write("".join(json.dumps(r) + "\n" for r in rows))
        out = io.StringIO()
        ac.results(self.ws, "test-acme", False, out=out)
        text = out.getvalue()
        self.assertIn("B 200 wrote rows=1 (0.00)  none 200 no-effect rows=0", text)
        self.assertIn("B 200 inconclusive (1.00)  none 401 blocked\n", text)
        self.assertIn("can't be compared; check by hand", text)
        self.assertLess(text.index("CHECK"), text.index("rpc/f"))


if __name__ == "__main__":
    unittest.main()
