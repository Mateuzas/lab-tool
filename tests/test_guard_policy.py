"""Unit tests for the scope guard decision logic (container/share/bounty/guard_policy.py).

Run on the Mac (python3 3.9+) and in the image:
  python3 -B -m unittest discover -s tests -p 'test_guard_*.py'
No mitmproxy, no network.
"""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "container", "share", "bounty"))
import guard_policy as gp  # noqa: E402


def profile(ins=None, outs=None, **rules):
    r = {"rate_limit_rps": 5, "automation": "allowed", "user_agent": "Intigriti - <username> - <user agent>",
         "request_header": "X-Intigriti-Username: {Username}", "ai_use": "allowed-disclosed"}
    r.update(rules)
    return {
        "schema": 1, "handle": "intigriti-acme", "detail": "ok",
        "scope": {
            "in": ins if ins is not None else [
                {"type": "wildcard", "value": "*.acme.com"},
                {"type": "domain", "value": "acme.com"},
                {"type": "url", "value": "acme.com/paper"},
                {"type": "url", "value": "https://docs.example.org/api/"},
                {"type": "domain", "value": "Shop.Example.NET."},
                {"type": "cidr", "value": "198.51.100.0/24"},
                {"type": "android", "value": "com.acme.app"},
                {"type": "other", "value": "dash.example.io"},
            ],
            "out": outs if outs is not None else [
                {"type": "domain", "value": "community.acme.com"},
                {"type": "wildcard", "value": "*.legacy.acme.com"},
                {"type": "url", "value": "https://app.acme.com/admin"},
                {"type": "other", "value": "status.acme.com"},
                {"type": "other", "value": "Acme Passwords"},
                {"type": "cidr", "value": "198.51.100.128/25"},
            ],
        },
        "rules": r,
    }


RECON = {"hosts": ["crt.sh", "web.archive.org"], "rate_limit_rps": 1}


def pol(p=None, username="tester", recon=RECON):
    return gp.Policy(p or profile(), username, recon, "intigriti-acme")


def decide(policy, host, path="/", actor="human", scheme="https", port=443, sni=None, host_header=None,
           authority=None, ips=None):
    return gp.decide(policy, authority or host, sni if sni is not None else host,
                     host_header if host_header is not None else host, scheme == "https", scheme, port, path,
                     actor, ips)


class Browse(unittest.TestCase):
    """CONTRACTS §3.5: approved browse-only hosts."""
    def test_saved_copies_readable(self):   # BE-55: nothing about sending changes
        hosts = {h: {"methods": "read"} for h in ("cdn.other.com", "blog.acme.com", "paths.other.com")}
        p = pol(dict(profile(outs=[{"type": "domain", "value": "blog.acme.com"}, {"type": "url", "value": "paths.other.com/private"},
                                     {"type": "wildcard", "value": "*/p2p/*"}]),
                     browse={"hosts": hosts}))
        for url, ok in (("https://app.acme.com/a.js", True), ("https://cdn.other.com/a.js", True), ("https://CDN.other.com:443/a.js", True),
                        ("https://blog.acme.com/a.js", False), ("https://paths.other.com/private/a.js", False),
                        ("https://cdn.other.com/p2p/a.js", False), ("https://cdn.other.com:${p}/a.js", False), ("https://[x/a.js", False),
                        ("https://else.other.com/a.js", False), ("nope", False)):
            self.assertEqual(p.url_readable(url), ok, url)
        self.assertFalse(p.url_in_scope("https://cdn.other.com/a.js"))
        for actor in ("claude", "tool:bounty-js"):
            self.assertEqual(decide(p, "cdn.other.com", "/a.js", actor=actor).reason, "browse-human-only")


    def setUp(self):
        p = profile()
        p["browse"] = {"hosts": {"static.example.net": {"methods": "read"}, "login.idp.test": {"methods": "any"},
                                 "community.acme.com": {"methods": "any"},     # out of scope: never usable
                                 "10.0.0.1": {}, "*.wild.test": {}, "bad host": {}}}
        self.p = pol(p)

    def d(self, host, actor="human", method="GET", ips=None):
        return gp.decide(self.p, host, host, host, True, "https", 443, "/x", actor, ips, method=method)

    def test_human_read_allowed_as_browse(self):
        r = self.d("static.example.net")
        self.assertEqual((r.allowed, r.category), (True, "browse"))
        self.assertTrue(self.d("static.example.net", method="HEAD").allowed)

    def test_tools_and_claude_refused(self):
        self.assertEqual(self.d("static.example.net", actor="tool:katana").reason, "browse-human-only")
        self.assertEqual(self.d("static.example.net", actor="claude").reason, "browse-human-only")

    def test_write_methods_need_any(self):
        self.assertEqual(self.d("static.example.net", method="POST").reason, "browse-read-only")
        self.assertEqual(self.d("static.example.net", method=None).reason, "browse-read-only")
        self.assertTrue(self.d("login.idp.test", method="POST").allowed)

    def test_out_of_scope_never_browse(self):
        self.assertEqual(self.d("community.acme.com").reason, "out-of-scope")

    def test_internal_address_still_refused(self):
        self.assertEqual(self.d("static.example.net", ips=["10.1.2.3"]).reason, "internal-address")

    def test_malformed_entries_dropped(self):
        self.assertEqual(sorted(self.p.browse), ["community.acme.com", "login.idp.test", "static.example.net"])
        self.assertEqual(self.d("www.example.net").reason, "not-in-scope")

    def test_host_level_allows_upstream_connect(self):
        self.assertEqual(self.p.host_decision("static.example.net"), (None, "browse"))
        self.assertEqual(self.p.host_decision("community.acme.com")[0], "out-of-scope")

    def test_no_browse_key_is_the_old_behaviour(self):
        p = pol()
        self.assertEqual(p.browse, {})
        self.assertEqual(gp.decide(p, "static.example.net", "static.example.net", "static.example.net", True,
                                   "https", 443, "/", "human", method="GET").reason, "not-in-scope")

    def test_in_scope_targets_unchanged(self):
        r = self.d("www.acme.com", actor="tool:katana", method="POST")
        self.assertEqual((r.allowed, r.category), (True, "target"))


class Assets(unittest.TestCase):
    """CONTRACTS §3.6: a page's static assets from hosts that aren't in scope."""

    def setUp(self):
        p = profile()
        p["browse"] = {"hosts": {"app.partner.test": {"methods": "read"}}}
        self.p = pol(p)

    def d(self, host="cdn.example.net", dest="script", referer="https://www.acme.com/login", actor="human",
          method="GET", ips=None, path="/app.js"):
        return gp.decide(self.p, host, host, host, True, "https", 443, path, actor, ips, method=method,
                         fetch_dest=dest, referer=referer)

    def test_human_script_from_in_scope_page(self):
        r = self.d()
        self.assertEqual((r.allowed, r.category, r.host), (True, "asset", "cdn.example.net"))
        for dest in ("style", "image", "font", "Font", "manifest"):
            self.assertTrue(self.d(dest=dest).allowed, dest)
        self.assertTrue(self.d(method="HEAD").allowed)
        self.assertTrue(self.d(referer="https://www.acme.com").allowed)    # Origin form

    def test_referer_from_approved_browse_host(self):
        self.assertTrue(self.d(referer="https://app.partner.test/x").allowed)

    def test_navigation_and_xhr_refused(self):
        for dest in ("document", "iframe", "empty", "worker", "", None):
            r = self.d(dest=dest)
            self.assertEqual((r.allowed, r.reason, r.category), (False, "not-in-scope", "target"), dest)

    def test_tools_and_claude_refused(self):
        self.assertEqual(self.d(actor="tool:katana").reason, "not-in-scope")
        self.assertEqual(self.d(actor="claude").reason, "not-in-scope")

    def test_write_methods_refused(self):
        for m in ("POST", "OPTIONS", None):
            self.assertEqual(self.d(method=m).reason, "not-in-scope", m)

    def test_referer_must_be_in_scope(self):
        for ref in ("https://evil.test/", "https://community.acme.com/", "https://app.acme.com/admin/x",
                    "https://crt.sh/", "javascript:alert(1)", "https://www.acme.com:99999/", None, ""):
            self.assertEqual(self.d(referer=ref).reason, "not-in-scope", ref)

    def test_asset_host_out_of_scope_wins(self):
        self.assertEqual(self.d(host="community.acme.com").reason, "out-of-scope")
        self.assertEqual(self.d(host="x.legacy.acme.com").reason, "out-of-scope")

    def test_internal_address_still_refused(self):
        self.assertEqual(self.d(ips=["10.1.2.3"]).reason, "internal-address")

    def test_path_scoped_host_not_an_asset(self):
        r = self.d(host="docs.example.org", path="/static/app.js")   # in scope only under /api/
        self.assertEqual((r.allowed, r.reason, r.category), (False, "not-in-scope", "target"))

    def test_host_level_unchanged(self):
        self.assertEqual(self.p.host_decision("cdn.example.net")[0], "not-in-scope")


class ThirdParty(unittest.TestCase):
    """CONTRACTS §3.7: the human's traffic to hosts unrelated to the program passes."""

    def setUp(self):
        p = profile()
        p["scope"]["in"].append({"type": "wildcard", "value": "*.acme.co.uk"})
        p["scope"]["out"].append({"type": "domain", "value": "accounts.google.com"})
        p["browse"] = {"hosts": {"captcha.partner.test": {"methods": "read"}}}
        self.p = pol(p)

    def d(self, host, actor="human", method="GET", ips=None, path="/"):
        return gp.decide(self.p, host, host, host, True, "https", 443, path, actor, ips, method=method)

    def test_registrable_domain(self):
        rd = gp.registrable_domain
        self.assertEqual(rd("login.Acme.com."), "acme.com")
        self.assertEqual(rd("acme.com"), "acme.com")
        self.assertEqual(rd("a.b.acme.co.uk"), "acme.co.uk")
        self.assertEqual(rd("ACME.CO.UK."), "acme.co.uk")
        self.assertEqual(rd("x.shop.com.au"), "shop.com.au")
        self.assertEqual(rd("app.acme.com.zz"), "com.zz")    # unknown suffix: wider group, never narrower
        self.assertEqual(rd("10.1.2.3"), "10.1.2.3")
        self.assertEqual(rd("[2001:db8::1]"), "2001:db8::1")
        self.assertEqual(rd("localhost"), "localhost")

    def test_human_any_method(self):
        for m in ("GET", "POST", "PUT", "DELETE", None):
            r = self.d("client-api.arkoselabs.com", method=m)
            self.assertEqual((r.allowed, r.reason, r.category), (True, None, "third-party"), m)
        self.assertTrue(self.d("www.gstatic.com").allowed)

    def test_same_org_refused(self):
        # wildcard base, url host, domain entry, "other" hostname in scope.in
        for h in ("acme.co.uk", "static.example.org", "api.example.net", "x.example.io"):
            r = self.d(h, path="/x")
            self.assertEqual((r.allowed, r.reason, r.category), (False, "not-in-scope", "target"), h)
        self.assertEqual(self.d("docs.example.org", path="/static").reason, "not-in-scope")  # path-scoped host
        self.assertEqual(self.d("mail.google.com").reason, "not-in-scope")   # scope.out names google.com

    def test_scope_out_refused(self):
        self.assertEqual(self.d("accounts.google.com").reason, "out-of-scope")
        self.assertEqual(self.d("community.acme.com").reason, "out-of-scope")

    def test_glob_in_scope_counts_as_same_org(self):
        p = pol(profile(ins=[{"type": "wildcard", "value": "*acme*"}, {"type": "domain", "value": "acme.com"}]))
        self.assertEqual(decide(p, "xacmex.com").reason, "not-in-scope")
        self.assertTrue(decide(p, "www.google.com").allowed)

    def test_ip_literal_refused(self):
        self.assertEqual(self.d("203.0.113.9").reason, "not-in-scope")

    def test_not_for_tools_or_claude(self):
        for actor in ("claude", "tool:katana", "tool:unknown"):
            r = self.d("client-api.arkoselabs.com", actor=actor)
            self.assertEqual((r.allowed, r.reason), (False, "not-in-scope"), actor)

    def test_internal_address_refused(self):
        self.assertEqual(self.d("www.gstatic.com", ips=["10.1.2.3"]).reason, "internal-address")
        self.assertEqual(self.d("www.gstatic.com", ips=["169.254.169.254"]).reason, "internal-address")

    def test_read_only_browse_host_not_stricter(self):
        self.assertEqual(self.d("captcha.partner.test").category, "browse")
        r = self.d("captcha.partner.test", method="POST")
        self.assertEqual((r.allowed, r.category), (True, "third-party"))
        self.assertEqual(self.d("captcha.partner.test", actor="claude").reason, "browse-human-only")

    def test_host_level_unchanged(self):
        self.assertEqual(self.p.host_decision("www.gstatic.com")[0], "not-in-scope")


class ScopeMatching(unittest.TestCase):
    def setUp(self):
        self.p = pol()

    def reason(self, *a, **k):
        return decide(self.p, *a, **k).reason

    def test_wildcard_any_depth_not_apex(self):
        self.assertIsNone(self.reason("www.acme.com"))
        self.assertIsNone(self.reason("a.b.c.acme.com"))
        p = pol(profile(ins=[{"type": "wildcard", "value": "*.acme.com"}]))
        self.assertEqual(decide(p, "acme.com").reason, "not-in-scope")
        self.assertEqual(decide(p, "evilacme.com", actor="tool:x").reason, "not-in-scope")
        self.assertEqual(decide(p, "acme.com.evil.net", actor="tool:x").reason, "not-in-scope")

    def test_domain_exact_and_normalised(self):
        self.assertIsNone(self.reason("acme.com"))
        self.assertIsNone(self.reason("shop.example.net"))
        self.assertIsNone(self.reason("SHOP.example.net."))
        self.assertEqual(self.reason("www.shop.example.net"), "not-in-scope")

    def test_out_beats_in(self):
        self.assertEqual(self.reason("community.acme.com"), "out-of-scope")
        self.assertEqual(self.reason("x.legacy.acme.com"), "out-of-scope")
        self.assertEqual(self.reason("legacy.acme.com"), "out-of-scope")   # out wildcard covers its apex

    def test_out_url_path_prefix(self):
        self.assertEqual(self.reason("app.acme.com", "/admin"), "out-of-scope")
        self.assertEqual(self.reason("app.acme.com", "/admin/users?x=1"), "out-of-scope")
        self.assertEqual(self.reason("app.acme.com", "/ADMIN/"), "out-of-scope")
        self.assertEqual(self.reason("app.acme.com", "/x/..%2fadmin"), "out-of-scope")
        self.assertEqual(self.reason("app.acme.com", "/x/%252e%252e/admin"), "out-of-scope")
        self.assertEqual(self.reason("app.acme.com", "//admin"), "out-of-scope")
        self.assertIsNone(self.reason("app.acme.com", "/administrator"))
        self.assertIsNone(self.reason("app.acme.com", "/"))

    def test_out_other_hostname_enforced(self):
        self.assertEqual(self.reason("status.acme.com"), "out-of-scope")

    def test_in_url_without_scheme(self):
        p = pol(profile(ins=[{"type": "url", "value": "acme.com/paper"}]))
        self.assertIsNone(decide(p, "acme.com", "/paper").reason)
        self.assertIsNone(decide(p, "acme.com", "/paper/doc?x=1").reason)
        self.assertIsNone(decide(p, "acme.com", "/paper", scheme="http", port=80).reason)
        self.assertEqual(decide(p, "acme.com", "/paperclip").reason, "not-in-scope")
        self.assertEqual(decide(p, "acme.com", "/").reason, "not-in-scope")
        self.assertEqual(decide(p, "acme.com", "/paper/../account").reason, "not-in-scope")
        self.assertEqual(decide(p, "acme.com", "/paper/%2e%2e/account").reason, "not-in-scope")
        self.assertEqual(decide(p, "acme.com", "/paper/%252e%252e/account").reason, "not-in-scope")
        self.assertEqual(p.host_decision("acme.com"), (None, "target"))   # CONNECT level: host may be used

    def test_in_url_with_scheme(self):
        p = pol(profile(ins=[{"type": "url", "value": "https://docs.example.org/api/"}]))
        self.assertIsNone(decide(p, "docs.example.org", "/api/v1").reason)
        self.assertIsNone(decide(p, "docs.example.org", "/api").reason)
        self.assertEqual(decide(p, "docs.example.org", "/api/v1", scheme="http", port=80).reason, "not-in-scope")

    def test_cidr_matches_ip_literals_only(self):
        self.assertIsNone(self.reason("198.51.100.7"))
        self.assertEqual(self.reason("198.51.100.200"), "out-of-scope")
        self.assertEqual(self.reason("203.0.113.1"), "not-in-scope")
        self.assertEqual(self.address("www.acme.com", ["198.51.100.200"]), "out-of-scope")

    def test_unenforceable_types_ignored(self):
        self.assertEqual(self.reason("dash.example.io"), "not-in-scope")   # "other" in scope.in

    def test_recon_source(self):
        d = decide(self.p, "crt.sh", "/?q=%25.acme.com", actor="claude")
        self.assertTrue(d.allowed)
        self.assertEqual(d.category, "recon-source")
        self.assertEqual(self.reason("sub.crt.sh", actor="tool:x"), "not-in-scope")

    def test_out_beats_recon(self):
        p = pol(profile(outs=[{"type": "domain", "value": "crt.sh"}]))
        self.assertEqual(decide(p, "crt.sh").reason, "out-of-scope")

    def address(self, host, ips):
        return decide(self.p, host, ips=ips).reason

    def test_internal_addresses(self):
        for ip in ("10.1.2.3", "172.16.0.1", "192.168.65.7", "127.0.0.1", "169.254.169.254", "100.64.0.1",
                   "0.0.0.0", "::1", "fe80::1", "fd00::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "224.0.0.1"):
            self.assertEqual(self.address("www.acme.com", ["93.184.216.34", ip]), "internal-address", ip)
        self.assertIsNone(self.address("www.acme.com", ["93.184.216.34", "2606:2800:220:1::1"]))

    def test_internal_listed(self):
        p = pol(profile(ins=[{"type": "wildcard", "value": "*.acme.com"}, {"type": "cidr", "value": "10.9.0.0/16"}]))
        self.assertIsNone(decide(p, "vpn.acme.com", ips=["10.9.1.1"]).reason)
        self.assertEqual(decide(p, "vpn.acme.com", ips=["10.8.1.1"]).reason, "internal-address")
        self.assertIsNone(decide(p, "10.9.3.4", ips=["10.9.3.4"]).reason)
        self.assertEqual([str(n) for n in p.listed_networks], ["10.9.0.0/16"])


class HostAgreement(unittest.TestCase):
    def setUp(self):
        self.p = pol()

    def test_all_three_agree(self):
        self.assertTrue(decide(self.p, "www.acme.com", sni="WWW.acme.com.", host_header="www.acme.com:443").allowed)

    def test_mismatch(self):
        self.assertEqual(decide(self.p, "www.acme.com", host_header="community.acme.com").reason, "host-mismatch")
        self.assertEqual(decide(self.p, "www.acme.com", sni="evil.com").reason, "host-mismatch")
        self.assertEqual(decide(self.p, "www.acme.com", authority="evil.com").reason, "host-mismatch")
        self.assertEqual(decide(self.p, "www.acme.com", host_header="").reason, "host-mismatch")

    def test_mismatch_comes_before_no_profile(self):
        self.assertEqual(decide(None, "a.com", host_header="b.com").reason, "host-mismatch")
        self.assertEqual(decide(None, "a.com").reason, "no-profile")

    def test_tls_without_sni(self):
        self.assertEqual(decide(self.p, "www.acme.com", sni="").reason, "host-mismatch")
        self.assertTrue(decide(self.p, "198.51.100.7", sni="").allowed)

    def test_plain_http_has_no_sni(self):
        d = gp.decide(self.p, "www.acme.com", None, "www.acme.com", False, "http", 80, "/", "human")
        self.assertTrue(d.allowed)


class Actors(unittest.TestCase):
    def test_actor_resolution(self):
        self.assertEqual(gp.actor_for("human", None), "human")
        self.assertEqual(gp.actor_for("human", "tool:ffuf"), "tool:ffuf")
        self.assertEqual(gp.actor_for("human", "Claude"), "claude")
        self.assertEqual(gp.actor_for("human", "root; rm -rf"), "tool:unknown")
        self.assertEqual(gp.actor_for("claude", "human"), "claude")
        self.assertEqual(gp.actor_for("claude", None), "claude")

    def test_rps_zero(self):
        p = pol(profile(rate_limit_rps=0, automation="forbidden"))
        self.assertFalse(p.automation)
        self.assertEqual(p.rps, gp.DEFAULT_RPS)
        self.assertTrue(decide(p, "www.acme.com", actor="human").allowed)
        self.assertEqual(decide(p, "www.acme.com", actor="claude").reason, "automation-forbidden")
        self.assertEqual(decide(p, "www.acme.com", actor="tool:nuclei").reason, "automation-forbidden")
        self.assertTrue(decide(p, "crt.sh", actor="tool:subfinder").allowed)   # recon sources are not the target

    def test_no_scanners(self):
        """BE-77: you said the program only bans scanning: tools stay refused, Claude's single commands don't."""
        why = lambda p, actor: decide(p, "www.acme.com", actor=actor).reason
        p = pol(profile(automation="forbidden", claude_single=True))
        self.assertEqual([why(p, a) for a in ("human", "claude", "tool:nuclei", "tool:unknown")],
                         [None, None, "automation-forbidden", "automation-forbidden"])
        self.assertEqual((p.describe()["automation"], pol(profile(automation="forbidden")).describe()["automation"]), ("no-scanners", "forbidden"))
        for stricter in ({"claude_single": "yes"}, {"claude_single": True, "rate_limit_rps": 0}, {"claude_single": True, "ai_use": "forbidden"}):
            p = pol(profile(**dict({"automation": "forbidden"}, **stricter)))
            self.assertEqual((why(p, "claude"), p.describe()["automation"] == "no-scanners"), ("automation-forbidden", "ai_use" in stricter), stricter)

    def test_rps_null_defaults_to_2(self):
        p = pol(profile(rate_limit_rps=None, automation="unknown"))
        self.assertEqual(p.rps, 2.0)
        self.assertTrue(p.automation)

    def test_ai_forbidden(self):
        p = pol(profile(ai_use="forbidden"))
        self.assertEqual(decide(p, "www.acme.com", actor="claude").reason, "automation-forbidden")
        self.assertTrue(decide(p, "www.acme.com", actor="tool:ffuf").allowed)


class Templates(unittest.TestCase):
    def test_dropbox_style(self):
        p = pol()
        h = p.ident.headers("Mozilla/5.0 (X11)")
        self.assertEqual(h["X-Intigriti-Username"], "tester")
        self.assertEqual(h["User-Agent"], "Intigriti - tester - Mozilla/5.0 (X11)")
        self.assertEqual(p.ident.headers(None)["User-Agent"], "Intigriti - tester - kali-lab")

    def test_both_spellings_case_insensitive(self):
        p = pol(profile(user_agent="{UserAgent} via <USERNAME>", request_header="X-Bug-Bounty: <Username>-{username}"))
        h = p.ident.headers("curl/8")
        self.assertEqual(h["User-Agent"], "curl/8 via tester")
        self.assertEqual(h["X-Bug-Bounty"], "tester-tester")

    def test_unknown_placeholder_exit_4(self):
        for rh in ("X-Intigriti-Username: {Handle}", "X-H: <email>"):
            with self.assertRaises(gp.PolicyError) as cm:
                pol(profile(request_header=rh))
            self.assertEqual(cm.exception.exit_code, 4)
        with self.assertRaises(gp.PolicyError) as cm:
            pol(profile(user_agent="Intigriti - {researcher}"))
        self.assertEqual(cm.exception.exit_code, 4)

    def test_malformed_header_template(self):
        for rh in ("no colon here", ": value", "Bad Name: x", "Host: evil.com", "X-Bounty-Actor: human"):
            with self.assertRaises(gp.PolicyError):
                pol(profile(request_header=rh))

    def test_username_required_and_safe(self):
        with self.assertRaises(gp.PolicyError) as cm:
            pol(username=None)
        self.assertEqual(cm.exception.exit_code, 2)
        with self.assertRaises(gp.PolicyError) as cm:
            pol(username="bob\r\nX-Evil: 1")
        self.assertEqual(cm.exception.exit_code, 2)
        p = pol(profile(user_agent=None, request_header="X-Bug-Bounty: true"), username=None)
        self.assertEqual(p.ident.headers("x"), {"X-Bug-Bounty": "true"})

    def test_original_ua_with_newline_dropped(self):
        self.assertEqual(pol().ident.headers("a\r\nX: y")["User-Agent"], "Intigriti - tester - kali-lab")


class ProfileValidation(unittest.TestCase):
    def test_no_detail(self):
        p = profile()
        p["scope"] = None
        with self.assertRaises(gp.PolicyError):
            pol(p)

    def test_bad_entries_refuse_whole_profile(self):
        for bad in ({"type": "cidr", "value": "10.0.0.0/33"}, {"type": "domain", "value": "exa mple.com"},
                    {"type": "url", "value": 5}, "nope"):
            p = profile()
            p["scope"]["in"].append(bad)
            with self.assertRaises(gp.PolicyError):
                pol(p)

    def test_bad_rate(self):
        for v in (-1, "5", True):
            with self.assertRaises(gp.PolicyError):
                pol(profile(rate_limit_rps=v))

    def test_handle_must_match(self):
        with self.assertRaises(gp.PolicyError):
            gp.Policy(profile(), "tester", RECON, "intigriti-other")

    def test_no_enforceable_in_scope(self):
        with self.assertRaises(gp.PolicyError):
            pol(profile(ins=[{"type": "android", "value": "com.acme"}]))

    def test_odd_in_wildcard_allows_nothing(self):
        p = pol(profile(ins=[{"type": "wildcard", "value": "*acme*"}, {"type": "domain", "value": "acme.com"}]))
        self.assertEqual(decide(p, "xacmex.com").reason, "not-in-scope")

    def test_odd_out_wildcard_is_a_glob(self):
        p = pol(profile(outs=[{"type": "wildcard", "value": "*.acme.*"}]))
        self.assertEqual(decide(p, "www.acme.com").reason, "out-of-scope")

    def test_profile_not_mutated(self):
        p = profile()
        before = copy.deepcopy(p)
        pol(p)
        self.assertEqual(p, before)

    def test_recon_config(self):
        with self.assertRaises(gp.PolicyError):
            gp.compile_recon({"hosts": ["*.crt.sh"]})
        with self.assertRaises(gp.PolicyError):
            gp.compile_recon({"hosts": ["crt.sh"], "rate_limit_rps": 0})
        with self.assertRaises(gp.PolicyError):
            gp.compile_recon({"hosts": ["crt.sh"], "egress_ip_url": "https://api.ipify.org"})
        self.assertEqual(gp.compile_recon(None)["rate_limit_rps"], 2.0)


class RateLimit(unittest.TestCase):
    def test_spacing_and_refusal(self):
        rl = gp.RateLimiter(2)
        waits = [rl.reserve(100.0) for _ in range(25)]
        self.assertEqual(waits[:3], [0.0, 0.5, 1.0])
        allowed = [w for w in waits if w is not None]
        self.assertEqual(len(allowed), 21)       # slots 0 .. 10 s
        self.assertEqual(max(allowed), 10.0)
        self.assertTrue(all(w is None for w in waits[21:]))

    def test_refill(self):
        rl = gp.RateLimiter(5)
        self.assertEqual(rl.reserve(0.0), 0.0)
        self.assertAlmostEqual(rl.reserve(0.0), 0.2)
        self.assertEqual(rl.reserve(10.0), 0.0)

    def test_burst_then_spacing(self):
        rl = gp.RateLimiter(5, burst=gp.HUMAN_BURST)
        waits = [round(rl.reserve(100.0), 9) for _ in range(25)]   # float noise of ~1e-14 s
        self.assertEqual(waits, [0.0] * 20 + [0.2, 0.4, 0.6, 0.8, 1.0])

    def test_burst_refill_after_idle(self):
        rl = gp.RateLimiter(5, burst=20)
        for _ in range(20):
            rl.reserve(0.0)
        self.assertAlmostEqual(rl.reserve(0.0), 0.2)       # bucket empty
        self.assertEqual([round(rl.reserve(1.2), 9) for _ in range(5)], [0.0] * 5)   # 1 s idle: 5 tokens back
        self.assertGreater(rl.reserve(1.2), 0.0)
        self.assertEqual([round(rl.reserve(100.0), 9) for _ in range(20)], [0.0] * 20)   # long idle: full, never more
        self.assertGreater(rl.reserve(100.0), 0.0)

    def test_burst_1_is_strict(self):
        a, b = gp.RateLimiter(2), gp.RateLimiter(2, burst=1)
        times = [100.0] * 25 + [103.0, 103.1, 120.0, 120.0]
        self.assertEqual([a.reserve(t) for t in times], [b.reserve(t) for t in times])

    def test_burst_refusal_beyond_max_wait(self):
        rl = gp.RateLimiter(2, burst=20)
        waits = [rl.reserve(100.0) for _ in range(45)]
        allowed = [w for w in waits if w is not None]
        self.assertEqual(len(allowed), 20 + 20)          # burst + slots 0.5 .. 10 s
        self.assertEqual(max(allowed), 10.0)
        self.assertTrue(all(w is None for w in waits[40:]))
        self.assertEqual(rl.reserve(100.0), None)        # refusals reserved nothing

    def test_human_queues_instead_of_refusing(self):
        # BE-41: a 60-request page load at 2 rps: all queued, the last ~20 s later; tools still refused beyond 10 s
        human, tool = gp.RateLimiter(2, burst=gp.HUMAN_BURST), gp.RateLimiter(2)
        waits = [human.reserve(100.0, gp.HUMAN_MAX_WAIT_S) for _ in range(60)]
        self.assertNotIn(None, waits)
        self.assertAlmostEqual(waits[-1], 20.0)
        self.assertEqual(len([w for w in (tool.reserve(100.0) for _ in range(60)) if w is not None]), 21)
        self.assertIsNone(human.reserve(100.0))   # without the override: the 10 s limit


class Refusals(unittest.TestCase):
    def test_every_reason_has_text(self):
        for r in gp.REASONS:
            first, text = gp.refusal_body(r).split("\n", 1)
            self.assertEqual(first, "bounty-guard REFUSED (%s): this response is from the scope guard, "
                                    "not the target" % r)
            self.assertTrue(text.endswith("\n") and text.count("\n") == 1)
            self.assertNotIn(r, text)          # a readable explanation, not the bare code

    def test_names_the_host_and_who_sent_you(self):
        self.assertEqual(gp.refusal_body("out-of-scope", "acme.test", sent_by="app.acme.test").split("\n", 1)[1],
                         "host or path is out of scope for the active program (acme.test)\napp.acme.test sent you on to acme.test, which "
                         "this program excludes. If you wanted to log in, open the login address directly.\n")
        self.assertIn("which is not in this program's scope", gp.refusal_body("not-in-scope", "x.test", sent_by="app.acme.test"))
        self.assertNotIn("sent you", gp.refusal_body("rate-limited", "acme.test", sent_by="app.acme.test"))


class RunAs(unittest.TestCase):
    """BE-43: bounty-run --as: the marker, the label and the per-request gate."""
    def test_marker(self):
        gid = "0123456789abcdef" * 2
        self.assertEqual(gp.as_marker("as:a:" + gid), ("a", gid))
        self.assertEqual(gp.as_marker(" as:b:%s " % gid), ("b", gid))
        for bad in (None, "claude", "as:c:" + gid, "as:a:" + gid[:-1], "as:a:%s:x" % gid, "as:A:" + gid):
            self.assertIsNone(gp.as_marker(bad))
        self.assertEqual(gp.actor_for("claude", "as:a:" + gid), "claude")     # never another actor
        self.assertEqual(gp.actor_for("human", "as:a:" + gid), "tool:unknown")

    def test_label(self):
        self.assertEqual(gp.as_label("a", False), "claude as a")
        self.assertEqual(gp.as_label("b", True), "claude as b write")

    def test_method_gate(self):
        g = {"headers": [["Cookie", "sid=x"]], "write": False}
        for m in ("GET", "head", "OPTIONS"):
            self.assertIsNone(gp.as_decision(g, m))
        for m in ("POST", "PUT", "PATCH", "DELETE", "PROPFIND", None):
            self.assertEqual(gp.as_decision(g, m), "as-write")
        self.assertIsNone(gp.as_decision(dict(g, write=True), "DELETE"))
        self.assertEqual(gp.as_decision(g, "GET", upgrade=True), "as-upgrade")

    def test_grant_and_session_first(self):
        self.assertEqual(gp.as_decision(None, "GET"), "as-no-grant")
        self.assertEqual(gp.as_decision({"headers": None, "write": True}, "POST"), "as-no-session")

    def test_refusal_text(self):
        body = gp.refusal_body("as-no-session", text="no session for account A: browse as A in Burp first")
        self.assertEqual(body, "bounty-guard REFUSED (as-no-session): this response is from the scope guard, not the target\n"
                               "no session for account A: browse as A in Burp first\n")
        self.assertIn("--write", gp.refusal_body("as-write"))


class Exceptions(unittest.TestCase):
    """BE-53: one path you opened inside a scope.out path exclusion (browse.json "exceptions", CONTRACTS §2.3)."""
    OUT = {"type": "wildcard", "value": "https://www.x.com/api/v1/projects/*", "description": "Reading public data only."}
    REC = {"of": OUT["value"], "note": OUT["description"], "by": "me", "at": "2026-12-27T00:00:00Z"}
    MINE = "www.x.com/api/v1/projects/alice"

    def policy(self, exceptions=None, out=None, more_out=(), ins=None):
        p = profile(ins=ins or [{"type": "domain", "value": "www.x.com"}], outs=[out or self.OUT] + list(more_out))
        return pol(dict(p, browse={"exceptions": {self.MINE: self.REC} if exceptions is None else exceptions}))

    def test_only_that_path_opens(self):
        p = self.policy()
        for path in ("/api/v1/projects/alice", "/api/v1/projects/alice/", "/api/v1/projects/alice/p1?x=../y", "/api/v1/projects/alice/a%20b"):
            for method in ("GET", "POST", "DELETE"):
                self.assertTrue(gp.decide(p, *["www.x.com"] * 3, True, "https", 443, path, "claude", None, method).allowed, path)
        base = "/api/v1/projects/"
        for path in ["/api/v1/projects", base, base + "bob", base + "tags", base + "alice2", base + "Alice", base + "%61lice", "/API/v1/projects/alice"] + [
                base + "alice" + t for t in ("/../bob", "/%2e%2e/bob", "/..%2fbob", "/%252e%252e/bob", "/%25252e%25252e%25252fbob", "/..;/bob",
                                             ";/../bob", "%3b/x", "\\..\\bob", "%5c..%5cbob", "/.%00./bob", "%2f..%2fbob", "//bob", "/./../bob",
                                             "%3f/../bob", "/..%3fbob", "/%2e%2e%3f", "%23/../bob", "#/../bob", "/%c0%ae%c0%ae/bob", "/\u202e", "%09", "/..")]:
            for actor in ("human", "claude"):
                self.assertEqual(decide(p, "www.x.com", path, actor=actor).reason, "out-of-scope", path)

    def test_removed_or_changed_exclusion_closes_it(self):
        ok = lambda p: decide(p, "www.x.com", "/api/v1/projects/alice").allowed  # noqa: E731
        self.assertTrue(ok(self.policy()))
        self.assertFalse(ok(self.policy({})))
        self.assertFalse(ok(self.policy(out=dict(self.OUT, description="Everything here is out."))))
        self.assertFalse(ok(self.policy(out=dict(self.OUT, value="https://www.x.com/api/v1/*"))))
        self.assertFalse(ok(self.policy(more_out=[{"type": "url", "value": "www.x.com/api/v1/projects/alice"}])))   # another exclusion wins
        self.assertFalse(ok(self.policy(more_out=[{"type": "wildcard", "value": "*/alice/*"}])))
        p = self.policy(ins=[{"type": "domain", "value": "a.x.com"}])
        self.assertEqual(decide(p, "www.x.com", "/api/v1/projects/alice").reason, "not-in-scope")   # never adds a host

    def test_unusable_exceptions_open_nothing(self):
        host = dict(self.OUT, value="www.x.com")
        anyhost = dict(self.OUT, value="*/projects/*")
        for url, rec, out in [("www.x.com/api/v1/projects", self.REC, None), ("www.x.com/api/v1/projects/", self.REC, None),
                              ("www.x.com/", self.REC, None), ("www.x.com/api/v1/projects/*", self.REC, None),
                              ("www.x.com/api/v1/projects/a*", self.REC, None), ("www.x.com/api/v1/projects/a/../b", self.REC, None),
                              ("www.x.com/api/v1/projects/a;b", self.REC, None), ("www.x.com:8443/api/v1/projects/alice", self.REC, None),
                              ("a.x.com/api/v1/projects/alice", self.REC, None), ("*.x.com/api/v1/projects/alice", self.REC, None),
                              ("www.x.com/admin", self.REC, None), (self.MINE, "x", None), (self.MINE, {}, None),
                              (self.MINE, dict(self.REC, note=""), dict(self.OUT, description="")),
                              ("www.x.com/a", dict(self.REC, of="www.x.com"), host),
                              ("www.x.com/projects/alice", dict(self.REC, of="*/projects/*"), anyhost), ("[", self.REC, None)]:
            p = self.policy({url: rec}, out=out)
            self.assertEqual(p.exceptions, {}, url)
        self.assertEqual(self.policy("nope").exceptions, {})
        self.assertEqual(self.policy().describe()["exceptions"], [self.MINE])


class ScopeForms(unittest.TestCase):
    """BE-39: every form a scope entry comes in; bounty/tests/test_scope.py checks recon agrees."""
    FORMS = [  # (type, value, [(host, port, path, allowed)])
        ("url", "x.com/*", [("x.com", 443, "/", True), ("x.com", 443, "/a/b", True), ("a.x.com", 443, "/", False)]),
        ("wildcard", "www.x.com/*", [("www.x.com", 443, "/a", True)]),
        ("url", "x.com/api/*", [("x.com", 443, "/api/v1", True), ("x.com", 443, "/apix", False), ("x.com", 443, "/", False),
                                ("x.com", 443, "/api/%2e%2e/admin", False)]),
        ("wildcard", "s.x.com/api/*", [("s.x.com", 443, "/api/q", True), ("s.x.com", 443, "/admin", False)]),
        ("url", "x.com/a/*/b", [("x.com", 443, "/a/1/b", False)]),     # a '*' inside the path matches nothing
        ("url", "https://X.com./app", [("x.com", 443, "/app/1", True), ("x.com", 443, "/other", False)]),
        ("domain", "x.com:8443", [("x.com", 8443, "/", True), ("x.com", 443, "/", False)]),
        ("wildcard", "x.com:8443", [("x.com", 8443, "/", True), ("x.com", 443, "/", False)]),
        ("url", "http://x.com:8080/path/*", [("x.com", 8080, "/path/a", True), ("x.com", 9090, "/path/a", False)]),
        ("wildcard", "*.X.com.", [("a.b.x.com", 443, "/", True), ("x.com", 443, "/", False)]),
        ("wildcard", "*.x.com/api/*", [("a.x.com", 443, "/api/1", True), ("a.x.com", 443, "/", False)]),
    ]

    def test_square_brackets_are_a_policy_error(self):
        # urlsplit reads '[' as IPv6 and raises ValueError, which no caller catches (TrueLayer's scope)
        for typ in ("url", "wildcard"):
            for out in (False, True):
                with self.assertRaises(gp.PolicyError):
                    gp.compile_entry({"type": typ, "value": "https://api.acme[-sandbox].com/"}, out)

    def test_forms(self):
        for typ, value, checks in self.FORMS:
            p = pol(profile(ins=[{"type": typ, "value": value}], outs=[]))
            for host, port, path, ok in checks:
                d = decide(p, host, path, actor="tool:x", port=port, scheme="http" if port == 8080 else "https")
                self.assertEqual(d.allowed, ok, "%s %s: %s:%s%s" % (typ, value, host, port, path))

    def test_out_path_wildcard_excludes(self):
        p = pol(profile(ins=[{"type": "domain", "value": "x.com"}], outs=[{"type": "url", "value": "x.com/admin/*"},
                                                                          {"type": "url", "value": "x.com/a*/z"}]))
        self.assertEqual(decide(p, "x.com", "/admin/u").reason, "out-of-scope")
        self.assertEqual(decide(p, "x.com", "/a/q").reason, "out-of-scope")   # cut at the first "*"
        self.assertTrue(decide(p, "x.com", "/shop").allowed)

    # BE-50: a path in scope.out excludes that path, whatever the entry's type; never less than it says
    OUT_FORMS = [  # (type, value, [refused (host, path)], [allowed (host, path)])
        ("wildcard", "https://www.x.com/api/v1/projects/*",
         [("www.x.com", p) for p in ("/api/v1/projects", "/api/v1/projects/7", "/API/v1/Projects/7", "/api/v1/%70rojects/7",
                                     "/a/..%2fapi/v1/projects/7", "//api/v1/projects")],
         [("www.x.com", "/"), ("www.x.com", "/api/v1/users"), ("www.x.com", "/api/v1/projectsx"), ("a.x.com", "/api/v1/projects/7")]),
        ("wildcard", "www.x.com/forum/users/*.json", [("www.x.com", "/forum/users/a.json"), ("www.x.com", "/forum/users/a")],
         [("www.x.com", "/forum/t/1")]),
        ("wildcard", "*/p2p/*", [("a.x.com", "/p2p"), ("a.x.com", "/p2p/1"), ("www.x.com", "/v1/P2P/pay"), ("a.x.com", "/v1/x/..%2fp2p/1")],
         [("a.x.com", "/"), ("a.x.com", "/p2px/1"), ("a.x.com", "/xp2p/1")]),
        ("url", "*/p2p/*", [("a.x.com", "/v1/p2p/pay")], [("a.x.com", "/v1")]),
        ("wildcard", "a.*/p2p/*", [("a.x.com", "/v1/p2p/pay")], [("a.x.com", "/v1"), ("b.x.com", "/p2p/1")]),
        ("wildcard", "*.a.x.com/adm/*", [("b.a.x.com", "/adm/1"), ("a.x.com", "/adm/1")], [("b.a.x.com", "/"), ("www.x.com", "/adm/1")]),
        ("wildcard", "www.x.com/api*", [("www.x.com", "/api"), ("www.x.com", "/api-v2/q"), ("www.x.com", "/api/q")], [("www.x.com", "/v/api")]),
        ("url", "www.x.com/api*", [("www.x.com", "/api-v2/q")], [("www.x.com", "/shop")]),
        ("wildcard", "wss://www.x.com/live/*", [("www.x.com", "/live/1")], [("www.x.com", "/")]),
        ("url", "wss://www.x.com/live", [("www.x.com", "/live/1")], [("www.x.com", "/")]),
        # still the whole host
        ("wildcard", "www.x.com/*", [("www.x.com", "/"), ("www.x.com", "/a")], [("a.x.com", "/")]),
        ("wildcard", "www.x.com/*/admin", [("www.x.com", "/"), ("www.x.com", "/a")], [("a.x.com", "/")]),
        ("wildcard", "www.x.com:8443", [("www.x.com", "/")], [("a.x.com", "/")]),
        ("wildcard", "*x.com/*", [("www.x.com", "/"), ("a.x.com", "/a")], []),
    ]

    def test_out_forms(self):
        for typ, value, refused, allowed in self.OUT_FORMS:
            p = pol(profile(ins=[{"type": "wildcard", "value": "*.x.com"}], outs=[{"type": typ, "value": value}]))
            for host, path in refused:
                self.assertEqual(decide(p, host, path).reason, "out-of-scope", "%s %s: %s%s" % (typ, value, host, path))
            for host, path in allowed:
                self.assertTrue(decide(p, host, path).allowed, "%s %s: %s%s" % (typ, value, host, path))

    def test_out_path_on_any_host_names_no_organisation(self):
        p = pol(profile(ins=[{"type": "wildcard", "value": "*.x.com"}], outs=[{"type": "wildcard", "value": "*/p2p/*"}]))
        self.assertTrue(p.third_party("cdn.other.test"))
        self.assertFalse(p.third_party("y.x.com"))
        over = {"hosts": {"idp.other.test": {"methods": "read"}}}
        p = pol(dict(profile(ins=[{"type": "wildcard", "value": "*.x.com"}], outs=[{"type": "wildcard", "value": "*/p2p/*"}]), browse=over))
        self.assertTrue(decide(p, "idp.other.test", "/login").allowed)
        self.assertEqual(decide(p, "idp.other.test", "/v1/p2p/x").reason, "out-of-scope")
        p = pol(profile(ins=[{"type": "wildcard", "value": "*.x.com"}], outs=[{"type": "wildcard", "value": "*.acme.*/p/*"}]))
        self.assertFalse(p.third_party("www.acme.test"))   # a glob that names one still does

    def test_brand_tld_glob_is_the_organisation(self):
        p = pol(profile(ins=[{"type": "domain", "value": "x.com"}, {"type": "wildcard", "value": "*.dhl"}], outs=[]))
        self.assertFalse(p.third_party("www.dhl"))

    def test_in_scope_star_never_widens(self):
        p = pol(profile(ins=[{"type": "url", "value": "x.com/a/**"}, {"type": "url", "value": "x.com/b*"}], outs=[]))
        for path in ("/a/zz", "/bc"):
            self.assertEqual(decide(p, "x.com", path).reason, "not-in-scope", path)

    def test_named_hosts(self):
        bases, hosts = gp.named_hosts([{"type": "wildcard", "value": "*.x.com"}, {"type": "url", "value": "http://y.com:8080/p/*"},
                                       {"type": "wildcard", "value": "z.com/*"}, {"type": "cidr", "value": "10.0.0.0/8"}])
        self.assertEqual((bases, hosts), (["x.com"], [("y.com", "http://y.com:8080/p/"), ("z.com", None)]))


class ScopeAdditions(unittest.TestCase):
    """BE-39: approved additions ride in profile.browse["scope"]; scope.out wins."""

    def prof(self, status="approved", entry=None):
        p = profile(outs=[{"type": "domain", "value": "community.acme.com"}])
        e = entry or {"type": "url", "value": "api.example.dev/v1/*"}
        p["browse"] = {"scope": {gp.compile_entry(e, False).host: {"status": status, "entry": e}}}
        return p

    def test_approved_allowed_path_limited(self):
        p = pol(self.prof())
        self.assertTrue(decide(p, "api.example.dev", "/v1/x", actor="claude").allowed)
        self.assertEqual(decide(p, "api.example.dev", "/v2", actor="claude").reason, "not-in-scope")

    def test_rejected_and_unapproved_refused(self):
        self.assertEqual(decide(pol(self.prof("rejected")), "api.example.dev", "/v1/x", actor="claude").reason, "not-in-scope")
        self.assertEqual(decide(pol(profile()), "api.example.dev", "/v1/x", actor="claude").reason, "not-in-scope")

    def test_scope_out_wins(self):
        p = pol(self.prof(entry={"type": "domain", "value": "community.acme.com"}))
        self.assertEqual(decide(p, "community.acme.com").reason, "out-of-scope")


class GuardErrors(unittest.TestCase):
    def test_body_and_reason(self):
        self.assertEqual(gp.error_body("dns", "cannot resolve x.acme.com").split("\n")[0],
                         "bounty-guard ERROR (dns): this response is from the scope guard, not the target")
        for msg, want in (("bounty-guard refused upstream connection: dns", "dns"),
                          ("bounty-guard refused upstream connection: out-of-scope", "connect"),
                          ("[Errno 111] Connect call failed ('203.0.113.10', 81)", "connect"),
                          ("TLS verification failed: hostname mismatch", "tls"),
                          ("certificate verify failed", "tls"),
                          ("Server disconnected.", "upstream"),
                          ("Client disconnected.", None), ("Connection killed.", None)):
            self.assertEqual(gp.guard_error_reason(msg), want, msg)


if __name__ == "__main__":
    unittest.main()
