"""BE-38 (CONTRACTS §10.7): recon js logic (js_core, by path) and the Mac-side gates. No network."""

import base64
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

from bounty import recon
from bounty.tests.test_recon import Base, profile
from bounty.util import BountyError

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "container", "share", "bounty"))     # js_core imports redact_core
_spec = importlib.util.spec_from_file_location("js_core", os.path.join(ROOT, "container", "share", "bounty", "js_core.py"))
jc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(jc)

# webpack 5 (CRA-style): numeric keys incl. exponent notation, quoted and unquoted name keys, a name
# map with `|| id` fallback and a hash map.
WP5 = ('(()=>{var r={};r.p="/";r.u=e=>"static/js/"+({12:"vendors","admin-panel":"admin",8e3:"big"}[e]||e)'
       '+"."+{12:"aaa1",45:"bbb2",8e3:"ccc3",1e4:"ddd4","admin-panel":"eee5",\'q-x\':"fff6"}[e]+".chunk.js",'
       'r.miniCssF=e=>"static/css/"+e+".css"})();')
# webpack 4 jsonp script src
WP4 = 'function i(e){return c.p+"static/js/"+({}[e]||e)+"."+{0:"h0",3:"h3",2e3:"h2k"}[e]+".chunk.js"}c.p="/app/";'
# Next.js
NEXT = ('d.u=function(e){return"static/chunks/"+(({261:"reactPlayerTwitch",5e2:"pages-x"})[e]||e)+"."'
        '+({261:"t1",500:"t2",777:"t3"})[e]+".js"},d.p="/_next/"')
# template literal, automatic public path
TPL = 'n.u=e=>`static/js/${e}.${{1:"x1",2e1:"x20"}[e]}.js`,n.p=""'


class ChunkMap(unittest.TestCase):
    def test_webpack5_keys(self):
        urls = jc.chunk_urls("https://app.acme.test/static/js/runtime.js", WP5)
        self.assertEqual(sorted(urls), sorted("https://app.acme.test/static/js/" + n for n in (
            "vendors.aaa1.chunk.js", "45.bbb2.chunk.js", "big.ccc3.chunk.js", "10000.ddd4.chunk.js",
            "admin.eee5.chunk.js", "q-x.fff6.chunk.js")))

    def test_exponent_keys_are_numbers(self):
        self.assertEqual(jc._key("8e3", False), "8000")
        self.assertEqual(jc._key("1.5e1", False), "15")
        self.assertEqual(jc._key("8e3", True), "8e3")    # a quoted key is a name

    def test_webpack4_next_template(self):
        self.assertEqual(jc.chunk_urls("https://a.acme.test/x/main.js", WP4),
                         ["https://a.acme.test/app/static/js/" + n for n in ("0.h0.chunk.js", "2000.h2k.chunk.js", "3.h3.chunk.js")])
        self.assertEqual(sorted(jc.chunk_urls("https://a.acme.test/_next/static/chunks/webpack.js", NEXT)),
                         ["https://a.acme.test/_next/static/chunks/" + n
                          for n in ("777.t3.js", "pages-x.t2.js", "reactPlayerTwitch.t1.js")])
        # automatic public path: the runtime's folder minus the filename's static/js/
        self.assertEqual(jc.chunk_urls("https://a.acme.test/static/js/rt.js", TPL),
                         ["https://a.acme.test/static/js/1.x1.js", "https://a.acme.test/static/js/20.x20.js"])

    def test_no_runtime(self):
        self.assertEqual(jc.chunk_urls("https://a.acme.test/a.js", "var u={1:'a'};x.u=5;"), [])


A = "https://app.acme.test/assets/"
# Vite 5 production output, minified: static imports, a lazy route through the preload helper with
# __vite__mapDeps, a worker via new URL(…, import.meta.url), a bare package and a CSS import.
VITE = ('const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/Dashboard-C3x9.js",'
        '"assets/chart-Dk2q.js","assets/Dashboard-a1.css"])))=>i.map(i=>d[i]);'
        'import{r as e,j as t}from"./vendor-BxY12.js";import"./index-x.css";export{c as default}from"../shared/util-9.js";'
        'import*as R from"react";const p=e.lazy(()=>Y(()=>import("./Settings-Qw1.js"),__vite__mapDeps([0,1])));'
        'const w=new Worker(new URL("./worker-Zz.js",import.meta.url),{type:"module"});'
        'const q=()=>import(`./Lazy-L1.js`);var n=["not a path.js","x"];')
# Vite 4 (no mapDeps): deps array inline; @originjs federation remoteEntry and the host's remotes.
VITE4 = 'const h=Y(()=>import("./Admin-A1.js"),["assets/Admin-A1.js","assets/admin-B2.css"]);'
REMOTE_ENTRY = ('const exposes={"./Button":()=>{dynamicLoadingCss(["style-x.css"],!1,"./Button");'
                'return __federation_import("./__federation_expose_Button-k9.js").then(m=>()=>m)}};')
FED_HOST = ('const remotesMap={"billing":{url:"https://billing.acme.test/assets/remoteEntry.js",format:"esm",from:"vite"},'
            '"wp":"wp@/static/remoteEntry.js"};')
HTML = ('<!doctype html><html><head><script type="module" crossorigin src="/assets/index-D1.js"></script>'
        '<link rel="modulepreload" crossorigin href="/assets/vendor-BxY12.js"><link rel=stylesheet href="/a.css">'
        "<script src='https://cdn.other.test/lib.js'></script><link rel=\"preload\" href=\"/x.js\"></head></html>")


class EsModules(unittest.TestCase):
    def test_vite_imports(self):
        self.assertEqual(sorted(jc.module_urls(A + "index-D1.js", VITE)), sorted([
            A + "Dashboard-C3x9.js", A + "chart-Dk2q.js", A + "vendor-BxY12.js",
            "https://app.acme.test/shared/util-9.js", A + "Settings-Qw1.js", A + "worker-Zz.js", A + "Lazy-L1.js"]))

    def test_deps_base_from_importer(self):
        self.assertEqual(sorted(jc.module_urls("https://app.acme.test/app/assets/index.js", VITE4)),
                         ["https://app.acme.test/app/assets/Admin-A1.js"])
        # importer outside the deps' folder: deps are relative to the site root
        self.assertEqual(jc.module_urls("https://app.acme.test/m.js", VITE4), ["https://app.acme.test/Admin-A1.js",
                                                                                "https://app.acme.test/assets/Admin-A1.js"])

    def test_federation(self):
        self.assertEqual(jc.module_urls(A + "remoteEntry.js", REMOTE_ENTRY), [A + "__federation_expose_Button-k9.js"])
        self.assertEqual(jc.module_urls(A + "index.js", FED_HOST), ["https://billing.acme.test/assets/remoteEntry.js",
                                                                    "https://app.acme.test/static/remoteEntry.js"])

    def test_html(self):
        self.assertEqual(jc.html_scripts("https://app.acme.test/", HTML),
                         [A + "index-D1.js", A + "vendor-BxY12.js", "https://cdn.other.test/lib.js"])
        self.assertEqual(jc.html_scripts("https://app.acme.test/", '<script src="http://[x"></script><script>1</script>'
                                         '<script src="data:,1"></script><script src=/a.js></script>'), ["https://app.acme.test/a.js"])

    def test_scripts_named_in_an_inline_script(self):
        """BE-80: a page may list its bundle in its own script instead of a tag."""
        page = "https://app.acme.test/shop/"
        for code, want in (
                ('window.__MAP__=[{"tag":"script","src":"https://app.acme.test/assets/index-D1.js","type":"module"},{"href":"/a.css"}]', [A + "index-D1.js"]),
                ('{"js":"\\/assets\\/index-D1.js?v=2","img":"/logo.png"}', [A + "index-D1.js?v=2"]),
                ('{"js":"\\u002Fassets\\u002findex-D1.js"}', [A + "index-D1.js"]),
                ('let m=JSON.parse("{\\"src\\":\\"/assets/index-D1.js\\"}")', [A + "index-D1.js"]),
                ("s.src='//cdn.other.test/lib.mjs'", ["https://cdn.other.test/lib.mjs"]),
                ('import"/assets/index-D1.js";import * as r from "./root-1.js"', [A + "index-D1.js", page + "root-1.js"]),
                ('var a="app.js is small", b="/js/"+x+".js", c=`/${v}/x.js`, d="http://[x.js", e="/docs/js"', []),
                ('import("http://[x.js")', [])):
            self.assertEqual(jc.html_scripts(page, '<p>"/no.js"</p><SCRIPT type="x">%s</SCRIPT ><p>"/no.js"</p>' % code), want, code)
        self.assertEqual(jc.html_scripts(page, '<script src="/a.js"></script><script>x="/b.js";y="/a.js"</script><script>"/c.js"'),
                         ["https://app.acme.test/" + n for n in ("a.js", "b.js", "c.js")])

    def test_a_broken_address_is_skipped(self):
        """One bad address in a target's script used to end the whole run."""
        self.assertEqual(jc.module_urls(A + "a.js", 'import("http://[x.js");import("./b.js")'), [A + "b.js"])
        self.assertIsNone(jc.source_map_ref("x//# sourceMappingURL=http://[x.map", A + "a.js"))
        self.assertEqual(jc.chunk_base(A + "a.js", 'r.p="http://[";', "x.js"), A)

    def test_a_hostile_page_is_quick(self):
        t = time.monotonic()
        for text in ("<script>" * 50000, "<script>'/" + ".js?" * 50000, "<script>" + "'/a" * 100000, "<script>" + "\\/" * 200000,
                     "<script>" + "import " * 30000, "<script>" + "export{a," * 30000, "<script>import" + " " * 200000):
            jc.html_scripts("https://app.acme.test/", text)
        self.assertLess(time.monotonic() - t, 5)

    def test_no_modules(self):
        self.assertEqual(jc.module_urls(A + "a.js", 'var important="x";a.import("y");"./z.png";'), [])


def _bounty_js():
    import importlib.machinery
    loader = importlib.machinery.SourceFileLoader("bounty_js", os.path.join(ROOT, "container", "bin", "bounty-js"))
    bj = importlib.util.module_from_spec(importlib.util.spec_from_loader("bounty_js", loader))
    loader.exec_module(bj)
    return bj


class AddMap(unittest.TestCase):
    def test_catch_all_page_is_not_a_map(self):
        bj = _bounty_js()
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        run = bj.Run(None, None, d, 10)
        u = "https://app.acme.test/a.js"
        self.assertFalse(bj.add_map(run, u + ".map", b"<!doctype html><html></html>", u))
        self.assertNotIn(u, run.mapped)     # its own routes are still read
        good = json.dumps({"version": 3, "sources": ["src/a.js"], "sourcesContent": ["x"]}).encode()
        self.assertTrue(bj.add_map(run, u + ".map", good, u))
        self.assertIn(u, run.mapped)


class Policy(object):
    def host_decision(self, h):
        return (None, "target") if h.endswith("acme.test") else ("not-in-scope", "target")

    def url_readable(self, url):    # cdn.test: approved for your own browsing
        return "acme.test/" in url or url.startswith("https://cdn.test/")

    def browse_decision(self, host, _method, _actor):
        return None if host == "cdn.test" else "not-in-scope"


class Site(object):
    """A fake guard + target: url -> body (200, with an ETag), a bot wall (403) for `walled`, anything
    else 404; logs every request."""
    def __init__(self, files):
        self.files, self.log, self.refused, self.walled = dict(files), [], [], set()

    def get(self, url, extra=None):
        self.log.append((url, dict(extra or {})))
        if url in self.walled:
            return 403, b"", None, None, {"cf-mitigated": "challenge"}
        if url not in self.files:
            return 404, b"", None, None, {}
        etag = '"%d"' % hash(self.files[url])
        if (extra or {}).get("If-None-Match") == etag:
            return 304, b"", None, None, {}
        return 200, self.files[url], None, None, {"ETag": etag}


B = "https://app.acme.test/"
C = "https://new.acme.test/"
CHUNKS = {B + "static/js/%d.c%d.chunk.js" % (i, i): b'var r="/route-%d";' % i for i in range(8)}
SITE = dict(CHUNKS, **{
    B: b'<script src="/static/js/runtime.js"></script>',
    B + "static/js/runtime.js": b'r.u=e=>"static/js/"+e+"."+{%s}[e]+".chunk.js";' % ",".join(
        '%d:"c%d"' % (i, i) for i in range(8)).encode(),
    C + "x.js": b'var r="/new-route";',
})


class Incremental(unittest.TestCase):
    """BE-42: a re-run reuses the disk and the manifest, re-checks only entry points."""
    def setUp(self):
        self.bj = _bounty_js()
        self.bj.log = lambda _line: None
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        os.makedirs(os.path.join(self.d, "recon"))
        self.site = Site(SITE)

    def go(self, scripts, **kw):
        self.site.log = []
        run = self.bj.Run(Policy(), self.site, self.d, kw.pop("limit", 100), **kw)
        seeds = {"scripts": scripts, "visited": ["/route-1"]}
        self.bj.run_all(run, seeds)
        run.save_manifests()
        return run, self.bj.results(run, seeds, self.d, os.path.join(self.d, "recon"), "p")

    def urls(self):
        return [u for u, _h in self.site.log]

    def test_rerun_reuses_disk_and_rechecks_entries(self):
        self.go([B + "static/js/runtime.js"])
        first = self.urls()
        self.assertTrue(set(CHUNKS) <= set(first))
        self.assertEqual(sum(u.endswith(".map") for u in first), 1)     # the entry probe, a 404
        run, d = self.go([B + "static/js/runtime.js"] + list(CHUNKS))   # recon js's own fetches come back as seeds
        self.assertEqual(sorted(self.urls()), [B, B + "static/js/runtime.js"])   # entries only, no chunk, no map
        self.assertTrue(all("If-None-Match" in h for _u, h in self.site.log))
        st = d["hosts"]["app.acme.test"]
        self.assertEqual((st["fetched"], st["reused"], st["routes"]), (0, 10, 8))
        self.assertEqual(len(st["never_visited"]), 7)                  # still diffed against the visited paths

    def test_changed_entry_fetches_only_new_urls(self):
        self.go([B + "static/js/runtime.js"])
        self.site.files[B + "static/js/runtime.js"] += b'r.u=e=>"static/js/"+e+"."+{9:"c9"}[e]+".chunk.js";'
        self.site.files[B + "static/js/9.c9.chunk.js"] = b"var x=1;"
        self.go([B + "static/js/runtime.js"])
        self.assertEqual(sorted(self.urls()), [B, B + "static/js/9.c9.chunk.js", B + "static/js/runtime.js"])

    def test_map_probes_stop_after_misses(self):
        self.site.files[B + "static/js/runtime.js.map"] = b'{"version":3,"sources":["a.js"],"sourcesContent":["x"]}'
        self.go([B + "static/js/runtime.js"])   # the entry has a map, so every chunk is probed: all 404
        maps = [u for u in self.urls() if u.endswith(".map")]
        self.assertEqual(len(maps), 1 + self.bj.MAP_MISSES)
        with open(os.path.join(self.d, ".manifests", "app.acme.test.json")) as f:
            self.assertTrue(json.load(f)["no_maps"])

    def test_host_filter_keeps_other_results(self):
        self.go([B + "static/js/runtime.js"])
        self.go([B + "static/js/runtime.js", C + "x.js"], only=["new.acme.test"])
        self.assertEqual(sorted(self.urls()), [C, C + "x.js", C + "x.js.map"])
        with open(os.path.join(self.d, "recon", "js.json")) as f:
            self.assertEqual(sorted(json.load(f)["hosts"]), ["app.acme.test", "new.acme.test"])

    def test_refresh_fetches_everything(self):
        self.go([B + "static/js/runtime.js"])
        n = len(self.urls())
        self.go([B + "static/js/runtime.js"], refresh=True)
        self.assertEqual(len(self.urls()), n)
        self.assertFalse(any(h for _u, h in self.site.log))       # no conditional headers either

    def test_guard_answers_never_cached(self):
        get = self.site.get
        self.site.get = lambda u, e=None: (502, b"", None, "dns", {}) if u.endswith("0.c0.chunk.js") else get(u, e)
        self.go([B + "static/js/runtime.js"])
        self.site.get = get
        self.go([B + "static/js/runtime.js"])
        self.assertIn(B + "static/js/0.c0.chunk.js", self.urls())      # asked again, not remembered

    def test_bot_wall_uses_your_browsers_load(self):
        u = C + "x.js"
        self.site.walled.add(u)
        _r, d = self.go([u])
        self.assertEqual([b["url"] for b in d["hosts"]["new.acme.test"]["blocked"]], [u])
        self.assertEqual(d["hosts"]["new.acme.test"]["failed"], [{"url": C, "status": 404}])   # the start page; not a plain failure
        staged = os.path.join(self.d, "staged")
        with open(staged, "wb") as f:
            f.write(b'var r="/new-route";')
        _r, d = self.go([u], flows={u: staged})
        self.assertNotIn(u, self.urls())                              # never asked: no bot wall
        st = d["hosts"]["new.acme.test"]
        self.assertEqual((st["from_flows"], st["blocked"], st["routes"]), (1, [], 1))
        with open(os.path.join(self.d, ".manifests", "new.acme.test.json")) as f:
            self.assertEqual(json.load(f)["urls"][u]["source"], "flows")

    def test_browse_host_read_from_your_loads_never_requested(self):
        # BE-55: a chunk map, one of its chunks loaded; the other chunk, a named map and other hosts weren't
        N = "https://cdn.test/"
        body = {N + "rt.js": b'r.u=e=>"js/"+e+"."+{1:"a",2:"b"}[e]+".js";r.p="/";var q="/from-cdn";\n//# sourceMappingURL=rt.js.map',
                N + "js/1.a.js": b'var r="/chunk-one";'}
        flows = {}
        for i, (u, b) in enumerate(body.items()):
            flows[u] = os.path.join(self.d, "staged%d" % i)
            with open(flows[u], "wb") as f:
                f.write(b)
        self.site.files.update({u: b"never" for u in (N, N + "js/2.b.js", N + "rt.js.map", N + "js/1.a.js.map")})
        for kw in ({"flows": flows}, {}, {"refresh": True, "flows": flows}):    # {}: a later run, from disk
            run, d = self.go([N + "rt.js", "https://evil.test/x.js", B + "static/js/runtime.js"], **kw)
            self.assertEqual([u for u in self.urls() if "acme.test" not in u], [])
            st = d["hosts"]["cdn.test"]
            self.assertEqual(sorted(st["not_loaded"]), [N + "js/2.b.js", N + "rt.js.map"])
            self.assertEqual((st["never_visited"], st["failed"], st["blocked"]), (["/chunk-one", "/from-cdn"], [], []))
            self.assertEqual(st["from_flows"] + st["reused"], 2)
            self.assertEqual(run.skipped, ["https://evil.test/x.js"])
        self.assertNotIn("not_loaded", d["hosts"]["app.acme.test"])
        self.assertIn("2 not loaded by your browser", self.bj.report(d))

    def test_stage_index_names_only_hashes(self):
        d = os.path.join(self.d, "stage", "p")
        os.makedirs(d)
        with open(os.path.join(d, "index.json"), "w") as f:
            json.dump({"https://a/x.js": "a" * 64, "https://a/y.js": "../../etc/passwd"}, f)
        with mock.patch.object(self.bj, "STAGE", os.path.join(self.d, "stage")):
            self.assertEqual(self.bj.load_stage("p"), {"https://a/x.js": os.path.join(d, "a" * 64)})

    def test_cli_refuses_out_of_scope_host(self):
        with mock.patch.object(self.bj, "WORK", self.d), mock.patch.object(self.bj, "PROGRAMS", self.d), \
                mock.patch.object(self.bj.gp, "read_profile", return_value={}), \
                mock.patch.object(self.bj.gp, "Policy", return_value=Policy()), \
                mock.patch.dict(os.environ, {"BOUNTY_HANDLE": "p"}):
            self.assertEqual(self.bj.main(["--host", "evil.test"]), 64)
            self.assertEqual(self.bj.main(["--bogus"]), 64)


class FlowBody(unittest.TestCase):
    """What may leave the guard's flow store for js/ (BE-42): scripts and real source maps only."""
    MAP = json.dumps({"version": 3, "mappings": "AAAA", "sources": ["a.js"], "sourcesContent": ["x"]}).encode()

    def test_scripts_only(self):
        self.assertEqual(jc.flow_body(A + "a.js", "application/javascript; charset=utf-8", b"var a=1;"), b"var a=1;")
        self.assertIsNotNone(jc.flow_body(A + "a.js", "text/javascript", b"x"))
        for ct, body in (("application/json", b'{"email":"a@b.test"}'), ("text/html", b"<html>"), ("", b"x")):
            self.assertIsNone(jc.flow_body(A + "a.js", ct, body))     # an API answer at a script-looking URL

    def test_maps_need_version_and_mappings(self):
        self.assertIsNotNone(jc.flow_body(A + "a.js.map", "application/json", self.MAP))
        self.assertIsNone(jc.flow_body(A + "a.js.map", "application/json", b'{"version":3,"user":"x"}'))
        self.assertIsNone(jc.flow_body(A + "a.js.map", "text/html", self.MAP))
        self.assertIsNone(jc.flow_body(A + "me.json", "application/json", self.MAP))

    def test_jwt_redacted(self):
        jwt = ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJ0ZXN0In0", "c2lnbmF0dXJl"])  # assembled: no scanner hit
        out = jc.flow_body(A + "a.js", "application/javascript", ('var t="%s";go("/x")' % jwt).encode())
        self.assertNotIn(jwt.encode(), out)
        self.assertIn(b"[redacted-jwt]", out)


class SourceMaps(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)

    def test_ref(self):
        self.assertEqual(jc.source_map_ref("x\n//# sourceMappingURL=main.js.map", "https://a.test/s/main.js"),
                         ("url", "https://a.test/s/main.js.map"))
        inline = base64.b64encode(b'{"version":3}').decode()
        self.assertEqual(jc.source_map_ref("x//# sourceMappingURL=data:application/json;base64," + inline, "u"),
                         ("data", b'{"version":3}'))
        self.assertIsNone(jc.source_map_ref("no map here", "u"))

    def test_safe_rel(self):
        for raw, want in (("webpack://app/./src/App.tsx", "app/src/App.tsx"), ("../../../etc/passwd", "etc/passwd"),
                          ("/etc/passwd", "etc/passwd"), ("file:///C:/x/../y.js", "y.js"),
                          ("webpack:///./node_modules/a/b.js?1234", "node_modules/a/b.js"), ("..", None)):
            self.assertEqual(jc.safe_rel(raw), want, raw)
        self.assertEqual(jc.safe_rel("x.js", "../root"), "root/x.js")

    def test_rebuild_stays_inside(self):
        dest = os.path.join(self.d, "src")
        smap = {"sources": ["webpack://app/src/a.js", "../../escape.js", "/abs.js", "nocontent.js"],
                "sourcesContent": ["A", "E", "B", None], "sourceRoot": None}
        got = jc.rebuild(json.dumps(smap), dest)
        self.assertEqual(got, ["app/src/a.js", "escape.js", "abs.js"])
        self.assertEqual(sorted(os.listdir(self.d)), ["src"])
        with open(os.path.join(dest, "app", "src", "a.js")) as f:
            self.assertEqual(f.read(), "A")
        os.symlink(self.d, os.path.join(dest, "link"))    # a planted link must not lead out
        self.assertEqual(jc.rebuild({"sources": ["link/out.js"], "sourcesContent": ["x"]}, dest), [])
        self.assertFalse(os.path.exists(os.path.join(self.d, "out.js")))
        self.assertEqual(jc.rebuild(b"not json", dest), [])


class RoutesSinks(unittest.TestCase):
    def test_routes_and_diff(self):
        text = ('fetch("/api/v1/users/"+id);x="/api/v1/me";r={path:"/settings/:tab"};u=`/docs/${id}/edit`;'
                'i="/static/logo.svg";s="//cdn.x/y";n="/42";o="/admin/billing"')
        rs = jc.routes(text)
        self.assertEqual(rs, {"/api/v1/users/", "/api/v1/me", "/settings/:tab", "/docs/${id}/edit", "/admin/billing"})
        visited = ["/api/v1/users/17", "/settings/profile", "/api/v1/me/"]
        self.assertEqual(jc.never_visited(rs, visited), ["/admin/billing", "/docs/${id}/edit"])

    def test_sinks(self):
        text = ("a.innerHTML = q;\nb.innerHTML == c;\n<div dangerouslySetInnerHTML={{__html:x}}/>\n"
                "parent.postMessage(data, '*');\nif (e.origin.indexOf('acme.test') > -1) {}\n"
                "eval(s); new Function('x');\nwindow.location = params.get('next');\nretrieval(x)\n")
        got = sorted((s["sink"], s["line"]) for s in jc.sinks(text, "src/a.js"))
        self.assertEqual(got, [("dangerouslySetInnerHTML", 3), ("eval", 6), ("eval", 6), ("innerHTML", 1),
                               ("location-from-input", 7), ("origin-check", 5), ("postMessage-star", 4)])

    def test_clients(self):
        self.assertEqual(jc.clients(["node_modules/@corp/sign-internal-client/dist/a.js", "src/generated/api.ts",
                                     "src/app.tsx"]),
                         ["node_modules/@corp/sign-internal-client", "src/generated"])


class JsCmd(Base):
    RECS = [
        {"category": "target", "decision": "allowed", "status": 200, "method": "GET",
         "url": "https://app.acme.test/static/js/main.js?v=1"},
        {"category": "target", "decision": "allowed", "status": 200, "method": "GET",
         "url": "https://community.acme.test/x.js"},                              # out of scope: never fetched
        {"category": "target", "decision": "allowed", "status": 404, "method": "GET",
         "url": "https://app.acme.test/api/v1/me"},
        {"category": "asset", "decision": "allowed", "status": 200, "method": "GET", "url": "https://cdn.test/a.js"},
    ]

    def test_seeds(self):
        _p, policy = recon.load_profile(self.ws, "test-acme")
        token = dict(self.RECS[0], url="https://app.acme.test/static/js/t.js?token=[redacted]")   # as flow_records gives it: never requested
        s = recon.js_seeds(policy, self.RECS + [dict(token, category="target", decision="allowed", status=200, method="GET")])
        self.assertEqual(s["scripts"], ["https://app.acme.test/static/js/main.js?v=1"])
        self.assertEqual(s["skipped"], ["https://community.acme.test/x.js"])
        self.assertEqual(s["visited"], ["/api/v1/me", "/static/js/main.js", "/static/js/t.js", "/x.js"])

    def test_asset_seeds_follow_todays_scope(self):
        # BE-46: loaded as page assets, their host approved (path-limited) or not since
        p = profile()
        p["browse"] = {"scope": {"new.acme.org": {"status": "approved", "entry": {"type": "url", "value": "new.acme.org/app/*"}}}}
        policy = recon._policy_module().Policy(p, "check", None, "test-acme")
        urls = ["https://new.acme.org/app/a.js", "https://new.acme.org/other/b.js", "https://cdn.test/c.js",
                "https://community.acme.test/d.js"]                  # approved path, other path, not in scope, scope.out
        s = recon.js_seeds(policy, [{"category": "asset", "decision": "allowed", "status": 200, "method": "GET", "url": u}
                                    for u in urls])
        self.assertEqual(s, {"scripts": urls[:1], "skipped": [], "visited": []})

    def test_browse_host_seeds(self):
        # BE-55: loaded from a host you approved for browsing; scope.out and unapproved hosts stay out
        p = dict(profile(), browse={"hosts": {"cdn.test": {"methods": "read"}, "community.acme.test": {"methods": "read"}}})
        policy = recon._policy_module().Policy(p, "check", None, "test-acme")
        urls = ["https://cdn.test/a.js", "https://community.acme.test/x.js", "https://other-cdn.test/b.js"]
        s = recon.js_seeds(policy, [{"category": "browse", "decision": "allowed", "status": 200, "method": "GET", "url": u}
                                    for u in urls])
        self.assertEqual(s, {"scripts": urls[:1], "skipped": [], "visited": []})

    def _js(self, by_claude, recs=None, stage=""):
        ran = []
        with mock.patch.object(recon.guard, "running", return_value=True), \
                mock.patch.object(recon.shell, "active_program", return_value="test-acme"), \
                mock.patch.object(recon.guard, "_docker", return_value=(0, stage, "")), \
                mock.patch.object(recon.guard, "flow_records", return_value=("test-acme", self.RECS if recs is None else recs)):
            code = recon.js_cmd(self.ws, 7, run=lambda a: ran.append(a) or 0, by_claude=by_claude)
        return code, ran

    def test_actor_and_seeds_file(self):
        _c, ran = self._js(False)
        self.assertEqual(ran[0][ran[0].index("--actor") + 1], "human")
        self.assertEqual(ran[0][-3:], ["bounty-js", "--limit", "7"])
        with open(os.path.join(self.ws, "work", "test-acme", "js", "seeds.json")) as f:
            self.assertEqual(len(json.load(f)["scripts"]), 1)
        _c, ran = self._js(True)
        self.assertEqual(ran[0][ran[0].index("--actor") + 1], "claude")

    def test_scripts_named_in_a_page_are_seeds(self):
        # BE-64: a page read with curl, its scripts never requested
        main, named = self.RECS[0]["url"], "https://deep.app.acme.test/_next/main.js"
        for recs, want in (([], [named]), (None, [main, named])):
            self._js(False, recs, json.dumps({"staged": 0, "named": [named] + want[:-1]}))
            with open(os.path.join(self.ws, "work", "test-acme", "js", "seeds.json")) as f:
                self.assertEqual(json.load(f)["scripts"], want)

    def test_gates(self):
        with self.assertRaises(BountyError) as cm:
            self._js(False, recs=[], stage='{"staged": 0}')      # an image from before BE-64
        self.assertEqual(cm.exception.exit_code, 1)
        p = profile()
        p["rules"]["ai_use"] = "forbidden"
        self.write_profile(p)
        with self.assertRaises(BountyError) as cm:
            self._js(True)
        self.assertEqual(cm.exception.exit_code, 6)
        self.assertEqual(self._js(False)[0], 0)          # the user may still run it
        self.write_profile(profile(rps=0, automation="forbidden"))
        with self.assertRaises(BountyError) as cm:
            self._js(False)
        self.assertEqual(cm.exception.exit_code, 6)

    def test_host_and_refresh(self):
        with mock.patch.object(recon.guard, "running", return_value=True), \
                mock.patch.object(recon.shell, "active_program", return_value="test-acme"), \
                mock.patch.object(recon.guard, "_docker", return_value=(0, "", "")), \
                mock.patch.object(recon.guard, "flow_records", return_value=("test-acme", self.RECS)):
            ran = []
            recon.js_cmd(self.ws, None, run=lambda a: ran.append(a) or 0, by_claude=False,
                         hosts=["App.acme.test"], refresh=True)
            self.assertEqual(ran[0][-4:], ["bounty-js", "--host", "app.acme.test", "--refresh"])
            with self.assertRaises(BountyError) as cm:
                recon.js_cmd(self.ws, None, run=lambda a: 0, by_claude=False, hosts=["community.acme.test"])
            self.assertEqual(cm.exception.exit_code, 64)
            with self.assertRaises(BountyError) as cm:      # in scope, nothing loaded from it: not a normal "done"
                recon.js_cmd(self.ws, None, run=lambda a: 0, by_claude=False, hosts=["deep.app.acme.test"])
            self.assertEqual(cm.exception.exit_code, 1)
            self.assertIn("no scripts from deep.app.acme.test", str(cm.exception))

    def test_nothing_is_sent_when_the_browsers_copies_cannot_be_read(self):
        """BE-82: without them every script would be requested from the target."""
        ran = []
        with mock.patch.object(recon.guard, "running", return_value=True), \
                mock.patch.object(recon.shell, "active_program", return_value="test-acme"), \
                mock.patch.object(recon.guard, "_docker", return_value=(70, "", "bounty: internal: no space left\n")) as docker, \
                mock.patch.object(recon.guard, "flow_records", return_value=("test-acme", self.RECS)):
            with self.assertRaises(BountyError) as cm:
                recon.js_cmd(self.ws, None, run=lambda a: ran.append(a) or 0, by_claude=False, hosts=["App.acme.test"])
        self.assertEqual((ran, cm.exception.exit_code), ([], 1))
        self.assertIn("no space left", str(cm.exception))
        self.assertEqual(docker.call_args[0][0][-2:], ["--host", "app.acme.test"])

    def test_list_count(self):
        self.put("hosts.jsonl", [{"host": "app.acme.test", "scope": "in-scope", "first_seen": "2026-01-01T00:00:00Z"}])
        self.put("js.json", {"hosts": {"app.acme.test": {"never_visited": ["/a", "/b"]}}})
        self.assertEqual([r["js_never_visited"] for r in recon.rows(self.ws, "test-acme")], [2])


if __name__ == "__main__":
    unittest.main()
