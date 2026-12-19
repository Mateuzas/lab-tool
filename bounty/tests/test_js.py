"""BE-38 (CONTRACTS §10.7): recon js logic (js_core, by path) and the Mac-side gates. No network."""

import base64
import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from bounty import recon
from bounty.tests.test_recon import Base, profile
from bounty.util import BountyError

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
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

    def test_no_modules(self):
        self.assertEqual(jc.module_urls(A + "a.js", 'var important="x";a.import("y");"./z.png";'), [])


class AddMap(unittest.TestCase):
    def test_catch_all_page_is_not_a_map(self):
        import importlib.machinery
        import sys
        sys.path.insert(0, os.path.join(ROOT, "container", "share", "bounty"))
        loader = importlib.machinery.SourceFileLoader("bounty_js", os.path.join(ROOT, "container", "bin", "bounty-js"))
        bj = importlib.util.module_from_spec(importlib.util.spec_from_loader("bounty_js", loader))
        loader.exec_module(bj)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        run = bj.Run(None, None, d, 10)
        u = "https://app.acme.test/a.js"
        self.assertFalse(bj.add_map(run, u + ".map", b"<!doctype html><html></html>", u))
        self.assertNotIn(u, run.mapped)     # its own routes are still read
        good = json.dumps({"version": 3, "sources": ["src/a.js"], "sourcesContent": ["x"]}).encode()
        self.assertTrue(bj.add_map(run, u + ".map", good, u))
        self.assertIn(u, run.mapped)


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
        s = recon.js_seeds(policy, self.RECS)
        self.assertEqual(s["scripts"], ["https://app.acme.test/static/js/main.js?v=1"])
        self.assertEqual(s["skipped"], ["https://community.acme.test/x.js"])
        self.assertEqual(s["visited"], ["/api/v1/me", "/static/js/main.js", "/x.js"])

    def _js(self, by_claude, recs=None):
        ran = []
        with mock.patch.object(recon.guard, "running", return_value=True), \
                mock.patch.object(recon.shell, "active_program", return_value="test-acme"), \
                mock.patch.object(recon.guard, "_docker", return_value=(0, "", "")), \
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

    def test_gates(self):
        with self.assertRaises(BountyError) as cm:
            self._js(False, recs=[])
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

    def test_list_count(self):
        self.put("hosts.jsonl", [{"host": "app.acme.test", "scope": "in-scope", "first_seen": "2026-01-01T00:00:00Z"}])
        self.put("js.json", {"hosts": {"app.acme.test": {"never_visited": ["/a", "/b"]}}})
        self.assertEqual([r["js_never_visited"] for r in recon.rows(self.ws, "test-acme")], [2])


if __name__ == "__main__":
    unittest.main()
