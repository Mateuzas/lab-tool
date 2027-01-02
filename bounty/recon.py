"""Recon: the "look here" list (CONTRACTS §10, BE-18).

  recon passive <handle> [--domain D]   certificate transparency (crt.sh) + one DNS lookup per in-scope
                                        name with the Mac's resolver. Nothing is sent to the program's
                                        own hosts, so it runs automatically (after a sync, on `u`).
  recon map [--limit N]                 the guard's ACTIVE program only, on a key press: bounty-map in
                                        kali-bounty (httpx-toolkit + katana through the guard).
  recon exposures [--limit N]           the ACTIVE program only, on a key press: kali-lab's curated
                                        nuclei checks on hosts a map found live, through the guard.
  recon js [--limit N] [--host H]... [--refresh]
                                        the ACTIVE program only, on a command: JavaScript reverse
                                        engineering (bounty-js: scripts from the flows, webpack chunks,
                                        source maps rebuilt, never-visited routes, sinks), through the guard.
  recon list <handle> [--json]          hosts + live + urls + exposures merged into one row per host.

Files in work/<handle>/recon/ (CONTRACTS §10):
  hosts.jsonl   one line per name (passive; this module writes it)
  live.jsonl    httpx results per host (bounty-map writes it)
  urls.jsonl    katana URLs (bounty-map)
  mapped.json   {"hosts": {host: ts}}: hosts bounty-map probed, so "no answer" reads as not live
  exposures.json {"checked": {host: ts}, "hits": [...]}: bounty-exposures (no bodies kept)
  js.json       bounty-js: per host counts, never-visited routes, refusals; sinks; API clients
  state.json    {"baseline_at": first passive run}: hosts found by that first run are not "new"

Names are classified with the guard's own matcher (guard_policy.py, imported by path), so the
list can never call a host in scope that the guard would refuse.
"""

import concurrent.futures
import datetime
import functools
import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request

from bounty import guard, shell
from bounty.util import REPO_ROOT, BountyError, iso, parse_time, read_json, utcnow, write_bytes, write_json

CRTSH = "https://crt.sh/?q=%25.{domain}&output=json"
CRTSH_GAP = 5.0          # ≥ 5 s between crt.sh requests
CRTSH_TIMEOUT = 60
USER_AGENT = "kali-lab-recon/1"   # generic on purpose: no user name leaves the Mac
RESOLVE_WORKERS = 16
NEW_DAYS = 7
SCOPE_WORD = {None: "in-scope", "out-of-scope": "out-of-scope"}

# Signals (CONTRACTS §10.3): one table. `words` match whole tokens of the host, URL paths, title and
# tech; `parts` match anywhere in that text.
SIGNALS = (
    ("login", {"login", "signin", "logon", "auth", "oauth", "oauth2", "sso", "saml", "signup",
               "register", "account", "accounts", "password", "reset"}, ("sign-in", "log-in")),
    ("api", {"api", "apis", "rest", "rpc", "jsonrpc", "v1", "v2", "v3"}, ()),
    ("admin", {"admin", "administrator", "dashboard", "manage", "management", "console", "internal",
               "staff", "backoffice", "cms", "panel"}, ()),
    ("upload", {"upload", "uploads", "import", "attachment", "attachments", "files", "media"}, ()),
    ("graphql", {"graphql", "gql", "graphiql"}, ()),
    ("swagger", {"swagger", "openapi", "redoc", "apidocs"}, ("api-docs", "swagger-ui")),
    ("debug", {"debug", "trace", "actuator", "phpinfo", "profiler", "test", "staging", "stage",
               "dev", "sandbox", "qa", "uat", "preprod"}, ("_profiler",)),
)
EXPOSURE_BONUS = 0.3     # a curated exposure hit outweighs any name signal (CONTRACTS §10.6)
JS_FRAMEWORKS = ("react", "angular", "vue", "next.js", "nuxt", "svelte", "ember")
JS_HEAVY_URLS = 20
_TOKEN = re.compile(r"[a-z0-9]+")
# "Sign in", "log-in", "sign_up" as two words also mean login (whole words: "design into" doesn't).
LOGIN_PHRASE = re.compile(r"\b(sign|log)[\s_-]?(in|on|up)\b")
# Public suffixes of two labels: their registrable domain is the last THREE labels.
TWO_LEVEL = {"co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.nz",
             "co.jp", "co.kr", "co.za", "co.in", "com.br", "com.mx", "com.tr", "com.cn", "com.sg",
             "com.hk", "com.ar", "com.pl", "com.ua"}


# -- shared ------------------------------------------------------------------------------------

@functools.lru_cache(maxsize=None)
def _policy_module():
    p = os.path.join(REPO_ROOT, "container", "share", "bounty", "guard_policy.py")
    spec = importlib.util.spec_from_file_location("guard_policy", p)
    gp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gp)
    return gp


def read_profile(ws, handle):
    """The profile with your approvals, not checked for enforceability (load_profile does that)."""
    gp = _policy_module()
    if not isinstance(handle, str) or not gp.HANDLE_RE.match(handle):
        raise BountyError("usage", "bad handle %r" % handle, 64)
    try:
        return gp.read_profile(os.path.join(ws, "programs", handle))   # with approved additions (BE-39)
    except (OSError, ValueError):
        raise BountyError("usage", "no program %s (programs sync, or manual add)" % handle, 64)


def load_profile(ws, handle):
    gp, profile = _policy_module(), read_profile(ws, handle)
    try:
        policy = gp.Policy(profile, "check", None, handle)
    except gp.PolicyError as e:
        raise BountyError("profile", "%s can't be enforced: %s" % (handle, e.message), 4)
    return profile, policy


def classify(policy, host):
    reason, category = policy.host_decision(host)
    if reason is None and category != "target":
        return "not-in-scope"   # an approved browse-only host is not a target
    return SCOPE_WORD.get(reason, "not-in-scope")


def recon_dir(ws, handle):
    return os.path.join(ws, "work", handle, "recon")


def _read_jsonl(path):
    out = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    v = json.loads(line)
                except ValueError:
                    continue   # a line cut short by an interrupted run never breaks the list
                if isinstance(v, dict):
                    out.append(v)
    except FileNotFoundError:
        pass
    return out


def _write_jsonl(path, records):
    data = "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in records)
    write_bytes(path, data.encode("utf-8"))


def _log(line):
    sys.stderr.write("bounty: " + line + "\n")
    sys.stderr.flush()


# -- passive -----------------------------------------------------------------------------------

def passive_domains(profile, domain=None):
    """Base domains for crt.sh: every in-scope wildcard (`*.x.com` -> x.com), or --domain."""
    if domain:
        return [domain.strip().lower().lstrip("*.").rstrip(".")]
    gp = _policy_module()
    return gp.named_hosts(gp.in_entries(profile))[0]


def scope_hosts(profile):
    """Hosts in scope by name (source "scope"): `x.com`, `x.com/*`, `https://x.com:8443/api/*`…,
    read with the guard's own parser (guard_policy.named_hosts), approved additions included."""
    gp = _policy_module()
    return [h for h, _start in gp.named_hosts(gp.in_entries(profile))[1]]


def names_from_crtsh(raw, domain):
    """crt.sh JSON -> sorted names under `domain` (wildcards reduced to their base)."""
    try:
        rows = json.loads(raw)
    except ValueError:
        raise BountyError("crtsh", "crt.sh returned something that is not JSON", 3)
    names = set()
    suffix = "." + domain
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict):
            continue
        for field in ("name_value", "common_name"):
            for n in str(r.get(field) or "").split("\n"):
                n = n.strip().lower().rstrip(".")
                while n.startswith("*."):
                    n = n[2:]
                if not n or " " in n or "@" in n or "*" in n:
                    continue
                if n == domain or n.endswith(suffix):
                    names.add(n)
    return sorted(names)


def fetch_crtsh(domain, opener=None, sleep=time.sleep):
    """One crt.sh query, retried once after CRTSH_GAP. Raises BountyError(crtsh, exit 3)."""
    url = CRTSH.format(domain=urllib.parse.quote(domain))
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    opener = opener or urllib.request.urlopen
    last = None
    for attempt in (1, 2):
        try:
            with opener(req, timeout=CRTSH_TIMEOUT) as r:
                return r.read().decode("utf-8", "replace")
        except Exception as e:  # urllib raises several kinds; all mean "try once more, then give up"
            last = e
            if attempt == 1:
                sleep(CRTSH_GAP)
    raise BountyError("crtsh", "crt.sh failed for %s: %s" % (domain, last), 3)


def resolve(name):
    """(resolves, sorted ips) with the Mac's resolver."""
    try:
        infos = socket.getaddrinfo(name, None)
    except (socket.gaierror, UnicodeError, OSError):
        return False, []
    return True, sorted({i[4][0] for i in infos})


def merge_hosts(existing, found, now):
    """existing: host -> record; found: host -> {"sources", "scope", "resolves", "ips"}."""
    for host, f in found.items():
        rec = existing.get(host)
        if rec is None:
            rec = {"host": host, "sources": [], "first_seen": now}
            existing[host] = rec
        rec["sources"] = sorted(set(rec.get("sources") or []) | set(f["sources"]))
        rec["last_seen"] = now
        rec["scope"] = f["scope"]
        if f.get("checked"):
            rec["resolves"], rec["ips"] = f["resolves"], f["ips"]
        else:
            rec.setdefault("resolves", None)
            rec.setdefault("ips", [])
    return existing


def passive(ws, handle, domain=None, out=sys.stdout, fetch=fetch_crtsh, resolver=resolve, sleep=time.sleep):
    profile, policy = load_profile(ws, handle)
    domains = passive_domains(profile, domain)
    if domain and classify(policy, "x." + domains[0]) != "in-scope" and classify(policy, domains[0]) != "in-scope":
        raise BountyError("usage", "%s is not in %s's scope" % (domains[0], handle), 64)
    now = iso(utcnow())
    found = {}

    def add(host, source):
        f = found.setdefault(host, {"sources": set(), "scope": classify(policy, host)})
        f["sources"].add(source)

    for h in scope_hosts(profile):
        add(h, "scope")
    failed = []
    for i, d in enumerate(domains):
        _log("progress: %d/%d %s" % (i, len(domains), d))
        if i:
            sleep(CRTSH_GAP)
        try:
            for n in names_from_crtsh(fetch(d), d):
                add(n, "crt.sh")
        except BountyError as e:
            failed.append(e.message)
            _log("crtsh: " + e.message)
    if domains:
        _log("progress: %d/%d done" % (len(domains), len(domains)))

    # One lookup per in-scope name; out-of-scope names are recorded but never looked up.
    todo = sorted(h for h, f in found.items() if f["scope"] == "in-scope")
    with concurrent.futures.ThreadPoolExecutor(RESOLVE_WORKERS) as pool:
        for host, (ok, ips) in zip(todo, pool.map(resolver, todo)):
            found[host].update(checked=True, resolves=ok, ips=ips)

    d = recon_dir(ws, handle)
    path = os.path.join(d, "hosts.jsonl")
    existing = {r["host"]: r for r in _read_jsonl(path) if isinstance(r.get("host"), str)}
    merge_hosts(existing, found, now)
    _write_jsonl(path, [existing[h] for h in sorted(existing)])
    state_path = os.path.join(d, "state.json")
    state = read_json(state_path, {}) or {}
    if not state.get("baseline_at"):
        state["baseline_at"] = now
    state["passive_at"] = now
    write_json(state_path, state)

    inscope = [f for f in found.values() if f["scope"] == "in-scope"]
    out.write("%s: %d names (%d in scope, %d resolve) from %s\n" % (
        handle, len(found), len(inscope), sum(1 for f in inscope if f.get("resolves")),
        ", ".join(domains) or "the scope entries"))
    if failed:
        raise BountyError("crtsh", "partial results kept; " + "; ".join(failed), 3)
    return 0


# -- list --------------------------------------------------------------------------------------

def _tokens(text):
    return set(_TOKEN.findall(text.lower()))


def _registrable(host):
    parts = (host or "").lower().split(".")
    n = 3 if ".".join(parts[-2:]) in TWO_LEVEL and len(parts) >= 3 else 2
    return ".".join(parts[-n:])


def _subdomain(host):
    """The labels in front of the registrable domain: the only part of a name that can be a signal."""
    reg = _registrable(host)
    h = (host or "").lower()
    return h[:-len(reg)].rstrip(".") if h.endswith(reg) else ""


def signals_for(host, live, urls):
    """Signals from the host name, URL paths, title and tech (CONTRACTS §10.3)."""
    paths = [urllib.parse.urlsplit(u.get("url") or "").path for u in urls]
    title = (live or {}).get("title") or ""
    tech = [str(t) for t in (live or {}).get("tech") or []]
    sub = _subdomain(host)   # the program's own domain name is never a signal
    text = " ".join([sub, title, " ".join(tech)] + paths).lower()
    toks = _tokens(text)
    out = []
    for name, words, parts in SIGNALS:
        if toks & words or any(p in text for p in parts) or (name == "login" and LOGIN_PHRASE.search(text)):
            out.append(name)
    js = sum(1 for p in paths if p.lower().endswith(".js"))
    if js >= JS_HEAVY_URLS or any(f in t.lower() for t in tech for f in JS_FRAMEWORKS):
        out.append("js-heavy")
    target = (live or {}).get("location") or (live or {}).get("final_url") or ""
    th = urllib.parse.urlsplit(target).hostname if target else None
    if th and th.lower() != host and _registrable(th) != _registrable(host):
        out.append("redirect-offsite")
    return out


def interest(new, live, signals, exposed=False):
    return round(min(1.0, (0.35 if new else 0) + (0.15 if live else 0) + 0.1 * len(signals)
                     + (EXPOSURE_BONUS if exposed else 0)), 2)


def _best_live(records):
    """The record to show for a host: a real answer over a refusal, https over http."""
    def key(r):
        return (r.get("status") is None, not str(r.get("url") or "").startswith("https://"))
    return sorted(records, key=key)[0] if records else None


def rows(ws, handle, now=None):
    profile, policy = load_profile(ws, handle)
    d = recon_dir(ws, handle)
    hosts = {r["host"]: r for r in _read_jsonl(os.path.join(d, "hosts.jsonl")) if isinstance(r.get("host"), str)}
    live = {}
    for r in _read_jsonl(os.path.join(d, "live.jsonl")):
        if isinstance(r.get("host"), str):
            live.setdefault(r["host"], []).append(r)
    urls = {}
    for r in _read_jsonl(os.path.join(d, "urls.jsonl")):
        if isinstance(r.get("host"), str):
            urls.setdefault(r["host"], []).append(r)
    mapped = (read_json(os.path.join(d, "mapped.json"), {}) or {}).get("hosts") or {}
    exposures = {}
    for h in (read_json(os.path.join(d, "exposures.json"), {}) or {}).get("hits") or []:
        if isinstance(h, dict) and isinstance(h.get("host"), str) and h.get("check"):
            exposures.setdefault(h["host"], [])
            if h["check"] not in exposures[h["host"]]:
                exposures[h["host"]].append(h["check"])
    js_hosts = (read_json(os.path.join(d, "js.json"), {}) or {}).get("hosts") or {}
    state = read_json(os.path.join(d, "state.json"), {}) or {}
    now = now or utcnow()
    baseline = state.get("baseline_at")
    cutoff = now - datetime.timedelta(days=NEW_DAYS)

    out = []
    for host in sorted(set(hosts) | set(live)):
        rec = hosts.get(host) or {}
        first = rec.get("first_seen")
        new = False
        if first:
            try:
                t = parse_time(first)
                new = t >= cutoff and (baseline is None or first > baseline)
            except BountyError:
                pass
        best = _best_live(live.get(host) or [])
        if best is not None and best.get("status") is not None:
            is_live = True
        elif host in mapped:
            is_live = False
        else:
            is_live = None
        u = urls.get(host) or []
        sig = signals_for(host, best, u)
        exp = sorted(exposures.get(host) or [])
        if exp:
            sig.append("exposed")
        out.append({
            "host": host,
            "scope": rec.get("scope") or classify(policy, host),
            "new": new,
            "live": is_live,
            "status": best.get("status") if best else None,
            "title": (best.get("title") or None) if best else None,
            "tech": list(best.get("tech") or []) if best else [],
            "urls": len({(x.get("method") or "GET", x.get("url")) for x in u}),
            "signals": sig,
            "exposures": exp,
            "interest": interest(new, is_live, [x for x in sig if x != "exposed"], bool(exp)),
            "js_never_visited": len((js_hosts.get(host) or {}).get("never_visited") or []),
            "first_seen": first,
        })
    # interest desc, then first_seen desc (unknown last), then host: stable sorts, last key first
    out.sort(key=lambda r: r["host"])
    out.sort(key=lambda r: r["first_seen"] or "", reverse=True)
    out.sort(key=lambda r: -r["interest"])
    for r in out:
        del r["first_seen"]
    return out


def list_cmd(ws, handle, as_json=False, out=sys.stdout):
    rs = rows(ws, handle)
    if as_json:
        out.write(json.dumps(rs, ensure_ascii=False) + "\n")
        return 0
    if not rs:
        out.write("no hosts yet for %s: run `host/bounty recon passive %s`\n" % (handle, handle))
        return 0
    for r in rs:
        flags = ("new " if r["new"] else "") + {True: "live", False: "dead", None: ""}[r["live"]]
        out.write("%4.2f  %-45s %-12s %-4s %-30s %s %s\n" % (
            r["interest"], r["host"][:45], r["scope"], r["status"] or "", (r["title"] or "")[:30],
            ",".join(r["signals"]), flags.strip()))
    return 0


# -- map ---------------------------------------------------------------------------------------

def map_args(container, handle, limit=None, script="bounty-map", redo_all=False, actor="human", extra=()):
    args = ["exec", "-e", "BOUNTY_HANDLE=" + handle, "-w", "%s/%s" % (shell.WORK, handle),
            container, "bounty-run", "--actor", actor, "--", script]
    if limit:
        args += ["--limit", str(int(limit))]
    if redo_all and script == "bounty-map":
        args.append("--all")
    return args + list(extra)


def write_map_order(ws, handle):
    """recon/map-order.json: in-scope hosts by interest, so a map (and a stopped one) covers the
    most promising hosts first."""
    try:
        rs = rows(ws, handle)
    except BountyError:
        return
    write_json(os.path.join(recon_dir(ws, handle), "map-order.json"),
               {"hosts": [r["host"] for r in rs if r["scope"] == "in-scope"]})


STOP_PATTERN = "bounty-(map|exposures|js)"


def stop_cmd(out=sys.stdout):
    """Stop a running map or exposure check (SIGTERM: it saves what it has). Exit 0 stopped, 1 none."""
    cfg = guard._cfg()
    if not guard.running(cfg["container"]):
        raise BountyError("guard", "%s is not running" % cfg["container"], 3)
    code, _, _ = guard._docker(["exec", "-u", "root", cfg["container"], "pkill", "-TERM", "-u", "hunter",
                                "-f", STOP_PATTERN])
    if code == 0:
        out.write("stopped: what was mapped so far is kept; m (or recon map) resumes\n")
        return 0
    out.write("nothing running\n")
    return 1


def automation_allowed(profile):
    rules = profile.get("rules") or {}
    rps = rules.get("rate_limit_rps")
    return not (rules.get("automation") == "forbidden" or rps == 0)


def _active(ws):
    """(cfg, handle, profile, policy) of the guard's active program, ready for an automated stage.
    Raises 3 guard not running; 5 no active program; 6 the program forbids automated tools."""
    cfg = guard._cfg()
    if not guard.running(cfg["container"]):
        raise BountyError("guard", "%s is not running: start the guard first" % cfg["container"], 3)
    handle = shell.active_program(cfg)
    if not handle:
        raise BountyError("no-program", "the guard has no active program: pick one first (program use)", 5)
    profile, policy = load_profile(ws, handle)
    if not automation_allowed(profile):
        raise BountyError("automation-forbidden",
                          "%s forbids automated tools: check it by hand in Burp" % handle, 6)
    guard._docker(shell.mkdir_args(cfg["container"], handle), check=True)
    return cfg, handle, profile, policy


def map_cmd(ws, limit=None, run=subprocess.call, script="bounty-map", redo_all=False):
    """Active mapping of the guard's active program (CONTRACTS §10.2), or with script
    bounty-exposures the curated exposure checks (§10.6). Exit: the script's own code, or _active's."""
    cfg, handle, _profile, _policy = _active(ws)
    if script == "bounty-map":
        write_map_order(ws, handle)
    return run(["docker"] + map_args(cfg["container"], handle, limit, script, redo_all))


def exposures_cmd(ws, limit=None, run=subprocess.call):
    return map_cmd(ws, limit, run, script="bounty-exposures")


# -- js (CONTRACTS §10.7) ----------------------------------------------------------------------

def js_seeds(policy, records):
    """From flow-log records: scripts that answered 200 and are in scope now (the runtime and entry
    bundles are among them; one logged as a page asset counts once its host is approved) or on a host you
    approved for browsing (BE-55: bounty-js reads your browser's copy, never requests it), the target
    ones that aren't (never fetched), and every path requested on the program."""
    scripts, skipped, visited = [], [], set()
    for r in records:
        url = r.get("url")
        if not isinstance(url, str):
            continue
        p, target = urllib.parse.urlsplit(url), r.get("category") == "target"
        if target:
            visited.add(p.path or "/")
        if r.get("decision") == "allowed" and r.get("status") == 200 and r.get("method") == "GET" \
                and p.path.lower().endswith((".js", ".mjs")) and "[redacted]" not in url:   # as js-flows: no token in it
            if policy.url_readable(url):
                scripts.append(url)
            elif target:
                skipped.append(url)
    return {"scripts": list(dict.fromkeys(scripts)), "skipped": sorted(set(skipped)), "visited": sorted(visited)}


def js_cmd(ws, limit=None, run=subprocess.call, by_claude=None, hosts=(), refresh=False):
    """JavaScript reverse engineering of the guard's active program (bounty-js in kali-bounty).
    Started from the copilot (CLAUDECODE=1) it runs as `--actor claude`, so its traffic is labelled
    claude and bounty-run refuses it when the program forbids AI use. Exit: bounty-js's own code;
    1 no scripts in the flows or their pages yet (from any --host), or your browser's copies can't be read; 64 a --host outside the scope; 3/5/6 as _active."""
    if by_claude is None:
        by_claude = os.environ.get("CLAUDECODE") == "1"
    cfg, handle, profile, policy = _active(ws)
    if by_claude and (profile.get("rules") or {}).get("ai_use") == "forbidden":
        raise BountyError("ai-forbidden", "%s forbids AI use: Claude may read and suggest, not run recon js" % handle, 6)
    hosts = [h.strip().lower().rstrip(".") for h in hosts]
    for h in hosts:
        if classify(policy, h) != "in-scope" and policy.browse_decision(h, "GET", "human"):
            raise BountyError("usage", "--host %s is not in %s's scope, nor approved for your browsing" % (h, handle), 64)
    _h, recs = guard.flow_records(handle)
    seeds = js_seeds(policy, recs)
    # from the guard's flow store (root reads, hunter gets): your browser's scripts, for bot-protected hosts, and the
    # scripts named in pages that were read without them (BE-64)
    only = [a for h in hosts for a in ("--host", h)]
    code, out, err = guard._docker(["exec", cfg["container"], "bounty-ac", "js-flows", "--handle", handle] + only)
    if code:    # without the copies bounty-js would request every script from the target (BE-82)
        raise BountyError("js-flows", "your browser's scripts could not be read, so recon js sent nothing (%s)%s" % (
            (err.strip().splitlines() or ["exit %d" % code])[-1],
            ": the guard runs an older version, restart it" if "unrecognized arguments" in err else ""), 1)
    seeds["scripts"] = list(dict.fromkeys(seeds["scripts"] + json.loads(out or "{}").get("named", [])))
    if not seeds["scripts"]:
        raise BountyError("nothing", "no in-scope JavaScript in %s's flows yet: browse the app through the guard "
                          "(Burp's browser) first" % handle, 1)
    seen = {urllib.parse.urlsplit(u).hostname for u in seeds["scripts"]}
    missing = [h for h in hosts if h not in seen]
    if missing:
        msg = "no scripts from %s in the flows: reload a page that uses them in Burp's browser" % ", ".join(missing)
        if len(missing) == len(hosts):
            raise BountyError("nothing", msg, 1)
        sys.stderr.write("bounty: %s\n" % msg)
    write_json(os.path.join(ws, "work", handle, "js", "seeds.json"), seeds)
    extra = only + (["--refresh"] if refresh else [])
    return run(["docker"] + map_args(cfg["container"], handle, limit, "bounty-js",
                                     actor="claude" if by_claude else "human", extra=extra))
