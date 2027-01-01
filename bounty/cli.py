"""host/bounty entry point (CONTRACTS §6). Errors: one stderr line `bounty: <code>: <message>`."""

import argparse
import json
import os
import sys

from bounty import ac as ac_mod
from bounty import applications
from bounty import browse as browse_mod
from bounty import scope as scope_mod
from bounty import findings as findings_mod
from bounty import page as page_mod
from bounty import bugcrowd as bugcrowd_mod
from bounty import hackerone as hackerone_mod
from bounty import payouts as payouts_mod
from bounty import show as show_mod
from bounty import timelog as time_mod
from bounty import changes as changes_mod
from bounty import guard as guard_mod
from bounty import manual as manual_mod
from bounty import rank as rank_mod
from bounty import recon as recon_mod
from bounty import shell as shell_mod
from bounty import sync as sync_mod
from bounty.config import load_ranking
from bounty.intigriti import Client
from bounty.store import Store
from bounty.util import BountyError, parse_time, utcnow, workspace_dir, write_json

TOKEN_ENV = "INTIGRITI_TOKEN"
NO_SCANNERS = "its rules ban scanning only: every automated tool stays off, Claude's single commands still work (BE-77)"


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # exit 2 is "auth" in CONTRACTS §6; usage errors get 64 (EX_USAGE)
        self.print_usage(sys.stderr)
        sys.stderr.write("bounty: usage: %s\n" % message)
        sys.exit(64)


def build_parser():
    p = _Parser(prog="host/bounty", description="kali-lab bug bounty CLI (Intigriti; single Bugcrowd and HackerOne programs).")
    sub = p.add_subparsers(dest="group")
    progs = sub.add_parser("programs", help="program intake and ranking")
    ps = progs.add_subparsers(dest="cmd")
    s = ps.add_parser("sync", help="list + detail for open programs + new activities")
    s.add_argument("--handle", help="sync one program (handle, API handle or id); always fetches its detail")
    s.add_argument("--full", action="store_true",
                   help="fetch every open program's detail (default: only new/changed/stale ones)")
    st = ps.add_parser("status", help="last sync time and program counts")
    st.add_argument("--json", action="store_true")
    lst = ps.add_parser("list", help="table of synced programs")
    lst.add_argument("--filter", default=None,
                     help="case-insensitive text matched against handle, name, industry, status, "
                          "confidentiality and detail")
    r = ps.add_parser("rank", help="rank open programs (CONTRACTS §4)")
    r.add_argument("--json", action="store_true")
    r.add_argument("--top", type=int, default=None)
    r.add_argument("--explain", metavar="HANDLE")
    r.add_argument("--include-no-bounty", action="store_true")
    r.add_argument("--include-join", action="store_true")
    c = ps.add_parser("changes", help="diff of the last two syncs -> history.jsonl")
    c.add_argument("--since", help="compare with the state at this time (YYYYMMDDTHHMMSSZ or ISO 8601)")
    c.add_argument("--json", action="store_true",
                   help='print [{"ts","handle","kind","detail"}] (exit 1 and [] when nothing changed)')
    g = sub.add_parser("guard", help="the scope guard container kali-bounty (CONTRACTS §3.3)")
    gs = g.add_subparsers(dest="cmd")
    gs.add_parser("start", help="start kali-bounty (stops kali-lab: one mode at a time)")
    gsp = gs.add_parser("stop", help="remove kali-bounty (workspace and the flows volume are kept)")
    gsp.add_argument("--purge", action="store_true", help="also delete the volume with flows and the guard CA")
    gsp.add_argument("--yes", action="store_true", help="confirm --purge")
    gst = gs.add_parser("status", help="active program, rate limit, last refusals")
    gst.add_argument("--json", action="store_true")
    sub.add_parser("burp", help="launch Burp with the guard as upstream proxy (127.0.0.1:8081)")
    fl = sub.add_parser("flows", help="the guard's flow log (CONTRACTS §5), read from the container")
    fl.add_argument("action", nargs="?", choices=["export"], help="export <handle> <dir>: copy flows to a Mac folder")
    fl.add_argument("args", nargs="*", metavar="ARG")
    fl.add_argument("--handle", help="program (default: the active one)")
    fl.add_argument("--tail", type=int, default=50, help="last N lines (default 50)")
    fl.add_argument("--json", action="store_true")
    sh = sub.add_parser("shell", help="a login shell in kali-bounty as hunter, every request through the guard")
    sh.add_argument("--handle", help="work dir /bounty/work/<handle> (default: the active program); "
                                     "never changes the guard's policy")
    prog = sub.add_parser("program", help="one program")
    prs = prog.add_subparsers(dest="cmd")
    u = prs.add_parser("use", help="make a program the guard's active profile "
                                   "(run via scripts/secrets.sh exec intigriti -- or, for a loaded program, "
                                   "exec bugcrowd -- or exec hackerone --, for your username there)")
    u.add_argument("handle")
    pl = prs.add_parser("load", help="load one Bugcrowd or HackerOne program by its link, or load it again (you only; "
                                     "run via scripts/secrets.sh exec bugcrowd -- or exec hackerone --, CONTRACTS §2.5)")
    pl.add_argument("link")
    pl.add_argument("--no-scanners", action="store_true", help=NO_SCANNERS + "; say it on every load, without it the page's own ban counts")
    pl.add_argument("--json", action="store_true")
    psh = prs.add_parser("show", help="one program at a glance: scope, rules, legal basis, recon, findings, time")
    psh.add_argument("handle", nargs="?", help="default: the guard's active program")
    psh.add_argument("--json", action="store_true")
    pp = prs.add_parser("page", help="everything saved about a program's page, with what's missing (CONTRACTS §2.4)")
    pp.add_argument("handle", nargs="?", help="default: the guard's active program")
    how = pp.add_mutually_exclusive_group()
    how.add_argument("--save", action="store_true", help="store the page's text from stdin (you only): pbpaste | …")
    how.add_argument("--load", action="store_true", help="read a public program's page once, without a login, and store it (you only)")
    pp.add_argument("--json", action="store_true")
    pb = prs.add_parser("browse", help="hosts the program's site needs but aren't in scope: approve them "
                                       "for your own browsing only (CONTRACTS §3.5)")
    pb.add_argument("action", nargs="?", choices=("allow", "remove"), help="omit to list approved hosts and candidates")
    pb.add_argument("hosts", nargs="*", metavar="HOST")
    pb.add_argument("--any-method", action="store_true", help="also POST/PUT… (login hosts); default GET/HEAD/OPTIONS")
    pb.add_argument("--handle", help="default: the guard's active program")
    pb.add_argument("--json", action="store_true")
    psc = prs.add_parser("scope", help="hosts the program names outside its scope list (text, redirects, calls, "
                                       "recon js): list them; only you approve or reject (CONTRACTS §2.2)")
    psc.add_argument("action", nargs="?", choices=("suggestions", "approve", "reject", "except", "unexcept"),
                     default="suggestions", help="except/unexcept URL: open one path inside an excluded one whose "
                                                 "note allows it, or close it again (CONTRACTS §2.3)")
    psc.add_argument("host", nargs="?", metavar="HOST|URL")
    psc.add_argument("--handle", help="default: the guard's active program")
    psc.add_argument("--json", action="store_true")
    ap = prs.add_parser("apply-state", help="record where your application to a private program stands")
    ap.add_argument("handle")
    ap.add_argument("state", help="applied | accepted | rejected | withdrawn | none (clear)")
    ap.add_argument("--note", default=None)
    man = sub.add_parser("manual", help="a target you were authorised to test directly (not a platform program)")
    ms = man.add_subparsers(dest="cmd")
    ma = ms.add_parser("add", help="create a manual target profile the guard can enforce")
    ma.add_argument("name", help="a label, e.g. \"Friend's site\"; the handle becomes manual-<slug>")
    ma.add_argument("--scope", action="append", metavar="ENTRY",
                    help="in-scope: *.example.com, example.com, https://example.com/app, or a CIDR (repeatable)")
    ma.add_argument("--out", action="append", metavar="ENTRY", help="out-of-scope entry (repeatable)")
    ma.add_argument("--rate", type=float, default=5.0, metavar="RPS",
                    help="max requests/second (default 5; 0 = no automated tools)")
    ma.add_argument("--no-scanners", action="store_true", help=NO_SCANNERS)
    ma.add_argument("--header", help="a required request header, 'Name: value'")
    ma.add_argument("--authorized-by", help="who owns the system and authorised the test")
    ma.add_argument("--auth-note", metavar="PATH", help="path to the written authorisation (kept, not copied)")
    ma.add_argument("--expires", help="date the authorisation ends, e.g. 2026-12-31")
    ma.add_argument("--force", action="store_true", help="overwrite an existing manual target")
    ma.add_argument("--json", action="store_true")

    rc = sub.add_parser("recon", help="the look-here list (CONTRACTS §10)")
    rcs = rc.add_subparsers(dest="cmd")
    rp = rcs.add_parser("passive", help="crt.sh + DNS for a program's in-scope wildcards (no traffic to the program)")
    rp.add_argument("handle")
    rp.add_argument("--domain", help="query this base domain instead of every in-scope wildcard")
    rm = rcs.add_parser("map", help="httpx + katana on the ACTIVE program's in-scope hosts, through the guard")
    rm.add_argument("--limit", type=int, metavar="N", help="map at most N hosts")
    rm.add_argument("--all", action="store_true", help="also hosts mapped in the last 7 days (default: skip them, so m resumes)")
    rcs.add_parser("stop", help="stop a running map, exposure check or recon js (keeps what it found)")
    rx = rcs.add_parser("exposures", help="curated checks (.git, .env, dumps, actuator…) on the ACTIVE program's live hosts")
    rx.add_argument("--limit", type=int, metavar="N", help="check at most N hosts")
    rj = rcs.add_parser("js", help="JavaScript reverse engineering of the ACTIVE program: chunks, source maps, "
                        "never-visited routes, sinks, through the guard")
    rj.add_argument("--limit", type=int, metavar="N", help="fetch at most N files")
    rj.add_argument("--host", action="append", default=[], metavar="H", help="only this in-scope host (repeatable)")
    rj.add_argument("--refresh", action="store_true", help="ignore what earlier runs saved and fetch everything again")
    rl = rcs.add_parser("list", help="hosts ranked by interest")
    rl.add_argument("handle")
    rl.add_argument("--json", action="store_true")

    tm = sub.add_parser("time", help="time spent per program and €/h (CONTRACTS §14)")
    tms = tm.add_subparsers(dest="cmd")
    ts_ = tms.add_parser("start", help="start a timer (default: the guard's active program)")
    ts_.add_argument("note", nargs="?", help="what you're doing, e.g. 'access control on sharing'")
    ts_.add_argument("--handle")
    tms.add_parser("stop", help="stop the running timer")
    tst = tms.add_parser("status", help="the running timer and today's total")
    tst.add_argument("--json", action="store_true")
    tr = tms.add_parser("report", help="hours, findings, payouts and €/h per program")
    tr.add_argument("--since", type=float, default=30.0, metavar="DAYS")
    tr.add_argument("--json", action="store_true")

    po = sub.add_parser("payouts", help="your own Intigriti payouts (CONTRACTS §14.1)")
    pos = po.add_subparsers(dest="cmd")
    pos.add_parser("sync", help="fetch them into payouts.json (needs the Intigriti token)")

    fd = sub.add_parser("finding", help="finding drafts (CONTRACTS §7)")
    fds = fd.add_subparsers(dest="cmd")
    fn = fds.add_parser("new", help="create findings/<handle>-<slug>/finding.md from the template")
    fn.add_argument("slug", help="short id, e.g. idor-shared-folder")
    fn.add_argument("--title")
    fn.add_argument("--handle", help="default: the guard's active program")
    fl_ = fds.add_parser("list", help="findings, newest first")
    fl_.add_argument("--handle")
    fl_.add_argument("--json", action="store_true")
    fe = fds.add_parser("evidence", help="copy flows (credentials redacted) into the finding's evidence/")
    fe.add_argument("id", help="the finding's folder name (finding list)")
    fe.add_argument("flow_ids", nargs="+", metavar="FLOW_ID")

    acp = sub.add_parser("ac", help="two-account access-control check, on demand (CONTRACTS §13)")
    acs = acp.add_subparsers(dest="cmd")
    se = acs.add_parser("session", help="set a test account's session: pasted headers, a 'Copy as cURL' command "
                        "or a raw request on stdin, or --from-flows")
    se.add_argument("who", choices=("a", "b"))
    se.add_argument("--from-flows", action="store_true",
                    help="take it from your newest request (through the guard) whose answer shows --identify")
    se.add_argument("--identify", metavar="TEXT", help="text only this account's pages show (its email)")
    se.add_argument("--json", action="store_true")
    se.add_argument("--marker", action="append", metavar="TEXT",
                    help="text only account A's data contains (its email, user id); repeatable")
    se.add_argument("--clear", action="store_true", help="forget this account's session and API key")
    ky = acs.add_parser("key", help="an API key that Claude's --as commands send on exactly the hosts you name (on stdin)")
    ky.add_argument("who", choices=("a", "b"))
    ky.add_argument("--host", action="append", default=[], metavar="HOST", help="an exact host in the approved scope; repeatable")
    kh = ky.add_mutually_exclusive_group()
    kh.add_argument("--header", default="X-API-Key", metavar="NAME", help="default X-API-Key; or X-...-Token, X-...-Session")
    kh.add_argument("--bearer", dest="header", action="store_const", const="Authorization: Bearer", help="send it as Authorization: Bearer KEY")
    kh.add_argument("--basic", dest="header", action="store_const", const="Authorization: Basic",
                    help="an ID and a secret (two lines on stdin), sent as Authorization: Basic")
    ky.add_argument("--clear", action="store_true", help="forget only the key")
    ast = acs.add_parser("status", help="which sessions are set (header names only)")
    ast.add_argument("--json", action="store_true")
    ca = acs.add_parser("candidates", help="requests made as account A that can be replayed")
    ca.add_argument("--since", type=float, default=24.0, metavar="HOURS")
    ca.add_argument("--limit", type=int, default=50, metavar="N")
    ca.add_argument("--json", action="store_true")
    rp_ = acs.add_parser("replay", help="replay A's requests as B and with no session, through the guard")
    rp_.add_argument("ids", nargs="+", metavar="FLOW_ID")
    rp_.add_argument("--unsafe", action="append", metavar="FLOW_ID",
                     help="allow this non-GET request to be replayed (it may change data)")
    ar = acs.add_parser("results", help="replay results, likely broken access first")
    ar.add_argument("--handle")
    ar.add_argument("--json", action="store_true")
    return p


def _scrub(text):
    for name in (TOKEN_ENV, bugcrowd_mod.TOKEN_ENV, hackerone_mod.TOKEN_ENV):
        for tok in os.environ.get(name, "").split()[-1:]:   # Bugcrowd's reads "Token id:secret"
            text = text.replace(tok, "***")
    return text


def _err(line):
    sys.stderr.write("bounty: " + line + "\n")
    sys.stderr.flush()  # progress lines are read live by the app (CONTRACTS §9)


def cmd_sync(args, ws):
    token = os.environ.get(TOKEN_ENV)
    if not token:
        raise BountyError("auth", "INTIGRITI_TOKEN not set (run via scripts/secrets.sh exec intigriti"
                                  " -- host/bounty …)", 2)
    client = Client(token, log=_err)
    idx = sync_mod.run(client, ws, handle=args.handle, log=_err, full=args.full)
    c = idx["counts"]
    print("synced %d programs (%d open: %d ok, %d needs-join, %d errors); %d details fetched (%s); "
          "%d new activities; %d requests; index sync/%s.json"
          % (c["programs"], c["open"], c["detail_ok"], c["needs_join"], c["detail_errors"],
             c["details_planned"], idx["mode"], c["activities_new"], idx["requests"], idx["ts"]))
    for h in idx["unlisted"]:
        print("no longer in Intigriti's list, marked closed: " + h)
    for e in idx["errors"]:
        sys.stderr.write("bounty: %s: %s: %s\n" % (e["code"], e["handle"], e["message"]))
    if not args.handle:
        # Your payouts ride along (one request): €/h stays current with the background sync.
        # A failure here never fails the program sync.
        try:
            payouts_mod.sync(client, ws)
        except BountyError as e:
            _err("payouts: %s (programs synced fine)" % _scrub(e.message))
    return 0


def status(ws):
    """CONTRACTS §9 Ranking.status: last complete (not --handle) sync and program counts."""
    store = Store(ws)
    last = None
    for ts in reversed(store.sync_timestamps()):
        idx = store.sync_index(ts) or {}
        if not idx.get("partial"):
            last = idx.get("synced_at")
            break
    progs = _intigriti(store.programs())
    open_ = [p for p in progs if p.get("status") == "open"]
    return {"last_sync_at": last, "programs": len(progs), "open": len(open_),
            "needs_join": sum(1 for p in open_ if p.get("detail") == "needs-join")}


def _intigriti(progs):
    """Ranking, counts and the Intigriti sync ignore manual targets (CONTRACTS §2, legal_basis
    "authorization"): a manual profile has no platform_id and is never sent to the API."""
    return [p for p in progs if (p.get("platform") or "intigriti") == "intigriti"]


def cmd_browse(args, ws):
    if args.action is None:
        if args.hosts:
            raise BountyError("usage", "to approve: program browse allow HOST…", 64)
        return browse_mod.list_cmd(ws, args.handle, args.json)
    if not args.hosts:
        raise BountyError("usage", "give at least one HOST", 64)
    if args.action == "allow":
        return browse_mod.allow(ws, args.hosts, args.any_method, args.handle)
    return browse_mod.remove(ws, args.hosts, args.handle)


def cmd_scope(args, ws):
    if args.action == "suggestions":
        if args.host:
            raise BountyError("usage", "to approve: program scope approve HOST", 64)
        return scope_mod.list_cmd(ws, args.handle, args.json)
    if not args.host:
        raise BountyError("usage", "give the HOST or URL to %s" % args.action, 64)
    if args.action.endswith("except"):
        return scope_mod.exception(ws, args.host, args.action == "except", args.handle)
    return scope_mod.decide(ws, args.host, args.action == "approve", args.handle)


def cmd_payouts_sync(args, ws):
    token = os.environ.get(TOKEN_ENV)
    if not token:
        raise BountyError("auth", "INTIGRITI_TOKEN not set (run via scripts/secrets.sh exec intigriti"
                                  " -- host/bounty …)", 2)
    return payouts_mod.sync(Client(token, log=_err), ws)


def cmd_status(args, ws):
    st = status(ws)
    if args.json:
        print(json.dumps(st, indent=2))
        return 0
    print("last sync: %s" % (st["last_sync_at"] or "never (run programs sync)"))
    print("%d programs, %d open, %d need joining to see scope" % (st["programs"], st["open"], st["needs_join"]))
    return 0


def cmd_list(args, ws):
    progs = Store(ws).programs()
    if args.filter:
        q = args.filter.lower()
        progs = [p for p in progs if any(q in str(p.get(k) or "").lower() for k in
                                         ("handle", "name", "industry", "status", "confidentiality", "detail"))]
    hw = 36
    print("%-*s %-9s %-4s %-10s %7s %4s %4s  %s" % (hw, "handle", "status", "conf", "detail", "max€",
                                                    "in", "out", "name"))
    for p in sorted(progs, key=lambda p: p.get("handle") or ""):
        b = p.get("bounty") or {}
        sc = p.get("scope") or {}
        mx = b.get("max_eur")
        h = p["handle"] if len(p["handle"]) <= hw else p["handle"][:hw - 1] + "…"
        name = (p.get("name") or "")[:40]
        print("%-*s %-9s %-4s %-10s %7s %4s %4s  %s" % (
            hw, h, p.get("status") or "-", rank_mod.CONF_SHORT.get(p.get("confidentiality"), "-"),
            p.get("detail") or "-", "-" if mx is None else "%d" % round(mx),
            len(sc.get("in") or []) if p.get("scope") else "-",
            len(sc.get("out") or []) if p.get("scope") else "-", name))
    print("%d programs" % len(progs))
    return 0


def cmd_rank(args, ws):
    cfg = load_ranking(ws)
    progs = _intigriti(Store(ws).programs())
    for p in progs:
        p["openings"] = changes_mod.openings(ws, p)["openings"]
    res = rank_mod.score(progs, cfg["weights"], utcnow(), include_no_bounty=args.include_no_bounty,
                         include_join=args.include_join)
    if args.explain:
        h = args.explain.lower()
        if not h.startswith("intigriti-") and not any(r["handle"] == h for r in res):
            h = "intigriti-" + h
        text = rank_mod.render_explain(res, h, cfg["weights"])
        if text is None:
            raise BountyError("usage", "%s is not a synced open program" % args.explain, 64)
        print(text)
        return 0
    if args.json:
        data = rank_mod.to_json(res)
        apps, profiles = applications.load(ws), {p["handle"]: p for p in progs}
        for d in data:
            d["application"] = applications.summary(ws, d["handle"], apps)
            d["page"] = page_mod.brief(ws, profiles[d["handle"]])
        if args.top:
            ranked = [d for d in data if not d["excluded"]][:args.top]
            data = ranked + [d for d in data if d["excluded"]]
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return 0
    if not res:
        print("no open programs synced (run programs sync)")
        return 0
    print(rank_mod.render_table(res, args.top))
    return 0


def cmd_changes(args, ws):
    since = parse_time(args.since) if args.since else None
    events, msg = changes_mod.run(ws, since)
    if args.json:
        print(json.dumps([{"ts": rec["ts"], "handle": h, "kind": rec["kind"], "detail": rec["detail"]}
                          for h, rec in events], indent=2, ensure_ascii=False))
        return 0 if events else 1
    if not events:
        print(msg)
        return 1
    for h, rec in events:
        print("%-36s %-14s %s" % (h, rec["kind"], changes_mod.summary(rec["kind"], rec["detail"])))
    print("%d changes appended to history.jsonl" % len(events))
    return 0


def cmd_apply_state(args, ws):
    rec = applications.set_state(ws, args.handle.lower(), args.state.lower(), args.note)
    print("%s: %s (%s)" % (args.handle.lower(), rec["state"], rec["ts"]))
    return 0


def cmd_flows(args, ws):
    if args.action == "export":
        if len(args.args) != 2:
            raise BountyError("usage", "flows export <handle> <dir>", 64)
        return guard_mod.flows_export(args.args[0], args.args[1])
    if args.args:
        raise BountyError("usage", "unexpected arguments %s" % " ".join(args.args), 64)
    return guard_mod.flows(args.handle, args.tail, args.json)


BURP_APP = "/Applications/Burp Suite.app"


def cmd_burp(args, ws):
    """Launch Burp with every request going through the scope guard (host/burp/bounty-*.json).

    A Burp that is already open keeps its old settings: quit it first. Burp's startup screen
    still needs Next / Start Burp; the settings from these files are preselected.
    Burp forgets the MCP extension the copilot reads history through (BE-54), so the installed jar is
    passed too: in its own file, so an entry Burp rejects can't take the guard's proxy settings with it."""
    import glob
    import socket
    import subprocess
    if not os.path.isdir(BURP_APP):
        raise BountyError("burp", "Burp Suite isn't installed in /Applications", 5)
    procs = [p.strip() for p in subprocess.run(["/bin/ps", "-axo", "args="], stdout=subprocess.PIPE, encoding="utf-8",
                                               errors="replace").stdout.splitlines()]
    exe = [p.split(" -", 1)[0] for p in procs]   # the program only: a shell command may mention these names
    if any("bgupdater.app/" in x or ("singleBundleAutoUpdater" in p and x.endswith(("/java", "/JavaApplicationStub")))
           for x, p in zip(exe, procs)):
        raise BountyError("burp", "Burp is updating itself: try again in a minute", 5)
    jars = sorted(glob.glob(os.path.expanduser("~/.BurpSuite/bapps/*/burp-mcp-all.jar")), key=os.path.getmtime)
    notes = []
    if any(p.startswith(BURP_APP + "/Contents/MacOS/") for p in procs):
        notes.append("Burp is already open; quit it first if it isn't using the guard (Settings > Network > Upstream proxy)")
        try:
            socket.create_connection(("127.0.0.1", 9876), 0.5).close()
        except OSError:
            notes.append("its MCP extension isn't loaded, so Claude can't read your history: quit Burp and open it again")
    elif any(p.startswith(BURP_APP + "/") and "Burp Browser" in p for p in procs):
        notes.append("a Burp Browser from an earlier Burp is still open: quit it and use the new one")
    if not jars:
        notes.append("the MCP extension isn't installed, so Claude can't read your history: Burp > Extensions > "
                     "BApp Store > MCP Server")
    if notes:
        _err("burp: " + "; ".join(notes))   # one line: the app shows the last one
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cfg = os.path.join(root, "host", "burp")
    options = [os.path.join(cfg, "bounty-user-options.json")]
    if jars:
        options.insert(0, os.path.join(ws, "burp-extension.json"))
        write_json(options[0], {"user_options": {"extender": {"extensions": [
            {"errors": "ui", "extension_file": jars[-1], "extension_type": "java", "loaded": True,
             "name": "MCP Server", "output": "ui"}]}}})
    subprocess.run(["/usr/bin/open", "-a", BURP_APP, "--args"] + ["--user-config-file=" + o for o in options]
                   + ["--config-file=" + os.path.join(cfg, "bounty-project-options.json")], check=True)
    print("Burp launching with upstream proxy 127.0.0.1:8081 (the guard). "
          "Check: host/bounty guard status")
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    ws = workspace_dir()
    handlers = {
        ("programs", "sync"): cmd_sync, ("programs", "status"): cmd_status, ("programs", "list"): cmd_list,
        ("programs", "rank"): cmd_rank, ("programs", "changes"): cmd_changes,
        ("guard", "start"): lambda a, w: guard_mod.guard_start(w),
        ("guard", "stop"): lambda a, w: guard_mod.guard_stop(a.purge, a.yes),
        ("flows", None): cmd_flows,
        ("guard", "status"): lambda a, w: guard_mod.guard_status(a.json),
        ("program", "apply-state"): cmd_apply_state,
        ("program", "load"): lambda a, w: (hackerone_mod if hackerone_mod.LINK.match(a.link.strip()) else bugcrowd_mod).load(
            w, a.link, a.json, no_scanners=a.no_scanners),
        ("program", "use"): lambda a, w: guard_mod.program_use(w, a.handle),
        ("manual", "add"): lambda a, w: manual_mod.add(w, a, sys.stdout),
        ("burp", None): cmd_burp,
        ("shell", None): lambda a, w: shell_mod.shell(a.handle),
        ("recon", "passive"): lambda a, w: recon_mod.passive(w, a.handle, a.domain),
        ("recon", "map"): lambda a, w: recon_mod.map_cmd(w, a.limit, redo_all=a.all),
        ("recon", "stop"): lambda a, w: recon_mod.stop_cmd(),
        ("recon", "list"): lambda a, w: recon_mod.list_cmd(w, a.handle, a.json),
        ("recon", "exposures"): lambda a, w: recon_mod.exposures_cmd(w, a.limit),
        ("recon", "js"): lambda a, w: recon_mod.js_cmd(w, a.limit, hosts=a.host, refresh=a.refresh),
        ("program", "browse"): cmd_browse,
        ("program", "scope"): cmd_scope,
        ("program", "show"): lambda a, w: show_mod.show(w, a.handle, a.json),
        ("program", "page"): lambda a, w: page_mod.run(w, a.handle, a.save, a.json, load=a.load),
        ("payouts", "sync"): cmd_payouts_sync,
        ("time", "start"): lambda a, w: time_mod.start(w, a.note, a.handle),
        ("time", "stop"): lambda a, w: time_mod.stop(w),
        ("time", "status"): lambda a, w: time_mod.status(w, a.json),
        ("time", "report"): lambda a, w: time_mod.report(w, a.since, a.json),
        ("finding", "new"): lambda a, w: findings_mod.new(w, a.slug, a.title, a.handle),
        ("finding", "list"): lambda a, w: findings_mod.list_cmd(w, a.handle, a.json),
        ("finding", "evidence"): lambda a, w: findings_mod.evidence(w, a.id, a.flow_ids),
        ("ac", "session"): lambda a, w: ac_mod.session(w, a.who, a.marker, a.clear, from_flows=a.from_flows,
                                                    identify=a.identify, as_json=a.json),
        ("ac", "key"): lambda a, w: ac_mod.key(w, a.who, a.header, a.host, a.clear),
        ("ac", "status"): lambda a, w: ac_mod.status(w, a.json),
        ("ac", "candidates"): lambda a, w: ac_mod.candidates(w, a.since, a.limit, a.json),
        ("ac", "replay"): lambda a, w: ac_mod.replay(w, a.ids, a.unsafe),
        ("ac", "results"): lambda a, w: ac_mod.results(w, a.handle, a.json),
    }
    fn = handlers.get((args.group, getattr(args, "cmd", None)))
    if fn is None:
        parser.print_help(sys.stderr)
        return 64
    try:
        return fn(args, ws)
    except BountyError as e:
        sys.stderr.write("bounty: %s: %s\n" % (e.code, _scrub(e.message)))
        return e.exit_code
    except BrokenPipeError:  # `... --json | head`: the reader went away, not an error of ours
        try:
            sys.stdout = open(os.devnull, "w")
        except OSError:
            pass
        return 0
    except KeyboardInterrupt:
        sys.stderr.write("bounty: interrupted\n")
        return 130
    except Exception as e:  # never dump a traceback that could include request objects
        sys.stderr.write("bounty: internal: %s\n" % _scrub("%s: %s" % (type(e).__name__, e)))
        return 70


if __name__ == "__main__":
    sys.exit(main())
