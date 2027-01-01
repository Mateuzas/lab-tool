"""Two-account access-control check, Mac side (CONTRACTS §13, BE-19).

  ac session a|b [--marker T]... [--clear] [--json]   pasted headers / cURL / raw request on stdin
                                             -> the container's tmpfs
  ac session a|b --from-flows --identify T   the newest request of yours whose answer shows T
  ac key a|b --host H... [--header NAME]     an API key (stdin, or typed unseen) that Claude's --as
                                             commands send on exactly these hosts (BE-57); --clear
  ac status [--json]                         which sessions and keys are set (names only)
  ac candidates [--since H] [--limit N] [--json]
  ac replay ID... [--unsafe ID]...           B + no-session replays through the guard
  ac results [--json]

Everything runs for the guard's active program. Session values travel only on stdin (into
`docker exec -i`), are kept in the container's tmpfs and are never printed or written to disk.
"""

import datetime
import getpass
import json
import os
import subprocess
import sys
import urllib.parse

from bounty import guard, recon, shell
from bounty.util import BountyError, parse_time

HELPER = "bounty-ac"


def _active(ws):
    cfg = guard._cfg()
    if not guard.running(cfg["container"]):
        raise BountyError("guard", "%s is not running: start the guard first" % cfg["container"], 3)
    handle = shell.active_program(cfg)
    if not handle:
        raise BountyError("no-program", "the guard has no active program: pick one first (program use)", 5)
    return cfg, handle


def _helper(cfg, handle, sub, extra=(), stdin_text=None):
    args = ["exec"] + (["-i"] if stdin_text is not None else []) + [cfg["container"], HELPER, sub,
                                                                     "--handle", handle] + list(extra)
    code, out, err = guard._docker(args, input_text=stdin_text)
    if code != 0:
        line = next((l for l in reversed(err.splitlines()) if l.startswith("bounty: ")), "")
        msg = line.split(": ", 2)[-1] if line else "bounty-ac %s failed (%d)" % (sub, code)
        raise BountyError("usage" if code == 64 else "ac", msg, 64 if code == 64 else (6 if code == 6 else 1))
    return out


def session(ws, who, markers=None, clear=False, stdin=None, out=sys.stdout, from_flows=False, identify=None,
            as_json=False):
    if identify is not None and not from_flows:
        raise BountyError("usage", "--identify goes with --from-flows", 64)
    if from_flows and not (identify or "").strip():
        raise BountyError("usage", "--from-flows needs --identify TEXT (e.g. the account's email)", 64)
    cfg, handle = _active(ws)
    if clear:
        _helper(cfg, handle, "session-clear", ["--who", who])
        out.write("cleared account %s for %s (session and API key)\n" % (who.upper(), handle))
        return 0
    if from_flows:   # the identifier travels on stdin too: it stays out of the container's ps
        payload = json.dumps({"identify": identify.strip(), "markers": list(markers or [])})
        args = ["--who", who, "--from-flows"]
    else:
        stdin = stdin if stdin is not None else sys.stdin
        if hasattr(stdin, "isatty") and stdin.isatty():
            out.write("paste account %s's headers, a 'Copy as cURL' command or a raw request, then Ctrl-D\n" % who.upper())
        payload = json.dumps({"headers": stdin.read(), "markers": list(markers or [])})
        args = ["--who", who]
    res = json.loads(_helper(cfg, handle, "session-set", args, stdin_text=payload) or "{}")
    if as_json:
        out.write(json.dumps(dict(res, handle=handle)) + "\n")
        return 0
    src = res.get("from")
    age = src and int((datetime.datetime.now(datetime.timezone.utc) - parse_time(src["ts"])).total_seconds() // 60)
    out.write("account %s set for %s: %s%s%s\n" % (
        who.upper(), handle, ", ".join(res.get("names") or []),
        (", %d marker(s)" % res["markers"]) if res.get("markers") else "",
        (" (from %s %s at %s, %d min ago)" % (src.get("method"), src.get("url"), src["ts"], age)) if src else ""))
    if src and src.get("unsure"):
        out.write("It may be account %s's login: nothing to compare it with on that host. Open a page of the site you test that "
                  "shows %s, then run this again.\n" % ("B" if who == "a" else "A", identify.strip()))
    elif src and age >= OLD_MIN:
        out.write("Logged in again since? Open a page that shows %s, then run this again.\n" % identify.strip())
    return 0


OLD_MIN = 2   # a source this old may be from before a newer login (BE-76; the app: OLD_LOGIN)
BASIC = "Authorization: Basic"   # an ID and a secret instead of one key (BE-67)


def key(ws, who, header="X-API-Key", hosts=(), clear=False, stdin=None, out=sys.stdout):
    cfg, handle = _active(ws)
    if clear:
        _helper(cfg, handle, "key-clear", ["--who", who])
        out.write("cleared account %s's API key for %s\n" % (who.upper(), handle))
        return 0
    stdin = stdin if stdin is not None else sys.stdin
    ask = ("key ID", "key secret") if header == BASIC else ("API key",)
    value = "\n".join(getpass.getpass("account %s's %s (not shown): " % (who.upper(), what)) for what in ask) \
        if hasattr(stdin, "isatty") and stdin.isatty() else stdin.read()
    res = json.loads(_helper(cfg, handle, "key-set", ["--who", who],
                             stdin_text=json.dumps({"name": header, "value": value, "hosts": list(hosts)})))
    out.write("account %s's API key set for %s: %s on %s\n" % (who.upper(), handle, res["name"], ", ".join(res["hosts"])))
    return 0


def _expired(ws, handle, set_at):
    """B's newest replay since B was set came back 401 or as a login redirect (CONTRACTS §13.3)."""
    if not set_at:
        return False
    rows = [r for r in recon._read_jsonl(os.path.join(ws, "work", handle, "ac", "results.jsonl"))
            if (r.get("ts") or "") >= set_at]
    if not rows:
        return False
    newest = max(rows, key=lambda r: r.get("ts") or "")
    return bool((newest.get("b") or {}).get("expired"))


def status(ws, as_json=False, out=sys.stdout):
    cfg, handle = _active(ws)
    st = json.loads(_helper(cfg, handle, "status") or "{}")
    if st.get("b"):
        st["b"]["expired"] = _expired(ws, handle, st["b"].get("set_at"))
    if as_json:
        out.write(json.dumps(dict(st, handle=handle)) + "\n")
        return 0
    for who in ("a", "b"):
        s = st.get(who)
        src = s and s.get("from")
        out.write("account %s: %s\n" % (who.upper(), "not set" if not s else "%s (%d marker(s), set %s%s)%s" % (
            ", ".join(s["names"]), s["markers"], s["set_at"],
            ", taken from %s %s%s" % (urllib.parse.urlsplit(src["url"]).netloc, src["ts"], ", may be account %s's"
                                      % ("B" if who == "a" else "A") if src.get("unsure") else "") if src else "",
            "  expired? replays as %s get 401 or a login page: set it again" % who.upper() if s.get("expired") else "")))
        k = (st.get("keys") or {}).get(who)
        if k:
            out.write("account %s %s: %s on %s (set %s)\n" % (who.upper(), "ID and secret" if k["name"] == BASIC else "API key",
                                                            k["name"], ", ".join(k["hosts"]), k["set_at"]))
    return 0


def candidates(ws, since=24.0, limit=50, as_json=False, out=sys.stdout):
    cfg, handle = _active(ws)
    rows = json.loads(_helper(cfg, handle, "candidates", ["--since", str(since), "--limit", str(int(limit))]) or "[]")
    if as_json:
        out.write(json.dumps(rows) + "\n")
        return 0
    if not rows:
        out.write("no requests made as account A in the last %g h (browse as A through the guard first)\n" % since)
        return 0
    for r in rows:
        out.write("%-34s %-7s %s %s%s\n" % (r["flow_id"], r["method"], r["status"], r["url"],
                                           "" if r["safe"] else "   (changes data: needs --unsafe)"))
    return 0


def replay(ws, ids, unsafe=None, run=subprocess.run, out=sys.stdout):
    cfg, handle = _active(ws)
    profile, _ = recon.load_profile(ws, handle)
    if not recon.automation_allowed(profile):
        raise BountyError("automation-forbidden",
                          "%s forbids automated tools: compare the two accounts by hand in Burp" % handle, 6)
    if not ids:
        raise BountyError("usage", "give the flow ids to replay (ac candidates lists them)", 64)
    guard._docker(shell.mkdir_args(cfg["container"], handle), check=True)
    args = ["docker", "exec", cfg["container"], HELPER, "replay", "--handle", handle, "--ids", ",".join(ids)]
    if unsafe:
        args += ["--unsafe", ",".join(unsafe)]
    r = run(args, stdout=subprocess.PIPE)          # progress lines pass through on stderr
    if r.returncode != 0:
        return r.returncode
    _print_results(json.loads((r.stdout or b"[]").decode() or "[]"), out)
    return 0


def _flag(r):
    return {"likely-broken-access": 0, "public": 1}.get(r.get("hint"), 2)


def _rows(v):
    return " rows=%d" % v["rows"] if isinstance(v.get("rows"), int) else ""


def _print_results(rows, out):
    for r in sorted(rows, key=_flag):
        b, n = r.get("b") or {}, r.get("none") or {}
        mark = {"likely-broken-access": "CHECK", "public": "public"}.get(r.get("hint"), "")
        out.write("%-6s %-7s %s\n       A %s  B %s %s%s (%.2f)%s  none %s %s%s\n" % (
            mark, r.get("method"), r.get("url"), (r.get("a") or {}).get("status"),
            b.get("status"), b.get("verdict"), _rows(b), b.get("similarity") or 0,
            " expired?" if b.get("expired") else "", n.get("status"), n.get("verdict"), _rows(n)))
    if any(r.get("hint") == "likely-broken-access" for r in rows):
        out.write("CHECK rows: confirm by hand in Burp before reporting (repeat as B, compare the data).\n")
    if any((r.get("b") or {}).get("expired") for r in rows):
        out.write("expired?: B got 401 or a login page where A's request worked: B's session may have expired; set it again.\n")
    if any((r.get(k) or {}).get("verdict") == "inconclusive" for r in rows for k in ("b", "none")):
        out.write("inconclusive: the answers are empty or tiny, so they can't be compared; check by hand in Burp.\n")


def results(ws, handle=None, as_json=False, out=sys.stdout):
    if not handle:
        _cfg, handle = _active(ws)
    path = os.path.join(ws, "work", handle, "ac", "results.jsonl")
    rows = recon._read_jsonl(path)
    rows.sort(key=lambda r: r.get("ts") or "", reverse=True)
    rows.sort(key=_flag)
    if as_json:
        out.write(json.dumps(rows) + "\n")
        return 0
    if not rows:
        out.write("no replays yet for %s\n" % handle)
        return 0
    _print_results(rows, out)
    return 0
