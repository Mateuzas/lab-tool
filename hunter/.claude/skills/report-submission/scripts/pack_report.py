"""Check a finding, then split it into <finding>/submit/ the way a submission form asks for it.

  python3 pack_report.py <finding id> [--looked-at FILE ...]

Writes nothing while a problem is left. Sends nothing anywhere. Problems name files and fields, never
values. --looked-at: you opened this file and its personal data may go out (credentials never pass).
"""

import argparse
import math
import os
import re
import shutil
import sys
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), *[".."] * 5))
sys.path[:0] = [ROOT, os.path.join(ROOT, "container", "share", "bounty")]
import redact_core  # noqa: E402
from bounty import findings  # noqa: E402
from bounty.util import workspace_dir  # noqa: E402

REQUIRED = ("Summary", "Steps to reproduce", "Impact", "Evidence", "Suggested fix", "AI usage")
ZIP = "evidence-request-files.zip"
PICTURES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp4", ".mov", ".webm", ".pdf")  # only a person can check these
_CIA = {"N": ("None", 0), "L": ("Low", .22), "H": ("High", .56)}
METRICS = {  # shortcut: CVSS 3.1 only, add 4.0 when a program asks for it
    "AV": ("Attack vector", {"N": ("Network", .85), "A": ("Adjacent", .62), "L": ("Local", .55), "P": ("Physical", .2)}),
    "AC": ("Attack complexity", {"L": ("Low", .77), "H": ("High", .44)}),
    "PR": ("Privileges required", {"N": ("None", .85), "L": ("Low", .62), "H": ("High", .27)}),
    "UI": ("User interaction", {"N": ("None", .85), "R": ("Required", .62)}),
    "S": ("Scope", {"U": ("Unchanged", 0), "C": ("Changed", 1)}),
    "C": ("Confidentiality", _CIA), "I": ("Integrity", _CIA), "A": ("Availability", _CIA)}

# what may stand in for a credential: <placeholder>, [redacted], ***, $TOKEN, name=<placeholder>, ...
_HIDDEN = re.compile(r"<[^<>]*>|\[redacted[^\]]*\]|(?-i:\$\{?[A-Z][A-Z0-9_]*\}?(?!\w))"
                     r"|(?<![^=:;,\s<>\[\]])[^=:;,\s<>\[\]]+[=:](?=[<\[*$…]|\.{3})"
                     r"|\b(?:Bearer|Basic|Token|null|true|false|none)\b|\.{3}|[\s;,\"'`\\…(){}\[\]]", re.I)
# a header or field anywhere in the text: in a curl command, JSON, a URL, a table, a sentence. The names are
# those bounty-evidence hides (SECRET_FIELD), but not "code", which is an error code most of the time
_FIELD = re.compile(r"([\"'`]?)(?<![\w.-])([\w.-]*(?:(?<!by)pass(?:word|wd)?|secret|token|otp|mfa|(?:api|private)[ _-]?key|"
                    r"session(?:[ _-]?id)?|cookie|auth(?:orization)?|credential|refresh|pin))\\?[\"'`]?[ \t]*[:=][ \t*]*"
                    r"(?:\\?[\"'`](?=\S))?([^\"'`|&\\\r\n]*)", re.I)
_SECRET = re.compile(r"(?!/|https?:|[a-z_]+=\w)(?=\S*\d)\S{8,}", re.I)  # not a word, a path or userId=7
# curl's cookie and user:password; without = or : it's a file, and with :// it's another tool's URL
# shortcut: https://user:password@host passes, because redirect and SSRF payloads look the same
_CURL = re.compile(r"(?<!\S)(-\w*[bu]|--cookie|--user)(?:[ \t]+|(?=\$?[\"']))\$?(?:[\"'][^\"'=:]+[=:](?!//)([^\"'\r\n]*)"
                   r"|[^\s\"'=:]+[=:](?!//)((?:<[^<>]*>|\S)*))")
_PERSONAL = re.compile(r'"(\w*(?:first_?name|last_?name|full_?name|surname|phone|mobile|street|address|zip|postal|'
                       r'birth|iban)\w*)"\s*:\s*"([^"]+)"', re.I)
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@(?!(?:intigriti\.me|wearehackerone\.com|bugcrowdninja\.com)\b)[\w-]+\.[\w.-]+")
_OPAQUE = re.compile(r"(--oauth2-bearer)[ \t=]+([^\s|]+)|\b(cookies)\s*=\s*\{([^{}]*)\}")  # curl's token; Python's dict
_TRACING = re.compile(r"^x-amzn-trace-id:.*$", re.I | re.M)  # a log ID, although it can say session=...
# a file named in the evidence table; a full ID there can be anything (a chat, an object)
_NAMED = re.compile(r"`([0-9a-f]{8}|[\w.-]+\.(?:txt|json|html|pdf|png|jpe?g|gif|mp4|mov|webm))`")


def split(body):
    """{heading: text}. Nothing gets lost: text above the first heading joins the Summary, a repeated
    heading joins the first one, and a '## ' line inside a ``` block stays part of the payload."""
    sections, head, fenced = {}, "Summary", False
    for line in body.split("\n"):  # not splitlines(): a payload may hold other line separators
        if line.lstrip().startswith("```"):
            fenced = not fenced
        if line.startswith("## ") and not fenced:
            head = line[3:].strip()
        else:
            sections.setdefault(head, []).append(line)
    return {h: "\n".join(lines).strip() for h, lines in sections.items()}


def cvss(vector):
    """'CVSS:3.1/AV:N/...' -> (score, rating, spelled-out metrics); None if it isn't a full 3.1 vector."""
    head, _, rest = str(vector or "").partition("/")
    got = dict(p.split(":", 1) for p in rest.split("/") if ":" in p)
    if head != "CVSS:3.1" or any(got.get(k) not in values for k, (_, values) in METRICS.items()):
        return None
    w = {k: values[got[k]][1] for k, (_, values) in METRICS.items()}
    if w["S"]:
        w["PR"] = {"N": .85, "L": .68, "H": .5}[got["PR"]]
    iss = 1 - (1 - w["C"]) * (1 - w["I"]) * (1 - w["A"])
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if w["S"] else 6.42 * iss
    total = (1.08 if w["S"] else 1) * (impact + 8.22 * w["AV"] * w["AC"] * w["PR"] * w["UI"]) if impact > 0 else 0
    score = math.ceil(round(min(total, 10) * 1e5) / 1e4) / 10
    rating = next(r for top, r in ((0, "none"), (3.9, "low"), (6.9, "medium"), (8.9, "high"), (10, "critical"))
                  if score <= top)
    return score, rating, ["%s: %s" % (name, values[got[k]][0]) for k, (name, values) in METRICS.items()]


def _left(value):
    """The words of a value that are no placeholder."""
    return [w for w in _HIDDEN.sub(" ", value).split() if re.search(r"\w", w)]


def credentials(text):
    """Names of the credentials still readable in the text."""
    text = _TRACING.sub("", text)
    found = {"JWT"} if redact_core._JWT.search(text) else set()
    for m in redact_core._HEADER.finditer(text):
        name, _, value = m.group(0).strip().partition(":")
        if _left(value.split(";")[0] if name.lower() == "set-cookie" else value):
            found.add(name)
    for pattern, sep in ((redact_core._JSONKEY, ":"), (redact_core._PARAM, "=")):
        for m in pattern.finditer(text):
            name, _, value = m.group(0).partition(sep)
            if _left(value):
                found.add(name.strip("\\\"'"))
    for m in redact_core._CODE.finditer(text):
        if redact_core._code(m) != m.group(0) and _left(m.group(0)[5:]):
            found.add("code")
    found |= {option for option, *value in _CURL.findall(text) if _left("".join(value))}
    for option, value, cookies, pairs in _OPAQUE.findall(text):
        if _left(value) or any(_left(v) for v in re.findall(r":\s*([\"'][^\"']*[\"'])", pairs)):
            found.add(option or cookies)
    for quote, name, value in _FIELD.findall(text):
        left = _left(value.split(";")[0] if name.lower() == "set-cookie" else value)
        if left and (quote and len(left) == 1 or _SECRET.match(left[0]) or
                     "=" in left[0] and re.search("cookie|session", name, re.I)):
            found.add(name)
    return sorted(found)


def personal(text):
    """Names of the fields that hold somebody's details."""
    found = {k for k, v in _PERSONAL.findall(text) if "email" not in k.lower() and _left(v)}
    return sorted(found | ({"email address"} if _EMAIL.search(text) else set()))


def problems(front, sections, texts, names, looked_at):
    if not front:
        return ["finding.md has no front matter: start it with `host/bounty finding new`"]
    out = ["front matter: %s is empty" % k for k in ("title", "asset", "endpoint", "type") if not front.get(k)]
    score = cvss(front.get("cvss"))
    if not score:
        out.append("front matter: cvss needs the full CVSS:3.1/AV:.../A:. vector")
    elif front.get("severity") != score[1]:
        out.append("front matter: severity is %s, but the vector gives %s %s" % (front.get("severity"), *score[:2]))
    for s in REQUIRED:
        if not re.search(r"[A-Za-z]", re.sub(r"<!--.*?-->", "", sections.get(s, ""), flags=re.S)):
            out.append("section '%s' is missing or empty" % s)
    out += ["template comment left in '%s'" % s for s, t in sections.items()
            if re.search(r"(?m)^\s*<!--", re.sub(r"(?ms)^[ \t]*```.*?^[ \t]*```", "", t))]
    report = "\n".join(sections.values())
    out += ["evidence/%s is not named in the report" % n for n in names
            if n.removesuffix(".txt") not in report and "`%s`" % n[:8] not in report]
    out += ["evidence/%s can't be checked for credentials: attach single requests (.txt) or a picture" % n
            for n in names if n not in texts and not n.lower().endswith(PICTURES)]
    out += ["the report names `%s`, but evidence/ has no such file" % n
            for n in _NAMED.findall(sections.get("Evidence", "")) if not any(f.startswith(n) for f in names)]
    for name, text in texts.items():
        out += ["%s: readable credential in %s" % (name, c) for c in credentials(text)]
        if not any(name.startswith(x) for x in looked_at):
            out += ["%s: personal data in %s (remove it, or open the file and pass --looked-at %s)" % (name, f, name[:8])
                    for f in personal(text)]
    return out


def main(argv=None, ws=None, out=sys.stdout):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("id", help="the finding's folder name (host/bounty finding list)")
    p.add_argument("--looked-at", action="append", default=[], metavar="FILE")
    a = p.parse_args(argv)
    d = os.path.join(findings.findings_dir(ws or workspace_dir()), a.id)
    if os.path.basename(a.id) != a.id or not os.path.isfile(os.path.join(d, "finding.md")):
        p.error("no finding %r" % a.id)
    ev, submit = os.path.join(d, "evidence"), os.path.join(d, "submit")
    names = sorted(n for n in os.listdir(ev) if not n.startswith(".")) if os.path.isdir(ev) else []
    flows = [n for n in names if n.endswith(".txt")]
    texts = {"finding.md": findings._read(os.path.join(d, "finding.md"))}
    for n in names:
        try:
            if not n.lower().endswith(".har"):  # whole sessions, as name/value pairs credentials() can't see
                texts[n] = findings._read(os.path.join(ev, n))
        except (UnicodeDecodeError, IsADirectoryError):
            pass  # a picture, or a problem
    front, body = findings.parse(texts["finding.md"])
    sections = split(body)

    found = problems(front, sections, texts, names, a.looked_at)
    if found:
        out.write("%d problem(s), nothing written:\n" % len(found) + "".join("- %s\n" % x for x in found))
        return 1

    score, rating, metrics = cvss(front["cvss"])
    attach = [n for n in names if n not in flows]
    files = {
        "1-form-fields.txt": "\n\n".join((
            "TITLE\n%s" % front["title"], "ASSET\n%s" % front["asset"],
            "ENDPOINT / VULNERABLE COMPONENT\n%s" % front["endpoint"], "VULNERABILITY TYPE\n%s" % front["type"],
            "SEVERITY\n%s %s\n%s\n%s" % (score, rating.capitalize(), front["cvss"], "\n".join(metrics)),
            "ATTACHMENTS\n%s" % ("\n".join(attach + ([ZIP] if flows else [])) or "(none)"))),
        "2-proof-of-concept.txt": "\n\n".join("## %s\n\n%s" % (h, t) for h, t in sections.items()
                                              if h not in ("Impact", "Suggested fix")),
        "3-impact.txt": sections["Impact"],
        "4-recommended-solution.txt": sections["Suggested fix"]}
    os.makedirs(submit, exist_ok=True)
    for name, text in files.items():
        with open(os.path.join(submit, name), "w", encoding="utf-8") as f:
            f.write(text + "\n")
    for n in attach:
        shutil.copy(os.path.join(ev, n), submit)
    if flows:
        with zipfile.ZipFile(os.path.join(submit, ZIP), "w", zipfile.ZIP_DEFLATED) as z:
            for n in flows:
                z.write(os.path.join(ev, n), n)
    out.write("%s %s -> %s\n" % (score, rating, submit))
    old = {n for n in os.listdir(submit) if not n.startswith(".")} - set(files) - set(attach) - ({ZIP} if flows else set())
    if old:
        out.write("not from this run, so check before attaching: %s\n" % ", ".join(sorted(old)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
