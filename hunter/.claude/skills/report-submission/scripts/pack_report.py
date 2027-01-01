"""Check a finding, then split it into <finding>/submit/ the way the platform's submission form asks for it.

  python3 pack_report.py <finding id> [--platform intigriti|bugcrowd|hackerone] [--looked-at FILE ...] [--no-picture]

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
# Bugcrowd has one field for the whole report: the headings of its public templates, in their order
BUGCROWD = {"Summary": "Overview of the Vulnerability", "Impact": "Business Impact",
            "Steps to reproduce": "Steps to Reproduce", "Evidence": "Proof of Concept (PoC)"}
PLATFORMS = {"intigriti": "Intigriti", "bugcrowd": "Bugcrowd", "hackerone": "HackerOne"}
BUGCROWD_MAX = 25000  # characters, from Bugcrowd's "Reporting a Bug" page
PICTURES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp4", ".mov", ".webm")  # only a person can check these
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
_NAMED = re.compile(r"`([0-9a-f]{8}|[\w.-]+\.(?:txt|json|html|pdf|png|jpe?g|gif|webp|mp4|mov|webm|py|sh))`")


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
    found |= {m[2] for m in redact_core._LINK.finditer(text) if _left(m[4])}
    if redact_core._PATHKEY.search(text):
        found.add("key in a hook address")
    if redact_core._ONCE.search(text):
        found.add("key in an invitation or reset link")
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
    out += ["evidence/%s can't be checked for credentials: attach single requests, a script or another text file, or a picture"
            % n for n in names if n not in texts and not n.lower().endswith((*PICTURES, ".pdf"))]
    out += ["the report names `%s`, but evidence/ has no such file" % n
            for n in _NAMED.findall(sections.get("Evidence", "")) if not any(f.startswith(n) for f in names)]
    for name, text in texts.items():
        out += ["%s: readable credential in %s" % (name, c) for c in credentials(text)]
        if not any(name.startswith(x) for x in looked_at):
            out += ["%s: personal data in %s (remove it, or open the file and pass --looked-at %s)" % (name, f, name[:8])
                    for f in personal(text)]
    return out


def _text(sections, skip=(), names=()):
    """The sections as one text: those in names first, under their new heading, then the rest."""
    heads = [h for h in names if h in sections] + [h for h in sections if h not in names and h not in skip]
    return "\n\n".join("## %s\n\n%s" % (dict(names).get(h, h), sections[h]) for h in heads)


def form(platform, front, sections, attachments):
    """{file name: text}, split the way this platform's form asks for it."""
    title, asset, endpoint, kind = (front[k] for k in ("title", "asset", "endpoint", "type"))
    score, rating, metrics = cvss(front["cvss"])
    severity = "%s %s\n%s\n%s" % (score, rating.capitalize(), front["cvss"], "\n".join(metrics))
    if platform == "bugcrowd":  # its severity comes with the VRT entry, not from CVSS
        fields = {"SUMMARY TITLE": title, "TARGET (choose it from the list)": asset,
                  "TECHNICAL SEVERITY / VRT CATEGORY (choose it from the list)": kind,
                  "URL / LOCATION OF VULNERABILITY": endpoint}
        texts = {"2-description.txt": _text(sections, names=BUGCROWD)}
    elif platform == "hackerone":  # no field for the endpoint, so it opens the description
        fields = {"TITLE": title, "ASSET (choose it from the list)": asset,
                  "WEAKNESS (choose it from the list)": kind, "SEVERITY": severity}
        texts = {"2-description.txt": "**Endpoint:** %s\n\n%s" % (endpoint, _text(sections, skip=("Impact",))),
                 "3-impact.txt": sections["Impact"]}
    else:
        fields = {"TITLE": title, "ASSET": asset, "ENDPOINT / VULNERABLE COMPONENT": endpoint,
                  "VULNERABILITY TYPE": kind, "SEVERITY": severity}
        texts = {"2-proof-of-concept.txt": _text(sections, skip=("Impact", "Suggested fix")),
                 "3-impact.txt": sections["Impact"], "4-recommended-solution.txt": sections["Suggested fix"]}
    fields["ATTACHMENTS"] = "\n".join(attachments) or "(none)"
    return {"1-form-fields.txt": "\n\n".join("%s\n%s" % f for f in fields.items()), **texts}


def main(argv=None, ws=None, out=sys.stdout):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("id", help="the finding's folder name (host/bounty finding list)")
    p.add_argument("--platform", choices=PLATFORMS, help="default: the program's own, else intigriti")
    p.add_argument("--looked-at", action="append", default=[], metavar="FILE")
    p.add_argument("--no-picture", action="store_true", help="Bugcrowd, HackerOne: pack without visible proof")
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

    own = str(front.get("program")).partition("-")[0]
    platform = a.platform or (own if own in PLATFORMS else "intigriti")
    attach = [n for n in names if n not in flows]
    found = problems(front, sections, texts, names, a.looked_at)
    if platform != "intigriti" and not a.no_picture and not any(n.lower().endswith(PICTURES) for n in names):
        found.append("evidence/ has no picture or video of the attack: add a screenshot or a short recording "
                     "(--no-picture packs without one)")
    files = {} if found else form(platform, front, sections, attach + ([ZIP] if flows else []))
    size = len(files.get("2-description.txt", ""))
    if platform == "bugcrowd" and size > BUGCROWD_MAX:
        found = ["the description has %d characters, Bugcrowd's form takes %d" % (size, BUGCROWD_MAX)]
    if found:
        out.write("%d problem(s), nothing written:\n" % len(found) + "".join("- %s\n" % x for x in found))
        return 1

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
    out.write("%s %s, for %s's form -> %s\n" % (*cvss(front["cvss"])[:2], PLATFORMS[platform], submit))
    size = len(str(front["title"]))
    if platform == "hackerone" and size > 140:
        out.write("the title has %d characters, HackerOne advises 140 or less\n" % size)
    old = {n for n in os.listdir(submit) if not n.startswith(".")} - set(files) - set(attach) - ({ZIP} if flows else set())
    if old:
        out.write("not from this run, so check before attaching: %s\n" % ", ".join(sorted(old)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
