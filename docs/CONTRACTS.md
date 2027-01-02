# Contracts

Only the Architect edits this file. If code and contract disagree, report it; don't "fix" either side
alone. §2–§4 are based on the real API (docs/research/intigriti-api.md); §7 is still a draft.

## 1. Workspace layout (Bug bounty)

```
workspace/
  secrets/                       SOPS-encrypted user secrets (never mounted into any container)
    intigriti.enc.yaml             INTIGRITI_TOKEN, INTIGRITI_USERNAME
    bugcrowd.enc.yaml              BUGCROWD_TOKEN, BUGCROWD_USERNAME (§2.5)
    hackerone.enc.yaml             HACKERONE_TOKEN, HACKERONE_USERNAME (§2.6)
  bounty/                        mounted into kali-bounty at /bounty (and nothing else is)
    config/
      ranking.json                 ranking weights (§4); a default is written on first run
      recon-sources.json           passive recon allow-list (§3.4)
    active                         one line: the handle of the active program, or empty
    sync/
      <UTC timestamp>.json         index of one sync: handles, counts, errors
    activities.jsonl             every program activity seen (deduplicated), for first_seen_at and changes
    programs/<handle>/
      raw/<UTC timestamp>/*.json   API responses exactly as received
      program.json                 normalised profile (§2)
      history.jsonl                one line per change found by `programs changes` (§6)
      page.json                    the program page the user pasted (§2.4)
      notes.md                     free text, the user's
      time.jsonl                   hours spent: {"start","end","note"} (§14)
    findings/<handle>-<slug>/     a finding (§7): finding.md + evidence/ (outside programs/, which
                                   holds the profiles that define scope and that the copilot may not write)
    time-open.json               the running timer, if any (§14)
    work/<handle>/               the ONLY folder kali-bounty can write to (tool output, scratch)
      recon/                       one file per run: <tool>-<UTC timestamp>.<ext>
```

Inside `kali-bounty` the workspace is **read-only** (`/bounty:ro`), except `work/` (`/bounty/work:rw`).
Docker Desktop ignores Unix permissions on bind mounts, so a writable `/bounty` would let any tool
(or Claude) edit a profile and widen the scope. Guard state and evidence live in the Docker volume
`kali-bounty-guard` at `/var/lib/bounty-guard/` (permissions enforced: root:guard, 0750):

```
/var/lib/bounty-guard/
  guard.json                     status, program, rate, versions, restarts, egress_ip, last refusals, reloads
  guard-events.log               reloads, restarts, firewall re-locks
  ca/                            the guard's CA; the key is readable only by uid guard
  flows/<handle>/<YYYYMMDD>.jsonl  flow log (§5), and .mitm full flows for evidence
```

The Mac reads it with `docker exec` (`host/bounty guard status`, `host/bounty flows`) and copies
evidence out with `host/bounty flows export <handle> <dir>`. The volume survives `guard stop`;
`guard stop --purge` removes it.

`<handle>` is the platform handle, lower case, `[a-z0-9-]`, prefixed with the platform:
`intigriti-<api handle>`. When API handles collide (several programs are called `vdp`) it is
`intigriti-<company>-<api handle>`, company from `webLinks`. Once assigned, a handle stays fixed by
`platform_id`. `&` → `-and-`, accents dropped.

The data folder is `$BOUNTY_WORKSPACE`, default `<repo>/workspace/bounty` (worktrees point it at the
main clone's data). Timestamps: UTC, `YYYYMMDDTHHMMSSZ` in names, ISO 8601 in JSON.

## 2. Program profile: `program.json`

Built from the API (docs/research/intigriti-api.md). `raw/` keeps the responses it came from.

```json
{
  "schema": 1,
  "handle": "intigriti-acme",                 // "intigriti-" + API handle, lower case
  "platform": "intigriti",
  "platform_id": "0083a5bf-…",
  "name": "Acme",
  "url": "https://app.intigriti.com/…/detail",  // webLinks.detail
  "status": "open",                          // open | suspended | closed  (status.value, lower case; closed + "unlisted_since" when a complete list no longer has it, BE-61)
  "confidentiality": "public",               // public | registered | application
  "industry": "Software",
  "detail": "ok",                            // ok | needs-join (detail 403) | error (why: "detail_error"; retried at the next sync) | not-fetched (program not open; scope/rules from an earlier sync are kept)
  "synced_at": "2026-11-13T12:00:00Z",
  "first_seen_at": "2025-01-10T08:00:00Z",   // earliest activity we have for it; null if none
  "bounty": {"min": 50, "max": 10000, "currency": "EUR", "min_eur": 50, "max_eur": 10000},
  "scope": {                                 // null when detail != ok
    "version": "<domains.id>",
    "changed_at": "2026-10-01T09:00:00Z",    // domains.createdAt
    "in":  [{"type": "wildcard", "value": "*.acme.com", "tier": "tier-1", "description": ""}],
    "out": [{"type": "url", "value": "https://status.acme.com", "description": ""}]
  },
  "rules": {                                 // null when detail != ok
    "version": "<rulesOfEngagement.id>",
    "changed_at": "2026-10-01T09:00:00Z",
    "safe_harbour": true,
    "rate_limit_rps": 5,                     // automatedTooling; null = not stated
    "automation": "allowed",                 // allowed (rps > 0) | forbidden (rps == 0) | unknown (null)
    "claude_single": false,                  // true = you said only scanning is banned: see §3.1 step 6 (BE-77)
    "intigriti_me": true,                    // test accounts must use your @intigriti.me address
    "user_agent": null,                      // required User-Agent template, or null
    "request_header": "X-Intigriti-Username: {Username}",   // template, or null
    "ai_use": "allowed-disclosed",           // platform Code of Conduct default; "forbidden" if the rules text says so (manual tag)
    "text": "<rules of engagement markdown>"
  },
  "legal_basis": "program"                   // program | lt-article-25 (ADR 008) | authorization (ADR 010, manual targets)
}
```

Mapping: API `type` → `wildcard` (Wildcard), `url` (Url; a bare host becomes `domain`), `cidr`
(IpRange), `android`, `ios`, `source`, `device`, `other`. API `tier` → `tier-1`…`tier-5`,
`no-bounty`; entries whose tier is **Out Of Scope go to `scope.out`**, everything else to `scope.in`.
Currency → EUR with fixed rates from `config/ranking.json` (`fx`), not live rates.

Enforceable by the guard: `wildcard` (`*.example.com` matches subdomains at any depth, **not** the
apex), `domain` (exact host), `url` (scheme + host + path prefix), `cidr`. The rest are shown only.
Scope forms (BE-39): one parser, `guard_policy.compile_entry`, reads every entry for the guard, recon
and bounty-map (`named_hosts`). Case and trailing dots don't matter. `x.com/*` is the whole host;
`x.com/path/*` and `https://x.com/path` are the path prefix `/path` (segment boundaries, as before);
`x.com:8443` and `http://x.com:8080/path/*` add the port (and scheme). A `wildcard`-typed value with a
path or port (`www.x.com/api/*`, `*.x.com:8443`) is limited like a `url` entry. In `scope.in` only a
trailing `*` of a path is a wildcard (one inside the path matches nothing); in `scope.out` the path
is cut at its first `*` (excludes more, never less). User decision 2026-12-27 (BE-50): in `scope.out`
a `wildcard`-typed value with a path excludes that path, not the whole host; no path, `/*` or only a
port is still the whole host. `x.com/api*` also excludes `/api-v2`; a `*` touching the path (`*/p2p/*`,
`api.*/p2p/*`) excludes that path at any depth, and `*/p2p/*` names no host or organisation (§3.5,
§3.7). The scheme of an exclusion is ignored (`wss://x.com/live` excludes `/live`). A path or port still names the host, so recon
lists and maps it; the guard keeps the limit.

## 2.2 Scope gaps: suggestions you approve (BE-39)
User decision 2026-12-19: the tool finds hosts a program names outside its scope list; only you add
them, each one visible and logged. Suggestions (never added on their own; a host already in or out of
scope, an IP literal or already decided is never suggested):
- **text**: a hostname in a `scope.in` description or `rules.text`, found on sync and stored in
  `program.json` as `scope_suggestions: [{host, entry, quote, source}]` (`quote` = the sentence,
  `source` = `scope: <entry value>` or `rules`; `off_pattern: true` = named in a wildcard entry's note,
  which doesn't cover it, so it may only be a link, BE-61). Not suggested: the platforms' and reference domains
  (`NON_TARGETS` in bounty/scope.py: intigriti, hackerone, bugcrowd, yeswehack, example.*, owasp,
  mitre, first, nist), sites a text links to for reading or downloading (`REFERENCES`: app stores, code hosts, vendor docs; unless the
  scope names their domain), email domains (`@host`), file names (`app.js`, `setup.msi`), an in-scope
  app's own name (`com.example.app`, `Acme.app`; a `https://acme.app` link still counts), and a host the text names under an
  "out of scope" heading, whatever else points to it (a path there rules out only that mention). `link: true` = a link to a page on
  a domain the scope doesn't name (BE-73). `entry` is `url` (the named
  path/port, e.g. `search-bff.x.com/api/*`) or `domain`; a mention of the whole host beats one with a
  path (BE-51). Listing and deciding read the text fresh; the stored copy is for `rank`.
- **http** (BE-81): a host the scope list gives only as `http://host[/path]`, when nothing covers or excludes its https side, which the
  guard refuses. `quote` = that entry, `http_only: true`; not for a wildcard or an entry with a port. Approving adds the host (and path) without a scheme.
- **redirect**: an allowed in-scope target answered 301/302/303/307/308 with a `Location` on another
  host of the same registrable domain (§3.7) → evidence `{from, status, location, ts}`.
- **call**: your (`human`) request refused `not-in-scope` with `Sec-Fetch-Dest: empty` or a Referer
  from an in-scope page, to a host of the scope's organisation (§3.7) → `{ts, referer, url}`.
- **js**: a same-organisation host in a config/env script `recon js` saved (`work/<h>/js/**`, file name
  with `env`/`environment`/`config`/`settings`) → `{file, line}`; or used as a URL (`//host`, also
  JSON-escaped) in any other script saved from a host in scope now, `node_modules` left out (BE-46) →
  `{file, line, excerpt}`. Being named in code doesn't mean the program allows testing the host.
Redirect, call and js suggestions are computed when listed (flow log read via docker exec; none when
the guard is down). Vendor/backend evidence (BE-41): a suggestion without a quote of its own gets
the first sentence of the scope notes/rules text that has a word (4+ letters, case-insensitive, not
part of a host name) equal to one of its labels left of the registrable domain (`clerk.x.com` +
"the backend is provided through Clerk") as `quote`/`source` plus `vendor: "<word>"`; your refused
same-org request to such a host is a **call** suggestion even without XHR/Referer. Order (CLI and
app): redirect evidence, then quoted (text or vendor), then call, then js (config scripts, then the
ones with an `excerpt`), then `link`; alphabetical within each.
`host/bounty program scope [suggestions] [--handle H] [--json]` →
`{handle, suggestions: [{host, entry, quote, source, evidence}], approved: [... , review], rejected: [...]}`.
`program scope approve|reject HOST [--handle H]`: **human only**, refused (exit 64) when `CLAUDECODE=1`
and denied in hunter/.claude/settings.json. Approve needs a current suggestion (or an earlier approval:
re-approving confirms it); out-of-scope hosts are refused. Listing and deciding don't need an
enforceable profile, so a program whose `scope.in` is all prose can get its first host (BE-49); the
guard refuses to run it until then, and `approve` says so if another entry still blocks it. Stored in `programs/<h>/browse.json` under
`"scope": {host: {"status": "approved"|"rejected", "entry": {type, value}, "quote", "source",
"evidence", "by", "at", "basis": [scope.version, rules.version]}}` (the §3.5 overlay; `browse allow`
keeps this key) and appended to `programs/<h>/history.jsonl` as `scope-approved` / `scope-rejected`
with the record. `review` (computed, never stored): the host now matches `scope.out` (`now out of
scope`), or the quote is gone from the texts and the scope/rules version differs from `basis`. A
review approval stays applied (scope.out still wins in the guard) and shows in `program scope`,
`program show` (`scope_additions[].review`) and the app. Approved entries are added to `scope.in` by
`guard_policy.in_entries` for the guard (§3.1), recon (§10.1) and bounty-map/bounty-exposures (§10.2).
`{Username}` in templates is replaced with `INTIGRITI_USERNAME` at `program use` time (Bugcrowd and HackerOne programs: §2.5).

## 2.3 Exceptions inside a path exclusion (BE-53)
User decision 2026-12-27: some programs exclude a path but say in its note that part of it is in scope
(SimScale: `/api/v1/projects/*`, "Reading public (Community) project data only. Write operations and private
projects are in scope."). You can open one path inside it, e.g. your own account's:
`program scope except URL [--handle H]`, closed again with `program scope unexcept URL`. **Human only**
(exit 64 when `CLAUDECODE=1`, denied in hunter/.claude/settings.json). Stored in `browse.json` as
`"exceptions": {"host/path": {"of": <scope.out value>, "note", "by", "at"}}`, logged in `history.jsonl` as
`scope-exception-added` / `scope-exception-removed`. Rules (`guard_policy.compile_exception`):
- only inside a path exclusion of one named host (never a whole host or `*/p2p/*`), at least one segment
  deeper than it, and only when the exclusion has a note; exactly one exclusion may match the path;
- it opens that path and below, every method and actor; the host must still be in scope, other exclusions
  still win, and §3.1 steps 3–7 still apply;
- read strictly: segment boundary, case-sensitive, every decoded form below it, and refused when the path has
  `..`, `;`, `\`, `//`, `%25`, an encoded `?` or `#`, control or non-ASCII characters (servers read those
  differently);
- tied to the exclusion's value and note: if the program changes either, the exclusion is whole again and
  `program scope` / `program show` say `NOT APPLIED: <reason>` (`exceptions[].review` in `--json`).
`guard status` lists the active ones (`exceptions`). The guard sees the path, not who owns it: open only your
own test accounts' paths.

## 2.4 The program page you save (BE-59, BE-62)
The API has no field for a page's in-scope and out-of-scope text (known issues, what not to test), severity
assessment, FAQ or activity. The user saves the page with `p` in the app (human only, `CLAUDECODE=1`: 64; at most
1 MB), a new copy replaces the old one:
- **load** (`--load`, user decision 2026-12-30): one GET of `https://app.intigriti.com/programs/<company>/<handle>/detail`
  per key press, from the Mac, without a login or token, no retry, no redirect. `confidentiality: public` only (else 64).
  Keeps the text of `<main>` without researchers' names (contributors, leaderboard, activity). An answer without
  Description or Rules of engagement, or with fewer sections than the saved copy, is refused (3) and changes nothing.
  Never run for many programs in a row: Intigriti's researcher terms (3.4) restrict collecting information.
- **paste** (`--save`): `pbpaste | host/bounty program page H --save`, for every other program.

Stored as `programs/<h>/page.json`: `{"saved_at", "basis": [scope version, rules version], "text"}`.
- `missing`: which of the page's headings no line of the text consists of: Description, Bounties, Rules of
  engagement, In scope, Out of scope, Severity assessment, FAQ, Activity (the last one shows the copy is whole).
  "Out of scope" counts only below "In scope", because excluded assets carry that label too.
- `outdated`: the scope or rules version changed since the page was saved.
- `stats`: the page's own numbers, `{received, accepted, average_payout, new_per_day}`, null where it has none.
  `new_per_day` = "created a submission" events per day, over the few newest events the page lists.
- `status`, `status_since`, `openings` (BE-63): the status at the last sync, the sync that first saw it (null when no
  change was seen) and how often the program reopened in 60 days. The saved text may still say "Open".
- `program page [H]` prints these, then the last sync's scope notes and rules text, then the saved page, each with its date.
  `--json`: `{handle, saved_at, missing, stats, outdated, text, status, status_since, openings}`. `program show --json` and `programs rank --json` carry
  `page: {saved_at, missing, stats, outdated}`, null for a manual target, which has no page (`program page`: 64).
- App: `bounty_page(handle, text?, load)` → the same state with `text`; `text` given = save it first, `load` = load it first. A program's row says
  `page`, `part page` or `old page`, and `no page` when it's the active program and nothing is saved.

## 2.1 Manual targets (ADR 010)

A system you were **authorised by its owner** to test directly, outside any platform.
`host/bounty manual add "<name>" --scope <entry>... [--out <entry>...] [--rate <rps>]
[--header 'Name: value'] [--authorized-by <who>] [--auth-note <path>] [--expires <date>] [--no-scanners] [--force] [--json]` (human only) writes a
profile at `programs/manual-<slug>/program.json` with `platform: "manual"`, `legal_basis:
"authorization"` and an `authorization` object `{owner, note_path, granted_at, expires}`. The guard
enforces it exactly like a platform profile (it reads scope and rules, not `legal_basis`). `sync`,
`rank`, `changes` and the notifier ignore manual targets (`platform != "intigriti"`, no
`platform_id`). Every entry must be one the guard can enforce, in and out: a line it would skip is refused by
name (64), and so is a rate that isn't a number. An existing target needs `--force`. `--json`: `{handle, scope_in, scope_out}`. Activate with `u` in the app, or `host/bounty guard start && host/bounty program use manual-<slug>`.

## 2.5 Bugcrowd programs you load (BE-66, ADR 014)
`scripts/secrets.sh exec bugcrowd -- host/bounty program load LINK [--no-scanners] [--json]` (human only; `n` in the app) reads one program
through `https://hacker-api.bugcrowd.com/v1` with your token: the engagement list until the link's code matches (it has no
filter), then scope, brief and the 10 newest announcements. ≤ 1 request/s, no other host, no redirects. Loading again
updates it, keeping `first_seen_at` and your `ai_use` tag. Nothing else refreshes it: sync, rank, changes and the notifier skip it.

Writes `programs/bugcrowd-<slug>/program.json`, the §2 shape with `platform: "bugcrowd"`:
- `scope`: an entry is a `url`, `domain`, `wildcard` or `cidr` only when the guard's own parser accepts it (a trailing
  label such as `(Website)` is dropped, except in scope when it limits the host: "except /blog"). The rest stays as
  `android`, `ios`, `source` or `other`, which open nothing; so does a page on an app store, code host or marketplace. An
  in-scope target Bugcrowd lists as an Android or iOS app is never an address, whatever its text looks like (BE-69).
- `rules`: `request_header`, `user_agent`, `rate_limit_rps` (the lowest one named) and `automation: "forbidden"` come from
  sentences of the brief and of the targets' and exclusions' own notes, not from announcements ("less than N" = N - 1; a
  number written as a word only lowers the default 2 req/s). A tool rule listed under a heading like "Disqualifiers" or
  "Prohibited" counts as a ban, for Claude too: a `CHECK` note names "No scanners" (`--no-scanners`, §3.1), your word that only
  scanning is banned. It holds for that load only; the app keeps your tick when it loads the same program again. One about reports or scanner output doesn't (BE-73). Not found = null / `unknown`, so 2 req/s. `ai_use` is `unknown`.
  `text` is the whole page (exclusions' notes are in `scope.out`): `program page` shows it, there is no `page.json`, and `--save`/`--load` are refused (64).
- `notes` (printed and in `--json`, not stored): the sentence behind each rule; `CHECK, …` for a line that may be a
  header, tool, AI or test account rule, hosts and paths the page names under an "out of scope" heading that the guard opens all the same (with the wildcard that opens them), an attached file (the API names it, only the site has it), an exclusion the guard can't block, an in-scope
  address it can't read (`api-*.x.com`), a short link (only the link opens, not the site behind it), and a profile the guard would refuse (saved, so its hosts can be approved, §2.2).
- `--json`: `{handle, name, enforced, scope_in, scope_out, notes}`. Exit 0; 2 token; 3 API; 64 not a Bugcrowd link, not in
  your list, scope not shown to you, or not open. A paused program isn't loaded; one you had gets `status: "suspended"`.

`program use` on it needs `BUGCROWD_USERNAME` (else 2) and refuses a status other than `open` (64). The guard still receives
the name as `INTIGRITI_USERNAME`. Going back to another program needs `INTIGRITI_USERNAME`, so neither platform gets the other's name.

## 2.6 HackerOne programs you load (BE-70, ADR 014)
The same command and dialog with a `https://hackerone.com/<handle>` link, run through `exec hackerone --`. It reads
`https://api.hackerone.com/v1/hackers/programs/<handle>` (Basic, your username and API token; without them it answers 401 for
public programs too), `structured_scopes` (100 a page by `filter[id__gt]`, until a page is empty), `scope_exclusions`,
`bounty_table` and the 10 newest `updates`, one request every 1.25 s (its limit: 50 scope pages a minute), so a program with
thousands of assets takes minutes. Writes `programs/hackerone-<slug>/program.json` with `platform: "hackerone"`; the rest is §2.5, except:
- `scope`: `asset_type` decides first. Only `URL`, `WILDCARD`, `API`, `CIDR` and `IP_ADDRESS` can become an address in scope;
  apps, source code and every other type open nothing. An address listed as another type is in a `CHECK` note and in the page's text,
  so it can be approved as a suggested host (§2.2). `eligible_for_submission: false` = out of scope, where every type that names a
  host blocks it, and a row with several addresses becomes one entry each. "No bounty." and a severity cap go before the asset's note.
- `rules`: read from the policy, introduction, test account text, exclusions and assets' notes, not from updates. `safe_harbour` is
  true with the gold standard, else unknown. `bounty` is the table's lowest and highest amount, in the program's currency.
- `CHECK` also for attached files and for open scope (it takes reports on assets it doesn't list; the guard opens only listed ones).
- Not open = `submission_state` other than `open`. A scope list that can't be read in full saves nothing.

## 3. Scope guard

### 3.1 Decision
For each request the guard computes `host` from the CONNECT target, the TLS SNI and the `Host`
header. **All three must agree** (case-insensitive, trailing dot removed), otherwise
`refused: host-mismatch`. Then, in order:

1. no active profile → `no-profile`
2. host (and path, for a path exclusion) matches any `scope.out` entry → `out-of-scope`, unless you
   opened that path with an exception (§2.3)
3. host is in `recon-sources.json` → allow, category `recon-source` (no header, own rate limit)
4. no `scope.in` entry matches → `not-in-scope`, unless the host is an approved browse host (§3.5),
   a page asset (§3.6) or, for the human actor only, an unrelated third party (§3.7)
5. a resolved IP is private, loopback, link-local, CGNAT or metadata (169.254.169.254) and the
   profile doesn't list it as `ip`/`cidr` → `internal-address`
6. rate limit bucket empty → wait up to 10 s (your own `human` traffic in every bucket: up to 60 s,
   `HUMAN_MAX_WAIT_S`, BE-41: a browser waits minutes, so a 60-chunk page load queues at the program's
   rate instead of being refused), then `rate-limited`. Rate = `rules.rate_limit_rps`;
   null → 2 req/s; 0 → only `--actor human` traffic (Burp, your terminal), tools and Claude refused
   with `automation-forbidden`. `automation: "forbidden"` refuses the same, except that with `claude_single: true` (BE-77, set only by
   your "No scanners" choice on a manual target or a loaded program; no effect at rate 0 or with `ai_use: "forbidden"`) Claude's own
   commands pass, each still approved by you; `bounty-run` refuses its active tools (§12.2). How many requests one approved command
   sends isn't counted. An older guard ignores the field and stays strict
   Tools and Claude are strictly spaced (one request per 1/rps). Your own (human) category `target`
   traffic has a separate bucket that may burst up to 20 requests (a page load), sustained average
   ≤ the program's rps (BE-32). Human and tools running at once can together reach up to 2× rps
   (accepted).
7. otherwise allow, apply the program's identification, forward:
   - `request_header` template → that header (e.g. `X-Intigriti-Username: alice`), replacing any
     existing one;
   - `user_agent` template → the `User-Agent` becomes the template with the username filled in and
     the client's original User-Agent in the `<user agent>` slot (Dropbox:
     `Intigriti - alice - Mozilla/5.0 …`); a missing original becomes `kali-lab`.
   Placeholders are matched case-insensitively in both spellings platforms use: `{Username}`,
   `<username>`, and `<user agent>` / `{UserAgent}`. A template with an unknown placeholder makes
   `program use` fail (exit 4) rather than send a malformed header.
   Programs write these rules by hand, so the sync cleans them first (BE-65, `normalise.identification`, on kept rules too):
   `<your-username>`, `{{Username}}`, a plain `USERNAME` or a header name alone → your username; an email placeholder or a header
   named after an email → `{username}@intigriti.me`; `<default user-agent>` and the like → `{useragent}`; "Not applicable" → null;
   `User-Agent:` and "Optional -" in front are dropped; a sentence ("add … to your User Agent") or `*intigriti*` → the text it
   names, your email or `intigriti-{username}`, then `{useragent}`. Anything else stays as written, so an unknown placeholder still
   fails. The program's own wording is in `raw/`.

`url` entries also check the path prefix (after the request line is known).
Approved scope additions (§2.2: `profile.browse.scope`, status `approved`, exact hostnames as
`domain`/`url` only; anything malformed is dropped) count as `scope.in` entries in every step above.

Upstream connections (BE-33): the guard connects only to the address it checked for the host (its
own lookup, cached 30 s, emptied on reload; nothing resolves the name again at connect time, so DNS
rebinding between check and connect can't redirect it). Connections are kept alive and reused only
for the same host, port and scheme, never for another host on the same IP. A request on a kept
connection is still decided in full, and is refused (`internal-address` / `out-of-scope`) while a
live connection to that host reached an address the active profile no longer allows. Idle upstream
connections close with their client connection, when the server closes them, or after 10 min
without traffic (mitmproxy `tcp_timeout`). HTTP/1.1 only towards clients and servers (HTTP/2 off).

### 3.2 Refusal response
`HTTP/1.1 403 Forbidden`, header `X-Bounty-Guard: refused; reason=<code>`, body two lines of text:
`bounty-guard REFUSED (<code>): this response is from the scope guard, not the target`, then the
explanation (BE-36) with the refused host in brackets. When a redirect of an allowed host sent your browser there in the last 30 s, a
third line names that host (BE-75; `human` only). The status stays 403 (browsers and Burp rely on it).
Reason codes: `no-profile`, `host-mismatch`, `out-of-scope`, `not-in-scope`, `internal-address`,
`rate-limited`, `automation-forbidden`.
Guard-made errors (BE-40): when the request was allowed but the target wasn't reached, the guard's
own answer (status 502, or mitmproxy's own status) carries `X-Bounty-Guard: error; reason=<dns|connect|tls|upstream>`
and the first body line `bounty-guard ERROR (<reason>): this response is from the scope guard, not the target`,
then the error text. Tools and recon treat it as no answer from the target (a mapped host is dead, not a live 502).

### 3.3 Ports and processes
| What | Where |
|---|---|
| guard listen | `0.0.0.0:8080` in `kali-bounty` (human traffic), published only as `127.0.0.1:8081` on the Mac; `127.0.0.1:8082` inside the container for `--actor claude` (not published) |
| guard user | uid `guard` (only uid allowed new outbound connections) |
| tool user (human) | uid `hunter`; env `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` = `http://127.0.0.1:8080` |
| guard CA | generated at first start in `/var/lib/bounty-guard/ca/`; only the certificate goes into the container's trust store; Burp is told not to validate the upstream |
| control | `docker exec kali-bounty bounty-ctl reload` re-reads `/bounty/active` and the profile |
| container | `docker run -d --name kali-bounty --init --restart unless-stopped --label kali-lab.guard-spec=2 --cap-drop=ALL --cap-add=NET_ADMIN --cap-add=SETUID --cap-add=SETGID --cap-add=SETPCAP --cap-add=CHOWN --cap-add=FOWNER --cap-add=DAC_OVERRIDE --cap-add=KILL --security-opt no-new-privileges:true --read-only --tmpfs /tmp --tmpfs /run --tmpfs /var/log --tmpfs /etc/ssl/certs --tmpfs /usr/local/share/ca-certificates (each rw,nosuid,nodev; /tmp mode=1777, the rest 755) -p 127.0.0.1:8081:8080 -v $BOUNTY_WORKSPACE:/bounty:ro -v $BOUNTY_WORKSPACE/work:/bounty/work:rw -v kali-bounty-guard:/var/lib/bounty-guard -v kali-bounty-home:/home/hunter kali-lab:dev bounty-supervisor` (no `/dev/net/tun`, no VPN, no other mount). The capabilities are the supervisor's own as root (firewall, setpriv to guard/hunter, preparing their directories, killing a stray guard); guard and hunter themselves run with none. The root filesystem is read-only; `bounty-ctl init` rebuilds the trust store on its tmpfs (`update-ca-certificates --fresh`) on every start. `guard start` recreates a container whose `kali-lab.guard-spec` label is older (volumes kept); `guard stop --purge --yes` also removes kali-bounty-home; started by `host/bounty guard start`, stopped by `guard stop`; starting it stops `kali-lab` and vice versa (one mode at a time) |
| users | `guard` uid 990 (system, no shell), `hunter` uid 1000 (home `/home/hunter`); both created in the image |

### 3.4 `recon-sources.json`
`{"hosts": ["crt.sh", "web.archive.org", ...], "rate_limit_rps": 2}`. Exact hosts only, no wildcards.

### 3.5 Browse-only hosts (BE-27)
User decision 2026-11-19: a program's own site often needs hosts that aren't in scope (its CDN,
its login provider). You approve them one by one; nothing passes until you do.
`programs/<h>/browse.json` `{"hosts": {host: {"methods": "read"|"any", "approved_at"}}}`, written
only on the Mac (`host/bounty program browse allow|remove HOST… [--any-method]`; the copilot can't
write `programs/`). `program browse [--json]` lists approved hosts and **candidates**: hosts your own
traffic (actor human) hit and the guard refused as not-in-scope, with count, methods and last time.
`bounty-ctl reload` adds the file to the snapshot as `profile.browse`, and the reload fingerprint
covers it, so an approval or removal applies within ~3 s.
Policy: a not-in-scope host that is approved passes as category **`browse`** only when the actor is
`human` and the method is GET/HEAD/OPTIONS (any method when approved with `--any-method`); otherwise
`browse-human-only` / `browse-read-only`. Out-of-scope hosts can't be approved and are never
browse; internal addresses are still refused; no program identification headers are added; its own
rate bucket (20 req/s) so a page's assets don't use the program's rate. Logged like everything else
(`category: browse`). Hostnames only: no wildcards, no IPs.

### 3.6 Page assets (BE-30)
An in-scope page loads its scripts, CSS, fonts and images from CDNs that aren't in scope; approving
each per program (§3.5) doesn't scale. A request whose host is `not-in-scope` passes as category
**`asset`** when all hold:
- actor is `human` (never `claude` or a tool);
- method GET or HEAD;
- `Sec-Fetch-Dest` is `script`, `style`, `image`, `font`, `audio`, `video`, `track` or `manifest`
  (not `document`, `iframe`, `empty` (fetch/XHR), workers: those still need `program browse allow`);
- the page that asked for it is allowed: the host (and path) of `Referer`, or of `Origin` when there
  is no Referer, passes §3.1 as an in-scope target or is an approved browse host (§3.5). No Referer
  and no Origin → refused.
The asset host's own `scope.out` still wins (`out-of-scope`); a host in scope only under some paths
(`url` entries) never passes as an asset on its other paths; internal addresses are still refused,
no program identification headers are added, and assets share the browse bucket (20 req/s). Logged
with `category: asset`. A request that fails any of these keeps reason `not-in-scope`, so it still
shows up as a `program browse` candidate. The upstream connection check (host only) accepts a host
for 60 s after a request to it was allowed as an asset, still pinned to the checked address.
Security: `Sec-Fetch-Dest` and `Referer` are client-supplied, but only the human actor qualifies,
and the actor comes from the listener port and uid (§3.3, §5), so tools and Claude can't use this
path; for your browser it only lets through GETs of static files a visited in-scope page asked for.

### 3.7 Two lanes: your browser's third-party traffic (BE-31)
User decision 2026-12-04: a real browser hits dozens of hosts that have nothing to do with the
program (Google sign-in, captcha providers such as arkoselabs.com, CDNs, analytics); refusing them
broke logins and pages on almost every program. Tools, `bounty-run`, the access check and Claude keep
the strict lane above. For the **human** actor only, a request still refused `not-in-scope` after
§3.1, §3.5 and §3.6 (or `browse-read-only`: approving a host never makes it stricter) is judged by
organisation:
- **same organisation** → stays `not-in-scope`. A host is the program's when its registrable domain
  equals that of any host the scope names: `scope.in` and `scope.out` entries, wildcard bases, `url`
  hosts, and hostnames in `scope.in` "other" entries; a `scope.in` glob such as `*acme*` counts as
  well. A slip onto the program's own unlisted hosts is still an out-of-scope violation, so it stays
  refused (`program browse allow` is for these);
- **IP literal** → stays `not-in-scope` (no telling whose it is);
- otherwise **third party** → allowed, any method, category **`third-party`**.
Registrable domain: the last two labels, three when the last two are a listed multi-part public
suffix (`co.uk`, `com.au`, `co.jp`, `com.br`, …; a short built-in list, not the full Public Suffix
List). An unlisted suffix makes the suffix itself the "domain" (`app.acme.com.ar` → `com.ar`), which
only groups more hosts with the program (refused), never fewer.
`scope.out` still wins (`out-of-scope`), internal addresses are still refused, no program
identification headers are added, the browse bucket (20 req/s) applies. Logged with
`category: third-party` in the flow log and `.mitm`; `host/bounty flows` leaves them out (and so do
`program browse` candidates and `ac candidates`, which only ever took refused or `target` flows);
`flows export` keeps them. The upstream connection check accepts a host for 60 s after a request to
it was allowed as third-party (same mechanism as §3.6), still pinned to the checked address.
Security: a request you hand-send from Burp Repeater/Intruder to an unrelated third party is **not
stopped**, only logged; keep attacks on the program's hosts. Same-organisation and `scope.out`
hosts stay refused, and the actor comes from the listener port and uid (§3.3, §5), so tools and
Claude can't use this lane.

### 3.8 Claude as a test account: `bounty-run --as` (BE-43)
User decision 2026-12-21: short-lived sessions (Clerk JWTs, ~60 s) that the user's Burp browser
keeps fresh. On the claude port (8082) only, an `X-Bounty-Actor: as:<a|b>:<run id>` marker (§6) is
honoured when a grant for that run id exists (root-owned, its bounty-run alive, same account and
active program); the actor stays `claude` for every §3.1 decision (scope, `scope.out` first, no
browse/asset/third-party lane, the claude bucket), only the flow-log label changes (§5). After the
scope decision allows the request, refused in this order (§3.2 format): `as-no-grant` (no such
running grant), `as-no-session` (the grant has no session: "no session for account A: browse as A in
Burp first"), `as-upgrade` (an `Upgrade` header: frames would skip redaction), `as-write` (not
GET/HEAD/OPTIONS and the run has no `--write`). Then the grant's session headers **replace** any of
the same name the command sent (never merged) before the program's identification headers.
The answer is redacted before the client and the flow store see it: every injected value (whole
header values, an Authorization's credential, each cookie value; 8+ chars) → `[redacted]`, then
`redact_core` (credential headers incl. `Set-Cookie`, token-ish fields, JWTs) on every header and
the decoded body; an answer whose encoding can't be undone becomes a guard error `as-redact` (502).
Requests without a marker (plain claude, tools, the human port) never get a session. Values live
only in root processes and the guard (memory, the grant, the guard-only `.mitm` request).

Which session (`bounty-ac as-grant` and `ac session --from-flows`, BE-44): your answered 2xx human
target flows of **any method** (only replay keeps its method rule; the `--as` method gate above is
unchanged). One browser may hold both accounts (Clerk multi-session: `__client` shared, `__session`
= the active account's JWT), so cookies alone can't tell A from B; the JWT `sub` decides (payload
only, no signature check). A request's sub: the JWTs in its Authorization / X-…-Token, else the
JWTs in its cookie values. **(a)** Each account's subs come from the request identified for it: the
flows whose answer shows its `--from-flows` identifier (as a whole word, §13.1), one with a token header beating a newer
cookie-only one (Clerk's `/v1/client` shows every account of the browser), else the newest; no
identified flow: its stored session. The other account is told apart by its own subs (same rule);
when it has none, a flow carrying its stored session is skipped, judged only by the parts the two
don't share (cookies and headers with the same value in both and JWT cookies ignored), and so is one
without a sub whose answer shows both accounts' identifiers (BE-58). **(d)** A and B resolving to
the same sub: refused (exit 64, "accounts A and B resolve to the same user (JWT sub) …"), never a guess. With subs, a flow is used only when its sub is one of
them. Per header name one source: Authorization / X-…-Token from the newest flow whose tokens carry
those subs (often another host: the API gets the Bearer), so **(b)** while such a flow is in the
window (`--since`, 24 h) the session is never cookie-only; Cookie and the other session headers
(CSRF) from the identified flow or a later one of the account, **(c)** minus any cookie whose value
is a JWT for another sub. Flows to the command's target host rank first, then its registrable
domain, then any (newest first within each); the target is the one host its `http(s)://`
arguments name, none or several = no preference. This only ranks your own flows; scope stays the
guard's per request. Without subs: the identified flow's session as is. `bounty-run` prints names,
hosts and times only: `session from your newest request as A (Authorization ← api.x.com 18:03:31Z,
Cookie ← clerk.x.com 18:03:30Z)`. `ac session --from-flows` stores the same merged session; its
`from` is the newest flow it took a header from.

Renewed tokens (BE-45, user decision 2026-12-22): the page sends its Bearer only at load, while the
browser renews every signed-in session's token every ~55 s (e.g. Clerk's `POST
…/v1/client/sessions/<id>/tokens` → `{"object":"token","jwt":…}`), so by the time Claude runs every
Bearer the guard saw in a request has expired. **Harvest**: from your (human) answered 2xx JSON
target answers only (never claude, tool or `--as` flows), the JWTs at keys `jwt`, `access_token`,
`id_token`, `token` (any depth up to 32, answers up to 1 MiB), each with its sub, exp, iat, host and
time. **Use**: Authorization becomes `Bearer <token>` for the newest (iat, else time) harvested
token that (a) has an exp more than 5 s away (none: not used), (b) is for one of the account's subs,
(c) goes to a host the account sent an `Authorization: Bearer` to in the window, or one under the
same registrable domain (none such: never); otherwise the session above is unchanged. Picked **per
request in the guard**: `as-grant` puts the account's subs, its Bearer hosts and the unexpired
harvested tokens from the flow store in the grant; the guard adds the tokens it harvests from the
answers it proxies (memory only, dropped once expired, at most 256), so a run longer than a token's
life follows the renewals. The token is an injected value (redacted as above); flow log `as_source:
renewed`. bounty-run's line says `Authorization ← renewed token via clerk.x.com 21:28:24Z` when the
pick at start is a renewed token. **Identify** (`--identify`, both commands): the text may be the
user id (a JWT sub) itself; else, over the flows whose answer shows it (or a JWT in it whose claims
do), the subs its JSON links to the text (a JWT whose claims hold it, else the innermost object
holding it that holds a JWT, or an id equal to a known token's sub or `sid`: in a multi-session list
each account's email links to its own user), else the request's token headers' subs; only when no
flow gives either, its cookies' JWT subs. More than one sub: refused (exit 64, "'TEXT' matches N
different users (JWT subs) …: use a more specific identifier … or its user id", no values). The
resolved subs are stored with the session (`subs`) and used when the identifier no longer shows in
the window; rule (d) above is unchanged.

**API key (BE-57, user decision 2026-12-29).** An API that wants its key in a header the browser never
sends (`X-API-Key`; an MCP server taking the same key): one optional key per account, set by you with
`ac key` (§13.1) with its header name and exact hosts. `as-grant` puts it in the run's grant; for a
request to one of those hosts, over https, in scope (`category` target), the guard sends **the key
alone** (no stored or browser session, no renewed token), decided per request, so a redirect to another
host gets the session as before, never the key. All rules above hold: `as-write`, `as-upgrade`, one
account's key never for the other, never without `--as`; on its other hosts an account with only a key is
`as-no-session`. The answer is redacted like a session's, the value also URL-, JSON- or HTML-escaped
(any mix, `redact_core.scrub`), for every injected value. `text/event-stream` is buffered whole and redacted like any
answer (MCP is JSON-RPC over POST, so its reads need `--write` too). Flow log `as_source: key`; bounty-run
prints `its API key (X-API-Key) alone on api.x.com`. A key lives until you revoke it, unlike a session:
use one made for testing.

BE-67 (user decision 2026-12-31): the key may also go out as `Authorization: Bearer KEY`, or as
`Authorization: Basic` with the base64 of `ID:secret` for an API that signs in with an ID and a secret. Every rule above
holds; it replaces an `Authorization` header the command sent itself. For Basic the answer hides the base64
(with and without padding), `ID:secret` and the secret; the ID alone may show.

## 4. Ranking (ADR 007)

`host/bounty programs rank [--json] [--top N] [--explain <handle>] [--include-no-bounty] [--include-join]`

Only `status: open` programs. Each gets four factors in `0..1`; `pr(x)` is the mid-rank percentile
of `x` among the ranked (not excluded) programs, ties share the average position, one program
scores 0.5; missing inputs are dropped and the remaining weights inside
the factor renormalised (never guessed).

| Factor | Formula (v1) |
|---|---|
| `payout` | `pr(0.6·ln(1+max_eur) + 0.4·ln(1+min_eur)) · (0.5 + 0.5·paid_share)`; `paid_share` = in-scope entries in tiers 1–5 ÷ all in-scope entries |
| `findability` | `0.7·pr(ln(1+surface)) + 0.3·freshness`; `surface` = 5·wildcards + 2·cidr + 1·(url+domain) + 0.5·(android+ios+source); `freshness` = `exp(−days_since(scope.changed_at)/90)` |
| `competition` | `0.5·conf + 0.25·age + 0.25·pr(max_eur)`; `conf` public 1.0, registered 0.7, application 0.4; `age` = `min(1, days_since(first_seen_at)/730)` |
| `friction` | sum, capped at 1: automation forbidden 0.6, rps ≤ 2 0.3, rps unknown 0.15, `intigriti_me` 0.05, `user_agent` 0.05 |

```
total = w.payout·payout + w.findability·findability + w.competition·(1 − competition) − w.friction·friction
```

Hard filters (shown in a separate "excluded" list with the reason): `max_eur == 0` (`no-bounty`,
unless `--include-no-bounty`), `safe_harbour == false` (`no-safe-harbour`), no enforceable web entry
in scope and no host named in its text (`no-web-scope`). With hosts only in the text (`text_hosts` =
number of `scope_suggestions`) the program is ranked and flagged `scope-gap` (BE-49). A program that
reopened 3 or more times in the last 60 days (`inputs.openings`, from `program-reopened` in `history.jsonl`) is flagged `on-off`;
the flag doesn't change the total (BE-63). Programs without detail (`needs-join`, `error`) are ranked on list fields: payout without
`paid_share`, competition, and **assumed** findability 0.5 and friction 0.15 (shown in `--explain`).
They are marked `join` and listed after the others unless `--include-join` mixes them in.
A "web entry" is `wildcard`, `domain` or `url`. In `--json`, excluded programs have `total` and
factors `null`.

`--json`: `[{"handle","total","factors":{"payout","findability","competition","friction"},"inputs":{…},"flags":["join"],"excluded":null|"<reason>"}]`, sorted by `total` desc.
Text: one line per program: rank, total, the four factors, max bounty, surface, days since scope
change, confidentiality, flags.

`config/ranking.json` (written with defaults on first run):
`{"weights":{"payout":0.35,"findability":0.30,"competition":0.25,"friction":0.10},"fx":{"EUR":1,"USD":0.92,"GBP":1.17}}`

Feedback (BE-10): `/v1/payouts` and `time.jsonl` give earnings and hours per program, to compare with
the rank and tune the weights on evidence.

## 5. Flow log: `flows/<date>.jsonl`

One line per request the guard saw, allowed or refused:

```json
{"ts":"2026-11-13T12:00:00.123Z","program":"intigriti-acme-acme","actor":"human|claude|tool:<name>",
 "category":"target|recon-source|browse|asset|third-party","decision":"allowed|refused","reason":null,
 "method":"GET","url":"https://app.acme.com/api/me","host":"app.acme.com","ip":"203.0.113.7",
 "status":200,"req_bytes":512,"resp_bytes":2048,"ms":143,"egress_ip":"198.51.100.20","flow_id":"<mitm id>"}
```

Optional (BE-39): `location` (a 3xx answer's Location), `referer` (Referer, else Origin) and `dest`
(Sec-Fetch-Dest); location and referer without their query string.
The log keeps full addresses (root and the guard only). Every reader on the Mac (`flows`, `guard status`, scope suggestions, `recon js`) and
the guard's refusal lines get them through `redact_core` (BE-74): login tokens, OAuth codes, JWTs, any parameter ending in `token`, `sig`,
`signature` or `authKey`, a `ticket` that isn't a plain number → `[redacted]` (page tokens of a list stay), and a random-looking part of 16+ characters in the
path of a hook address (`/integrations/`, `/webhooks/`, `/hooks/`, `/incoming/`, `hooks.*`; a UUID, a 24-digit hex id or a file name stays).
`once` (BE-78) also hides the key in the path of a one-time link (a part with `invit`, `reset`, `confirm`, `verif`, `unsubscri`, `activat`, `join` or
`magic-link`, then 20+ random-looking characters; same exceptions) in these readers' addresses, evidence files and the report check, not in
`--as` answers or Burp's history: Claude needs A's invitation to open it as B. Lower-case keys of words or without a digit aren't recognised.
The other rules hold for `--as` answers, Burp's history for the copilot, evidence files and the report check. `recon js` skips a script whose
address had such a value, as `js-flows` does. Raw: `flows export` (human only).
A request the guard allowed but could not deliver (DNS failure, connect error, upstream TLS
verification failure, server_connect refusal) also has `"error": "<text>"` and
`"guard_error": "dns|connect|tls|upstream"` (BE-40, BE-28).

`actor` comes from the `X-Bounty-Actor` request header, which `bounty-run` sets and the guard
**strips** before forwarding. `bounty-run --as` requests (§3.8) are `claude as a|b` (`claude as a
write` with `--write`) with `"as_source": "browser|stored|renewed|key"`; no header value is ever logged. Requests without it are `human` (Burp, the terminal). `egress_ip` is
looked up once per guard start via a `recon-source` and logged on every line.

## 6. CLI: `host/bounty`

| Command | Does | Exit codes |
|---|---|---|
| `programs sync [--handle H]` | list + detail for every open program (≤ 1 req/s) + new activities, write raw + `program.json`; 403 on detail = `needs-join`, not an error | 0 ok, 2 auth, 3 API/network, 4 parse |
| `programs list [--filter …]` | table of synced programs | 0 |
| `programs rank [...]` | §4 | 0 |
| `programs changes [--since TS]` | diff of the last two syncs, appended to each `history.jsonl` | 0, 1 if nothing changed |
| `program use H` | write `active`, `docker exec … bounty-ctl reload` | 0, 5 if the container is not running |
| `program scope [suggestions\|approve\|reject] [HOST] [--handle H] [--json]` | §2.2; approve/reject human only | 0, 64 |
| `program scope except\|unexcept URL [--handle H]` | §2.3; human only | 0, 64 |
| `program page [H] [--save] [--json]` | §2.4: everything saved about the program's page; `--save` stores stdin, human only | 0, 64 |
| `program load LINK [--no-scanners] [--json]` | §2.5, §2.6: load or update one Bugcrowd or HackerOne program; human only | 0, 2, 3, 64 |
| `program show [H] [--json]` | profile, scope, rules, legal basis, application, recon/findings/time summary; H defaults to the guard's active program | 0, 64 |
| `guard start` / `guard stop [--purge]` | start `kali-bounty` (stops `kali-lab`) / remove it (`--purge` also the guard volume) | 0, 5 Docker not running |
| `guard status [--json]` | `guard.json` via docker exec | 0, 5 |
| `flows [--handle H] [--tail N] [--json]` | the flow log via docker exec, secrets in its addresses masked (§5) | 0, 5 |
| `flows export <handle> <dir>` | copy that program's flows (jsonl + mitm, session values included) to a Mac folder; human only (`CLAUDECODE=1`: 64) | 0, 5, 64 |
| `time start [note] [--handle H]` / `time stop` / `time status` / `time report [--since DAYS] [--json]` | §14 | 0, 64 |
| `finding new <slug> [--title T] [--handle H]` / `finding list [--handle H] [--json]` / `finding evidence <id> FLOW_ID…` | §7 | 0; evidence 3 guard not running, 64 |

Errors go to stderr as one line `bounty: <code>: <message>`, never containing a token. Usage errors
(bad flags, unknown `--handle`) exit 64. A failed detail request is recorded in the sync index; the
sync still exits 0.
`history.jsonl` line: `{"ts","kind":"program-new|scope-added|scope-removed|bounty-changed|rules-changed","detail":{…,"from_sync","to_sync"}}`.
Scope entries are compared by (type, value, tier), in and out, only when both snapshots have scope.

Inside the container: `bounty-run --actor <human|claude> -- <cmd…>` runs a command as uid `hunter` in `/bounty/work/<active handle>`
with the proxy env and `X-Bounty-Actor` set (curl/httpx/katana/ffuf/nuclei get it through their
header flags or `HTTP_PROXY` with a per-actor guard port if a tool can't add headers; Backender
decides, documents it in the PR). With `--actor claude` and `automation: forbidden`, active tools
(the list in `container/share/bounty/active-tools`) are refused with exit 6.
While the command runs, `bounty-run` prints one stderr line per request of that run's actor the
guard refused (read from the flow log, §5, by actor and the run's time window), and a count at the
end if there were any (BE-36):
`bounty-guard: REFUSED <METHOD> <url> — <reason> (this is the guard, not the target)` ·
`bounty-guard: <N> request(s) refused by the guard`; the same for guard-made errors (§3.2, BE-40):
`bounty-guard: ERROR <METHOD> <url> — <dns|connect|tls|upstream> (this is the guard, not the target)` ·
`bounty-guard: <N> request(s) answered by the guard (target not reached)`. Another client with the same actor in that
window (e.g. Burp as `human`) is listed too. Not for login shells (`bash -l`) or the `bounty-*`
helpers, which report refusals themselves. Exit code: the command's own.

**As a test account (BE-43).** `bounty-run --actor claude --as a|b [--write] -- <cmd>` (cmd: curl,
httpx, katana, ffuf, nuclei; else exit 64; `--as` with `--actor human` or `--write` without `--as`:
64). Before the command starts, `bounty-ac as-grant` (root) picks that account's session: the
session headers (§13.1 rule) of the newest `human`, allowed, in-scope 2xx request in the last 24 h of
the account, which is the one whose answer shows the account's `--from-flows` identifier (stored
with the session), or a newer request carrying a JWT with the same `sub` (a token the browser
refreshed), never one carrying the other account's stored session; else the stored `ac session`.
It writes a grant `/dev/shm/bounty-guard/as/<run id>.json` (root:guard 0640: who, write, pid,
handle, headers, source) and prints `bounty-run: as account A: session from your newest request as A
(<ts>)` / `… from its stored ac session` / `no session for account A: browse as A in Burp first`.
The tool's marker header is `X-Bounty-Actor: as:<a|b>:<run id>` (32 hex, no value); the grant is
removed when the run ends (and ignored once its pid is gone). Guard side: §3.8.

## 7. Finding: `findings/<id>/finding.md` (draft)

`<id>` = `<handle>-<slug>` (slug `[a-z0-9-]{1,60}`), e.g. `intigriti-acme-idor-shared-folder`. The
user and the copilot write here (hunter/ may write `findings/**`, never `programs/**`).
`host/bounty finding new <slug>` creates it from the template; it refuses an existing id.

Front matter (a flat YAML subset: `key: value`, inline lists `[a, b]`, `null`, `true/false`,
numbers, strings):
`program, title, severity (tbd|none|low|medium|high|critical), cvss, asset, endpoint, type, status
(draft|submitted|accepted|duplicate|informative|na|resolved), flows: [flow_id…], ai_used: bool,
created, submitted, payout_eur`. Body sections: Summary, Steps to reproduce, Impact, Evidence,
Suggested fix, AI usage. `payout_eur` is filled by hand when paid (it feeds §14's €/h).

`finding list [--handle H] [--json]`: one row per finding `{id, program, title, severity, status,
flows, created, payout_eur}`, newest first.

`finding evidence <id> FLOW_ID…` copies flows of the finding's program out of the guard's `.mitm`
into `findings/<id>/evidence/<flow_id>.txt` (request line, headers, body; response status, headers,
body) and adds the ids to `flows`. Read by `bounty-evidence` (root, `docker exec`; no traffic).
**Redacted:** values of `Cookie`/`Set-Cookie` (cookie names kept: `sid=<redacted>`),
`Authorization`, `Proxy-Authorization` and any header whose name contains token, secret, session,
auth, csrf, key or password; token-like URL query values and the key of a hook address or a one-time link (`***`, §5); in every text body, the values
of secret-looking fields (password, pass, token, secret, otp, api key, session, refresh, pin, code…):
by format for JSON and forms, by pattern for anything else (broken JSON, event streams, JSON lines,
scripts, HTML form fields and meta tags, multipart), plus `Bearer`/`Basic` values and JWTs. This runs
before the cut to 20,000 characters. Other body content is **not** redacted (binary: `[n bytes]`): each file
starts with a line saying so. Review evidence before submitting.

## 8. Secrets (ADR 006)

| File | Keys | Read by |
|---|---|---|
| `workspace/secrets/intigriti.enc.yaml` | `INTIGRITI_TOKEN`, `INTIGRITI_USERNAME` | `host/bounty` via `sops exec-env` |
| `workspace/secrets/bugcrowd.enc.yaml` | `BUGCROWD_TOKEN` (`Token <id>:<secret>`), `BUGCROWD_USERNAME` | the same, for §2.5 |
| `workspace/secrets/hackerone.enc.yaml` | `HACKERONE_TOKEN`, `HACKERONE_USERNAME` | the same, for §2.6 |
| `secrets/*.enc.yaml` (repo) | project secrets (CI, signing); none yet | CI, release |

`.sops.yaml` rules cover both paths. Nothing decrypted is written to disk. The required request
header value comes from the username of the program's platform and is passed to the guard at `program use` time via
`docker exec -e`, kept in the guard's memory only.

## 9. App ↔ backend: Programs screen (Tauri commands)

The app never talks to Intigriti itself. Rust runs the same CLI the terminal uses and passes its JSON
through. Repo root = `CARGO_MANIFEST_DIR/../..` (as for `tutor/`). When spawning, Rust prepends
`/opt/homebrew/bin:/usr/local/bin` to `PATH` and sets `SOPS_AGE_KEY_FILE` to
`~/.config/sops/age/keys.txt` if it is unset (a GUI app doesn't get the shell's environment).

| Command | Runs | Returns |
|---|---|---|
| `bounty_ranking()` | `host/bounty programs status --json` and `host/bounty programs rank --json --include-join` | `Ranking` |
| `bounty_refresh(on_event: Channel<SyncEvent>)` | `scripts/secrets.sh exec intigriti -- host/bounty programs sync`, then `host/bounty programs changes --json` | `()` after `done`/`error` was sent; a second call while one runs returns `Err("refresh already running")` |
| `open_program(url)` | `/usr/bin/open <url>` | `()`; `Err` unless `url` starts with `https://app.intigriti.com/` |

```ts
type Ranking = {
  status: { last_sync_at: string | null; programs: number; open: number; needs_join: number };
  programs: RankedProgram[];            // rank --json order: ranked first, then join (unless mixed), then excluded
};
type RankedProgram = {
  handle: string; name: string; url: string;
  total: number | null;                 // null when excluded
  factors: { payout: number | null; findability: number | null; competition: number | null; friction: number | null };
  inputs: { max_eur: number | null; min_eur: number | null; surface: number | null;
            days_since_scope_change: number | null; confidentiality: string | null;
            rate_limit_rps: number | null; [k: string]: unknown };
  flags: string[];                      // "join", "hdr", "no-auto", "scope-gap", "on-off", …
  excluded: string | null;              // "no-bounty" | "no-safe-harbour" | "no-web-scope" | null
};
type SyncEvent =
  | { kind: "progress"; done: number; total: number; text: string }
  | { kind: "done"; changes: ChangeEvent[] }        // the UI then calls bounty_ranking() again
  | { kind: "error"; code: string; message: string }; // code from `bounty: <code>:`; message has no token
type ChangeEvent = { ts: string; handle: string; kind: string; detail: Record<string, unknown> };
```

CLI additions behind this (BE-12):
- `programs sync` is **incremental** by default: list + new activities, then detail only for programs
  that are new, changed in the list record (status, bounty, confidentiality), have a new domains /
  rules / status activity since the last finished sync, have no detail yet, or whose detail is > 7 days old.
  `--full` re-fetches every open program's detail. Still ≤ 1 request/second.
- Progress on stderr, one line per detail request: `bounty: progress: <done>/<total> <handle>`.
- `programs status --json` → `Ranking.status`.
- `programs rank --json` items gain `name` and `url`.
- `programs changes --json` → `ChangeEvent[]` (exit codes unchanged: 1 = nothing changed, still valid JSON `[]`).

### 9.1 Guard controls in the app (slice 2b)

| Command | Runs | Returns |
|---|---|---|
| `bounty_guard_status()` | `host/bounty guard status --json` (exit 5 / container missing → `running: false`) | `GuardStatus` |
| `bounty_use(handle)` | `host/bounty guard start` if `kali-bounty` isn't running (it stops `kali-lab`), then `scripts/secrets.sh exec intigriti -- host/bounty program use <handle>` | `GuardStatus` after the switch; `Err(message)` with the CLI's `bounty: <code>: <message>` text |
| `bounty_guard_stop()` | `host/bounty guard stop` (never `--purge`) | `()` |
| `bounty_open_burp()` | `host/bounty burp` | `()`; the CLI's warning line (Burp already open, MCP extension missing, leftover Burp Browser) comes back as `Ok` with a note; Burp updating itself is an `Err` → return `string | null` |
| `start_lab()` (existing) | now first runs `host/bounty guard stop` if `kali-bounty` is running | unchanged |

`handle` must match `^intigriti-[a-z0-9-]{1,100}$` before anything is spawned.

```ts
type GuardStatus = {
  running: boolean;                     // kali-bounty container running
  status: "active" | "no-profile" | "error" | "down" | "starting" | null;
  program: string | null;               // active handle
  rate_rps: number | null; automation: string | null;
  egress_ip: string | null;
  last_error: string | null;
  last_refusals: { ts: string; url: string; reason: string }[];   // newest first, max 5
  drops: Record<string, number>;   // BE-41: your (human) requests refused rate-limited or failed by the guard
                                   // (guard_error dns|connect|tls|upstream) since the guard started, per reason
};
```

UI (FE-4): `u` on the selected row = use that program (confirm only when switching away from a
different active program); the header shows the guard: `Guard · Dropbox · 5 req/s · active`
(or `Guard off`), polling `bounty_guard_status()` every 5 s while Bug bounty mode is visible; the
active program's row is marked; `b` opens Burp through the guard; `g` stops the guard. Lab mode's
start button keeps working and the bounty header then shows `Guard off`. Drops (BE-41): an amber
`N dropped` chip on the indicator (per reason in its tooltip) and, when a poll finds new drops, the
guard line says `Guard dropped N requests: rate limit 12, dns error 1`.

### 9.2 Background sync and alerts (BE-17, FE-5)

While the app runs, Rust repeats `bounty_refresh` every **20 min** (±2 min jitter; skipped if a
refresh is already running; first run 20 min after the start-up refresh). Each finished refresh
emits the app event `bounty-synced` with the same `ChangeEvent[]` as `done`, so the Programs screen
reloads the ranking without a key press.

New `ChangeEvent.kind`s from `programs changes` (BE-17, Python):
- `access-granted`: a program's detail went from `needs-join` to `ok` (you were accepted).
- `access-lost`: from `ok` to `needs-join`.

**Notifications** (macOS, via `/usr/bin/osascript -e 'display notification …'`, no plugin; title
"Lab Tool", text ≤ 120 chars, program names escaped for AppleScript) for, per sync, at most 3
(the rest summarised as "+N more changes"):

| Event | When | Text |
|---|---|---|
| `access-granted` | always | `Access granted: <name> — scope is in the app` |
| `program-new` | `max_eur > 0` | `New program: <name> · max <€> · <pub/reg/app>` |
| `scope-added` | program is the guard's active one, `following` on Intigriti, or in the ranked top 25 | `<name>: new scope <value> (<tier>)` |
| `bounty-changed` | max went up | `<name>: bounty up to <€>` |
| `rules-changed` | program is the guard's active one | `<name>: rules changed — re-read before testing` |

No notification when the app is not running (a launchd job is a later task). Notifications never
contain tokens or anything from the guard's flows.

`bounty_alert_state()` → `{ next_sync_at: string | null, last_sync_at: string | null, last_alerts: {ts: string; text: string}[] }`
for the status line ("Next sync 14:20").

## 10. Recon: "look here" list (BE-18, FE-6)

User decision 2026-11-15: **passive recon runs automatically; anything that sends traffic to a
program's own hosts runs only when the user presses a key, and only for the guard's active program.**

### 10.1 Passive (automatic, Mac side, no traffic to the program)
`host/bounty recon passive <handle> [--domain D]` (stdlib Python): for each in-scope `wildcard`
(or `--domain`), query certificate transparency (`https://crt.sh/?q=%25.<domain>&output=json`,
≤ 1 request / 5 s, 60 s timeout, retry once) and resolve each name once with the Mac's resolver.
Names are classified with the guard's own matcher (`container/share/bounty/guard_policy.py`, imported
by path, not copied): `in-scope` | `out-of-scope` | `not-in-scope`. Writes/merges
`work/<handle>/recon/hosts.jsonl` (one line per name, updated in place):
`{"host","sources":["crt.sh"|"scope"],"first_seen","last_seen","scope":"in-scope|…","resolves":bool|null,"ips":[…]}`.
In-scope `domain` and `url` entries (every form in §2, approved additions included) are added as hosts
too (source `scope`, no crt.sh query: their subdomains aren't in scope). Only in-scope names are looked up; others keep `resolves: null`.
`recon/state.json` `{"baseline_at","passive_at"}`: hosts found by the first run are the baseline,
never `new`. crt.sh gets a generic User-Agent (`kali-lab-recon/1`): nothing identifying leaves the Mac.
Exit 0; 3 if crt.sh failed (partial results kept); 4 profile not enforceable; 64 usage.
Triggered automatically by the app after a sync for every `scope-added` wildcard on the active,
followed or top-25 programs (same rule as notifications), and on `program use` if `hosts.jsonl` is
missing (the app's `u`; the CLI `program use` doesn't query crt.sh). Never for out-of-scope entries.

### 10.2 Active mapping (on key, active program only, through the guard)
`host/bounty recon map [--limit N]` → `docker exec kali-bounty bounty-run --actor human -- bounty-map`
for the **active** program (exit 5 if the guard isn't active). `bounty-map` (container, runs as
hunter in `/bounty/work/<handle>`): `httpx-toolkit` on in-scope resolving hosts from `hosts.jsonl`
(status, title, tech, content length, final URL; `-rl` = the program's rps), then `katana` depth 2,
max 300 URLs per live host, JS crawling on, same rate. Outputs `recon/live.jsonl`
(`{"host","url","status","title","tech":[],"length","final_url","ts"}`) and
`recon/urls.jsonl` (`{"host","url","method","source","ts"}`). Progress lines on stderr:
`bounty: progress: <done>/<total> <host>`. All traffic is in the guard's flow log as `tool:httpx-toolkit`
/ `tool:katana`.
Built (BE-18): targets are the in-scope `domain`/`url` entries (BE-39: every §2 form plus approved
additions, `guard_policy.named_hosts`), then in-scope resolving hosts from
`hosts.jsonl`, each re-checked with the guard's matcher inside the container. One host at a time:
httpx `-fhr` (same-host redirects only; `location` kept, so an off-site redirect shows without being
followed) with `-irh`, so a guard refusal (`X-Bounty-Guard: refused; reason=…`) is recorded as
`status: null, refused: <reason>` instead of a live 403, and a guard-made error (§3.2) as
`status: null, guard_error: <reason>` (dead, not a live 502; BE-40); katana `-fs fqdn` (never leaves the host),
5 min per host. `recon/mapped.json` `{"hosts":{host: ts}}` records what was probed. Results are saved
after every host, also on interrupt. `bounty-map` exit: 0; 1 nothing to map; 6 the guard refused the
tools (automation-forbidden); 130 interrupted.
Map control (2026-11-19): `recon map` writes `recon/map-order.json` (in-scope hosts by interest) and
`bounty-map` follows it, so the most promising hosts go first; hosts mapped in the last 7 days are
skipped unless `--all`, so pressing `m` again resumes a stopped map. `recon stop` (Tauri
`bounty_recon_stop`; in the look-here panel the running job's key again) sends SIGTERM to a running
map or exposure check, which saves what it has and exits 130. `recon map` exit: bounty-map's; 3 guard not running;
5 no active program; 6 the profile forbids automation (checked before anything is sent).

### 10.3 The list
`host/bounty recon list <handle> [--json]` merges hosts, live and urls into one row per host, sorted
by `interest` (0..1) then `first_seen` desc:
`{"host","scope","new":bool (first_seen < 7 days),"live":bool|null,"status","title","tech","urls":int,
"js_never_visited":int (§10.7),"signals":["login","api","admin","upload","graphql","swagger","debug","js-heavy","redirect-offsite"],"interest"}`.
`interest` = new 0.35 + live 0.15 + 0.1 per signal (cap 1). Signals come from paths/titles/tech by
simple keyword rules in one table in the code (`SIGNALS` in bounty/recon.py); host names count only
by their subdomain labels (the program's own domain is never a signal). `live`: true = answered,
false = probed by a map without an answer, null = never mapped. `new` = first_seen in the last 7 days
and after the baseline run.

### 10.4 App
| Command | Runs | Returns |
|---|---|---|
| `bounty_recon_list(handle)` | `recon list <h> --json` | `ReconRow[]` (the §10.3 object) |
| `bounty_recon_map(on_event: Channel<SyncEvent>)` | `recon map` | `()` after done/error; one at a time |
| (automatic) | Rust runs `recon passive <h>` after a sync per §10.1, sequentially, ≤ 3 programs per sync | emits `bounty-recon-updated` `{handle}` |

FE-6: on the Programs screen `l` opens the **look-here** panel for the selected program (rows of
§10.3, keyboard: j/k, Enter/o opens the host in the default browser — not through the guard, so it
shows the URL and says "open in Burp's browser to test"; `m` maps the active program with progress).
Hosts marked `new` are highlighted; out-of-scope ones are hidden behind a toggle.
BE-39: `bounty_scope_suggestions(handle)` → the §2.2 object; `bounty_scope_decide(handle, host,
approve)` → `program scope approve|reject` (the key press is the human's decision; host checked
before spawning). The panel lists scope gaps (suggestions, then approvals with `review`) above the
hosts, in the same j/k order, with the quote or evidence; `a` approves, `d` rejects.

### 10.6 Curated exposure checks (BE-20)
`host/bounty recon exposures [--limit N]`, app key **`e`** in the look-here panel: same rules as the
map (guard's **active** program only, on a key press, exit 3/5/6 the same, refused up front when the
profile forbids automation). `bounty-exposures` (container, hunter, through the guard as
`tool:nuclei`, one host at a time at the program's rate) runs kali-lab's own nuclei templates
(`container/share/bounty/nuclei/kl-*.yaml`, 13 checks: .git/config, .env, .DS_Store, .svn/wc.db,
actuator/env, server-status, phpinfo, OpenAPI/Swagger definitions, GraphQL introspection,
docker-compose, SQL dumps, .htpasswd, wp-config backups). Each is a few GETs from the site root, no
redirects followed, ≤ 64 KB read, and matches only on status 200 **plus** specific content (and not
an HTML page where a catch-all could fool it). Targets: hosts a map found live (`live.jsonl`),
re-checked with the guard's matcher. No public template set is downloaded and no response body is
kept: `recon/exposures.json` `{"checked": {host: ts}, "hits": [{"host","url","check","name","severity","ts"}]}`
(a host's hits are replaced when it is checked again). Exit: 0; 1 no live hosts (map first); 130.
In the list (§10.3) a host with hits gets `"exposures": [check ids]`, the signal `exposed` and
**+0.3** interest (the `exposed` signal itself doesn't add the usual 0.1). Every hit is a lead to
confirm by hand before reporting.

### 10.7 JavaScript reverse engineering: `recon js` (BE-38)
`host/bounty recon js [--limit N] [--host H]... [--refresh]`: same gates as the map (guard's **active** program, exit 3/5/6,
refused up front when the profile forbids automation), on an explicit command only. The Mac side
reads the program's flow log (`guard.flow_records`) and writes `work/<h>/js/seeds.json`
`{"scripts": [in-scope GET .js/.mjs URLs that answered 200], "skipped": [out-of-scope ones],
"visited": [every requested target path]}`. The scope **now** decides (host, path, port), not the logged
category: a script loaded as a page asset (§3.6) counts once its host is approved, and an asset still
outside the scope isn't listed (BE-46). Exit 1 when there are no scripts, or none from any `--host`
(browse first; a note when only some have none), 64 when a
`--host` is not in scope (bounty-js checks it again with the guard's matcher). Then
`docker exec … bounty-run --actor human|claude -- bounty-js`: `claude` when started from the
copilot (`CLAUDECODE=1`; refused, exit 6, when `ai_use` is forbidden), else `human`. `bounty-js` is
on the active-tools list, so the guard labels it **`tool:bounty-js`** (on the claude port:
`claude`).
`bounty-js` (container, hunter, `container/share/bounty/js_core.py` for the logic): one request at a
time at the program's rps (2 when unset), through bounty-run's proxy, no redirects followed, ≤ 20 MB
per file, ≤ 3000 requests (`--limit`). Hosts are re-checked with the guard's matcher (approved scope additions included, `gp.read_profile`); others are listed,
never sent. It fetches the seed scripts, parses each for a webpack chunk-filename function
(`X.u=…` webpack 5, `return X.p+…` webpack 4; string/template concatenation of the id, `{map}[id]`
and `({map}[id]||id)`; keys quoted or unquoted, numeric keys normalised: `8e3` = `8000`), joins the
chunk names to the public path (`X.p`, or the runtime's folder for an automatic one) and fetches
every chunk. ES modules / Vite / Module Federation (BE-40): each seed host's start page `/` is fetched
once for `<script src>` (incl. `type="module"`), `<link rel="modulepreload">` and the script addresses its inline scripts name or import
(BE-80: absolute or from `/`, `.js`/`.mjs`, also with escaped slashes); every script is
parsed for `import … from "…"` / `export … from "…"`, `import("…")`, `new URL("…", import.meta.url)`,
Vite preload dep arrays (`__vitePreload(…, ["assets/x.js"])`, `__vite__mapDeps`; joined to the app's
base, guessed from the importer's path), `__federation_import("…")` and `remoteEntry.js` strings
(federation remotes, fetched only when in scope). Relative specifiers resolve against the importing
file; bare package names are skipped; only `.js`/`.mjs`. Source maps: `//# sourceMappingURL` (URL or inline `data:`), else `<script>.map` when an
entry script has one; `sourcesContent` is written under `js/<host>/src/` with sanitised paths
(scheme and query dropped, `..` resolved against the tree root, no absolute or drive paths, never
through a symlink). Scripts and maps are saved as `js/<host>/<url path>` (a site path under `src/`
goes to `_site/src/`). Routes: path literals in the rebuilt sources plus the scripts no source map covers,
static files left out; **never visited** = no visited path matches (`:id`, `{id}`, `${…}` match one segment; a route
ending in `/` is a prefix). Sinks (same files; ≤ 20 per kind per file):
`dangerouslySetInnerHTML`, `innerHTML`/`outerHTML =`/`insertAdjacentHTML`/`document.write`,
`postMessage(…, '*')`, origin checks with `indexOf`/`includes`/`startsWith`/`endsWith`/`match`,
`eval(`/`new Function(`, `location =` from search/hash/param/redirect-like input; generated/internal
API client folders (`*-internal-client`, `*api*-client`, `generated/`, `openapi/`, `swagger/`).
A refusal prints `bounty-guard: REFUSED GET <url> — <reason> (this is the guard, not the target)`
and is recorded; a guard-made error prints `bounty-guard: ERROR GET <url> — <reason> …` and is listed
under `failed` as `{"url","status":null,"guard_error"}`; `automation-forbidden` stops the run (exit 6).
Outputs: `recon/js.json` `{"ts","program","hosts":{host:{"scripts","chunks","fetched","maps","sources",
"routes","never_visited":[…],"refused":[{"url","reason"}],"failed":[{"url","status"}]}},
"skipped":[…],"sinks":[{"host","sink","file","line","snippet"}],"clients":[{"host","path"}]}` and
`js/report.txt`. Exit: 0; 1 nothing fetched or reused; 6; 64; 130 (`recon stop`, partial results kept).
Incremental (BE-42): `js/.manifests/<host>.json` `{"urls": {url: {"status","sha256","etag","last_modified",
"fetched_at","kind":"entry|file"}}, "no_maps": bool}` remembers 200s (body on disk) and 404/410s; a
refusal, a guard-made error or any other status is never remembered. A re-run reuses a remembered URL
without a request (a file only while its sha256 still matches) unless it is an **entry point**: each
host's start page, the seed scripts, the start page's scripts and `remoteEntry.js` (a URL first saved
as a chunk stays one, so recon js's own fetches coming back as seeds aren't re-checked). Entry points
get a conditional GET (`If-None-Match`/`If-Modified-Since`; 304 or the same sha256 = unchanged; a
start page only changes the run through new script URLs). Everything else (routes, sinks,
never-visited against the current flows) is recomputed from disk. Hosts' counts gain `"reused"`.
`<script>.map` probing (not a `sourceMappingURL`, which is always followed) stops for a host after 5
misses in a row (404 or not a source map) and `no_maps` keeps it off in later runs until one of the
host's entry scripts changes. `--host H` (repeatable) runs only those hosts and keeps the others'
last results in `js.json`; `--refresh` ignores the manifests (they are rewritten).
Bot-protected hosts (BE-42): before bounty-js, the Mac side runs `docker exec … bounty-ac js-flows
--handle H [--host H]` (root reads the guard's `.mitm` store via bounty-ac's reader, last 24 h, `actor` human, GET
200, path `.js`/`.mjs`/`.map`, any logged category, URL in scope now), keeps a body only when `js_core.flow_body` accepts it — a script with
`Content-Type` `application/javascript`, `text/javascript` or `application/x-javascript`, or a `.map`
whose JSON has `version` and `mappings` (only then may it be `application/json`); never HTML or other
JSON — runs the Burp-MCP redaction (`container/share/bounty/redact_core.py`, shared with
`host/burp_redact_mcp.py`) over it, then drops to hunter and stages it in
`/tmp/bounty-js/<h>/` (`index.json` url → sha256; container tmpfs, not the workspace; BE-82: not the 64 MB
`/dev/shm`, which the grants and sessions need; with `--host` only those hosts' scripts). When this step fails it removes
its files and `recon js` exits 1 and sends nothing. bounty-js
takes a staged body only for a URL it reaches itself (seed, chunk, import, map) instead of requesting it,
writes it like a fetched file (manifest `"source": "flows"`, host count `"from_flows"`) and deletes
the stage when it ends. A target 403/429 or `cf-mitigated: challenge` answer goes to the host's
`"blocked": [{"url","status","reason":"blocked by the target's bot protection: browse the page in Burp
and re-run"}]`, not `failed`.
Scripts named in pages (BE-64): a page read with curl is in the flows without its scripts. `js-flows` also reads the HTML answers
(any actor, GET 200, last 24 h, URL readable as above) and prints `{"staged": n, "named": [url]}`: the `.js`/`.mjs` URLs of
`js_core.html_scripts` that are in scope now and carry no token in the query. The Mac side adds them to the seeds, before the check for
"no scripts yet" and for `--host`. Only these URLs leave the store, never a page's text; bounty-js requests them like any seed.
Browse-only hosts (BE-55, user decision 2026-12-27): `Policy.url_readable` = in scope now, or on a host
approved with `program browse allow` (§3.5) and not out of scope. Their scripts your browser loaded are
seeds, are staged by `js-flows` (same filter and redaction) and may be named with `--host`; bounty-js reads
the staged or saved copy and **never requests anything** there: no start page, chunk, source map or map
guess (the guard would refuse it anyway, `browse-human-only`). So Claude reads code from a host it may not
contact. Such a host has `"not_loaded": [url]` (chunks and referenced maps your browser didn't load) in
`js.json`, and the report says so. Unapproved asset and third-party hosts stay skipped.
In the list (§10.3) every row has `"js_never_visited": int` (0 without a `recon js`); the app does
not show it yet (Frontender). The copilot may run `recon js` with a per-run approval
(hunter/.claude/settings.json `ask`) and uses the vendored `reverse-engineering` skill
(`hunter/.claude/skills/reverse-engineering/`, sources in its VENDORED.md).

### 10.5 Change kind `program-closed`
`programs changes` adds `program-closed` when `status` goes from open to suspended/closed (and
`program-reopened` back). Notify (§9.2) when it's the guard's active or a followed program:
`<name> is now suspended — stop testing`.

## 11. Private programs and manual targets in the app (BE-21, BE-23, FE-7)

### 11.1 Application state (BE-21)
`workspace/bounty/applications.json`: `{"<handle>": {"state": "applied|accepted|rejected|withdrawn",
"ts": "<ISO>", "note": "<text>"}}`. Written only by the CLI:
`host/bounty program apply-state <handle> <state> [--note TEXT]` (exit 64 on an unknown state or a
handle without program.json). `access-granted` (§9.2) sets `accepted` automatically if the program
was `applied`. `rank --json` items gain `"application": {"state","ts"} | null`.
Tauri: `bounty_set_application(handle, state)` → `()`. UI: in the join list, `a` cycles
none → applied → accepted → rejected → none for the selected program; the state shows as a tag.

### 11.2 Sync hygiene (BE-14)
A sync writes a program's `snapshots/<ts>.json` and `raw/<ts>/` only when its normalised profile or
raw records changed since the previous snapshot (`changes` compares the newest snapshot ≤ cutoff,
so behaviour is unchanged). `needs-join` details are re-checked when their last attempt is older
than **24 h** (was 7 days).

### 11.3 Manual targets in the app (BE-23)
`bounty_use`, `bounty_guard_status` and the handle check accept `^(intigriti|manual|bugcrowd|hackerone)-[a-z0-9-]{1,100}$`.
`bounty_manual_list()` → `[{handle, name, scope_in: int, scope_out: int, authorized_by, expires, url, status, synced_at,
max_usd, no_scanners}]` from `programs/manual-*/program.json`, `programs/bugcrowd-*/program.json` and `programs/hackerone-*/program.json`
(`max_usd` only for amounts in USD).
`bounty_program_load(link, noScanners)` → the §2.5 `--json` object (BE-66); `n` opens its dialog, filled in when a loaded program's row is
selected. `bounty_manual_add({name, scopeIn, scopeOut, rate, authorizedBy, note, expires, header, noScanners, replace})` → the §2.1 `--json`
object (BE-68): the dialog's other choice, picked when a manual target is selected. A name that is taken comes back as an
error; the form then offers "Replace target", until anything in it changes. Loaded programs are a **Bugcrowd** and a **HackerOne** section above the manual targets. `open_program` also takes
`https://bugcrowd.com/engagements/…` and `https://hackerone.com/<handle>`. UI (FE-7): a compact **Manual targets** section under the
ranked table (only when any exist) with the same `u`/`b`/`g` keys; no ranking factors shown.

## 12. Work surface: native terminal and Claude copilot (BE-24, BE-7, FE-8)
Performance over polish: real Terminal.app windows, no embedded terminal for bounty work.

### 12.1 `host/bounty shell`
Opens an interactive login shell **inside kali-bounty as uid hunter**, so every request goes
through the guard (iptables lets only the guard connect out). Implementation:
`docker exec -it -e BOUNTY_HANDLE=<h> -w /bounty/work/<h> kali-bounty bounty-run --actor human -- bash -l`
where `<h>` is the guard's active handle (from `guard status --json`). The work dir is created
(owner hunter) if missing. PS1 shows `[<h>] \w $`. Exit codes: 3 when kali-bounty isn't running
("start the guard first"), 5 when no program is active (message: "pick a program with u / program
use"), otherwise the shell's exit code. `--handle H` overrides the work dir only, never the policy.

### 12.2 `hunter/`: the Claude copilot (BE-7)
A Claude Code project like `tutor/`, written by the Architect (CLAUDE.md, settings, .mcp.json).
Claude reads the active profile, flows and work dir, drafts findings, and runs **target traffic
only as** `docker exec kali-bounty bounty-run --actor claude -- <cmd>`, each command approved by
the user. WebFetch/WebSearch, curl/wget/nc on the Mac, and Burp's send tools are denied.
Burp's MCP is reached only through `host/burp_redact_mcp.py` (BE-35, stdio, stdlib): it relays to
Burp's legacy SSE endpoint (`http://127.0.0.1:9876`, `BURP_MCP_URL` overrides), drops the send/config
tools from `tools/list` and refuses calls to them, and redacts every `tools/call` text result
(credential headers → `Name: [redacted]`, token-ish query/form/JSON values → `[redacted]`, JWTs →
`[redacted-jwt]`). Non-text content, unexpected shapes and other result types are withheld as errors.
`bounty-run --actor claude --as a|b [--write] -- <cmd>` (§3.8) is **ask** (approved per command),
never allow; `ac session`, `ac key` and `ac replay` stay denied.
Local, traffic-free commands the copilot may run without asking: `program show`, `recon list`,
`ac status|candidates|results`, `finding list|new|evidence`, `time status`, `guard status`,
`flows`, `programs list`. Denied: `flows export` (raw session values, BE-56), `recon map|exposures|passive`, `ac session|replay`,
`programs sync`, `payouts`, `scripts/secrets.sh` (they'd run as the user's tools or need the token).
Findings are drafted with `finding new` so they carry §7's front matter.
Skills are vendored in `hunter/.claude/skills/` (sources and cuts in each VENDORED.md) and required by
CLAUDE.md: `reverse-engineering` (§10.7) and `bug-hunting` (BE-47: bug-class index, 50 references, the
validation gate). It logs classes checked in `work/<h>/bug-classes.md`, one line each: date, class,
endpoint, `clean|lead|finding|needs user`.

### 12.3 Tauri commands
- `bounty_open_shell()` → `()`: Terminal.app `do script` running `<repo>/host/bounty shell`
  (osascript, same quoting as `tools::open_tutor`). Err "Start the guard first." when kali-bounty
  isn't running, "Pick a program first." when none is active.
- `bounty_open_hunter()` → `()`: Terminal.app `cd <repo>/hunter && claude`. Err "Claude Code isn't
  installed." / "Start the guard first." Same guard checks as above.

### 12.4 UI (FE-8)
Programs screen keys **`t`** (terminal) and **`h`** (Claude copilot), shown as two compact buttons
next to the guard indicator and in the `?` overlay. Disabled with a tooltip when the guard is off or
no program is active. Errors show in the existing status line.

## 13. Two-account access-control check (BE-19)

User decision 2026-11-18: **on demand only.** You browse as test account A (Burp or the terminal,
through the guard); when you choose, the checker replays requests you pick from the flow log as
account B and with no session, and flags responses that look like A's. Nothing is replayed
automatically, and every flag is a hint to confirm by hand in Burp.

### 13.1 Sessions (never on disk)
`host/bounty ac session a|b [--marker TEXT]... [--json]` reads a pasted session from **stdin**
(never argv, so never in `ps` or shell history) and stores it for the guard's active program in the
container's tmpfs (`/dev/shm/bounty-ac/<handle>/<a|b>.json`, root, 0600). Accepted pastes (BE-37):
`Name: value` lines; a "Copy as cURL" command in bash, cmd (`^"…^"`, `^` continuations) or
PowerShell (`` ` `` continuations) style, read from `-H` / `--header` and `-b` / `--cookie`
(`name=value` pairs become `Cookie`; a `-b` without `=` is a cookie file and is skipped); a raw HTTP
request (request line, headers, a body after the first blank line is ignored). Only **session
headers** are kept: `Cookie` (all merged into one), `Authorization`, `X-Csrf-Token`, `X-Xsrf-Token`
and any `X-…-Token`; everything else (Host, hop-by-hop, content headers, the URL, other lines) is
dropped silently. Exit 64 "no session headers found …" only when nothing session-like is left.
`--marker` is text only A's data contains (A's email, user id); stored the same way.
`ac session a|b --clear` removes one, its API key too. A container restart clears all sessions and keys.

`host/bounty ac key a|b --host HOST [--host …] [--header NAME | --bearer | --basic]` stores the account's API key for §3.8
(BE-57) the same way (`<a|b>.key.json`): the value from **stdin** (typed unseen in a terminal), one line of
8 to 4096 printable characters without spaces. Every HOST is an exact name the active program's approved
scope covers (no wildcard or URL). `--basic` takes two lines instead: the ID (up to 256 characters, no colon)
and the secret (8 or more). NAME is `X-API-Key` (default), `X-…-Token` or `X-…-Session`, or `Authorization: Bearer`
/ `Authorization: Basic` (what the two flags set, and the name `ac status` shows): the names
`redact_core` hides everywhere (answers, evidence, Burp's history for the copilot). Anything else: exit 64,
never quoting the value. `--clear` removes only the key. Denied to the copilot, like `ac session`. Replay
(§13.3) doesn't use it.

**From the flows (BE-37).** `ac session a|b --from-flows --identify TEXT [--marker …] [--json]`:
the helper reads the guard's flow log and `.mitm` flows of the active program (last 24 h, the same
store §13.2 uses; full requests and answers, guard volume, root only) and takes the session headers
(rule above) of the **newest `human`, allowed, in-scope, 2xx request whose answer body contains
TEXT** as a whole word (BE-58: any case; `alice` isn't shown by `alicex`, `alice-2`, `alice+b@…` or
`alice@…`; best is the account's email), skipping requests that carry no session header or the other
account's stored session (so B's page that shows A's email is never taken as A), and, without a JWT
sub, answers that show both accounts' identifiers. An account set for the first time has no session to
compare with, and two browsers can hold equal cookies (consent, language): when one GET URL answered a
request with only this account's identifier and others with only the other's, the values that request
shares with those don't count as the other's session (`ac_core.common`). Without that proof the request
stays the other's: exit 64 "N answer(s) … show 'TEXT', but they look like account A's …", never a guess.
Since BE-44 the request that identifies the account (any method; one with a token header first) and
the session stored follow §3.8 "Which session": JWT subs, newer tokens merged with its cookies.
TEXT is 4+ characters, one line; it travels to the helper on stdin like the session. For A, TEXT is
also added as a marker. No match: exit 64 "no request of yours in the last 24 h shows 'TEXT' …".
Output (`--json`): `{"who","names","markers","from":{"ts","method","url","unsure"},"handle"}`, URL redacted as
in §13.2; never a value. `ac session` (both forms) is denied to the copilot (hunter settings).
A source 2 minutes old or more (BE-76) may be from before a newer login whose pages didn't show TEXT yet: the
text form and the app then say how old it is and ask to open a page that shows TEXT and take it again. Whose
the newer cookies are is never guessed.
`from.unsure` (BE-76): the other account's stored session holds no login of the same name to compare with (no JWT
either), as on a login host that signs people in for several sites, so this one may be the other account's. It is saved,
and the text form, the app, `ac status` and `bounty-run --as` say so (`ac_core.told_apart`; anti-CSRF values don't count).

`host/bounty ac status [--json]` prints per account the header **names**, the number of markers,
when it was set, `from` (the source above, null when pasted; BE-76) and, for B, `expired` (bool, §13.3); never a value. `keys` in the JSON:
`{"a": {"name","hosts","set_at"}|null, "b": …}`.

### 13.2 Candidates
`host/bounty ac candidates [--since HOURS (24)] [--limit N (50)] [--json]` (guard's active program):
allowed, in-scope (`category` target) flows with a 2xx answer whose request carries A's session
and not B's, read from the guard's `.mitm` files. A's session matches when the request has A's
`Authorization` or other non-cookie header with the same value, or any of A's cookies whose value
is ≥ 16 characters and no time zone (`Europe%2FVilnius`, equal in both browsers: BE-76); a value both stored sessions
carry marks neither (BE-58). One equal value is enough even when others differ: sites renew some cookies, and A's page
showing B's email must stay A's. Static files (js, css, images, fonts, maps) are skipped; one row per
method + URL (newest). Row: `{"flow_id","ts","method","url","status","length","safe":bool}` (URL query
values for token-like keys shown as `***`). `safe` = GET, HEAD or OPTIONS.

### 13.3 Replay
`host/bounty ac replay FLOW_ID... [--unsafe FLOW_ID]...` (active program only; exit 3 guard not
running, 5 no program, 6 the profile forbids automation, 64 a session missing or an id unknown).
For each flow: the request is rebuilt from the `.mitm` (method, URL, body, headers without hop-by-hop
ones and without every header name in A's or B's session), then sent twice through the guard on the
human port as `tool:ac-check`: once with B's session headers, once with none. Redirects are not
followed. A's answer is the recorded one (not re-sent). A request whose method isn't safe is
**refused** unless its id is also given with `--unsafe`. Sequential; the guard rate-limits. The root
helper (`bounty-ac`, run with `docker exec`) reads sessions and flows, then drops to uid hunter before
it opens any connection.

**PostgREST writes (BE-29).** A write (POST, PUT, PATCH, DELETE) to a PostgREST table usually
answers `204` with no body whether or not a row matched, so bodies can't be compared. A request is a
PostgREST table write when its method is one of those and: the URL path contains `/rest/v1/`
(Supabase), or A's recorded answer has a `Server` header containing `postgrest`, or a unit-less
`Content-Range` (`*/0`, `0-9/*`; a byte range says `bytes …` and doesn't count). RPC calls
(`/rest/v1/rpc/…`, or a path ending `/rpc/<name>`) are excluded: their body is the function's
result, not rows. For such a write the B and none variants carry one `Prefer` header: the
request's own preferences kept, any `return=` / `count=` replaced by `return=representation,
count=exact`. That changes only what comes back, never which rows are targeted (if the target's
read policy hides the changed row, PostgREST answers an error instead and the write doesn't
happen). `rows` = the length of the JSON array in the answer (an object = 1), else the total in
`Content-Range` (`*/N`); A's recorded answer has none (A sent no such Prefer), so B and none are
judged on their own rows. Unsafe methods still need `--unsafe`.

Per variant (B, none): `status`, `length`, `similarity` to A's body (0..1, first 64 KB),
`markers` (how many of A's `--marker` texts appear), `a_ids` (emails / UUIDs / ids of ≥ 6 digits
found in A's body, not in the URL, that also appear in this body), `rows` (only for a counted
PostgREST write with a 2xx answer that could be counted), `reason` (only with `inconclusive`), and
`verdict`, first match wins:
`blocked` (401, 403, 404, 405, 3xx, or not 2xx while A's was) · for a counted write: `wrote`
(`rows` ≥ 1) or `no-effect` (`rows` = 0) · `leak` (a marker appears) · `inconclusive` (A's body
and this one are both ≤ 8 bytes after trimming whitespace, e.g. both empty or `1` / `[]`;
`reason`: "both answers are empty" or "both answers are 8 bytes or less"; check by hand) ·
`same-as-a` (similarity ≥ 0.95) · `a-data` (`a_ids` ≥ 1) · `differs`; and `refused` (the guard
refused it, e.g. the scope changed; `refused: <reason>` kept) · `error` (no answer).
A counted write whose answer has no countable rows (the server ignored `Prefer`) falls through to
the other rules, so an empty `204` is `inconclusive`. A `wrote` on a POST insert can be B creating
its own row: confirm whose row it is by hand.
**Expiry (BE-37).** B's variant gets `"expired": true` when A's recorded answer was 2xx and B's is
401, or a 3xx whose `Location` looks like a login page (`login`, `signin`, `sign_in`, `logon`,
`/auth`, `/sso`, `oauth`, `/session/new`). `ac status` marks B `expired` when B's newest result since
B was set has it; setting B again clears it. Text: `expired?` after B's verdict and on `ac status`.
A is never replayed, so its expiry isn't detected (refresh it with `--from-flows`).
A refusal for `automation-forbidden` stops the run (exit 6). Logic: `container/share/bounty/ac_core.py`.
`hint` per request (flagged = `leak`, `same-as-a`, `a-data` or `wrote`; `no-effect` and
`inconclusive` never are): `likely-broken-access` when B is flagged and none is not; `public` when
both are flagged (the data is probably public); `none` otherwise.
Writes `work/<h>/ac/results.jsonl` (one line per replayed request:
`{"ts","flow_id","method","url","a":{"status","length"},"b":{…},"none":{…},"hint"}`); **no bodies and
no header values** are stored. `host/bounty ac results [--json]` prints them, flagged first; the
text form shows `rows=N` after a counted variant's verdict and a note when any is `inconclusive`.

### 13.4 App (FE-9)
| Command | Runs | Returns |
|---|---|---|
| `bounty_ac_status()` | `ac status --json` | `{handle, a: {names, markers, set_at, from, expired?}\|null, b: …\|null, keys: {a: {name, hosts, set_at}\|null, b: …\|null}}` |
| `bounty_ac_set_key(who, header, hosts, value)` | `ac key <who> --header=… --host=…` with `value` written to the CLI's **stdin** (BE-57; `Authorization: Basic`: ID and secret on two lines) | `()` |
| `bounty_ac_set_session(who, headers, markers)` | `ac session <who> [--marker m]…` with `headers` written to the CLI's **stdin** | `()` |
| `bounty_ac_session_from_flows(who, identify)` | `ac session <who> --from-flows --identify=<text> --json` (`identify` trimmed, 4–200 chars, one line, checked in Rust) | `{names, markers, from: {ts, method, url, unsure} \| null}` |
| `bounty_ac_clear_session(who)` | `ac session <who> --clear` | `()` |
| `bounty_ac_candidates(since_hours)` | `ac candidates --json --since H` | `AcCandidate[]` (§13.2 row) |
| `bounty_ac_replay(ids, unsafe_ids, on_event: Channel<SyncEvent>)` | `ac replay <ids…> [--unsafe id]…`, progress streamed; one at a time | `()` after one `done` (no changes) / `error`; then emits `bounty-ac-updated {handle}` |
| `bounty_ac_results()` | `ac results --json` | `AcResult[]` (§13.3 record) |

Errors by exit code: 3 → "Start the guard first.", 5 → "Pick a program first.", 6 → "This program
forbids automated tools: compare the accounts by hand in Burp.", 64 → the CLI's own message (last
`bounty: usage: …` line), else the generic failure text (`failure()`).
`who` must be exactly `a` or `b`; `ids` must match `^[0-9a-f-]{8,64}$`, validated in Rust before
anything runs. Session header text crosses IPC once, goes only to the CLI's stdin, and is never
logged, stored, echoed back or kept in UI state after sending.

UI: on the Programs screen **`v`** opens the **Access check** panel for the guard's active program
(disabled with a tooltip when the guard is off or no program is active; in the `?` overlay, the
footer key strip and as a button next to Shell/Claude/Burp). Header "Access check: <program>" with
two session chips (A / B: header names, marker count, set time ("login from HH:MM" beside it when the source was
older, BE-76; host and time in the tooltip), or "not set"; red with `expired?`
when §13.3 says so), each with an attached **Latest** button. **`a`/`b`** take A's/B's session from
the flows (`bounty_ac_session_from_flows`): the first time per program and account a small dialog
asks for the identifier (the account's email), remembered in the app's localStorage per program
and account (never the session); later presses use it directly; Shift-`A`/`B` changes it; no match
reopens the dialog with the CLI's message. `1`/`2` open a paste dialog for A/B (header lines, a
"Copy as cURL" or a raw request; one marker field for A only; Save/Cancel; the textarea is cleared on
save or cancel); `c` clears a session after a confirm (`1`/`2` picks which when both are set;
not Shift-`1`, which is `!` on most layouts), and the account's API key with it. `x`, then `1`/`2`, opens the
API key dialog (also "Set an API key" in the paste dialog): how the API signs in (a key in its own header, a
Bearer key, an ID and a secret), the key or secret (hidden as typed) and the ID (readable, so a wrong paste
shows), all cleared on save, cancel or a change of kind, exact hosts, header (fixed for the last two); the chip
then says "API key" or "ID and secret", with "only" when there is no session, and "set <time> for <hosts>" (also
in its tooltip). Candidates (last 24 h): `j/k`
move, Space picks; a row whose method isn't safe shows "changes data" and needs `!` on it to be
replayed (`--unsafe`); `Enter` replays the picked rows with a progress line. `Tab` switches to
Results: CHECK (`likely-broken-access`) first, then `public`, then `none`, with "Confirm CHECK rows
by hand in Burp before reporting." `r` reloads; `Esc` closes. The panel reloads on
`bounty-ac-updated`.

## 14. Time and €/h (BE-25)

The strategy (2026-11-14) is to measure euros per hour per program and approach.
`time start [note] [--handle H]` opens a timer for H (default: the guard's active program; exit 64
when there's neither) in `workspace/bounty/time-open.json` `{"handle","start","note"}`; starting
while one runs stops that one first. `time stop` appends `{"start","end","note"}` to
`programs/<h>/time.jsonl`. `time status` shows the running timer and today's total.
`time report [--since DAYS (30)] [--json]`: per program `{handle, name, hours, sessions,
findings: {status: n}, payout_eur, eur_per_hour}` (payouts from the findings' `payout_eur`; null
€/h when there's no time), sorted by €/h then hours. Times are UTC; a session that spans the
`--since` cut counts only its part inside the window.
`time status --json`: `{running: {handle, start, note, seconds} | null, today_seconds}`.
`time report --json`: `{since_days, programs: [the rows above], totals: {hours, payout_eur (from
findings), paid_eur_api, payouts_api, eur_per_hour}}`; `eur_per_hour` uses the API payouts when
synced, else the findings' `payout_eur`.

### 14.1 Payouts (BE-26)
`host/bounty payouts sync` (needs the token, like `programs sync`) pages `GET /v1/payouts` into
`workspace/bounty/payouts.json` `{synced_at, records: [{id, amount, currency, eur, status,
created_at, paid_at}]}`; `eur` uses the ranking config's fixed `fx` (unknown currency → null, never
guessed). A full `programs sync` (no `--handle`) also refreshes payouts (one more request); a
failure there is logged and never fails the sync. The API's payout has no program or submission
link, so payouts feed the overall €/h; per-program €/h comes from the findings' `payout_eur`.
"Paid" = has `paid_at`; the window is by `paid_at`.

### 14.3 App (FE-10)
| Command | Runs | Returns |
|---|---|---|
| `bounty_findings(handle: Option<String>)` | `finding list --json [--handle H]` | `Finding[]`: `{id, program, title, severity, status, flows, created, payout_eur}` |
| `bounty_finding_new(slug, title, handle)` | `finding new <slug> [--title T] --handle H` | `()` |
| `bounty_finding_open(id)` | opens `workspace/bounty/findings/<id>/finding.md` in the default text editor (`open -t <path>`) after checking id `^[a-z0-9][a-z0-9-]{0,190}$` and that the file exists | `()` |
| `bounty_time_status()` | `time status --json` | `{running: {handle, start, note, seconds} \| null, today_seconds}` |
| `bounty_time_start(note: Option<String>)` | `time start [note]` (the guard's active program) | `()` then emits `bounty-time-updated` |
| `bounty_time_stop()` | `time stop` | `()` then emits `bounty-time-updated` |
| `bounty_time_report(since_days)` | `time report --json --since D` | `{since_days, programs: [{handle, name, hours, sessions, findings: {status: n}, payout_eur, eur_per_hour}], totals: {hours, payout_eur, paid_eur_api, payouts_api, eur_per_hour}}` (`paid_eur_api`/`payouts_api` come from Intigriti payouts; null when never synced) |

Validation in Rust before running anything: slug `^[a-z0-9][a-z0-9-]{0,59}$`, handle
`^[a-z0-9][a-z0-9-]{0,127}$`, note and title one line of at most 200 characters. Exit 64 → the CLI's
`bounty: usage:` message; others → the generic failure text (`failure()`).

UI: **`T`** starts a timer for the guard's active program (no note) or stops the running one; a
compact header chip next to the guard indicator shows `⏱ 1h12 · <program name>` while running (ticks
each minute; click = stop). Disabled with a tooltip when nothing runs and no program is active.
**`f`** opens the **Findings** panel for the selected program row: a summary line (hours, findings by
status, € paid, €/h for that program; and the all-programs €/h from totals), the findings table
(status, severity, id, title, flows, €), `j/k`, `Enter`/`o` opens the finding in the editor, `n` new
finding (dialog: slug + title; creates it for that program, then opens it), `a` toggles all programs,
`Esc` closes. Keys in the `?` overlay and footer strip. Empty state: "No findings for <program> yet.
Press n to start one, or ask Claude (h) to draft one."
