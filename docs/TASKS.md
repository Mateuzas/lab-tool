# Tasks

Status: `todo` · `in progress` · `blocked` · `done`. Only the Architect edits this file.
Every task ends with a PR into `main` and the checks in AGENTS.md. Work goes **one slice at a time**;
each slice ends with a real hunting session and a short friction list from the user, which shapes the
next slice (ADR 003).

## Done

| What | PRs |
|---|---|
| Lab mode: spike gates, container, supervisor, kill switch, Tauri app, tutor, CI | history before PR #1 |
| Lab: tutor live view, end sessions to machines that leave scope | #1 |
| Architect docs for Bug bounty (this file, ARCHITECTURE, CONTRACTS, ADR 001–009) | #2 |
| SOPS/age secrets, secret scan in CI (OPS-1); age key rotated after exposure | #3, #4 |
| Repo moved off the iCloud Desktop to `~/Developer/kali-lab`: `make lint` and gitleaks work in place (OPS-2) | – |
| Intigriti token stored (USER-1); API explored, field report `docs/research/intigriti-api.md` (BE-1); CONTRACTS §2–§4 final (ARC-2) | #5 |
| Slice 1: programs sync, rank, changes (BE-2, BE-3, BE-4) | #6, #7 |
| Slice 1b: incremental sync, Programs screen (BE-12, BE-13, FE-2) | #8–#11 |
| Slice 2: image, scope guard, `program use`, Burp through the guard, guard UI (OPS-4, BE-5, BE-6, BE-16, FE-4) | #12–#20 |
| Background sync, notifications, alerts UI (BE-17, FE-5) | #21–#24 |
| Manual targets (BE-22, ADR 010) | #27 |
| Slice 3: application state, sync hygiene, manual targets in the app, `?` overlay (BE-21b, BE-14b, BE-23, FE-7, OPS-5) | #28–#32 |
| Work surface: `hunter/` copilot, `t` / `h` keys, `host/bounty shell` (BE-7, FE-8, BE-24) | #33–#36 |
| `kali-bounty` hardening: cap-drop ALL, no-new-privileges, read-only root (ADR 011) | #37 |
| Recon: passive, on-key map, look-here list and panel (BE-18, FE-6, ADR 012) | #25, #38, #26 |
| Two-account access-control check, CLI (BE-19, ADR 013) | #39 |

## Slice 0: secrets and API access

| Id | Owner | Task | Depends | Status | Done when |
|---|---|---|---|---|---|
| OPS-1 | DevOps | SOPS/age setup (ADR 006): dedicated kali-lab age key appended to `~/.config/sops/age/keys.txt`, `.sops.yaml` (rules for `secrets/` and `workspace/secrets/`), `scripts/secrets.sh` (edit, exec, rekey, check), `scripts/check-secrets.sh`, gitleaks workflow, `.gitignore` for `*.dec.*` and keys, `docs`-ready text for SECRETS (report it; Architect writes `docs/SECRETS.md`) | – | done (#3, #4) | `scripts/secrets.sh edit intigriti` creates `workspace/secrets/intigriti.enc.yaml`; `scripts/secrets.sh check` and gitleaks pass in CI; no plaintext anywhere |
| USER-1 | User | Log in to Intigriti, create a personal access token, store it with `scripts/secrets.sh edit intigriti` (`INTIGRITI_TOKEN`, `INTIGRITI_USERNAME`). Never paste it in chat | OPS-1 | done | file exists and decrypts |
| OPS-2 | DevOps | `make lint` works on this Mac (iCloud Desktop + Docker file sharing gives `resource busy`): lint a temporary copy, or move the clone off the Desktop | – | done | `make lint` passes in place |
| BE-1 | Backender | **Intigriti API discovery**: `bounty/intigriti.py` minimal client (token from env), fetch the program list and 3 programs' details, domains and rules into `workspace/bounty/programs/<h>/raw/`; write a field report (which fields exist for each CONTRACTS §2/§4 input, real paths, pagination, rate limits). No normaliser yet | USER-1 | done (#5) | raw files on disk; report back; Architect updates CONTRACTS §2, §4 |

## Slice 1: program intake and ranking (Mac only, no target traffic)

| Id | Owner | Task | Depends | Status | Done when |
|---|---|---|---|---|---|
| BE-2 | Backender | `host/bounty programs sync` + normaliser to `program.json` (CONTRACTS §2, §6), activities, sync index, exit codes | BE-1, ARC-2 | done (#6) | unit tests on recorded raw responses (fixtures scrubbed of tokens); a real sync of all visible programs |
| BE-3 | Backender | `programs rank` with factor scores, hard filters, `--explain`, `--json`, default `config/ranking.json` (CONTRACTS §4) | BE-2 | done (#6) | unit tests per factor and for missing inputs; top 20 printed for review |
| BE-4 | Backender | `programs changes` + `history.jsonl` (new programs, scope added/removed, bounty and rules changed) | BE-2 | done (#6) | tests with two synthetic syncs |
| ARC-2 | Architect | Finalise CONTRACTS §2/§4 from the BE-1 report | BE-1 | done (#5) | – |
| ARC-3 | Architect + user | Review the ranking together, adjust weights, **pick the first program**, read its full rules | BE-3 | done: **Dropbox** (`intigriti-dropbox`) | `program use` target chosen; rules read by the user |

## Slice 1b: Programs screen in the app (user request 2026-11-14)

| Id | Owner | Task | Depends | Status | Done when |
|---|---|---|---|---|---|
| BE-12 | Backender | Incremental `programs sync`, progress lines, `programs status --json`, `rank --json` name+url, `changes --json` (CONTRACTS §9) | – | done (#9, #10) | unit tests; a second real sync right after the first makes ≤ 5 detail requests |
| BE-13 | Backender | Tauri commands `bounty_ranking`, `bounty_refresh` (streams progress, one at a time), `open_program` (Intigriti URLs only) (CONTRACTS §9) | BE-12 | done (#9, #10) | Rust unit tests (URL check, event parsing); commands work from `make app-dev` |
| FE-2 | Frontender | Bug bounty mode opens on the Programs table: cached ranking at once, background refresh on every app start, keyboard-first (filter, sort, j/k, Enter opens the program), status line, changes since last sync; app remembers the last mode, default Bug bounty. `docs/design.md` notes for the bounty look in the PR text | – (mock until BE-13) | done (#10) | type-check + build pass; `make app-shots` states: loading, ranked, refreshing, error, empty; works against the real backend |

Follow-ups from slice 1b:

| Id | Owner | Task | Status |
|---|---|---|---|
| BE-14 | Backender | Write a program's snapshot/raw only when it changed (each sync writes ~470 files now); re-check `needs-join` programs daily instead of weekly, so a newly joined program shows its scope the next day | done (#31, as BE-14b) |
| FE-3 | Frontender | `?` shortcut overlay; industry in the filter once `RankedProgram` carries it (CONTRACTS §9 change, Architect) | done (#30) |
| OPS-5 | DevOps | Install the built app: `make app-install` copies `Lab Tool.app` to /Applications | done (#29) |

## Slice 2: scope guard (before any request to a target)

| Id | Owner | Task | Depends | Status | Done when |
|---|---|---|---|---|---|
| OPS-4 | DevOps | Image: mitmproxy, users `guard` (990) and `hunter` (1000), recon tools (subfinder, httpx-toolkit, katana, ffuf, nuclei, dnsx) from Kali's repo (CONTRACTS §3.3) | – | done (#13) | image builds in CI; `kali-bounty` starts with only `workspace/bounty` mounted |
| BE-5 | Backender | `bounty-guard` addon + `bounty-supervisor` + iptables uid lock + `bounty-ctl reload` + `bounty-run`; `host/bounty guard start|stop|status` (CONTRACTS §3, §5, §6) | OPS-4, BE-2 | done (#14, 118 checks) | `tests/bounty-guard-test.sh` proves, with local listeners and a fake profile: no profile refuses all; out-of-scope beats in-scope; host mismatch refused; internal addresses refused; a tool ignoring the proxy can't connect; rate limit holds; header added; actor header stripped; every flow logged |
| BE-6 | Backender | `program use` wires the active profile and the header value; Burp launch with upstream proxy `127.0.0.1:8081` | BE-5 | done (#14, #17; verified on www.dropbox.com) | Burp request to an in-scope test host shows in the flow log; out-of-scope gets the 403 |
| BE-16 | Backender | Tauri commands of CONTRACTS §9.1; `start_lab` stops the guard | BE-6 | done (#19) | Rust tests (handle validation, status parsing); works from the built app |
| FE-4 | Frontender | Guard controls on the Programs screen (CONTRACTS §9.1: `u`, `b`, `g`, header status, active row) | – (mock) | done (#20) | type-check, build, ui-shots of guard off/active/error |
| BE-7 | Backender | `hunter/` Claude Code project: CLAUDE.md draft for the Architect, settings (read the program folder, Burp MCP read-only, `bounty-run --actor claude` only, approval per command) | BE-5 | done (#33) | Claude can read a profile and run an approved in-scope `curl`, labelled `claude` in the log; an unapproved command doesn't run |
| USER-3 | User | Dropbox prep: find your `@intigriti.me` alias in your Intigriti profile; create two free Dropbox test accounts with it (e.g. `you+a@intigriti.me`, `you+b@intigriti.me`, so you can test one account against the other) | – | todo | two test accounts exist |
| USER-2 | User | **First hunting session** on the chosen program with the CLI + Burp; keep a friction list | BE-6 | doing | friction list → next slice |

## Strategy and next slices (agreed 2026-11-14)

Hybrid: go **deep on one program** (Dropbox) and **be early on fresh scope**, using automation to
find *where to look* and to half-automate access-control checks, never to mass-report. Measure €/hour
per approach (`time.jsonl` + `/v1/payouts`) after 3–4 weeks and tune the ranking on it.

| Id | Owner | Task | Status |
|---|---|---|---|
| BE-17 | Backender | Background sync every 20 min + macOS notifications + `access-granted`/`access-lost` change kinds (CONTRACTS §9.2) | done (#24) |
| FE-5 | Frontender | Status line "Next sync 14:20", reload on `bounty-synced`, recent alerts in the changes panel (CONTRACTS §9.2) | done (#23) |
| BE-21 | Backender | Private programs: list of programs that need joining with their list-field rank, application state you mark by hand (applied / accepted / rejected), `access-granted` closes the loop | done (#31) |
| BE-18 | Backender | Recon (CONTRACTS §10): automatic passive (crt.sh + DNS, guard matcher), on-key active map of the active program (httpx + katana via the guard), `recon list`, `program-closed` kind, Tauri commands | done (#38; `program-closed` in #31) |
| FE-6 | Frontender | Look-here panel (`l`), map key (`m`) with progress, new-host highlight (CONTRACTS §10.4) | done (#26) |
| BE-19 | Backender | Two-account access-control checker in the guard (Autorize-like): replay each request of account A with account B's session and with none, flag responses that match A's; within scope and rate; manual confirmation always (CONTRACTS §13) | done (#39; CLI only, on demand) |
| FE-9 | Frontender | Access-control check in the app: session status, candidates list (pick with space), replay with progress, results with CHECK rows first (CONTRACTS §13) | done (#41) |
| FE-10 | Frontender | Findings panel (f), timer (T) + header chip, time/€/h summary (CONTRACTS §14.3) | done |
| BE-7 | Architect | `hunter/` Claude copilot (CONTRACTS §12.2) | done (#33) |
| BE-24 | Backender | `host/bounty shell` + `bounty_open_shell` / `bounty_open_hunter` (CONTRACTS §12.1, §12.3) | done (#35) |
| FE-8 | Frontender | `t` / `h` keys and buttons, `?` overlay (CONTRACTS §12.4) | done (#34) |
| BE-20 | Backender | Curated nuclei "exposure" templates only where automation is allowed; every hit is manually confirmed | done (#42) |
| BE-25 | Backender | `finding new|list|evidence` (redacted evidence from the guard's flows), `program show`, `time start|stop|status|report` with €/h (CONTRACTS §6, §7, §14); findings live in `workspace/bounty/findings/` | done |
| BE-26 | Backender | `payouts sync` (own Intigriti payouts, EUR via fx; also on every full sync), `time status --json`, `time report` totals with real €/h (CONTRACTS §14, §14.1) | done |
| BE-27 | Backender | Browse-only hosts you approve per program (CDN, login): `program browse allow|remove`, candidates from your refused traffic, guard category `browse` (human, read methods by default) (CONTRACTS §3.5) | done |
| BE-29 | Backender | Access check: PostgREST writes judged by the rows they changed (`Prefer: return=representation` on B / none; `wrote` / `no-effect`), empty or tiny answers `inconclusive` instead of a false `same-as-a` (CONTRACTS §13.3) | done |
| BE-30 | Backender | Scope guard: auto-allow a page's static assets (script, style, image, font, …) for your own browser when the referring page is in scope or an approved browse host; category `asset`, no identification headers, browse bucket (CONTRACTS §3.6) | done |
| BE-31 | Backender | Scope guard: two lanes. Your own (human) traffic to an unrelated third party (registrable domain matches no scope host, not an IP) passes any method as category `third-party`; same-organisation hosts and `scope.out` stay refused; tools and Claude unchanged; hidden from `flows` (CONTRACTS §3.7) | done |
| BE-32 | Backender | Scope guard: your own (human) in-scope traffic gets its own bucket that may burst 20 requests (page loads no longer queue), same average rps; tools and Claude stay strictly spaced (CONTRACTS §3.1 step 6) | done |
| BE-37 | Backender + Frontender | Access check session setup: `ac session a\|b --from-flows --identify TEXT` takes the session from your newest request whose answer shows TEXT (app: `a` / `b`, "Latest", identifier remembered per program); pastes accept `Name: value` lines, "Copy as cURL" (bash, cmd, PowerShell) and raw requests, keeping only session headers; B's session marked `expired?` when a replay as B gets 401 or a login redirect (CONTRACTS §13.1, §13.3, §13.4) | done |
| BE-39 | Backender + Frontender | Scope gaps on any program: one scope parser (`guard_policy.compile_entry` / `named_hosts`) for recon, bounty-map and the guard (`x.com/*`, `x.com/path/*`, typed wildcards with path/port, URLs with port, trailing dots); suggestions from scope notes/rules text (on sync), sibling redirects, your pages' refused same-org calls and `recon js` config scripts; `program scope approve\|reject` (human only), stored in `browse.json` `scope`, in the guard snapshot, logged to history.jsonl, `review` after a re-sync; look-here scope gaps with `a`/`d` (CONTRACTS §2, §2.2, §3.1, §5, §10) | done |
| BE-38 | Backender | Reverse engineering as a standard check: `recon js` (scripts from the flows, webpack chunk maps incl. `8e3` keys, source maps rebuilt under `js/<host>/src/`, never-visited routes, sinks, through the guard as `tool:bounty-js` or `claude`); vendored `reverse-engineering` skill in hunter with the web bug bounty workflow; RE required in hunter/CLAUDE.md (CONTRACTS §10.7). Look-here count in `js_never_visited`, not yet shown by the app (FE) | done |
| BE-33 | Backender | Scope guard: upstream keep-alive. Each request no longer opens its own connection (forced `Connection: close` gone); connections are reused per host, never across hosts sharing an IP, still pinned to the checked address; a kept connection whose address the reloaded profile refuses isn't reused (CONTRACTS §3.1) | done |
| BE-35 | Backender | Burp MCP redacting proxy for the copilot (`host/burp_redact_mcp.py`, stdio → Burp's SSE): cookies, auth/CSRF headers, token-ish params and JWTs redacted in every tool result, fail closed; send/config tools dropped; `hunter/.mcp.json` points at it (CONTRACTS §12.2) | done |
| BE-36 | Backender | Guard refusals visible from curl's output alone: refusal body starts `bounty-guard REFUSED (<reason>): this response is from the scope guard, not the target` (status 403 kept); `bounty-run` prints a stderr `bounty-guard: REFUSED …` line per refusal of its run and a count (CONTRACTS §3.2, §6) | done |
| BE-28 | Backender | Upstream connection failures (TLS verify, connect refused) aren't in the flow log: log them with the error (found in BE-27); covered by BE-40 (`guard_error` + `error` in the flow log) | done |
| BE-40 | Backender | `recon js` follows ES modules / Vite / Module Federation (import/export from, `import()`, `new URL(…, import.meta.url)`, Vite preload deps, modulepreload and module scripts in each host's start page, `remoteEntry.js` remotes in scope); guard-made errors (dns, connect, tls) carry `X-Bounty-Guard: error; reason=…` and a `bounty-guard ERROR` body line, are logged (`guard_error`) and printed by `bounty-run`, and a mapped host only the guard answered for is dead, not a live 502 (CONTRACTS §3.2, §5, §6, §10.2, §10.7) | done |
| BE-41 | Backender + Frontender | Your browser queues instead of being refused: human traffic waits up to 60 s for a rate-limit slot in every bucket (tools/Claude keep 10 s); the guard counts your rate-limited/guard-error drops (`drops` in guard status) and the app shows `N dropped` + a guard-line note; scope gaps ordered redirect → quoted → call → js, vendor/backend words in the program's text as evidence (`clerk.x.com` ← "provided through Clerk"); after `a`/`d` the host is named in bold and the selection stays on the next gap (CONTRACTS §2.2, §3.1, §9.1) | done |
| BE-42 | Backender | `recon js` incremental: per-host manifest `js/.manifests/<host>.json` (URL → sha256, ETag/Last-Modified, status); a re-run reuses files on disk and remembered 404s, re-checks only entry points (start pages, seed/page scripts, remoteEntry) with a conditional GET, fetches only new URLs; `<script>.map` probing stops after 5 misses in a row per host and stays off until an entry script changes; `--host H` (in scope, repeatable, keeps the other hosts' results), `--refresh`; bot-protected hosts: scripts/source maps your browser loaded taken from the guard's flow store (`bounty-ac js-flows`, JS content types and real maps only, redacted with the shared `redact_core`, `source: flows`), the rest listed as `blocked` (CONTRACTS §10.7) | done |
| BE-43 | Backender | `bounty-run --actor claude --as a\|b [--write] -- <cmd>`: the guard injects that test account's session headers (Cookie, Authorization, X-…-Token, as `parse_session` keeps them) from your newest request as that account (the `--from-flows` identifier, following refreshed JWTs by `sub`), else its stored `ac session`; values only in root and the guard, answers redacted (`redact_core` + the injected values); GET/HEAD/OPTIONS unless `--write`; flow-log actor `claude as a[ write]` + `as_source`; no session → `as-no-session` refusal; hunter settings: ask (CONTRACTS §3.8, §6, §12.2) | done |
| BE-44 | Backender | fix `bounty-run --as` session pick: account subs from JWTs in the identified request's headers incl. cookies (`__session`); Authorization/X-…-Token from the newest same-sub request (target host, then registrable domain, then any), Cookie/CSRF from the identified or a later request of the account, one source per header; other sub or other account's session never used; any method identifies; one browser with both accounts: sub decides, identified request with a token first, other-sub JWT cookies dropped, same sub for A and B refused; `ac session --from-flows` stores the same merged session; bounty-run prints each header's source (names, hosts, times; CONTRACTS §3.8) | done |
| BE-45 | Backender | `bounty-run --as` with renewed tokens: JWTs harvested from your 2xx JSON answers (`jwt`/`access_token`/`id_token`/`token`), used only unexpired (exp > now + 5 s), for the account's sub, toward hosts (or their registrable domain) the account sent a Bearer to, newest first; re-picked per request in the guard (grant tokens + the guard's in-memory harvest) so long runs follow renewals; `--identify` resolves subs from JSON (multi-session lists, JWT claims, ids linked to a token's sub/sid) or takes the sub itself, several subs refused, subs stored with the session; source line `Authorization ← renewed token via <host> <time>`, flow log `as_source: renewed` (CONTRACTS §3.8) | done |
| BE-57 | Architect | An API key per test account for `bounty-run --as`: `ac key a\|b --host H` (or `x` in the access check) with exact in-scope hosts; the guard sends it alone there, over https, never after a redirect elsewhere, and redacts it; `X-API-Key`, `X-…-Token` or `X-…-Session` only (user decision 2026-12-29; CONTRACTS §3.8, §13.1) | done |
| BE-67 | Architect | `ac key` for APIs that take `Authorization`: `--bearer` for one key, `--basic` for an ID and a secret (or the choice in the `x` dialog). Same rules as BE-57; injected values are now also found URL-, JSON- or HTML-escaped in answers (user decision 2026-12-31; hunter N26, N39; CONTRACTS §3.8, §13.1) | done |
| BE-46 | Backender | `recon js` picks seed scripts and flow-store bodies by the scope now (host, path, port), not the logged category, so scripts loaded as page assets count once their host is approved; `--host` with no scripts in the flows says so (exit 1); scope gaps also come from URLs in ordinary scripts saved from in-scope hosts, ranked last, with an excerpt (CONTRACTS §2.2, §10.7) | done |
| BE-47 | Architect | `bug-hunting` skill in hunter, vendored from Claude-BugHunter (50 web classes, cuts in VENDORED.md) and required in hunter/CLAUDE.md: index by signal, per-target `bug-classes.md` log, validation gate before a finding (CONTRACTS §12.2) | done |
| BE-48 | Architect | Refresh survives any scope value: one program's `api.x[-sandbox].com` (read as IPv6, `ValueError`) aborted every `programs sync` since BE-39. It is a `PolicyError` now (the guard still refuses such a profile), a failed suggestion scan is recorded per program, and new activities / detail checks are saved only after the profile, so an aborted sync loses nothing | done |
| BE-49 | Architect | A program whose `scope.in` is all prose can get its first approved host: `program scope` lists and decides from the profile without needing an enforceable entry (the guard still does), `approve` says when the guard still refuses the program, `rank` shows such programs with a `scope-gap` flag instead of hiding them | done |
| BE-58 | Architect | The access check tells A from B reliably: an identifier counts only as a whole word (`alice` ≠ `alicex`, so `--as a` can't take B's request), a cookie both browsers share no longer hides B's requests or A's candidates, an answer showing both decides nothing, and a refusal says why (hunter N23, N24) | done |
| BE-50 | Architect | An out-of-scope wildcard with a path (`www.x.com/api/v1/projects/*`, `*/p2p/*`) excludes that path instead of the whole host (user decision 2026-12-27; SimScale, Driessen, Monzo). Never less than the literal pattern: `/api*` covers `/api-v2`, `*/p2p/*` matches at any depth, `wss://` exclusions count | done |
| BE-51 | Architect | A host the text names both whole and with a path is suggested whole (`www.simscale.com`, not `/dashboard/api_keys`); `program scope` reads the text fresh, so a tool update applies without a sync | done |
| BE-52 | Architect | `program use` checks the profile with your approved hosts, as the guard loads it: a program whose only enforceable entries are approvals (SimScale) can be activated (completes BE-49) | done |
| BE-53 | Architect | `program scope except URL`: you open one path inside a path exclusion whose own note allows it (SimScale: your account under `/api/v1/projects/`; user decision 2026-12-27). Human only, strict path matching, closes by itself when the program changes the exclusion or its note (CONTRACTS §2.3) | done |
| BE-54 | Architect | `host/bounty burp`: passes the installed MCP extension to Burp (own options file, so the guard's proxy settings can't be lost with it), says when an open Burp has no MCP extension, refuses to start while Burp's updater runs, names a leftover Burp Browser | done |
| BE-55 | Architect | `recon js` also reads scripts your browser already loaded from approved browse-only hosts, out of the guard's store; it never requests those hosts (CONTRACTS §10.7) | done |
| BE-56 | Architect | `flows export` is human only: it copies raw requests with session values to the Mac, and the copilot's `flows` allow rule covered it | done |
| BE-59 | Architect | `program page`: the whole program page for the copilot. The API leaves out exclusions, known issues, FAQ and activity, so `p` in the app stores a pasted copy with its date; the command, `program show` and the program's row say what's missing or older than the current rules (hunter N21, CONTRACTS §2.4) | done |
| BE-60 | Architect | `finding evidence` hides secret-looking fields in every text body, not only in small JSON objects and forms: lists, bodies over 20 KB, streams, scripts, HTML and multipart stayed readable (hunter N31). The report checker also sees `-b'…'`, `--oauth2-bearer` and Python cookies, and is fast on long values (CONTRACTS §7) | done |
| BE-62 | Architect | `⌘L` in the program page dialog loads a public program's page: one read per key press, no login, without researchers' names. Its numbers (received, accepted, average payout, new per day) are fields for ranking (hunter N33, user decision 2026-12-30, CONTRACTS §2.4) | done |
| BE-63 | Architect | A program that keeps opening and closing shows it: flag `on-off` in the ranking (3 or more reopenings in 60 days, the total stays the same), and `program page` starts with the status at the last sync, since when, and the reopenings (hunter suggestion 2026-12-30, CONTRACTS §2.4, §4) | done |
| FE-11 | Frontender | Approve browse-only hosts from the app: candidates in the refusals panel (`R`), one key to approve (read) or approve for any method (§3.5) | todo |
| FE-12 | Frontender | Guide screen (`w`, mode bar): the bounty workflow as static, scannable stages 0–7 with keys, copyable commands and what's not built yet | done |
| BE-64 | Architect | `recon js` also reads the scripts named in pages that were read without them (curl): `bounty-ac js-flows` prints those script URLs from the guard's flow store, never the page's text, and they become seeds (hunter N35, CONTRACTS §10.7) | done |
| BE-65 | Architect | Identification rules that programs write by hand (`<your-username>`, a header name alone, "Not applicable", "please add … to your User Agent") become templates the guard knows, at every sync and for kept rules too; the guard is unchanged and still refuses what it can't map (hunter N36, CONTRACTS §3.1 step 7) | done |
| BE-73 | Architect | Reading a program's text better (first real HackerOne program): app names, reading links and hosts under an "out of scope" heading are no suggestions; loading says which hosts the page puts out of scope but the guard opens; a tool ban listed under "Disqualifiers" or "Prohibited" counts; test account rules are noted | done |
| BE-66 | Architect | `n` loads one Bugcrowd program by its link through Bugcrowd's official API: scope, rules and page as a normal profile for the guard, recon, findings and Claude, with your Bugcrowd username in its headers. Not synced or ranked (hunter N37, user decision 2026-12-30, ADR 014, CONTRACTS §2.5) | done |
| BE-76 | Architect | A time zone cookie, equal in both browsers, made B's new login look like A's: `b` took an older login without a word, and B's requests were listed as A's. A time zone no longer counts as a login; the app and `ac session` say how old the request is and what to open, and `ac status` and the chip keep its host and time. A login that can't be told apart from the other account's (a shared login host) is marked as maybe theirs (hunter, CONTRACTS §13.1, §13.2, §13.4) | done |
| BE-81 | Architect | A host the scope list gives only as `http://…` becomes a scope suggestion for its https side, which the guard refuses until you approve it (`a` in `l`; user decision 2027-01-02, CONTRACTS §2.2) | done |
| BE-80 | Architect | `recon js` also finds scripts a page lists or imports in its own inline script (same host check, `.js`/`.mjs` only). One broken address in a target's script no longer ends the run, and a hostile `import` list no longer stalls it (hunter suggestion 2027-01-02, CONTRACTS §10.7) | done |
| BE-77 | Architect | "No scanners" in the `n` dialog, `--no-scanners` in the CLI: for rules that ban scanning but not testing by hand. Every `tool:*` stays refused, Claude's single approved commands pass; a page's ban still stops both until you say so (user decision 2027-01-01, CONTRACTS §2.1, §2.5, §3.1) | done |
| BE-78 | Architect | The key in the path of an invitation, reset or other one-time link is hidden in `flows`, `guard status`, evidence files and the access-check lists, and stops the report check; answers to Claude's own requests keep it (hunter suggestion 2027-01-01, CONTRACTS §5). Also: a long row of digits after a hook word no longer slows the masking down | done |
| BE-68 | Architect | `n` also adds a manual target: name, scope, speed, header, who allowed it, end date, permission file; it asks before replacing one. `manual add` is human only now and refuses a scope line the guard would skip, instead of dropping it (hunter N38; CONTRACTS §2.1, §11.3) | done |
| BE-69 | Architect | An app in a Bugcrowd program's scope opens nothing: its package name (`com.example.app`) was read as a host name, which may be a stranger's, and its link as a page to open (hunter N42, CONTRACTS §2.5) | done |
| BE-74 | Architect | No login values in addresses Claude reads: `flows`, `guard status`, scope suggestions and refusal lines are masked; signed links (`sig`, `signature`, `ticket`, `…token`) and keys in hook addresses are masked everywhere, the report check finds them | done |
| BE-75 | Architect | The refusal page names the refused host and, after a redirect, the site that sent your browser there | done |
| BE-70 | Architect | `n` also loads one HackerOne program by its link through HackerOne's official API, as a normal profile with your HackerOne username in its headers. Two more rule wordings are read on both platforms: "no automated …" as a ban and "qps" as a rate (hunter N41, ADR 014, CONTRACTS §2.6) | done |
| FE-13 | Architect | Key dialog: the ID is readable while the secret stays hidden, and an account's key shows when it was set, so a wrong or old key is noticed in the app (hunter N40, CONTRACTS §13.4) | done |
| BE-71 | Architect | `pack_report.py --platform`: a report is split for Bugcrowd's form (one description, its template's headings, 25,000 characters at most) or HackerOne's (description and impact), not only for Intigriti's; the default comes from the program's handle (hunter N43) | done |
| BE-72 | Architect | `pack_report.py` stops when a Bugcrowd or HackerOne report has no picture or video of the attack (`--no-picture` goes on without one); the report skill says which views to capture and to cover keys in them | done |
| BE-79 | Architect | The report skill follows HackerOne's article on writing reports: title in 140 characters (`pack_report.py` gives a hint above that, no stop), steps for somebody new to the app, requests as text, keep it short, two CVSS hints (hunter suggestion 2027-01-01) | done |
| BE-82 | Architect | `recon js` copies your browser's scripts to the container's `/tmp` (the 64 MB `/dev/shm` ran full), only those of `--host`, and sends nothing when that fails; `--as` names a full drive (reported from a hunt, CONTRACTS §10.7) | done |
| BE-83 | Architect | `recon js` starts in seconds to a minute instead of many: a script your browser loaded again and again is cleaned once (the newest load) before it is copied | done |
| BE-61 | Architect | Program list: a program Intigriti no longer lists is marked closed instead of staying open for good, a failed sync says why (hunter N29); `Enter` explains accepted-only pages before opening them (N30); a suggested host the wildcard entry doesn't cover is marked (N27) (CONTRACTS §2, §2.2) | done |
| BE-21b | Backender | Application state + `apply-state` + auto-accept on access-granted (CONTRACTS §11.1) | done (#31) |
| BE-14b | Backender | Sync hygiene: snapshots only on change, needs-join re-check daily (§11.2) | done (#31) |
| BE-23 | Backender | Manual handles in the Tauri commands + `bounty_manual_list` + `program-closed`/`program-reopened` kinds (§10.5, §11.3) | done (#31) |
| FE-7 | Frontender | `a` key application state in the join list, Manual targets section, `?` shortcut overlay (§11) | done (#30) |
| OPS-5 | DevOps | `make app-install` copies the built app to /Applications; `.DS_Store` ignored | done (#29) |
| BE-22 | Backender | Manual targets: `host/bounty manual add`, `legal_basis: authorization`, excluded from sync/rank/changes (CONTRACTS §2.1, ADR 010) | done (#27) |

## Later (in rough order, re-planned after each hunting session)

| Id | Owner | Task |
|---|---|---|
| BE-8 | Backender | Recon pipeline per program (passive first), diff of new hosts between runs (largely covered by BE-18: passive recon, `new` hosts since the baseline) |
| BE-9 | Backender | Findings: `finding new` from flow ids, report draft with AI-usage section, export for Intigriti |
| BE-10 | Backender | Ranking feedback: hours and outcomes vs. rank report |
| FE-1 | Frontender | Bug bounty screens, keyboard-first: Programs (ranked table, done in FE-2), Program, Flows, Findings; `docs/design.md` Bug bounty section first (Architect) |
| OPS-3 | DevOps | `.ovpn` files in SOPS; Lab container decrypts into tmpfs at connect |
| BE-11 | Backender | SOCKS path with IP scope for non-HTTP tools where a program allows it |
| – | – | Other platforms; Lithuanian programs (ADR 008 `lt-article-25`); Analyze mode |
