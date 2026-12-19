# Control-gap methodology for web targets

A summary in our own words, in English, of the methodology in **src-hunter** by MyuriKanao (MIT),
as shipped inside `zhaoxuya520/reverse-skill` at commit `b972ad0e90f26d8f044828f004da22a4a585da12`:
`references/methodology/04-control-gap-hunting.md` and the playbooks `logic-flaws`,
`arbitrary-x-authz`, `info-disclosure` and `ssrf-cache-host`. It isn't a verbatim copy. The
originals are in Chinese and mix methodology with payload libraries, brute force, credential
stuffing, DoS-level concurrency, destructive probes, CDN/WAF origin bypass and cloud-credential
abuse, none of which our rules allow. Only the methodology is kept here (see VENDORED.md).
The MIT notice is at the end.

Our rules override everything here: hunter/CLAUDE.md, the program's rules, the guard. Test
accounts only. One approved request at a time, at the program's rate. Stop and tell the user when a
response holds another real person's data.

## 1. The control-gap loop

For each endpoint (from flows, Burp history, `recon js`): classify it, list the controls that kind
of operation must have, then design one probe per control. A probe sends the request **without**
satisfying that control. An answer of "success" means the control is missing.

| Endpoint looks like | Kind |
|---|---|
| POST/PUT/PATCH/DELETE + resource id | data change |
| GET + one id (`/orders/{id}`) | data read |
| `export`, `download`, `batch`, `list?pageSize=` | bulk |
| `role`, `permission`, `grant`, `invite` | privilege change |
| `pay`, `refund`, `transfer`, `balance`, `coupon` | money |
| takes a URL (`url=`, `callback=`, `import=`, webhook) | server-side fetch |
| multipart upload | file upload |
| `file`, `path`, `filename` | file read/delete |
| `/login`, `/reset`, `/verify`, OTP, SSO callback | authentication |

| Kind | Controls to probe (one at a time) |
|---|---|
| data change | authentication (drop the session), ownership (A on B's id), input integrity (extra fields like `role`, `is_admin`, `owner_id`), type/length validation |
| data read | ownership (A reads B), unauthenticated read, batch ids (`ids=1,2`), field selection (`fields=*`, GraphQL) |
| bulk | scope of the export (date range, tenant filter), whose objects are exported |
| privilege change | can a normal user call it; can it grant to itself; can a lower admin grant a higher role |
| money | server recomputes price/amount; idempotency of callbacks; replay. Stop at "order created with the wrong amount"; never complete a payment |
| server-side fetch | does it fetch at all (a URL the user controls, agreed with the user first); internal addresses; redirects followed; schemes |
| upload | extension/content-type trust; path in the filename; where it is served from |
| file read/delete | path normalisation (`../`), absolute paths. Prove delete on your own test file only |
| authentication | step skipping in multi-step flows, codes bound to the right user, codes reused, `username` taken from the request instead of the session |

**First five minutes on a new feature:** capture one full request; replay without the session;
change one id to the other test account's; change one field the client shouldn't control
(`price`, `role`, `status`, `userId`); add one odd value (duplicate parameter, null, array). Go
deeper only where one of these changes the answer.

**Often missed:** delete endpoints, batch parameters, export ranges, HEAD/OPTIONS or
`X-HTTP-Method-Override` slipping past method-based checks, internal endpoints only the mobile
app or the JS bundle mentions, WebSocket/SSE, nested GraphQL fields, logout/redirect parameters,
unsigned third-party callbacks.

**Reporting:** a table of expected control / does it hold here / evidence makes the gap obvious
to triage.

## 2. Authorization dimensions ("arbitrary X")

IDOR is A reaching B's object inside the same role. The bigger class is A calling an operation
meant for another *role* (reviewer, admin, system). Kinds, roughly by typical impact:

- **arbitrary account / login:** tokens issued without the password (empty or missing password
  field, a client-side signature the server trusts, an SSO callback trusting `username`, a
  one-click login token not bound to the phone/email in the request, JWT `alg`/`kid` confusion,
  identity read from a cookie or header like `X-User-Id`). Prove only between your own two test
  accounts.
- **arbitrary registration:** invite/email-domain/phone checks skipped by dropping a field or
  adding `role`/`is_admin` at sign-up. Use the hunter's own addresses, never the company's domain.
- **arbitrary operation:** approve/publish/refund/ban/issue endpoints callable by a normal user
  (approving your own request is the classic). Clues: `admin`/`manage`/`system` in the path, an
  audit/status field, admin-only UI the JS hides but the API doesn't check. Prove with your own
  objects and stop at "the API accepted it"; never trigger real money, mass actions, global
  settings, announcements or email templates.
- **arbitrary change / view / delete:** system-level writes, whole-table exports or global
  search reachable by a normal user; deletes proven only on your own test accounts' objects.
- **role fields (mass assignment):** add role-like fields to profile/sign-up updates, then check
  admin-only endpoints with that account.

**Protocol:** for each write/approve endpoint, call it as A (baseline), as A on B's object, as A on
an endpoint for a higher role, and with no session. kali-lab's `ac replay` (the user's tool) covers
A-vs-B and no-session; suggest it.

**Where endpoints come from, best first:** the JS bundle (`recon js`), API docs (Swagger/OpenAPI),
the mobile app, robots/sitemap, error pages. Archive sites and code search are outside the guard:
ask the user, never fetch them from hunter.

**Reading answers:** 200 with data → test authorization now; 200 with a business error → the route
exists, adjust parameters; 401/403 → expected; 405 → try the method the frontend uses; 500 → read
the error for internal names. Never treat a guard refusal as a 403.

## 3. Logic flaws

- **Password reset:** the reset link built from the Host / X-Forwarded-Host header; codes not tied
  to the account; steps skippable; the account taken from a request field. Only on your own test
  accounts, with mail going to your own inbox.
- **OTP/captcha:** reusable codes, codes echoed in responses, the check only enforced client-side,
  the field accepted when removed. No brute force against real accounts, ever.
- **Payment/orders:** prices and totals recomputed server-side? quantity 0/negative, coupon reuse
  or stacking, callback replay. Stop before any real payment or shipment.
- **Race conditions:** limited-use actions (coupon, invite, vote) sent a few times in parallel can
  show a missing lock. Keep it to a handful of requests within the program rate and only if the
  rules allow automation; never load-test.
- **Evidence:** baseline as A, the same request on B's object, the result; personal data masked.

## 4. Information disclosure

- Version control and backups (`.git/`, `.svn/`, archive or SQL backups), config files, debug and
  actuator endpoints, logs, admin consoles, public buckets. kali-lab's curated exposure checks
  (`host/bounty recon exposures`, the user's) cover the common files at the program rate. No
  wordlist scanning from hunter.
- Front-end leads: source maps, API docs, keys and internal hostnames in the bundle (`recon js`).
- Credentials found are proven by their existence (masked, a hash as fingerprint), **never used**:
  no logging in, no API calls with them, no database connections, no messages sent.
- Mask everything in the report; keep any downloaded source locally and delete it after the report.

## 5. SSRF, Host header, cache

- **SSRF candidates:** URL parameters, webhooks, importers, PDF/image renderers, link previews.
  First establish that the server fetches at all (a URL the user controls and agrees to, since
  out-of-band services are outside the guard). Internal and metadata addresses: prove reachability
  only, never use credentials obtained, never touch services that write (Redis, admin APIs), test
  one or two addresses, not ranges.
- **Host header:** check whether `Host`/`X-Forwarded-Host` ends up in links (password reset,
  redirects, canonical URLs). Only with your own account and inbox.
- **Cache:** poisoning via unkeyed headers and cache deception via static-looking suffixes
  (`/account/x.css`). Prove on a cache key only you use (a unique cache-buster); never poison a
  shared entry other users would get.

---

src-hunter: MIT License, Copyright (c) 2026 MyuriKanao. reverse-skill: MIT License, Copyright (c)
2026 zhaoxuya520. Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in the Software without
restriction, including without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the
Software is furnished to do so, subject to the following conditions: The above copyright notice
and this permission notice shall be included in all copies or substantial portions of the
Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE
AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT
OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
