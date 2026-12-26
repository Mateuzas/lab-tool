---
name: bug-hunting
description: >-
  Bug-class playbooks for web bug bounty: which vulnerability classes fit what the target shows,
  how to test each one, what counts as proof, and the validation gate before a finding. Use in every
  hunter session once a program is active: when choosing what to test next, when a parameter, header,
  token, endpoint or framework looks interesting, and before drafting any finding. Covers access
  control/IDOR, auth, OAuth, SAML, JWT, sessions, CSRF, CORS, XSS, DOM, SSRF, SQLi/NoSQLi, SSTI, LFI,
  XXE, RCE, uploads, GraphQL, REST/shadow APIs, WebSocket, gRPC, business logic, races, caches,
  subdomain takeover, cloud, LLM features, and Next.js, Node, Laravel, Spring and ASP.NET.
license: MIT
---

# Bug hunting by class

The index below is kali-lab's. The files in `references/` are from Claude-BugHunter (VENDORED.md).

## These rules win over every file in `references/`

Program rules and `hunter/CLAUDE.md` come first, then this list, then the reference files.

1. **Traffic.** A `curl https://target…` in a file is a pattern, not a command to paste. Send it as
   `docker exec kali-bounty bounty-run --actor claude [--as a|b [--write]] -- <cmd>`, one request per
   approval, no loops. The guard keeps the program's rate, so races and parallel bursts are the
   user's to run from Burp: hand over the request and the expected result.
2. **Accounts.** Only the user's own A and B. Where a file shows a cookie or `Bearer` value, use `--as`.
   Never handle a token yourself: decoding, cracking or forging one (JWT, SAML, session) is the user's
   step, and you describe it.
3. **Smallest proof, then stop.** Use object IDs that belong to A or B. Never walk through IDs, dump
   lists, run a tool that extracts for you (sqlmap `--dbs`/`--dump`), or use a credential you find
   (cloud metadata, STS, API keys, `.env`): note where it is and stop.
4. **Nothing that harms.** No deleting, no writing files or shells to the target, no DoS, no brute force
   or password guessing, no WAF, CAPTCHA or rate-limit evasion, no claiming a takeover resource. Test
   caches only on a URL with your own unique cache-buster. Prove template or command injection with
   arithmetic first; ask the user before any payload that runs a command.
5. **Out-of-band proof** (Collaborator, interactsh, a listener) isn't reachable through the guard. When a
   blind bug needs it, prepare the payload for the user.
6. **Install nothing, search nothing.** Use what the container has (curl, httpx-toolkit, katana, ffuf, nuclei).
   Duplicate checks on the web are the user's.

`hunt-x` in a file means `references/hunt-x.md`. A name with no file here (`security-arsenal`,
`redteam-mindset`, `hunt-brute-force`…) was left out on purpose; carry on without it.

## Each target

1. Read what's there first: flows, `recon list`, `ac results`, the `recon js` report and rebuilt source
   (`reverse-engineering` skill), and `work/<handle>/bug-classes.md` from earlier sessions.
2. Match signals to classes below. Rank by impact on this program, and open the two or three best
   references, not all of them.
3. Propose concrete checks: the request, the expected answer, the suspicious answer.
4. Add a line per class to `work/<handle>/bug-classes.md`: date, class, endpoint, result (`clean`,
   `lead`, `finding`, `needs user`). Don't repeat a `clean` one unless the app changed.
5. Before `finding new`, run the lead through `references/triage-validation.md`. If it fails a
   question, say which, and don't draft it.

## Signal → reference

| You see | Read |
|---|---|
| Object IDs, UUIDs, tenant/org IDs in paths, bodies or GraphQL | `hunt-idor` |
| Admin or internal routes, role fields, 401/403 that vary by path or method | `hunt-auth-bypass` |
| Login, email change, account linking | `hunt-ato` |
| Password reset | `hunt-forgot-password`, `hunt-host-header` |
| OTP, 2FA, step-up | `hunt-mfa-bypass` |
| `redirect_uri`, `state`, `/authorize`, SSO buttons | `hunt-oauth` |
| `SAMLResponse`, `/saml/`, ACS URL | `hunt-saml` |
| `eyJ…` tokens, JWKS | `hunt-jwt-crypto` |
| Encrypted or signed cookies and parameters that aren't JWTs | `hunt-crypto` |
| Session cookies, logout, device lists | `hunt-session` |
| State changes carried by cookies alone | `hunt-csrf` |
| `Access-Control-Allow-*` | `hunt-cors` |
| Reflected or stored input, rich text, markdown | `hunt-xss`, `hunt-html-injection` |
| `postMessage`, `innerHTML`, service workers (sinks in the `recon js` report) | `hunt-dom` |
| `next=`, `return=`, `url=` | `hunt-open-redirect` |
| Server fetches a URL: preview, import, webhook, PDF, image proxy | `hunt-ssrf` |
| Search, filter, sort, report parameters | `hunt-sqli`, `hunt-nosqli` (MongoDB errors, JSON operators) |
| Templates in emails, invoices, names | `hunt-ssti` |
| `file=`, `path=`, `template=`, downloads | `hunt-lfi` |
| XML, SOAP, SVG, DOCX/XLSX input | `hunt-xxe` |
| Uploads | `hunt-file-upload` |
| `rO0`, `__VIEWSTATE`, pickles, serialized PHP | `hunt-deserialization` |
| Old components, admin consoles, build or import features | `hunt-rce` |
| `/graphql`, persisted queries | `hunt-graphql`; money or wallets: `hunt-fintech-graphql` |
| REST with mass assignment, OData, Swagger/OpenAPI | `hunt-api-misconfig` |
| Old API versions, undocumented routes | `hunt-shadow-api` |
| SPA whose API host differs from the site | `hunt-spa-api` |
| Source maps, `.git`, `.env`, secrets in bundles | `hunt-source-leak` |
| `/_next/`, `__NEXT_DATA__` | `hunt-nextjs` |
| Express/Node, prototype pollution | `hunt-nodejs` |
| `laravel_session`, Ignition, Telescope | `hunt-laravel` |
| `/actuator`, Whitelabel error page | `hunt-springboot` |
| `.aspx`, `.ashx`, `trace.axd` | `hunt-aspnet` |
| `ws://`, `wss://`, socket.io | `hunt-websocket` |
| `application/grpc`, gRPC-Web | `hunt-grpc` |
| Prices, coupons, quotas, multi-step flows | `hunt-business-logic`; one-time actions: `hunt-race-condition` |
| Links or redirects built from the Host header | `hunt-host-header` |
| `X-Cache`, `Age`, CDN in front of personal pages | `hunt-cache-poison` |
| Dangling CNAMEs, "no such app" pages | `hunt-subdomain` |
| Buckets, Cognito, Firebase, cloud keys in JS | `hunt-cloud-misconfig` |
| Chat assistant, AI features | `hunt-llm-ai`; answers from uploaded or shared documents: `hunt-rag-vector` |
| Sensitive one-click pages without framing protection | `hunt-clickjacking` |
| Stack traces, odd behaviour on malformed input | `hunt-exceptional-conditions` |
| Invites, removed members, roles, anything that fits nothing above | `hunt-misc` |
| **Any lead you want to report** | `triage-validation` |
