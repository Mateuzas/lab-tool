# Vendored: Claude-BugHunter (BE-47)

- Repo: https://github.com/elementalsouls/Claude-BugHunter
- Commit: `b33858bbaccb43c0ce6bbfe05230be3f0ba8b808` (2026-12-26), version 2.1.1. MIT (`LICENSE`, unchanged).
- Taken: 50 of its 88 skills, each `skills/<name>/SKILL.md` → `references/<name>.md`.
- `SKILL.md` (index, rules, workflow) is ours. Its rules and `hunter/CLAUDE.md` override the references.
- How it was checked: hidden characters, HTML comments, encoded blobs, agent-directed text and link hosts
  were scanned in all 50 files (nothing found); every hit for installs, brute force, WAF evasion, DoS,
  destructive or data-dumping steps was read, and cut where it broke our rules. The files were **not**
  each read end to end. What limits a bad line is the rest of hunter: every target command asks the
  user, and the guard enforces scope and rate.

Not installed as a plugin: that would add an autopilot command, a HackerOne MCP server and 38 more
skills, and its text could change under us.

## Cut (marked `[kali-lab: removed: …]` in the files, except single lines)

| File | What |
|---|---|
| hunt-jwt-crypto | "do not stop" sequence that ends in deleting a user |
| hunt-sqli | sqlmap database dumps |
| hunt-nosqli | Redis `flushall`, webshell via `CONFIG SET`, bulk extraction |
| hunt-grpc, hunt-xxe, hunt-cache-poison | DoS: rapid reset, entity expansion, cached errors |
| hunt-race-condition, hunt-mfa-bypass, hunt-ato, hunt-graphql, hunt-auth-bypass | PIN, OTP, reset-code, security-answer and password brute force |
| hunt-xss, hunt-sqli, hunt-xxe, hunt-rce, hunt-cache-poison, hunt-graphql, hunt-api-misconfig, hunt-idor | WAF and rate-limit evasion, IP rotation, a `DROP TABLE` payload |
| hunt-ssti, hunt-rce, hunt-springboot, hunt-laravel, hunt-deserialization | command execution as first probe, cron backdoor, webshell write, exploit downloads |
| hunt-cloud-misconfig | using obtained cloud credentials, covert exfiltration, telemetry flooding |
| hunt-websocket | upgrade smuggling (the guard re-parses HTTP; it can also hit other users) |
| several | install commands (pip, npm, brew, git clone, docker run); placeholder tokens reworded so the secret scan stays strict |

## Not taken

- Against our rules: hunt-brute-force, hunt-captcha-bypass, redteam-mindset, security-arsenal (evasion payloads).
- Can't work through the guard: hunt-http-smuggling.
- Not web program work: Okta, M365, VPN, vCenter, SharePoint, NTLM, LDAP, Kubernetes, CI/CD, TLS/DNS, cloud
  IAM, supply chain, OSINT, APK/iOS, web3, incident detection.
- Covered here already: bug-bounty, bb-local-toolkit, bb-methodology, web2-recon, recon-scope-triage,
  hunt-dispatch (our index), report-writing, bugcrowd-reporting, redteam-report-template,
  evidence-hygiene (`finding new|evidence`), and the rest.
- Commands, hooks, installers, MCP servers, scripts.
