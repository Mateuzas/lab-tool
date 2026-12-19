# Vendored: reverse-engineering skill (BE-38)

hunter can't search the web or install anything, so the skill lives in the repo. Every vendored
file was read in full before it was added. hunter/CLAUDE.md overrides anything in here.

## Source 1: EncidXVII/claude-reverse-engineering-skill

- Repo: https://github.com/EncidXVII/claude-reverse-engineering-skill
- Commit: `c80130dcb4ddbeb9f663352ff86ad72dd2d29c2a` (2026-12-11), skill version 2.2.11
- License: Apache-2.0 (`LICENSE` in this folder, unchanged). Files modified here carry
  `[kali-lab: removed …]` notes where text was cut, as Apache-2.0 §4(b) asks.
- Taken: `skills/reverse-engineering/` → `SKILL.md`, `assets/findings-template.md`,
  `references/*.md` (except the two below), `scripts/triage.py`, `scripts/app_inspect.py`,
  `scripts/extract_endpoints.py` (stdlib only, read-only: no network, no subprocess, no writes).
- Not taken: the repo's README, evals, tests, CI, plugin manifest and images (not part of the skill).

Removed or changed (why: installs or downloads tools, sends traffic outside the guard, or adds an
executable dependency that's out of the current web scope):

| What | Why |
|---|---|
| `scripts/check_tools.py` and SKILL.md workflow step 1 that runs it | prints install commands (pip/apt/brew), runs tools to probe versions |
| `scripts/ghidra/DecompileExport.java`, `scripts/ghidra/decompile_export.py`, the SKILL.md step 6 recipe and their mentions in native-binaries.md, diffing.md, triage.py | need Ghidra + a JDK: an executable dependency; binaries aren't in the current web scope |
| `references/tools.md` | install matrix (pip/cargo/apt/brew/dotnet/npx), tells the agent to web-search install methods |
| `references/mcp-servers.md` and SKILL.md step 4 / routing row | decompiler MCP bridges with install steps (`npx rea-agents setup`, `uv tool install`, `cargo install`) |
| js-electron-wasm.md `npx prettier`, `npx js-beautify`, `npx source-map-explorer`, `npx @electron/asar`; the same hint in triage.py | npx downloads and runs packages |
| web-apis-protocols.md interception setup (mitmproxy/CA install/device proxy), certificate-pinning bypass, curl replay | a second proxy and direct requests bypass the guard; replaced by pointers to flows, Burp history and `bounty-run --actor claude` |
| malware-analysis.md "look the hash up in threat-intel services", `check_tools.py --task malware` | network lookups from hunter; tool detection script removed |
| native-binaries.md "install the rz-ghidra plugin", "gtimeout via Homebrew" | install instructions |
| firmware-embedded.md "(download)" vendor firmware | downloading from hunter |
| triage.py next step "osv-scanner, govulncheck, cargo-audit" | those tools query online databases |

Added: SKILL.md workflow step 1 (web bug bounty first), `references/web-bug-bounty.md` (our
tooling: `recon js`, the rebuilt tree, never-visited routes, sinks, recording what was checked),
`references/src-hunter-methodology.md` (below), this file. No prompt-injection-like text was found.

## Source 2: zhaoxuya520/reverse-skill (methodology only, nothing installed)

- Repo: https://github.com/zhaoxuya520/reverse-skill, commit `b972ad0e90f26d8f044828f004da22a4a585da12`
  (2026-11-14). License: MIT (repo: zhaoxuya520; `skills/pentest-tools/src-hunter/`: MyuriKanao).
- Read: `skills/pentest-tools/src-hunter/references/methodology/04-control-gap-hunting.md`,
  `references/playbooks/{logic-flaws,arbitrary-x-authz,info-disclosure,ssrf-cache-host}.md`.
- **Summarised in our own words, not copied** (`references/src-hunter-methodology.md`, credited,
  MIT notice included). MIT would allow a copy. A summary was chosen anyway: the files are Chinese
  and most of their text is payload libraries and techniques our rules forbid (SMS-code brute
  force, credential stuffing, 50+ parallel requests, deleting files to prove a bug, CDN origin/WAF
  bypass, using leaked cloud credentials and evading CloudTrail, Kubernetes escape, shared-cache
  poisoning, public out-of-band services). After stripping those, only the methodology was left.
- Never fetched or installed: its Burp MCP build that sends requests, tool downloaders, Docker
  setup, the EDR-bypass module, everything else in the repo (633 files).

## Considered, not added

binaries aren't in current web scope; each adds an executable dependency:

- GhidraMCP (LaurieWired), IDA MCP (Hex-Rays official, mrexodia/ida-pro-mcp), Binary Ninja MCP,
  x64dbg MCP, other decompiler/debugger MCP bridges
- `morluto/rea` (npx engine: `npx rea-agents setup`)
- `r00tedbrain` RE tooling
- SpecterOps RE tooling

Revisit if a program's scope includes desktop or mobile binaries.
