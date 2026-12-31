# ADR 014: Bugcrowd and HackerOne programs, one at a time through their Hacker APIs

**Status:** accepted. **Date:** 2026-12-30; HackerOne added 2026-12-31. Adds to ADR 009 (Intigriti stays the only synced and ranked platform).

**Context.** The guard works for any profile with a scope and rules, but only Intigriti programs could get one without
typing it. Bugcrowd released an official Hacker API (December 2026, personal token) that returns a program's scope,
brief and announcements. Its website terms forbid copying the site, so its pages are not an option.

**Decision.** `program load LINK` (`n` in the app) reads one program per key press through the API and writes a normal
profile (CONTRACTS §2.5). Human only. No background sync, ranking, change feed or notifications for it.
- Only a value the guard's own parser accepts as a host, URL, wildcard or range becomes scope. Text never does.
- Bugcrowd has no fields for headers, rate or tools, so they are read from the page's sentences. Every rule found is
  shown with its sentence, and so is every line that looks like a rule but couldn't be read.
- The guard gets the username of the program's own platform, never the other one's.

**Consequences.** + Same guard, recon, findings and copilot on a second platform. − Rules read from prose can be missed
or too strict (a ban on scanners stops every tool, Claude included), so the user reads the page before testing.
− A profile is as old as its last load. YesWeHack can follow once its API terms are known.

**HackerOne (2026-12-31).** Same way, same limits (CONTRACTS §2.6). Its API names each asset's kind, so an app ID or a repository is
never guessed to be a host; its rules are prose too.
