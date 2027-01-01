---
name: report-submission
description: Use when a validated bug bounty finding has to become a report or be submitted, for example when drafting or rewriting finding.md, when evidence has to be checked before it goes out, when the user asks what to submit, where the files are, or which vulnerability type or severity to pick in an Intigriti, HackerOne or Bugcrowd form, or when triage answers a submitted report.
---

# Report and submission

The reader is a triager who has never seen this feature and has a few minutes. Every sentence has to be
one they can check. You write, check and pack; **the user reads it and submits it**. The program's rules
and `hunter/CLAUDE.md` win over this file.

Whether a lead is a bug at all is decided earlier, by `references/triage-validation.md` in the
`bug-hunting` skill: it has to pass first. If the program's `ai_use` is `forbidden`, stop here, because
the user writes that report without you.

## 1. Before writing

1. Write the claim as one sentence: who the attacker is, what they control, which check is missing, and
   what they get from whom. A part you can't fill from a test you ran is missing proof, not wording.
2. Sort the facts. Only shown facts may go into the title, summary, impact or severity.

   | Fact | Where it goes |
   |---|---|
   | Shown: a request or picture proves it | anywhere |
   | Concluded, for example from reading their script | the cause, marked as a conclusion |
   | Depends on what you couldn't test (paid plan, private project) | the limits, with the steps for them to try |
   | Unknown | the limits |

3. Read the target's own docs and forum about this behaviour. If they describe it, accept it or warn
   about it, the report has to say why this case is different. If you can't say why, tell the user
   before you write on.
4. Check for duplicates where you can (docs, forum, disclosed reports) and tell the user what neither of
   you can see: private reports. A web search is the user's, with general words that don't give the bug away.
5. Write down the best reason to close this report. Answer it with evidence, or claim less.

## 2. Write `finding.md`

`../host/bounty finding new <slug> --title "…"` makes the file, `../host/bounty finding evidence <id> <flow id>…`
adds requests (full IDs, from `../host/bounty flows --json`). In the front matter, fill in `asset`,
`endpoint` and `type`, and put the full CVSS 3.1 vector in `cvss`.

- **Title**: the kind of bug, the page or feature, and what the attacker gets from whom, in 140 characters or less.
- **Summary**: who, what and the result, in a few sentences that make sense on their own. The first one
  finishes "as an attacker I could …" with something that was really done in the test.
- **Steps to reproduce**: for somebody who has never used the app. Two named accounts and a clean start: the
  link to sign up, and the menus to click besides the direct link. One action per step, the exact request as
  text they can copy (not only in a picture or the zip) with `<PLACEHOLDERS>`, what should happen, what does
  happen. Include the control: the same thing without the attack, or the direct request that is refused.
  Steps with code blocks get bold numbers (`**1.**`), because a list may start again at 1 after a block.
- **Results**, if it doesn't work every time: count every run, failures too.
- **Impact**: what the attacker gets, what they need and where they get it from, what the victim has to
  do, why this severity. The limits come last.
- **Evidence**: a table of file and what it shows. Request files go by their first 8 characters in
  backticks, others by their full name. A small script (`.py`, `.sh`) may go in. It reads its
  keys from the environment and joins them like `"Bearer " + TOKEN`; the check stops at an f-string.
- **Pictures**: Bugcrowd and HackerOne need visible proof, because request files alone read as claims. That
  is screenshots or a short recording of the normal view, the normal request being refused, the same request
  with the attack, and the result. The user takes them, so give them this list while the test accounts are
  still set up.
- **What I changed** on the target: what is restored, and what is still there.
- **Suggested fix**: the cause first.
- **AI usage**: what Claude did, and what the user did.

Keep it short: all the details needed to repeat it, and nothing else. Use plain words for what happened.
"Could potentially" and "may allow" read as "not tested".

## 3. Check it

1. Go through the text sentence by sentence. For every number, status code and quote, and every "every",
   "never", "only" or "not", open the file that shows it. If no file does, change the sentence. Do the
   same for each later edit.
2. Open every evidence file and look at every picture. Take out what the report doesn't need: names,
   phone numbers, addresses, private emails, other people's data, other tabs and projects. A picture of a
   request also shows its cookie or key, which the script can't see: it has to be covered. Watch a
   recording to the end.
   `finding evidence` hides credentials, not personal details.
3. Run the check:

   `python3 "${CLAUDE_SKILL_DIR}/scripts/pack_report.py" <finding id>`

   It looks for empty parts, a severity that doesn't match the vector, readable credentials, personal
   fields, evidence the table and the folder disagree on, and for Bugcrowd and HackerOne a missing picture
   (`--no-picture` only if the user decides to send without one). It can't look into pictures or tell whether
   a claim is true. Use `--looked-at <file>` only for personal data you saw in that file and that may go out.

   It packs for the platform in the program's handle (`bugcrowd-…`, `hackerone-…`), else for Intigriti, and
   prints which one. A manual target (`manual-…`) doesn't say where the report goes: add
   `--platform bugcrowd` or `--platform hackerone` when it isn't Intigriti.

## 4. Hand it over

The script fills the finding's `submit/` folder. Open it with `open -R <file>` and tell the user:

1. the full path (in the form's file picker, Cmd+Shift+G takes it)
2. which file goes into which field, and which files to attach
3. what the report promises in their name: a retest, keeping test data, cleaning up
4. to read it once before sending

The labels in `1-form-fields.txt` are ours, and the live form has its own names and lists. When the user
asks what to pick, choose from the options they see and give the reason in one sentence. For the type,
take the entry that names the cause.

**Intigriti** (its type list mixes plain names, CWE and OWASP entries) also asks for things `submit/`
doesn't hold. Give these answers in the same message:

- **IP address used for testing** (optional): the one the target's logs show, which is `egress_ip` of the
  evidence flows in `../host/bounty flows --json`. The form's fill-in button can differ from it (VPN,
  iCloud Private Relay, another network), and `127.0.0.1` in that field is only a placeholder.
- **Submission questions**, set by the program: usually which `@intigriti.me` addresses were used. List
  each test account with its username and its role in the report.

**Bugcrowd** has one field for the whole report. `2-description.txt` replaces the text the form starts with.
Pictures and recordings can be dragged into it, next to the step they show.

- **Technical severity** is an entry of its Vulnerability Rating Taxonomy, and that entry sets the priority
  (P1 to P5). Names and priorities: `vulnerability-rating-taxonomy.json` in the public GitHub repository
  `bugcrowd/vulnerability-rating-taxonomy`. If the shown impact is higher than the entry's priority, the
  Business Impact part has to say why.
- **Target**: the entry from the program's list. "Other" only after checking that it isn't out of scope.
- A sent report can't be edited. For 3 minutes, "Recall to draft" takes it back.

**HackerOne** has a description and a separate impact field. **Weakness** is a list of CWE names, and
**severity** takes the CVSS metrics. A program can add its own questions, so ask the user what else they see.
HackerOne's own advice for two metrics: **privileges required** is Low when the attacker has to be invited and
can't sign up alone, High inside an admin panel; **attack complexity** is High when the attack needs an ID that can't be guessed.
This part comes from HackerOne's API documentation and its article on writing reports
(`resources/articles/writing_a_report_and_cvss.md` in the public GitHub repository `Hacker0x01/hacker101`), not from the live form.

After this, tell the user before you run the script again or edit `submit/`: they may be copying from it.

## 5. After sending

- Ask for the submission number. Then set `status: submitted` and `submitted: <date>` in `finding.md`.
- Leave the test data in place until the report is closed, then offer to clean it up.
- Questions from triage: draft the answer from the evidence folder for the user to send. If they are
  right, say so. A new test needs approval like any other.
- Severity disputes: one reply with the metric, the evidence and the program's own wording. After that
  it's their decision.
- Closed as duplicate or informative: set the status, and add to the user's notes what would have shown
  it earlier.

Ideas, in our own words, from MoonFuji/bug-bounty-reporting-skills and the `report-writing` skill of
elementalsouls/Claude-BugHunter (both MIT).
