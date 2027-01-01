// Screenshots of every UI scenario from the dev preview mock (src/dev/preview-mock.ts).
// Needs `npm run dev` running. Usage: node scripts/ui-shots.mjs [outDir] [light|dark] [width] [height] [scenario,...]
// Lab scenarios open in Lab mode; `programs-*` scenarios are Bug bounty's Programs screen (FE-2).
import { chromium } from "playwright";

const out = process.argv[2] ?? "ui-shots";
const scheme = process.argv[3] ?? "light";
const width = Number(process.argv[4] ?? 900);
const height = Number(process.argv[5] ?? 620);
const only = process.argv[6]?.split(",");
const lab = ["connected", "no-target", "connecting", "reconnecting", "vpn-error", "blocked",
  "disconnected", "no-files", "stale", "docker-off"];

// Programs: [mock ?p= state, what to do after it loads, what to wait for]
const programs = {
  "programs-loaded": ["loaded", null, "synced"],
  "programs-loading": ["loading", null, null],
  "programs-refreshing": ["refreshing", null, "refreshing"],
  "programs-error": ["error", null, "error"],
  "programs-changes": ["changes", async (p) => { await p.keyboard.press("c"); await p.keyboard.press("j"); await p.keyboard.press("j"); }, "synced"],
  "programs-filter": ["loaded", async (p) => { await p.keyboard.press("/"); await p.keyboard.type("financial"); }, "synced"],
  "programs-excluded": ["loaded", async (p) => { await p.keyboard.press("x"); await p.keyboard.press("G"); }, "synced"],
  "programs-mixed": ["loaded", async (p) => { await p.keyboard.press("J"); }, "synced"],
  "programs-empty": ["empty", null, "refreshing"],
  "programs-empty-error": ["empty-error", null, "error"],
  // Background sync (FE-5): 5th element = extra query
  "programs-next-sync": ["loaded", null, "synced", null, ""],
  "programs-bg-sync": ["loaded", async (p) => { await p.waitForFunction(() => !document.getElementById("pg-changes")?.hidden, null, { timeout: 8000 }); await p.waitForTimeout(200); await p.keyboard.press("c"); }, "synced", null, "&sync=1"],
  // Scope guard (FE-4): 4th element is the mock ?g= state
  "guard-off": ["loaded", null, "synced", "off"],
  "guard-starting": ["loaded", null, "synced", "starting"],
  "guard-active": ["loaded", null, "synced", "active"],
  "guard-error": ["loaded", null, "synced", "error"],
  "guard-refusals": ["loaded", async (p) => { await p.keyboard.press("R"); }, "synced", "refusals"],
  "guard-confirm": ["loaded", async (p) => { await p.keyboard.press("j"); await p.keyboard.press("j"); await p.keyboard.press("u"); }, "synced", "active"],
  // Private programs and manual targets (FE-7)
  "programs-applications": ["loaded", async (p) => { await p.keyboard.press("End"); await p.keyboard.press("k"); await p.keyboard.press("a"); }, "synced"],
  "manual-active": ["loaded", async (p) => { await p.keyboard.press("End"); await p.keyboard.press("u"); await p.waitForFunction(() => document.querySelector("tr.manual.active")); }, "synced", "off"],
  "shortcuts": ["loaded", async (p) => { await p.keyboard.press("?"); }, "synced"],
  "guard-lost": ["loaded", async (p) => { await p.waitForFunction(() => /press u/.test(document.querySelector("#pg-guard .g-text")?.textContent ?? ""), null, { timeout: 8000 }); }, "synced", "lost"],
  // Work surface (FE-8): shell `t` and Claude `h`, enabled only with a program in the guard
  "work-off": ["loaded", async (p) => { await p.keyboard.press("t"); }, "synced", "off"],
  "work-active": ["loaded", async (p) => { await p.keyboard.press("h"); }, "synced", "active"],
  // Look here (FE-6)
  "lookhere": ["loaded", async (p) => { await p.click('tr[data-handle="intigriti-dropbox"]'); await p.keyboard.press("l"); await p.waitForSelector("#lh-body tr"); }, "synced", "active"],
  "lookhere-gaps": ["loaded", async (p) => { await p.click('tr[data-handle="intigriti-dropbox"]'); await p.keyboard.press("l"); await p.waitForSelector("#lh-gaps-list li"); }, "synced", "active"],
  "lookhere-gaps-added": ["loaded", async (p) => { await p.click('tr[data-handle="intigriti-dropbox"]'); await p.keyboard.press("l"); await p.waitForSelector("#lh-gaps-list li"); await p.keyboard.press("a"); await p.waitForFunction(() => /added to the scope/.test(document.getElementById("lh-gaps-line")?.textContent ?? "")); }, "synced", "active"],
  "lookhere-out": ["loaded", async (p) => { await p.click('tr[data-handle="intigriti-dropbox"]'); await p.keyboard.press("l"); await p.waitForSelector("#lh-body tr"); await p.keyboard.press("x"); await p.keyboard.press("G"); await p.keyboard.press("o"); }, "synced", "active"],
  "lookhere-mapping": ["loaded", async (p) => { await p.click('tr[data-handle="intigriti-dropbox"]'); await p.keyboard.press("l"); await p.waitForSelector("#lh-body tr"); await p.waitForTimeout(200); await p.keyboard.press("m"); await p.waitForFunction(() => /Mapping 4\//.test(document.getElementById("lh-map-line")?.textContent ?? "")); }, "synced", "active", "&m=running"],
  "lookhere-exposures": ["loaded", async (p) => { await p.click('tr[data-handle="intigriti-dropbox"]'); await p.keyboard.press("l"); await p.waitForSelector("#lh-body tr"); await p.waitForTimeout(200); await p.keyboard.press("e"); await p.waitForFunction(() => /exposures on 4\//.test(document.getElementById("lh-map-line")?.textContent ?? "")); }, "synced", "active", "&m=running"],
  "lookhere-blocked": ["loaded", async (p) => { await p.click('tbody tr[data-handle]:not([data-handle="intigriti-dropbox"])'); await p.keyboard.press("l"); await p.waitForSelector("#lh-body tr"); }, "synced", "active"],
  // Access check (FE-9): 5th element = extra query (?ac=set | empty | running)
  "access-results": ["loaded", async (p) => { await p.keyboard.press("v"); await p.waitForSelector("#ac-cand-body tr"); await p.keyboard.press("Tab"); await p.waitForSelector("#ac-res-body tr"); }, "synced", "active"],
  "access-picks": ["loaded", async (p) => { await p.keyboard.press("v"); await p.waitForSelector("#ac-cand-body tr"); await p.waitForTimeout(150);
    for (const k of ["Space", "j", "Space", "j", "Space", "!", "j", "j"]) await p.keyboard.press(k); }, "synced", "active"],
  "access-running": ["loaded", async (p) => { await p.keyboard.press("v"); await p.waitForSelector("#ac-cand-body tr"); await p.waitForTimeout(150);
    for (const k of ["Space", "j", "Space", "j", "j", "Space", "Enter"]) await p.keyboard.press(k);
    await p.waitForFunction(() => /Replaying 2\/3/.test(document.getElementById("ac-line")?.textContent ?? "")); }, "synced", "active", "&ac=running"],
  "access-paste": ["loaded", async (p) => { await p.keyboard.press("v"); await p.waitForSelector("#ac-cand-body tr"); await p.keyboard.press("1"); }, "synced", "active"],
  "access-key": ["loaded", async (p) => { await p.keyboard.press("v"); await p.waitForSelector("#ac-cand-body tr"); await p.keyboard.press("x"); await p.keyboard.press("1"); await p.keyboard.type("not-a-real-key"); await p.fill("#ac-key-hosts", "api.other.example"); await p.keyboard.press("Enter"); await p.waitForFunction(() => !document.getElementById("ac-key-error")?.hidden); }, "synced", "active"],
  "access-key-set": ["loaded", async (p) => { await p.keyboard.press("v"); await p.waitForSelector("#ac-cand-body tr"); await p.keyboard.press("x"); await p.keyboard.press("1"); await p.keyboard.type("not-a-real-key"); await p.fill("#ac-key-hosts", "api.dropbox.com, mcp.dropbox.com"); await p.keyboard.press("Enter"); await p.waitForFunction(() => /API key set/.test(document.getElementById("ac-line")?.textContent ?? "")); }, "synced", "active"],
  "access-key-basic": ["loaded", async (p) => { await p.keyboard.press("v"); await p.waitForSelector("#ac-cand-body tr"); await p.keyboard.press("x"); await p.keyboard.press("1"); await p.check('#ac-key-kind input[value$="Basic"]'); await p.fill("#ac-key-id", "not-a-real-id"); await p.fill("#ac-key-value", "not-a-real-secret"); await p.fill("#ac-key-hosts", "api.dropbox.com"); }, "synced", "active"],
  "access-key-basic-set": ["loaded", async (p) => { await p.keyboard.press("v"); await p.waitForSelector("#ac-cand-body tr"); await p.keyboard.press("x"); await p.keyboard.press("1"); await p.check('#ac-key-kind input[value$="Basic"]'); await p.fill("#ac-key-id", "not-a-real-id"); await p.fill("#ac-key-value", "not-a-real-secret"); await p.fill("#ac-key-hosts", "api.dropbox.com"); await p.keyboard.press("Enter"); await p.waitForFunction(() => /ID and secret set/.test(document.getElementById("ac-line")?.textContent ?? "")); }, "synced", "active"],
  "access-key-only": ["loaded", async (p) => { await p.keyboard.press("v"); await p.waitForFunction(() => /Set account A/.test(document.getElementById("ac-empty")?.textContent ?? "")); for (const who of ["1", "2"]) { await p.keyboard.press("x"); await p.keyboard.press(who); await p.check('#ac-key-kind input[value$="Basic"]'); await p.fill("#ac-key-id", "not-a-real-id"); await p.fill("#ac-key-value", "not-a-real-secret"); await p.fill("#ac-key-hosts", "api.dropbox.com"); await p.keyboard.press("Enter"); await p.waitForFunction((w) => new RegExp(`Account ${w}'s ID and secret set`).test(document.getElementById("ac-line")?.textContent ?? ""), who === "1" ? "A" : "B"); } }, "synced", "active", "&ac=empty"],
  "access-latest-ask": ["loaded", async (p) => { await p.keyboard.press("v"); await p.waitForSelector("#ac-cand-body tr"); await p.keyboard.press("a"); await p.keyboard.type("alice@dropbox-test.example"); }, "synced", "active"],
  "access-latest-done": ["loaded", async (p) => { await p.keyboard.press("v"); await p.waitForSelector("#ac-cand-body tr"); await p.keyboard.press("b"); await p.keyboard.type("bob@dropbox-test.example"); await p.keyboard.press("Enter"); await p.waitForFunction(() => /Account B set/.test(document.getElementById("ac-line")?.textContent ?? "")); }, "synced", "active"],
  "access-latest-old": ["loaded", async (p) => { await p.keyboard.press("v"); await p.waitForSelector("#ac-cand-body tr"); await p.keyboard.press("b"); await p.keyboard.type("bob@dropbox-test.example"); await p.keyboard.press("Enter"); await p.waitForFunction(() => /Account B set/.test(document.getElementById("ac-line")?.textContent ?? "")); }, "synced", "active", "&ac=old"],
  "access-latest-unsure": ["loaded", async (p) => { await p.keyboard.press("v"); await p.waitForSelector("#ac-cand-body tr"); await p.keyboard.press("b"); await p.keyboard.type("bob@dropbox-test.example"); await p.keyboard.press("Enter"); await p.waitForFunction(() => /Account B set/.test(document.getElementById("ac-line")?.textContent ?? "")); }, "synced", "active", "&ac=unsure"],
  "access-latest-miss": ["loaded", async (p) => { await p.keyboard.press("v"); await p.waitForSelector("#ac-cand-body tr"); await p.keyboard.press("a"); await p.keyboard.type("nobody@dropbox-test.example"); await p.keyboard.press("Enter"); await p.waitForFunction(() => !document.getElementById("ac-ident-error")?.hidden); }, "synced", "active"],
  "access-expired": ["loaded", async (p) => { await p.keyboard.press("v"); await p.waitForSelector("#ac-cand-body tr"); await p.keyboard.press("Tab"); await p.waitForSelector("#ac-res-body tr"); }, "synced", "active", "&ac=expired"],
  "access-empty": ["loaded", async (p) => { await p.keyboard.press("v"); await p.waitForFunction(() => /Set account A/.test(document.getElementById("ac-empty")?.textContent ?? "")); }, "synced", "active", "&ac=empty"],
  "access-off": ["loaded", async (p) => { await p.keyboard.press("v"); await p.hover("#pg-access"); }, "synced", "off"],
  // Findings and time (FE-10): 5th element = extra query (?t=run | idle, ?fd=empty, ?api=1)
  "findings": ["loaded", async (p) => { await p.click('tr[data-handle="intigriti-dropbox"]'); await p.keyboard.press("f"); await p.waitForSelector("#fd-body tr"); }, "synced", "active", "&t=run"],
  "findings-all": ["loaded", async (p) => { await p.click('tr[data-handle="intigriti-dropbox"]'); await p.keyboard.press("f"); await p.waitForSelector("#fd-body tr"); await p.keyboard.press("a"); await p.waitForFunction(() => document.querySelectorAll("#fd-body tr").length === 3); }, "synced", "active", "&t=run&api=1"],
  "findings-new": ["loaded", async (p) => { await p.click('tr[data-handle="intigriti-dropbox"]'); await p.keyboard.press("f"); await p.waitForSelector("#fd-body tr"); await p.keyboard.press("n");
    await p.keyboard.type("SSRF in Paper preview"); await p.keyboard.press("Tab"); await p.keyboard.type("SSRF: Paper link previews fetch internal hosts"); }, "synced", "active"],
  "findings-empty": ["loaded", async (p) => { await p.click('tbody tr[data-handle]:not([data-handle="intigriti-dropbox"]):not([data-handle="intigriti-intergamma"])'); await p.keyboard.press("f"); await p.waitForFunction(() => /^No findings for/.test(document.getElementById("fd-empty")?.textContent ?? "")); }, "synced", "active"],
  // Enter on a program only accepted researchers can open, and a failed sync (BE-61)
  "programs-accepted-only": ["loaded", async (p) => { await p.click('tr[data-handle="intigriti-example-application-program"]'); await p.keyboard.press("Enter"); await p.waitForFunction(() => /accepted researchers/.test(document.getElementById("pg-error")?.textContent ?? "")); }, "synced", null, "&made=1"],
  "programs-detail-error": ["loaded", async (p) => { await p.hover('tr[data-handle="intigriti-example-failed-program"] .flag'); }, "synced", null, "&made=1"],
  "programs-on-off": ["loaded", async (p) => { await p.hover('tr[data-handle="intigriti-example-reopening-program"] .flag'); }, "synced", null, "&made=1"],
  // Program page (BE-59)
  "page-paste": ["loaded", async (p) => { await p.click('tr[data-handle="intigriti-dropbox"]'); await p.keyboard.press("p"); await p.waitForFunction(() => /Not saved/.test(document.getElementById("pp-state")?.textContent ?? "")); }, "synced", "active"],
  "page-part": ["loaded", async (p) => { await p.click('tr[data-handle="intigriti-dropbox"]'); await p.keyboard.press("p"); await p.keyboard.insertText("Description\nMade-up program page.\n".repeat(30)); await p.keyboard.press("Meta+Enter"); await p.waitForFunction(() => /Not in it/.test(document.getElementById("pp-state")?.textContent ?? "")); }, "synced", "active"],
  "page-load": ["loaded", async (p) => { await p.click('tr[data-handle="intigriti-dropbox"]'); await p.keyboard.press("p"); await p.waitForFunction(() => /Not saved/.test(document.getElementById("pp-state")?.textContent ?? "")); await p.keyboard.press("Meta+l"); await p.waitForFunction(() => /Every section/.test(document.getElementById("pp-state")?.textContent ?? "")); }, "synced", "active"],
  "page-tags": ["loaded", async (p) => { await p.click('tr[data-handle="intigriti-dropbox"]'); await p.keyboard.press("p"); await p.keyboard.press("Escape"); }, "synced", "active"],
  // Bugcrowd programs (BE-66)
  "bugcrowd-rows": ["loaded", async (p) => { await p.click('tr[data-handle="bugcrowd-example-anvils"]'); await p.keyboard.press("End"); }, "synced", "active", "&bc=1"],
  "manual-form": ["loaded", async (p) => { await p.keyboard.press("n"); await p.check('#ld-kind input[value="manual"]'); await p.focus("#ld-name"); }, "synced", "active", "&bc=1"],
  "manual-form-added": ["loaded", async (p) => { await p.keyboard.press("n"); await p.check('#ld-kind input[value="manual"]'); await p.fill("#ld-name", "Example Anvils shop"); await p.fill("#ld-in", "*.anvils.example\nhttps://anvils.example/shop"); await p.fill("#ld-out", "status.anvils.example"); await p.fill("#ld-by", "Example Anvils"); await p.keyboard.press("Meta+Enter"); await p.waitForFunction(() => /Added/.test(document.getElementById("ld-state")?.textContent ?? "")); }, "synced", "active", "&bc=1"],
  "manual-form-exists": ["loaded", async (p) => { await p.keyboard.press("n"); await p.check('#ld-kind input[value="manual"]'); await p.fill("#ld-name", "Friends site"); await p.fill("#ld-in", "*.anvils.example\nhttps://anvils.example/shop"); await p.fill("#ld-out", "status.anvils.example"); await p.fill("#ld-by", "Example Anvils"); await p.keyboard.press("Meta+Enter"); await p.waitForFunction(() => /already have/.test(document.getElementById("ld-state")?.textContent ?? "")); }, "synced", "active", "&bc=1"],
  "manual-form-bad-line": ["loaded", async (p) => { await p.keyboard.press("n"); await p.check('#ld-kind input[value="manual"]'); await p.fill("#ld-name", "Example Anvils shop"); await p.fill("#ld-in", "*.anvils.example\nhttps://anvils.example/shop"); await p.fill("#ld-out", "the contact form"); await p.fill("#ld-by", "Example Anvils"); await p.keyboard.press("Meta+Enter"); await p.waitForFunction(() => /Not added/.test(document.getElementById("ld-state")?.textContent ?? "")); }, "synced", "active", "&bc=1"],
  "bugcrowd-load": ["loaded", async (p) => { await p.keyboard.press("n"); }, "synced", "active", "&bc=1"],
  "bugcrowd-loaded": ["loaded", async (p) => { await p.click('tr[data-handle="bugcrowd-example-anvils"]'); await p.keyboard.press("n"); await p.keyboard.press("Enter"); await p.waitForSelector("#ld-notes li"); }, "synced", "active", "&bc=1"],
  "bugcrowd-no-scanners": ["loaded", async (p) => { await p.click('tr[data-handle="bugcrowd-example-anvils"]'); await p.keyboard.press("n"); await p.check("#ld-noscan"); await p.keyboard.press("Enter"); await p.waitForSelector("#ld-notes li"); }, "synced", "active", "&bc=1"],
  "bugcrowd-bad-link": ["loaded", async (p) => { await p.keyboard.press("n"); await p.keyboard.type("https://example.com/x"); await p.keyboard.press("Enter"); await p.waitForFunction(() => /Not loaded/.test(document.getElementById("ld-state")?.textContent ?? "")); }, "synced", "active", "&bc=1"],
  "bugcrowd-page": ["loaded", async (p) => { await p.click('tr[data-handle="bugcrowd-example-anvils"]'); await p.keyboard.press("p"); await p.waitForFunction(() => /Every section/.test(document.getElementById("pp-state")?.textContent ?? "")); }, "synced", "active", "&bc=1"],
  "hackerone-loaded": ["loaded", async (p) => { await p.click('tr[data-handle="hackerone-example-forge"]'); await p.keyboard.press("n"); await p.keyboard.press("Enter"); await p.waitForSelector("#ld-notes li"); }, "synced", "active", "&bc=1"],
  "hackerone-loading": ["loaded", async (p) => { await p.keyboard.press("n"); await p.keyboard.type("https://hackerone.com/slow"); await p.keyboard.press("Enter"); await p.waitForFunction(() => /Loading from HackerOne/.test(document.getElementById("ld-state")?.textContent ?? "")); }, "synced", "active", "&bc=1"],
  "hackerone-no-key": ["loaded", async (p) => { await p.keyboard.press("n"); await p.keyboard.type("https://hackerone.com/new"); await p.keyboard.press("Enter"); await p.waitForFunction(() => /Not loaded/.test(document.getElementById("ld-state")?.textContent ?? "")); }, "synced", "active", "&bc=1"],
  "timer-running": ["loaded", async (p) => { await p.waitForFunction(() => document.getElementById("pg-timer")?.dataset.state === "running"); }, "synced", "active", "&t=run"],
  "timer-idle": ["loaded", async (p) => { await p.keyboard.press("T"); }, "synced", "off"],
  "timer-idle-active": ["loaded", null, "synced", "active"],
  // Guide (FE-12): w opens it over Programs; 0–7 jump to a stage
  "guide": ["loaded", async (p) => { await p.keyboard.press("w"); }, "synced", "active"],
  "guide-stage": ["loaded", async (p) => { await p.keyboard.press("w"); await p.keyboard.press("7"); await p.waitForTimeout(600); }, "synced", "active"],
  "guide-copied": ["loaded", async (p) => { await p.keyboard.press("w"); await p.keyboard.press("4"); await p.waitForTimeout(600);
    await p.context().grantPermissions(["clipboard-read", "clipboard-write"]); await p.click("#gd-4 .gd-copy >> nth=1"); }, "synced", "active"],
};
const scenarios = only ?? [...lab, ...Object.keys(programs)];

const browser = await chromium.launch();
for (const s of scenarios) {
  const ctx = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: 2, colorScheme: scheme });
  const page = await ctx.newPage();
  const p = programs[s];
  // The app remembers the last mode; lab shots start in Lab mode.
  await page.addInitScript((mode) => { try { localStorage.setItem("kali-lab.mode", mode); } catch {} }, p ? "bounty" : "lab");
  if (p) {
    const [state, act, wait, g, extra] = p;
    await page.goto(`http://localhost:1420/?p=${state}${g ? `&g=${g}` : ""}${extra ?? ""}`);
    if (wait === "synced") await page.waitForFunction(() => /^Synced just now/.test(document.getElementById("pg-status")?.title ?? ""));
    if (wait === "refreshing") await page.waitForFunction(() => /Refreshing 12\//.test(document.getElementById("pg-status")?.textContent ?? ""));
    if (wait === "error") await page.waitForFunction(() => !document.getElementById("pg-error")?.hidden);
    if (act) await act(page);
  } else {
    await page.goto(`http://localhost:1420/?s=${s}`);
    await page.waitForFunction(() => document.getElementById("title")?.textContent !== "Checking the lab…");
  }
  await page.waitForTimeout(300);
  await page.screenshot({ path: `${out}/${scheme}-${width}-${s}.png` });
  await ctx.close();
}
await browser.close();
console.log(`${scenarios.length} screenshots -> ${out}/`);
