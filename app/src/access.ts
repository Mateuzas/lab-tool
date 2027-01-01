import { Channel, invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { ago, type SyncEvent } from "./programs";

/**
 * The access check panel (FE-9, docs/CONTRACTS.md §13): replay requests made as test account A as
 * account B and with no session, through the scope guard, and show which answers look like A's.
 * Nothing is replayed until Enter. Session header text is read from the paste dialog only when
 * Save is pressed, sent once and cleared; it never lives in this module's state. "Use latest" (BE-37)
 * sends only an identifier (the account's email), remembered per program in localStorage.
 */
type AcSource = { ts: string | null; method: string; url: string; unsure?: boolean };
export type AcSession = { names: string[]; markers: number; set_at: string | null; from?: AcSource | null; expired?: boolean };
type AcFromFlows = { names: string[]; markers: number; from: AcSource | null };
export type AcKey = { name: string; hosts: string[]; set_at: string | null };
const BASIC = "Authorization: Basic";      // an ID and a secret instead of one key (BE-67)
export type AcStatus = { handle: string | null; a: AcSession | null; b: AcSession | null; keys?: { a: AcKey | null; b: AcKey | null } };
export type AcCandidate = { flow_id: string; ts: string; method: string; url: string; status: number | null; length: number | null; safe: boolean };
export type AcVariant = {
  status: number | null; length: number | null; similarity?: number; markers?: number; a_ids?: number;
  verdict?: string; refused?: string; rows?: number; reason?: string; expired?: boolean;
};
export type AcResult = { ts: string; flow_id: string; method: string; url: string; a: AcVariant; b: AcVariant; none: AcVariant; hint: string | null };
type Who = "a" | "b";

const SINCE_HOURS = 24;
const identKey = (handle: string, who: Who) => `kl.ac.identify.${handle}.${who}`;
const DASH = "–";
const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const el = <K extends keyof HTMLElementTagNameMap>(tag: K, cls = "", text = "") => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text) e.textContent = text;
  return e;
};
const kbd = (k: string) => { const e = el("kbd", "", k); e.setAttribute("aria-hidden", "true"); return e; };
const hhmm = (iso: string | null | undefined) => {
  if (!iso) return "";
  const d = new Date(iso);
  return isNaN(d.getTime()) ? "" : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
};
// Saved just now, but from a request this much older: a newer login may be missing from it (BE-76; the CLI: OLD_MIN).
const OLD_LOGIN = 2 * 60_000;
const isOld = (from: AcSource | null | undefined, at: number) => !!from?.ts && at - Date.parse(from.ts) >= OLD_LOGIN;
const hostOf = (url: string) => url.split("/")[2] ?? "";
const HINT_RANK: Record<string, number> = { "likely-broken-access": 0, public: 1 };
const FLAGGED = new Set(["leak", "same-as-a", "a-data", "wrote"]);
const VERDICT_TITLE: Record<string, string> = {
  blocked: "Refused as expected (401, 403, 404, 405, a redirect, or not 2xx)",
  leak: "One of A's markers appears in this answer",
  "same-as-a": "Nearly the same body as A's (similarity 0.95 or more)",
  "a-data": "Ids or emails from A's answer appear in this one",
  differs: "Answered, but not like A's answer",
  wrote: "The write changed rows (PostgREST returned them): B or no session changed data",
  "no-effect": "The write changed no rows",
  inconclusive: "Can't tell from the response (empty or tiny answers): check by hand in Burp",
  refused: "The scope guard refused this replay",
  error: "No answer",
};

export function setupAccess(opts: {
  nameOf: (handle: string) => string;
  active: () => string | null;          // the guard's active program
  onClose: () => void;
}) {
  let handle: string | null = null;
  let view: "cand" | "res" = "cand";
  let status: AcStatus | null = null;
  let cands: AcCandidate[] = [];
  let results: AcResult[] = [];
  let loading = false;
  let loadError = "";
  let selC = 0, selR = 0;
  const picked = new Set<string>();       // flow ids to replay
  const allowed = new Set<string>();      // unsafe flow ids the hunter allowed with `!`
  let replay: { done: number; total: number; text: string } | null = null;
  let note: { text: string; kind: "error" | "blocked" | "confirm" | "ok" } | null = null;
  let clearing: Who | "which" | null = null;
  let pasting: Who | null = null;
  let keying: Who | "which" | null = null; // the API key dialog (BE-57), or its "which account" question
  let ownHeader = "X-API-Key";             // the header typed for a key in its own header, while another kind is picked
  let saving = false;
  let asking: Who | null = null;           // the identifier dialog is open for this account
  let fetching: Who | null = null;         // "use latest" is running for this account

  const panel = $("ac");
  const wrap = $("ac-wrap");
  const dialog = $("ac-paste");
  const area = $<HTMLTextAreaElement>("ac-headers");
  const marker = $<HTMLInputElement>("ac-marker");
  const keyDlg = $("ac-key");
  const keyValue = $<HTMLInputElement>("ac-key-value");
  const keyId = $<HTMLInputElement>("ac-key-id");
  const keyHosts = $<HTMLInputElement>("ac-key-hosts");
  const keyHeader = $<HTMLInputElement>("ac-key-header");
  const identDlg = $("ac-ident");
  const identText = $<HTMLInputElement>("ac-ident-text");

  const keyKinds = [...document.querySelectorAll<HTMLInputElement>('#ac-key-kind input')];

  const isOpen = () => !panel.hidden;
  const has = (who: Who) => !!(status?.[who] || status?.keys?.[who]);

  async function load() {
    if (!handle) return;
    const h = handle;
    loading = true;
    draw();
    const [st, c, r] = await Promise.allSettled([
      invoke<AcStatus>("bounty_ac_status"),
      invoke<AcCandidate[]>("bounty_ac_candidates", { sinceHours: SINCE_HOURS }),
      invoke<AcResult[]>("bounty_ac_results"),
    ]);
    if (h !== handle) return;
    loading = false;
    if (st.status === "fulfilled") status = st.value;
    if (c.status === "fulfilled") {
      cands = c.value ?? [];
      const ids = new Set(cands.map((x) => x.flow_id));
      for (const id of [...picked]) if (!ids.has(id)) picked.delete(id);
      for (const id of [...allowed]) if (!ids.has(id)) allowed.delete(id);
    }
    if (r.status === "fulfilled") results = sortResults(r.value ?? []);
    const failed = [st, c, r].find((x) => x.status === "rejected") as PromiseRejectedResult | undefined;
    loadError = failed ? String(failed.reason) : "";
    draw();
  }

  function sortResults(rows: AcResult[]) {
    return rows
      .map((r, i) => ({ r, i }))
      .sort((x, y) => (HINT_RANK[x.r.hint ?? ""] ?? 2) - (HINT_RANK[y.r.hint ?? ""] ?? 2) || x.i - y.i)
      .map((x) => x.r);
  }

  function open() {
    const h = opts.active();
    if (!h) return;
    if (h !== handle) {
      status = null; cands = []; results = []; selC = selR = 0; view = "cand";
      picked.clear(); allowed.clear(); loadError = "";
    }
    handle = h;
    note = null; clearing = null;
    panel.hidden = false;
    document.getElementById("programs")!.dataset.lh = "open";
    draw();
    wrap.focus({ preventScroll: true });
    void load();
  }

  function close() {
    cancelPaste();
    cancelKey();
    cancelIdent();
    panel.hidden = true;
    delete document.getElementById("programs")!.dataset.lh;
    note = null; clearing = null;
    opts.onClose();
  }

  // ---- Sessions ----
  function openPaste(who: Who) {
    if (replay || fetching) return;
    pasting = who;
    clearing = null;
    area.value = "";
    marker.value = "";
    $("ac-paste-title").textContent = `Account ${who.toUpperCase()} session`;
    $("ac-paste-lead").textContent = who === "a"
      ? "Copy one of A's requests: Burp (Proxy, HTTP history, the Raw view) or the browser's Copy as cURL. Only the session headers are kept."
      : "Log in as account B in another browser profile, then copy one of its requests the same way.";
    $("ac-marker-row").hidden = who !== "a";
    $("ac-paste-error").hidden = true;
    dialog.hidden = false;
    area.focus();
  }

  function cancelPaste() {
    area.value = "";
    marker.value = "";
    dialog.hidden = true;
    pasting = null;
    if (isOpen()) wrap.focus({ preventScroll: true });
  }

  async function savePaste() {
    if (!pasting || saving) return;
    const who = pasting;
    const headers = area.value;
    const markers = who === "a" && marker.value.trim() ? [marker.value.trim()] : [];
    area.value = "";               // the text leaves the UI now, whatever happens next
    if (!headers.trim()) {
      showPasteError("Paste header lines, a Copy as cURL command or the raw request.");
      return;
    }
    saving = true;
    try {
      await invoke("bounty_ac_set_session", { who, headers, markers });
      marker.value = "";
      dialog.hidden = true;
      pasting = null;
      note = { text: `Account ${who.toUpperCase()} set.`, kind: "ok" };
      wrap.focus({ preventScroll: true });
      void load();
    } catch (e) {
      showPasteError(`Couldn't set account ${who.toUpperCase()}: ${String(e)} Paste the headers again.`);
    } finally {
      saving = false;
    }
  }

  function showPasteError(text: string) {
    const p = $("ac-paste-error");
    p.textContent = text;
    p.hidden = false;
    area.focus();
  }

  // ---- An account's API key, for Claude's commands as that account (BE-57) ----
  function openKey(who: Who) {
    if (replay || fetching) return;
    const k = status?.keys?.[who];
    keying = who;
    clearing = null;
    $("ac-key-title").textContent = `Account ${who.toUpperCase()} API key`;
    keyHosts.value = k?.hosts.join(" ") ?? "";
    const kind = keyKinds.find((r) => r.value === k?.name) ?? keyKinds[0];
    kind.checked = true;
    keyHeader.value = kind.value ? "X-API-Key" : k?.name ?? "X-API-Key";
    keyHeader.readOnly = false;
    drawKind();
    $("ac-key-error").hidden = true;
    keyDlg.hidden = false;
    draw();
    (keyId.closest("label")!.hidden ? keyValue : keyId).focus();
  }

  /** The fields for the chosen sign-in. The header stays in view: it is exactly what the guard sends (BE-67). */
  function drawKind() {
    const kind = keyKinds.find((r) => r.checked)!.value;
    keyId.closest("label")!.hidden = kind !== BASIC;
    $("ac-key-value-label").textContent = kind === BASIC ? "Secret" : "Key";
    if (!keyHeader.readOnly) ownHeader = keyHeader.value || ownHeader;
    keyHeader.value = kind || ownHeader;
    keyHeader.readOnly = !!kind;
    keyId.value = keyValue.value = "";
  }

  function cancelKey() {
    keyId.value = keyValue.value = "";
    keyDlg.hidden = true;
    keying = null;
    if (isOpen()) wrap.focus({ preventScroll: true });
  }

  async function saveKey() {
    if (!keying || keying === "which" || saving) return;
    const who = keying, header = keyHeader.value.trim(), value = header === BASIC ? `${keyId.value}\n${keyValue.value}` : keyValue.value;
    keyId.value = keyValue.value = "";           // the key leaves the UI now, whatever happens next
    saving = true;
    try {
      const hosts = keyHosts.value.split(/[\s,]+/).filter(Boolean);
      await invoke("bounty_ac_set_key", { who, header, hosts, value });
      cancelKey();
      note = { text: `Account ${who.toUpperCase()}'s ${header === BASIC ? "ID and secret" : "API key"} set for ${hosts.join(", ")}.`, kind: "ok" };
      void load();
    } catch (e) {
      const err = $("ac-key-error");
      err.textContent = `${String(e).replace(/[.\s]*$/, ".")} Nothing was saved: paste the ${header === BASIC ? "ID and secret" : "key"} again.`;
      err.hidden = false;
      (header === BASIC ? keyId : keyValue).focus();
    } finally {
      saving = false;
    }
  }

  // ---- Use the latest session the guard saw (BE-37) ----
  function useLatest(who: Who, change = false) {
    if (replay || fetching || !handle) return;
    const ident = localStorage.getItem(identKey(handle, who)) ?? "";
    if (!ident || change) openIdent(who, ident);
    else void fromFlows(who, ident);
  }

  function openIdent(who: Who, value: string, error = "") {
    asking = who;
    clearing = null;
    const W = who.toUpperCase();
    $("ac-ident-title").textContent = `Account ${W}: use the latest session`;
    $("ac-ident-lead").textContent = `Log in as ${W} and open any page that shows the account. The newest request whose answer shows this text gives the session.`;
    $("ac-ident-label").textContent = `Text only account ${W}'s pages show, like its email`;
    identText.value = value;
    const err = $("ac-ident-error");
    err.textContent = error;
    err.hidden = !error;
    identDlg.hidden = false;
    identText.focus();
    identText.select();
  }

  function cancelIdent() {
    identDlg.hidden = true;
    asking = null;
    if (isOpen()) wrap.focus({ preventScroll: true });
  }

  function submitIdent() {
    if (!asking) return;
    const who = asking, ident = identText.value.trim();
    if (ident.length < 4) {
      const err = $("ac-ident-error");
      err.textContent = "Type at least 4 characters, like the account's email.";
      err.hidden = false;
      return;
    }
    identDlg.hidden = true;
    asking = null;
    wrap.focus({ preventScroll: true });
    void fromFlows(who, ident);
  }

  async function fromFlows(who: Who, ident: string) {
    const h = handle!, W = who.toUpperCase();
    fetching = who;
    note = { text: `Looking for the newest request that shows ${ident}…`, kind: "confirm" };
    draw();
    try {
      const res = await invoke<AcFromFlows>("bounty_ac_session_from_flows", { who, identify: ident });
      localStorage.setItem(identKey(h, who), ident);
      const src = res.from ? ` from ${res.from.method} ${res.from.url}${hhmm(res.from.ts) ? ` (${hhmm(res.from.ts)})` : ""}` : "";
      const other = who === "a" ? "B" : "A";
      note = res.from?.unsure
        ? { text: `Account ${W} set from ${hostOf(res.from.url)}, but this may be ${other}'s login: ${other} has none there to compare with. Open a page of the site you test that shows ${ident}, then press ${who} again.`, kind: "confirm" }
        : isOld(res.from, Date.now())
        ? { text: `Account ${W} set with a login from ${ago(res.from!.ts)} (${hostOf(res.from!.url)}). Logged in again since? Open a page that shows ${ident}, then press ${who} again.`, kind: "confirm" }
        : { text: `Account ${W} set${src}.`, kind: "ok" };
      void load();
    } catch (e) {
      note = null;
      if (handle === h && isOpen()) openIdent(who, ident, `${String(e).replace(/[.\s]*$/, ".")} Change the text, or press Esc and paste with ${who === "a" ? 1 : 2}.`);
    } finally {
      fetching = null;
      draw();
    }
  }

  async function clearSession(who: Who) {
    clearing = null;
    try {
      await invoke("bounty_ac_clear_session", { who });
      note = { text: `Account ${who.toUpperCase()} cleared.`, kind: "ok" };
    } catch (e) {
      note = { text: `Couldn't clear account ${who.toUpperCase()}: ${String(e)}`, kind: "error" };
    }
    void load();
  }

  // ---- Picking and replaying ----
  function togglePick() {
    const c = cands[selC];
    if (!c || replay) return;
    if (picked.has(c.flow_id)) picked.delete(c.flow_id);
    else if (!c.safe && !allowed.has(c.flow_id)) {
      note = { text: `${c.method} changes data. Press ! on it to allow replaying it as B and with no session.`, kind: "blocked" };
    } else { picked.add(c.flow_id); note = null; }
    draw();
  }

  function toggleAllow() {
    const c = cands[selC];
    if (!c || c.safe || replay) return;
    if (allowed.has(c.flow_id)) { allowed.delete(c.flow_id); picked.delete(c.flow_id); note = null; }
    else {
      allowed.add(c.flow_id); picked.add(c.flow_id);
      note = { text: `Allowed: ${c.method} will be sent twice more and may change data on the target.`, kind: "confirm" };
    }
    draw();
  }

  /** Why Enter can't replay now, or null when it can. */
  function replayBlocked(): string | null {
    if (opts.active() !== handle) return "The guard's program changed. Press Esc, then v to check the new one.";
    if (!status?.a || !status?.b) {
      const miss = [!status?.a && "a for account A", !status?.b && "b for account B"].filter(Boolean).join(" and ");
      return `Set both sessions first: press ${miss} (or 1, 2 to paste).`;
    }
    if (!picked.size) return "Pick requests with Space, then press Enter to replay them.";
    return null;
  }

  async function runReplay() {
    if (replay) return;
    const why = replayBlocked();
    if (why) { note = { text: why, kind: "blocked" }; draw(); return; }
    const ids = cands.filter((c) => picked.has(c.flow_id)).map((c) => c.flow_id);
    const unsafeIds = ids.filter((id) => allowed.has(id));
    const h = handle;
    replay = { done: 0, total: ids.length, text: "" };
    note = null;
    draw();
    const channel = new Channel<SyncEvent>();
    let finished = false;
    channel.onmessage = (ev) => {
      if (ev.kind === "progress") { replay = { done: ev.done, total: ev.total, text: ev.text }; draw(); }
      else if (ev.kind === "done") {
        finished = true; replay = null; picked.clear(); allowed.clear();
        note = { text: `Replayed ${ids.length} request${ids.length === 1 ? "" : "s"}.`, kind: "ok" };
        if (handle === h) { view = "res"; selR = 0; void load(); }
        draw();
      } else if (ev.kind === "error") {
        finished = true; replay = null;
        note = { text: `Replay stopped: ${ev.message}`, kind: "error" };
        draw();
      }
    };
    try {
      await invoke("bounty_ac_replay", { ids, unsafeIds, onEvent: channel });
    } catch (e) {
      if (!finished) note = { text: `Replay failed: ${String(e)}`, kind: "error" };
    } finally {
      if (!finished) { replay = null; draw(); }
    }
  }

  // ---- Rendering ----
  function chip(who: Who) {
    const s = status?.[who] ?? null;
    const c = $(`ac-${who}`);
    c.dataset.set = String(!!s);
    c.dataset.expired = String(!!s?.expired);
    const body = el("span", "ac-chip-body");
    const k = status?.keys?.[who];
    const key = k?.name === BASIC ? "ID and secret" : "API key";
    // the time before the hosts: a long host list is cut off at the end of the line
    const keySet = k ? `${hhmm(k.set_at) && `set ${hhmm(k.set_at)} `}for ${k.hosts.join(", ")}` : "";
    if (s) {
      const names = el("span", "ac-names", s.names.join(", ") || "headers");
      names.title = s.names.join(", ");
      body.append(names);
      const meta = [who === "a" && s.markers ? `${s.markers} marker${s.markers === 1 ? "" : "s"}` : "", hhmm(s.set_at) && `set ${hhmm(s.set_at)}${isOld(s.from, Date.parse(s.set_at!)) ? `, login from ${hhmm(s.from!.ts)}` : ""}`, s.from?.unsure && `may be ${who === "a" ? "B" : "A"}'s`, k && `${key} ${keySet}`]
        .filter(Boolean).join(", ");
      const m = el("span", "ac-meta", s.expired ? "" : meta);
      if (s.expired) m.append(el("span", "ac-expired", "expired?"), ` ${meta}`);
      if (meta || s.expired) body.append(m);
    } else {
      body.append(el("span", "ac-meta", loading && !status ? "checking…" : k ? `${key} only` : "not set"));
      if (k) body.append(el("span", "ac-meta", keySet));
    }
    c.replaceChildren(el("span", "ac-who", who.toUpperCase()), body, kbd(who === "a" ? "1" : "2"));
    c.title = s?.expired
      ? `Account ${who.toUpperCase()}: replays as ${who.toUpperCase()} got 401 or a login page, so the session may have expired. Press ${who} to take the latest one`
      : s ? `Account ${who.toUpperCase()}: press ${who === "a" ? 1 : 2} to replace, c to clear` : `Press ${who === "a" ? 1 : 2} to paste account ${who.toUpperCase()}'s session headers`;
    if (s?.from) c.title += `. Taken from ${hostOf(s.from.url)} at ${hhmm(s.from.ts)}`;
    if (k) c.title += `. API key (${k.name}) ${keySet}: x to replace`;
    const lb = $<HTMLButtonElement>(`ac-${who}-latest`);
    const busy = fetching === who;
    lb.disabled = !!replay || (!!fetching && !busy);
    lb.classList.toggle("spinning", busy);
    lb.toggleAttribute("aria-busy", busy);
    const ident = handle ? localStorage.getItem(identKey(handle, who)) : null;
    lb.title = ident
      ? `Take account ${who.toUpperCase()}'s session from the newest request that shows ${ident}. Shift-${who.toUpperCase()} changes the text`
      : `Take account ${who.toUpperCase()}'s session from the newest request that shows its email (asked once)`;
  }

  function draw() {
    if (!handle) return;
    $("ac-title").textContent = `Access check: ${opts.nameOf(handle)}`;
    chip("a");
    chip("b");

    const nCheck = results.filter((r) => r.hint === "likely-broken-access").length;
    const tc = $("ac-tab-cand"), tr = $("ac-tab-res");
    tc.setAttribute("aria-selected", String(view === "cand"));
    tr.setAttribute("aria-selected", String(view === "res"));
    tc.replaceChildren(el("span", "", "Requests as A"), el("span", "ac-count", String(cands.length)));
    tr.replaceChildren(el("span", "", "Results"), el("span", "ac-count", String(results.length)));
    if (nCheck) tr.append(el("span", "ac-hint ac-hint-check", `${nCheck} CHECK`));

    const rb = $<HTMLButtonElement>("ac-run");
    rb.disabled = !!replay || view !== "cand";
    rb.classList.toggle("spinning", !!replay);
    rb.toggleAttribute("aria-busy", !!replay);
    rb.hidden = view !== "cand" && !replay;
    rb.replaceChildren(el("span", "", replay ? "Replaying…" : picked.size ? `Replay ${picked.size}` : "Replay"), kbd("↵"));

    // The one line under the head: progress, then a confirm, then the last note.
    const line = $("ac-line");
    let text = "", kind = "";
    if (replay) {
      text = replay.total && replay.text
        ? `Replaying ${Math.min(replay.done + 1, replay.total)}/${replay.total} as B and with no session: ${replay.text}`
        : "Starting the replay through the guard…";
      kind = "running";
    } else if (clearing === "which") { text = "Clear which account? Press 1 for A or 2 for B. Esc keeps them."; kind = "confirm"; }
    else if (keying === "which") { text = "API key for which account? Press 1 for A or 2 for B."; kind = "confirm"; }
    else if (clearing) { text = `Clear account ${clearing.toUpperCase()}'s ${[status?.[clearing] && "session", status?.keys?.[clearing] && "API key"].filter(Boolean).join(" and ")}? Press y to clear. Esc keeps it.`; kind = "confirm"; }
    else if (loadError) { text = loadError; kind = "error"; }
    else if (note) { text = note.text; kind = note.kind; }
    line.textContent = text;
    line.dataset.kind = kind;
    line.hidden = !text;
    line.style.setProperty("--p", replay?.total ? String(replay.done / replay.total) : "0");

    $("ac-cand").hidden = view !== "cand" || !cands.length;
    $("ac-res").hidden = view !== "res" || !results.length;
    $("ac-note").hidden = view !== "res" || !results.length;
    if (view === "cand") drawCands(); else drawResults();

    const empty = $("ac-empty");
    let et = "";
    if (view === "cand" && !cands.length) {
      if (loading) et = "Loading requests made as account A…";
      else if (!status?.a) et = "Set account A's session first: log in as A through the guard (Burp) and press a to take its latest session, or 1 to paste it. Then browse as A and press r.";
      else et = `No requests as account A in the last ${SINCE_HOURS} h. Browse as account A through the guard (Burp), then press r to reload.`;
    } else if (view === "res" && !results.length) {
      et = loading ? "Loading results…" : "No replays yet. Press Tab, pick requests with Space, then press Enter.";
    }
    empty.textContent = et;
    empty.hidden = !et;
    $("ac-sum").textContent = view === "cand" && cands.length
      ? `Last ${SINCE_HOURS} h · ${picked.size} picked`
      : "";
  }

  function drawCands() {
    if (selC >= cands.length) selC = Math.max(0, cands.length - 1);
    const frag = document.createDocumentFragment();
    cands.forEach((c, i) => {
      const tr = el("tr");
      tr.dataset.i = String(i);
      const on = picked.has(c.flow_id);
      if (on) tr.classList.add("picked");
      if (!c.safe) tr.classList.add("unsafe");
      tr.setAttribute("aria-checked", String(on));
      const pick = el("td", "ac-pick");
      pick.append(el("span", "ac-box"));
      pick.title = on ? "Picked: Space to unpick" : "Space to pick";
      const m = el("td", "ac-method", c.method);
      const u = el("td", "ac-url");
      u.append(el("span", "u", c.url));
      if (!c.safe) {
        const ok = allowed.has(c.flow_id);
        const t = el("span", ok ? "ac-unsafe ok" : "ac-unsafe", ok ? "changes data, allowed" : "changes data");
        t.title = ok ? "Press ! to take back" : "Press ! to allow replaying it";
        u.append(t);
      }
      u.title = c.url;
      const st = el("td", "num", c.status != null ? String(c.status) : DASH);
      const len = el("td", "num ac-len", c.length != null ? c.length.toLocaleString("en-US") : DASH);
      const ts = el("td", "num ac-ts", hhmm(c.ts));
      tr.append(pick, m, u, st, len, ts);
      tr.addEventListener("click", () => { selC = i; mark(); });
      tr.addEventListener("dblclick", () => { selC = i; togglePick(); });
      frag.append(tr);
    });
    $("ac-cand-body").replaceChildren(frag);
    mark();
  }

  function variant(v: AcVariant, withSim: boolean) {
    const td = el("td", "ac-var");
    const verdict = v.verdict ?? "";
    td.append(el("span", "st", v.status != null ? String(v.status) : DASH));
    if (verdict) {
      const p = el("span", `vd vd-${verdict}${FLAGGED.has(verdict) ? " flag" : ""}`, verdict);
      p.title = (VERDICT_TITLE[verdict] ?? verdict) + (v.refused ? `: ${v.refused}` : "");
      td.append(p);
    }
    if (v.expired) {
      const x = el("span", "ac-expired", "expired?");
      x.title = "401 or a login page where A's request worked: B's session may have expired. Press b to take the latest one";
      td.append(x);
    }
    if (withSim) td.append(el("span", "sim", v.rows != null ? `rows=${v.rows}`
      : v.similarity != null && v.status != null ? v.similarity.toFixed(2) : ""));
    const bits = [v.length != null ? `${v.length} bytes` : "", v.markers ? `${v.markers} marker hit${v.markers === 1 ? "" : "s"}` : "",
      v.a_ids ? `${v.a_ids} of A's ids` : "", v.rows != null ? `${v.rows} row${v.rows === 1 ? "" : "s"} changed` : "",
      v.reason ?? "", v.refused ? `refused: ${v.refused}` : ""].filter(Boolean);
    td.title = bits.join(", ");
    return td;
  }

  function drawResults() {
    if (selR >= results.length) selR = Math.max(0, results.length - 1);
    const frag = document.createDocumentFragment();
    results.forEach((r, i) => {
      const tr = el("tr");
      tr.dataset.i = String(i);
      if (r.hint === "likely-broken-access") tr.classList.add("check");
      const h = el("td", "ac-hint-cell");
      if (r.hint === "likely-broken-access") { const s = el("span", "ac-hint ac-hint-check", "CHECK"); s.title = "B got A's data and no session didn't: likely broken access"; h.append(s); }
      else if (r.hint === "public") { const s = el("span", "ac-hint ac-hint-public", "public"); s.title = "B and no session both got it: probably public data"; h.append(s); }
      const m = el("td", "ac-method", r.method);
      const u = el("td", "ac-url");
      u.append(el("span", "u", r.url));
      u.title = r.url;
      const a = el("td", "ac-var ac-a");
      a.append(el("span", "st", r.a.status != null ? String(r.a.status) : DASH));
      a.title = r.a.length != null ? `A's recorded answer, ${r.a.length} bytes` : "A's recorded answer";
      tr.append(h, m, u, a, variant(r.b, true), variant(r.none, false));
      tr.addEventListener("click", () => { selR = i; mark(); });
      frag.append(tr);
    });
    $("ac-res-body").replaceChildren(frag);
    mark();
  }

  function mark() {
    const body = $(view === "cand" ? "ac-cand-body" : "ac-res-body");
    const sel = view === "cand" ? selC : selR;
    for (const tr of body.children) {
      const on = Number((tr as HTMLElement).dataset.i) === sel;
      tr.classList.toggle("selected", on);
      if (on) { tr.setAttribute("aria-selected", "true"); tr.scrollIntoView({ block: "nearest" }); }
      else tr.removeAttribute("aria-selected");
    }
  }

  function move(by: number) {
    const n = view === "cand" ? cands.length : results.length;
    if (!n) return;
    if (view === "cand") selC = Math.max(0, Math.min(n - 1, selC + by));
    else selR = Math.max(0, Math.min(n - 1, selR + by));
    mark();
  }

  function switchView(v?: "cand" | "res") {
    view = v ?? (view === "cand" ? "res" : "cand");
    draw();
  }

  /** Keys while the panel is open. True when handled (the screen below gets nothing). */
  function key(e: KeyboardEvent): boolean {
    if (!isOpen()) return false;
    if (!identDlg.hidden) {
      if (e.key === "Escape") { cancelIdent(); return true; }
      return false; // typing; Enter submits the form
    }
    if (!keyDlg.hidden) {
      if (e.key === "Escape") { cancelKey(); return true; }
      return false; // typing; Enter submits the form
    }
    if (!dialog.hidden) {
      if (e.key === "Escape") { cancelPaste(); return true; }
      if (e.key === "Enter" && (e.target as HTMLElement) === marker) { void savePaste(); return true; }
      return false; // typing in the dialog
    }
    if ((e.target as HTMLElement).closest("input, textarea")) return false;
    const onButton = !!(e.target as HTMLElement).closest("button");
    if (clearing) {
      if (clearing === "which" && (e.key === "1" || e.key === "2")) void clearSession(e.key === "1" ? "a" : "b");
      else if (clearing !== "which" && e.key === "y") void clearSession(clearing);
      else { clearing = null; draw(); }
      return true;
    }
    if (keying) {
      keying = null;
      if (e.key === "1" || e.key === "2") openKey(e.key === "1" ? "a" : "b"); else draw();
      return true;
    }
    switch (e.key) {
      case "j": case "ArrowDown": move(1); break;
      case "k": case "ArrowUp": move(-1); break;
      case "Home": move(-1e6); break;
      case "End": case "G": move(1e6); break;
      case " ": if (onButton) return false; if (view === "cand") togglePick(); break;
      case "!": if (view === "cand") toggleAllow(); break;
      case "Enter": if (onButton) return false; if (view === "cand") void runReplay(); break;
      case "Tab": switchView(); break;
      case "1": openPaste("a"); break;
      case "2": openPaste("b"); break;
      case "x": if (!replay && !fetching) { keying = "which"; draw(); } break;
      case "a": case "b": useLatest(e.key); break;
      case "A": case "B": useLatest(e.key === "A" ? "a" : "b", true); break;
      case "c": if (!replay && (has("a") || has("b"))) { clearing = has("a") && has("b") ? "which" : has("a") ? "a" : "b"; draw(); } break;
      case "r": note = null; void load(); break;
      case "Escape": if (note) { note = null; draw(); } else close(); break;
      case "v": close(); break;
      default: return true; // swallow the screen's own keys while the panel is up
    }
    return true;
  }

  $("ac-close").addEventListener("click", close);
  $("ac-run").addEventListener("click", () => void runReplay());
  $("ac-tab-cand").addEventListener("click", () => switchView("cand"));
  $("ac-tab-res").addEventListener("click", () => switchView("res"));
  $("ac-a").addEventListener("click", () => openPaste("a"));
  $("ac-b").addEventListener("click", () => openPaste("b"));
  $("ac-a-latest").addEventListener("click", (e) => useLatest("a", (e as MouseEvent).shiftKey));
  $("ac-b-latest").addEventListener("click", (e) => useLatest("b", (e as MouseEvent).shiftKey));
  $("ac-ident-cancel").addEventListener("click", cancelIdent);
  $("ac-ident-form").addEventListener("submit", (e) => { e.preventDefault(); submitIdent(); });
  $("ac-key-kind").addEventListener("change", drawKind);
  $("ac-key-cancel").addEventListener("click", cancelKey);
  $("ac-key-form").addEventListener("submit", (e) => { e.preventDefault(); void saveKey(); });
  $("ac-key-instead").addEventListener("click", () => { const who = pasting; cancelPaste(); if (who) openKey(who); });
  $("ac-cancel").addEventListener("click", cancelPaste);
  $("ac-paste-form").addEventListener("submit", (e) => { e.preventDefault(); void savePaste(); });
  area.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); void savePaste(); }
  });

  // A replay finished (ours or one from the terminal).
  void listen<{ handle: string }>("bounty-ac-updated", (e) => {
    if (isOpen() && e.payload?.handle === handle && !replay) void load();
  });

  return {
    open, close, isOpen, key,
    /** The guard changed: the replay state may have too. */
    redraw() { if (isOpen()) draw(); },
  };
}
