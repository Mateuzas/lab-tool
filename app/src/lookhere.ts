import { Channel, invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { SyncEvent } from "./programs";

/**
 * The "look here" panel (FE-6, docs/CONTRACTS.md §10): one program's hosts from passive recon and
 * active mapping, most interesting first. Opening a host never sends traffic from the app: the
 * existing `open_program` only opens Intigriti URLs, so the panel shows the URL to paste into
 * Burp's browser (which goes through the scope guard).
 */
export type ReconRow = {
  host: string;
  scope: "in-scope" | "out-of-scope" | "not-in-scope" | string;
  new: boolean;
  live: boolean | null;
  status: number | null;
  title: string | null;
  tech: string[];
  urls: number;
  signals: string[];
  exposures?: string[];
  interest: number;
};

/** A host the program names outside its scope list (BE-39, CONTRACTS §2.2), or an approval to look at again. */
export type ScopeGap = {
  host: string;
  entry: { type: string; value: string };
  quote?: string | null;
  source?: string | null;
  off_pattern?: boolean;    // named in a wildcard entry's note, but that pattern doesn't cover it (BE-61)
  vendor?: string | null;   // the quote names this host by a label (BE-41: "…provided through Clerk")
  evidence?: Record<string, unknown> | null;
  review?: string | null;
};
type Scope = { suggestions: ScopeGap[]; approved: ScopeGap[] };

/** The strongest evidence in a word (the backend's order: redirect, quote, page call, js) and the line
 * that shows the flow evidence, if any. */
function gapSource(g: ScopeGap): [string, string] {
  const e = g.evidence ?? {};
  const ev = !g.evidence ? "" : "location" in e ? `${e.from} answered ${e.status} → ${e.location}`
    : "file" in e ? `Named in ${e.file}, line ${e.line}${e.excerpt ? `: …${e.excerpt}…` : ""}` : `Your browser called ${e.url} from ${e.referer ?? "an in-scope page (XHR)"}`;
  const src = "location" in e ? "redirect" : g.off_pattern ? "doesn't match" : g.vendor ? `names ${g.vendor}` : g.quote ? (g.source === "rules" ? "rules text" : "scope note")
    : "file" in e ? "recon js" : "page call";
  return [src, ev];
}

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const el = <K extends keyof HTMLElementTagNameMap>(tag: K, cls = "", text = "") => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text) e.textContent = text;
  return e;
};
const DASH = "–";
const SCOPE: Record<string, string> = { "out-of-scope": "out of scope", "not-in-scope": "not in scope" };

export function setupLookHere(opts: {
  nameOf: (handle: string) => string;
  active: () => string | null;          // the guard's active program
  onClose: () => void;
}) {
  let handle: string | null = null;
  let rows: ReconRow[] = [];
  let loadError = "";
  let loading = false;
  let showOut = false;
  let selected = 0;
  let shown: ReconRow[] = [];
  let opened: string | null = null;     // URL in the "open in Burp" bar
  let copied = false;
  // One job (map or exposure check) at a time, for the program that was active when it started.
  type Job = "map" | "exposures";
  let map: { kind: Job; handle: string; done: number; total: number; text: string } | null = null;
  let mapError = "";
  // Scope gaps: suggestions, then approvals the program's changes put up for review. They come
  // before the hosts in the j/k order, so `selected` counts gaps first.
  let gaps: ScopeGap[] = [];
  let gapLine = "", gapKind = "", gapHost = "";   // gapHost: shown in bold at the start of gapLine
  let deciding = false;

  const panel = $("lh");
  const body = $("lh-body");
  const wrap = $("lh-table-wrap");

  const isOpen = () => !panel.hidden;

  async function load() {
    if (!handle) return;
    const h = handle;
    loading = true;
    draw();
    const sc = invoke<Scope>("bounty_scope_suggestions", { handle: h }).catch(() => null);   // optional: never blocks the hosts
    try {
      const got = await invoke<ReconRow[]>("bounty_recon_list", { handle: h });
      if (h !== handle) return;
      rows = got ?? [];
      loadError = "";
    } catch (e) {
      if (h !== handle) return;
      loadError = String(e);
    }
    const s = await sc;
    if (h !== handle) return;
    gaps = s ? [...s.suggestions, ...s.approved.filter((a) => a.review)] : [];
    loading = false;
    draw();
  }

  function open(h: string) {
    if (h !== handle) { rows = []; gaps = []; gapLine = gapHost = ""; selected = 0; showOut = false; opened = null; loadError = ""; }
    handle = h;
    panel.hidden = false;
    document.getElementById("programs")!.dataset.lh = "open";
    draw();
    wrap.focus({ preventScroll: true });
    void load();
  }

  function close() {
    panel.hidden = true;
    delete document.getElementById("programs")!.dataset.lh;
    opened = null;
    opts.onClose();
  }

  const VERB: Record<Job, string> = { map: "Mapping", exposures: "Checking exposures on" };

  /** Why `m` / `e` can't run now, or null when it can. */
  function mapBlocked(): string | null {
    const active = opts.active();
    if (map) return map.handle === handle ? null : `${VERB[map.kind]} ${opts.nameOf(map.handle)}. One run at a time.`;
    if (!active) return "Guard off. Mapping sends traffic through the scope guard: press Esc, then u on this program to load it.";
    if (active !== handle) return `The guard has ${opts.nameOf(active)} loaded, and mapping only runs for that program. Press Esc, then u here to switch.`;
    return null;
  }

  async function runMap(kind: Job = "map") {
    if (map && map.handle === handle && map.kind === kind) {   // the same key again: stop it
      try { await invoke("bounty_recon_stop"); } catch (e) { mapError = String(e); draw(); }
      return;
    }
    if (map || mapBlocked() || !handle) return;
    if (kind === "exposures" && !rows.some((r) => r.live)) {
      mapError = "No live hosts yet: press m to map first, then e.";
      draw();
      return;
    }
    const h = handle;
    map = { kind, handle: h, done: 0, total: 0, text: "" };
    mapError = "";
    draw();
    const channel = new Channel<SyncEvent>();
    let finished = false;
    channel.onmessage = (ev) => {
      if (ev.kind === "progress") { map = { kind, handle: h, done: ev.done, total: ev.total, text: ev.text }; draw(); }
      else if (ev.kind === "done") { finished = true; map = null; draw(); if (handle === h) void load(); }
      else if (ev.kind === "error") { finished = true; map = null; mapError = ev.message; draw(); }
    };
    try {
      await invoke(kind === "map" ? "bounty_recon_map" : "bounty_recon_exposures", { onEvent: channel });
    } catch (e) {
      if (!finished) mapError = String(e);
    } finally {
      if (!finished) { map = null; draw(); }
    }
  }

  function url(r: { host: string }) { return `https://${r.host}/`; }

  /** The selected gap, if the selection is in the scope-gaps list. */
  const gapAt = () => (selected < gaps.length ? gaps[selected] : null);

  function openHost() {
    const r = gapAt() ?? shown[selected - gaps.length];
    if (!r) return;
    opened = url(r);
    copied = false;
    draw();
  }

  /** a / d on a gap: add it to the scope or dismiss it (a review flag: confirm or drop the approval). */
  async function decide(approve: boolean) {
    const g = gapAt();
    if (!g || !handle || deciding) return;
    const h = handle;
    deciding = true;
    gapHost = g.host;
    gapLine = approve ? "adding to the scope…" : "dismissing…";
    gapKind = "";
    draw();
    try {
      await invoke("bounty_scope_decide", { handle: h, host: g.host, approve });
      const path = g.entry.value.slice(g.host.length);
      gapLine = approve ? `added to the scope${path ? ` (${path} only)` : ""}. The guard picks it up in a few seconds; press m to map it.`
        : g.review ? "removed from the scope." : "dismissed. It won't be suggested again.";
      gapKind = approve ? "added" : "dismissed";
    } catch (e) {
      gapLine = String(e);
      gapKind = "error";
      gapHost = "";
    }
    deciding = false;
    if (handle !== h) return;
    // the decided row leaves the list: the same index is now the next gap; after the last one, the new last gap
    const i = selected;
    await load();
    if (selected === i && i >= gaps.length && gaps.length) { selected = gaps.length - 1; markSelected(); }
  }

  async function copy() {
    if (!opened) return;
    try { await navigator.clipboard.writeText(opened); copied = true; } catch { copied = false; }
    draw();
  }

  // ---- Rendering ----
  function draw() {
    if (!handle) return;
    const name = opts.nameOf(handle);
    $("lh-title").textContent = `Look here: ${name}`;
    $("lh-handle").textContent = handle;

    const inScope = rows.filter((r) => r.scope === "in-scope");
    const out = rows.length - inScope.length;
    shown = showOut ? rows : inScope;
    if (selected >= gaps.length + shown.length) selected = Math.max(0, gaps.length + shown.length - 1);

    const n = (f: (r: ReconRow) => boolean) => inScope.filter(f).length;
    const sum = rows.length
      ? `${inScope.length} in-scope hosts · ${n((r) => r.new)} new · ${n((r) => r.live === true)} live`
      : "";
    $("lh-sum").textContent = loading && !rows.length ? "Loading…" : sum;

    const tog = $("lh-out");
    tog.hidden = !out;
    tog.setAttribute("aria-pressed", String(showOut));
    const k = el("kbd", "", "x");
    k.setAttribute("aria-hidden", "true");
    tog.replaceChildren(el("span", "", `${showOut ? "Hide" : "Show"} ${out} out of scope`), k);

    // Map button and its line
    const blocked = mapBlocked();
    const mine = map?.handle === handle;
    for (const [id, kind, label, busy, key] of [["lh-map", "map", "Map hosts", "Mapping…", "m"],
      ["lh-exp", "exposures", "Exposures", "Checking…", "e"]] as const) {
      const b = $<HTMLButtonElement>(id);
      const running = mine && map?.kind === kind;
      b.disabled = !!blocked || (mine && !running);   // the running one stays pressable: it stops
      b.classList.toggle("spinning", running);
      b.toggleAttribute("aria-busy", running);
      const kb = el("kbd", "", key);
      kb.setAttribute("aria-hidden", "true");
      b.replaceChildren(el("span", "", running ? `${busy} Stop` : label), kb);
      b.title = running ? "Stop: keeps what was found so far; press again later to resume" : "";
    }
    const ml = $("lh-map-line");
    let mt = "", kind = "";
    if (mine && map) {
      mt = map.total ? `${VERB[map.kind]} ${map.done}/${map.total}: ${map.text}`
        : map.kind === "map" ? "Starting the map through the guard…" : "Starting the exposure checks through the guard…";
      kind = "running";
    } else if (mapError) { mt = mapError.startsWith("No live hosts") ? mapError : `Run failed: ${mapError}`; kind = "error"; }
    else if (blocked) { mt = blocked; kind = "blocked"; }
    ml.textContent = mt;
    ml.dataset.kind = kind;
    ml.hidden = !mt;
    ml.style.setProperty("--p", mine && map?.total ? String(map.done / map.total) : "0");

    drawGaps();

    // Rows
    const frag = document.createDocumentFragment();
    shown.forEach((r, i) => frag.append(row(r, gaps.length + i)));
    body.replaceChildren(frag);

    const empty = $("lh-empty");
    let et = "";
    if (loadError) et = `Couldn't read the recon list: ${loadError}`;
    else if (loading && !rows.length) et = "Loading the recon list…";
    else if (!rows.length) et = "No hosts yet. Passive recon runs on its own after a sync when this program gains a wildcard, or when you use the program.";
    else if (!shown.length) et = `Every host is out of scope. Press x to show the ${out}.`;
    empty.textContent = et;
    empty.hidden = !et;
    $("lh-table").hidden = !shown.length;

    const bar = $("lh-open");
    bar.hidden = !opened;
    if (opened) {
      $("lh-open-url").textContent = opened;
      $("lh-copy").textContent = copied ? "Copied" : "Copy";
    }
    markSelected();
  }

  function drawGaps() {
    const box = $("lh-gaps");
    const n = gaps.filter((g) => !g.review).length, rv = gaps.length - n;
    box.hidden = !gaps.length && !gapLine;
    $("lh-gap-keys").hidden = !gaps.length;
    const t = $("lh-gaps-title");
    t.replaceChildren(
      n ? `${n} ${n === 1 ? "host" : "hosts"} found that the scope doesn't list` : rv ? "Your scope additions" : "Scope",
      el("span", "", rv ? ` · ${rv} to check again after a program change` : n ? " · only you can add them to the scope" : ""));
    const list = $("lh-gaps-list");
    list.replaceChildren(...gaps.map((g, i) => {
      const li = el("li");
      li.dataset.i = String(i);
      if (g.review) li.classList.add("review");
      const host = el("span", "g-host", g.host);
      const path = g.entry.value.slice(g.host.length);
      if (path) host.append(el("span", "g-path", path));
      host.title = g.entry.value;
      const [src, ev] = gapSource(g);
      const chip = el("span", g.review || src === "doesn't match" ? "sig g-src review" : "sig g-src", g.review ? "check again" : src);
      const why = el("span", "g-why");
      if (g.review) why.append(`Approved earlier, but ${g.review}. a keeps it, d removes it.`);
      else {
        if (g.quote) { why.append(el("q", "", g.quote)); if (g.source && g.source !== "rules") why.append(` (${g.source}${g.off_pattern ? ", which doesn't cover this host" : ""})`); }
        if (ev) why.append(g.quote ? ` · ${ev}` : ev);
      }
      li.append(host, chip, why);
      li.addEventListener("click", () => { selected = i; markSelected(); });
      return li;
    }));
    const line = $("lh-gaps-line");
    line.replaceChildren(...(gapHost ? [el("strong", "", gapHost), " "] : []), gapLine);
    line.hidden = !gapLine;
    line.dataset.kind = gapKind;
  }

  function row(r: ReconRow, i: number) {
    const tr = el("tr");
    tr.dataset.i = String(i);
    if (r.new) tr.classList.add("new");
    if (r.live === false) tr.classList.add("dead");
    if (r.scope !== "in-scope") tr.classList.add("out");

    const it = el("td", "num interest");
    const bar = el("span", "ibar");
    bar.style.setProperty("--w", String(Math.max(0, Math.min(1, r.interest))));
    bar.setAttribute("aria-hidden", "true");
    it.append(bar, el("span", "v", r.interest.toFixed(2)));
    it.title = "Interest: new 0.35, live 0.15, 0.1 per signal";

    const host = el("td", "host");
    host.append(el("span", "h", r.host));
    if (r.new) { const t = el("span", "lh-new", "new"); t.title = "First seen in the last 7 days"; host.append(t); }
    if (r.scope !== "in-scope") host.append(el("span", "lh-scope", SCOPE[r.scope] ?? r.scope));
    host.title = r.host;

    const st = el("td", "num status", r.live === false ? "dead" : r.status != null ? String(r.status) : DASH);
    if (r.live === null) st.title = "Not mapped yet: press m";
    if (r.status != null && r.status >= 300 && r.status < 400) st.classList.add("redir");

    const title = el("td", "title", r.title || DASH);
    if (r.title) title.title = r.title;
    const tech = el("td", "tech", r.tech.length ? r.tech.join(", ") : DASH);
    if (r.tech.length) tech.title = r.tech.join(", ");
    const urls = el("td", "num urls", r.urls ? String(r.urls) : DASH);
    const sig = el("td", "signals");
    for (const s of r.signals) {
      const chip = el("span", `sig sig-${s}`, s);
      if (s === "exposed" && r.exposures?.length) chip.title = `Possible: ${r.exposures.join(", ")}. Confirm in Burp.`;
      sig.append(chip);
    }

    tr.append(it, host, st, title, tech, urls, sig);
    tr.addEventListener("click", () => { selected = i; markSelected(); });
    tr.addEventListener("dblclick", () => { selected = i; openHost(); });
    return tr;
  }

  function markSelected() {
    for (const tr of [...$("lh-gaps-list").children, ...body.children]) {
      const on = Number((tr as HTMLElement).dataset.i) === selected;
      tr.classList.toggle("selected", on);
      if (on) { tr.setAttribute("aria-selected", "true"); tr.scrollIntoView({ block: "nearest" }); }
      else tr.removeAttribute("aria-selected");
    }
  }

  function move(by: number) {
    const total = gaps.length + shown.length;
    if (!total) return;
    selected = Math.max(0, Math.min(total - 1, selected + by));
    markSelected();
  }

  /** Keys while the panel is open. True when handled (the screen below gets nothing). */
  function key(e: KeyboardEvent): boolean {
    if (!isOpen()) return false;
    const onButton = !!(e.target as HTMLElement).closest("button");
    switch (e.key) {
      case "j": case "ArrowDown": move(1); break;
      case "k": case "ArrowUp": move(-1); break;
      case "Home": move(-1e6); break;
      case "End": case "G": move(1e6); break;
      case "Enter": if (onButton) return false; openHost(); break;
      case "o": openHost(); break;
      case "y": void copy(); break;
      case "m": void runMap(); break;
      case "e": void runMap("exposures"); break;
      case "x": showOut = !showOut; draw(); break;
      case "a": void decide(true); break;
      case "d": void decide(false); break;
      case "Escape": if (opened) { opened = null; draw(); } else close(); break;
      case "l": close(); break;
      case "Tab": case " ": return false;
      default: return true; // swallow the screen's own keys (r, u, g…) while the panel is up
    }
    return true;
  }

  $("lh-close").addEventListener("click", close);
  $("lh-out").addEventListener("click", () => { showOut = !showOut; draw(); });
  $("lh-map").addEventListener("click", () => void runMap());
  $("lh-exp").addEventListener("click", () => void runMap("exposures"));
  $("lh-copy").addEventListener("click", () => void copy());

  // Rust finished passive recon for a program (§10.4).
  void listen<{ handle: string }>("bounty-recon-updated", (e) => {
    if (isOpen() && e.payload?.handle === handle) void load();
  });

  return {
    open, close, isOpen, key,
    /** The guard changed: the map button's state may have too. */
    redraw() { if (isOpen()) draw(); },
    /** `m` from the table: open the panel and map. */
    map(h: string) { open(h); void runMap(); },
  };
}
