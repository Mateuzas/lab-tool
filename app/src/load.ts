import { invoke } from "@tauri-apps/api/core";

/**
 * The "add a program" dialog, opened with `n`: one Bugcrowd or HackerOne program by its link, through that
 * platform's API (BE-66, BE-70, docs/CONTRACTS.md §2.5; loading it again is what updates it), or a manual target typed in (BE-68, §2.1).
 */
export type LoadedProgram = { handle: string; name: string | null; enforced: number; scope_in: number; scope_out: number; notes: string[] };

type AddedTarget = { handle: string; scope_in: number; scope_out: number };

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;

export function describeLoad(p: LoadedProgram): string {
  return `Loaded ${p.name || p.handle}. The guard can open ${p.enforced} of its ${p.scope_in} targets; ${p.scope_out} are out of scope.`;
}

export function setupLoad(opts: { onLoaded: (handle: string) => void; onClose: () => void }) {
  let busy = false;
  let replace = false;   // the name is taken and you were asked: the next save overwrites that target
  let added = false;     // the form holds a target that is saved, so closing empties it
  const dialog = $("ld");
  const form = $<HTMLFormElement>("ld-form");
  const kinds = [...form.querySelectorAll<HTMLInputElement>("#ld-kind input")];
  const text = (id: string) => $<HTMLInputElement | HTMLTextAreaElement>(id).value.trim();
  const isManual = () => kinds.some((r) => r.checked && r.value === "manual");
  const link = $<HTMLInputElement>("ld-link");
  const noScanners = $<HTMLInputElement>("ld-noscan");
  const line = $("ld-state");
  const notes = $("ld-notes");

  function draw(message: string, kind: "" | "error" = "", list: string[] = []) {
    line.textContent = message;
    line.dataset.kind = kind;
    const check = (n: string) => n.startsWith("CHECK, ");
    notes.replaceChildren(...[...list.filter(check), ...list.filter((n) => !check(n))].map((n) => {
      const li = document.createElement("li");
      if (check(n)) li.className = "check";
      const text = n.replace(/^CHECK, /, "");
      li.textContent = text[0].toUpperCase() + text.slice(1);
      return li;
    }));
    notes.hidden = !list.length;
  }

  function drawKind() {
    const m = isManual();
    $("ld-manual").hidden = !m;
    $("ld-by-link").hidden = m;
    $("ld-do").textContent = !m ? "Load program" : replace ? "Replace target" : "Add target";
    $("ld-do-key").textContent = m ? "⌘↵" : "↵";
  }

  async function add() {
    const lines = (id: string) => text(id).split("\n").map((l) => l.trim()).filter(Boolean);
    const rate = Number(text("ld-rate").replace(",", ".") || NaN);
    const target = { name: text("ld-name"), scopeIn: lines("ld-in"), scopeOut: lines("ld-out"), rate, authorizedBy: text("ld-by"),
      note: text("ld-note"), expires: text("ld-expires"), header: text("ld-header"), noScanners: noScanners.checked, replace };
    const missing = !target.name ? ["ld-name", "Give the target a name."] : !target.scopeIn.length ? ["ld-in", "Add at least one line that is in scope."]
      : !(rate >= 0 && rate < Infinity) ? ["ld-rate", "Requests per second must be a number, 0 or more."]
      : !target.authorizedBy ? ["ld-by", "Say who allowed the test."] : null;
    if (missing) { $(missing[0]).focus(); return draw(missing[1], "error"); }
    busy = true;
    draw("Adding…");
    try {
      const t = await invoke<AddedTarget>("bounty_manual_add", { target });
      draw(`${replace ? "Replaced" : "Added"} ${t.handle}: ${t.scope_in} in scope, ${t.scope_out} out. Close this and press u to use it.`);
      replace = false;
      added = true;
      opts.onLoaded(t.handle);
    } catch (e) {
      replace = /already exists/.test(String(e));
      draw(replace ? `You already have a target with this name (${String(e).split(" ")[0]}). Replace it with what's here, or change the name.`
        : `Not added: ${String(e)}`, "error");
    } finally {
      busy = false;
      drawKind();
    }
  }

  async function run() {
    if (busy) return;
    if (isManual()) return add();
    if (!link.value.trim()) return draw("Paste the program's link first.", "error");
    busy = true;
    draw(/hackerone\.com\//.test(link.value) ? "Loading from HackerOne… A program with thousands of targets takes a few minutes." : "Loading from Bugcrowd…");
    try {
      const p = await invoke<LoadedProgram>("bounty_program_load", { link: link.value, noScanners: noScanners.checked });
      draw(describeLoad(p), "", p.notes);
      opts.onLoaded(p.handle);
    } catch (e) {
      draw(`Not loaded: ${String(e)}`, "error");
    } finally {
      busy = false;
    }
  }

  function close() {
    dialog.hidden = true;
    if (added) form.reset();
    added = replace = false;
    opts.onClose();
  }

  $("ld-close").addEventListener("click", close);
  form.addEventListener("submit", (e) => { e.preventDefault(); void run(); });
  form.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" || (!e.metaKey && e.target instanceof HTMLTextAreaElement)) return;
    if (e.repeat) e.preventDefault();   // a key held down must not answer "replace?"
    else if (e.metaKey) { e.preventDefault(); form.requestSubmit(); }
  });
  form.addEventListener("input", () => { if (!busy) { replace = false; drawKind(); } });   // "replace" was asked about what was typed then
  $("ld-kind").addEventListener("change", () => { noScanners.checked = false; draw(""); });
  link.addEventListener("input", () => { noScanners.checked = false; });   // it was said about the other program

  return {
    /** `url`: the selected loaded program's link, so Enter loads it again, with the same "No scanners" choice as now.
     *  `manual`: start with the form for a manual target. */
    open(url: string, manual: boolean, noScan: boolean) {
      if (!busy) {
        if (!manual) noScanners.checked = noScan;
        link.value = url;
        kinds.forEach((r) => { r.checked = (r.value === "manual") === manual; });
        draw("");
        drawKind();
      }
      dialog.hidden = false;
      if (isManual()) $("ld-name").focus(); else { link.focus(); link.select(); }
    },
    isOpen: () => !dialog.hidden,
    /** Keys while the dialog is open; true when handled. */
    key(e: KeyboardEvent) {
      if (e.key !== "Escape") return false;
      close();
      return true;
    },
  };
}
