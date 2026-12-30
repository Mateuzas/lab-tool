import { invoke } from "@tauri-apps/api/core";
import { ago } from "./programs";

/**
 * The program page dialog (BE-59, docs/CONTRACTS.md §2.4), opened with `p` on a program row. Intigriti's
 * API leaves out the exclusions, FAQ and activity, so the user pastes the page and Claude reads that copy.
 */
export type PageState = { saved_at: string | null; missing: string[]; outdated: boolean; text?: string };

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;

export function describePage(s: PageState): string {
  if (!s.saved_at) return "Not saved yet.";
  const gaps = s.missing.length ? `Not in it: ${s.missing.join(", ")}.` : "Every section is in it.";
  return `Saved ${ago(s.saved_at)}. ${gaps}${s.outdated ? " The program's scope or rules changed since: paste it again." : ""}`;
}

export function setupPage(opts: { nameOf: (handle: string) => string; onSaved: (handle: string, s: PageState) => void; onClose: () => void }) {
  let handle = "";
  let turn = 0; // a newer read, save or close makes an older answer stale
  const dialog = $("pp");
  const text = $<HTMLTextAreaElement>("pp-text");
  const line = $("pp-state");

  function draw(message: string, kind: "" | "gap" | "error" = "") {
    line.textContent = message;
    line.dataset.kind = kind;
  }
  const show = (s: PageState) => draw(describePage(s), !s.saved_at || s.missing.length || s.outdated ? "gap" : "");

  /** Reads the saved page, or stores `paste` first. */
  async function run(paste: string | null) {
    const h = handle, mine = ++turn;
    draw(paste === null ? "Reading the saved page…" : "Saving…");
    try {
      const s = await invoke<PageState>("bounty_page", { handle: h, text: paste });
      if (paste !== null) opts.onSaved(h, s);
      if (mine !== turn) return;
      // what you typed or pasted while it loaded stays
      if (paste === null && !text.value) { text.value = s.text ?? ""; text.select(); }
      show(s);
    } catch (e) {
      if (mine === turn) draw(`${paste === null ? "Couldn't read the saved page" : "Not saved"}: ${String(e)}`, "error");
    }
  }

  function save() {
    if (text.value.trim()) void run(text.value);
    else draw("Paste the page first.", "error");
  }

  function open(h: string) {
    handle = h;
    text.value = "";
    $("pp-title").textContent = `Program page: ${opts.nameOf(h)}`;
    dialog.hidden = false;
    text.focus();
    void run(null);
  }

  function close() {
    turn++;
    dialog.hidden = true;
    opts.onClose();
  }

  $("pp-close").addEventListener("click", close);
  $("pp-form").addEventListener("submit", (e) => { e.preventDefault(); save(); });
  text.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); save(); }
  });

  return {
    open,
    isOpen: () => !dialog.hidden,
    /** Keys while the dialog is open; true when handled. */
    key(e: KeyboardEvent) {
      if (e.key !== "Escape") return false;
      close();
      return true;
    },
  };
}
