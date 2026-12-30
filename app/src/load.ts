import { invoke } from "@tauri-apps/api/core";

/**
 * The "load a program" dialog (BE-66, docs/CONTRACTS.md §2.5), opened with `n`: one Bugcrowd program by its link,
 * through Bugcrowd's API. Loading a program again updates it; nothing else does.
 */
export type LoadedProgram = { handle: string; name: string | null; enforced: number; scope_in: number; scope_out: number; notes: string[] };

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;

export function describeLoad(p: LoadedProgram): string {
  return `Loaded ${p.name || p.handle}. The guard can open ${p.enforced} of its ${p.scope_in} targets; ${p.scope_out} are out of scope.`;
}

export function setupLoad(opts: { onLoaded: (handle: string) => void; onClose: () => void }) {
  let busy = false;
  const dialog = $("ld");
  const link = $<HTMLInputElement>("ld-link");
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

  async function run() {
    if (busy) return;
    if (!link.value.trim()) return draw("Paste the program's link first.", "error");
    busy = true;
    draw("Loading from Bugcrowd…");
    try {
      const p = await invoke<LoadedProgram>("bounty_program_load", { link: link.value });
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
    opts.onClose();
  }

  $("ld-close").addEventListener("click", close);
  $("ld-form").addEventListener("submit", (e) => { e.preventDefault(); void run(); });

  return {
    /** `url`: the selected Bugcrowd program's link, so Enter loads it again. */
    open(url: string) {
      if (!busy) { link.value = url; draw(""); }
      dialog.hidden = false;
      link.focus();
      link.select();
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
