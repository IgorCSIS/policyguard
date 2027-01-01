/**
 * PolicyGuard: the page.
 *
 * Paste log lines and each one comes back as allow, alert or ignore, with the
 * rule that decided and the path through the automaton. The engine in lib/ is a
 * port of the Python package, and scripts/check-parity.mjs proves they agree.
 *
 * Nothing is uploaded. The rules and the sample log load from this site's own
 * folder, and after that the page makes no requests at all.
 */
import "./style.css";
import { PolicyEngine, type Report, type Verdict } from "./lib/engine.ts";
import { DECISIONS, parseRulePack, type Decision, type RulePack } from "./lib/rules.ts";

const small = matchMedia("(max-width:1000px)");
let SLOTS = small.matches ? 6 : 9;
const SAY: Record<Decision, string> = { alert: "Alert", allow: "Allow", ignore: "Ignore" };
const el = <T extends HTMLElement>(id: string): T => {
  const node = document.getElementById(id);
  if (!node) throw new Error(`#${id} not found`);
  return node as T;
};
const make = (tag: string, cls = "", text = ""): HTMLElement => {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  node.textContent = text;
  return node;
};
const calm = matchMedia("(prefers-reduced-motion: reduce)");

let pack: RulePack | null = null;
let report: Report | null = null;
let text = "", from = "";
let page = 0;
let picked: Verdict | null = null;
const off = new Set<string>();
const hidden = new Set<Decision>();

const shown = (): Verdict[] => report?.verdicts.filter((v) => !hidden.has(v.decision)) ?? [];
const many = (n: number, one: string, more = `${one}s`): string => `${n.toLocaleString("en-US")} ${n === 1 ? one : more}`;
function say(message: string, bad = false): void { el("status").textContent = message; el("status").classList.toggle("bad", bad); }

/* ------------------------------------------------------------- the console */

function draw(): void {
  const list = shown(), pages = Math.max(1, Math.ceil(list.length / SLOTS));
  page = Math.max(0, Math.min(page, pages - 1));
  const visible = list.slice(page * SLOTS, page * SLOTS + SLOTS);
  const had = document.activeElement?.closest("#lines") ? [...el("lines").querySelectorAll("button")].indexOf(document.activeElement as HTMLButtonElement) : -1;
  el("lines").replaceChildren(...visible.map((v) => {
    const li = make("li"), b = make("button", v.decision) as HTMLButtonElement;
    b.type = "button"; b.title = v.raw; b.setAttribute("aria-pressed", String(v === picked));
    b.append(make("i", "", String(v.line)), make("span", "", v.raw), make("b", "", SAY[v.decision]));
    b.onclick = () => pick(v);
    li.append(b);
    return li;
  }));
  if (had >= 0) el("lines").querySelectorAll("button")[had]?.focus();
  el("none").hidden = visible.length > 0;
  el("page").textContent = list.length ? `${page * SLOTS + 1} to ${page * SLOTS + visible.length} of ${list.length.toLocaleString("en-US")}` : "0 lines";
  el<HTMLButtonElement>("prev").disabled = page === 0;
  el<HTMLButtonElement>("next").disabled = page >= pages - 1;
  for (const d of DECISIONS) el(`n-${d}`).textContent = `${SAY[d]} ${(report?.counts[d] ?? 0).toLocaleString("en-US")}`;
  const alerts = report?.counts.alert ?? 0;
  el("go").querySelector("span")!.textContent = alerts ? "Next alert" : "No alerts";
  el("go").toggleAttribute("aria-disabled", !alerts);
}

/** The tablet: which rule, why, and the states it went through. The room turns with it. */
function pick(v: Verdict | null): void {
  picked = v;
  el("stage").classList.toggle("alarm", v?.decision === "alert");
  const slab = el("slab");
  if (!v) { slab.replaceChildren(make("h3", "", "Pick a line"), make("p", "", "You will see the rule that decided it, and why.")); draw(); return; }
  const path = make("p", "path"); path.setAttribute("aria-label", v.pathText);
  (v.path.length ? v.path : [0]).forEach((q) => path.append(make("i", "", `q${q}`)));
  path.append(make("b", "", v.ruleId === "default" ? "no rule" : "match"));
  slab.replaceChildren(
    make("p", `call ${v.decision}`, v.severity ? `${SAY[v.decision]}, ${v.severity}` : SAY[v.decision]),
    make("h3", "", v.ruleLabel || "No rule matched"),
    make("p", "why", v.ruleId === "default" ? "Nothing in the rules covers this line, so it is left alone." : v.reason), path);
  draw();
}
function nextAlert(): void {
  if (!report?.counts.alert) return;
  hidden.delete("alert"); el<HTMLInputElement>("f-alert").checked = true;
  const list = shown(), at = picked ? list.indexOf(picked) : -1;
  const i = [...list.keys()].find((k) => k > at && list[k]?.decision === "alert") ?? list.findIndex((v) => v.decision === "alert");
  page = Math.floor(i / SLOTS); pick(list[i] ?? null);
}

/* ------------------------------------------------------------ the log */

function classify(): void {
  if (!pack) return;
  const rules = pack.rules.filter((r) => !off.has(r.ruleId));
  const was = picked?.line;
  report = new PolicyEngine({ ...pack, rules }).classifyText(text);
  const n = report.verdicts.length, a = report.counts.alert;
  say(`${from}: ${many(n, "line")}, ${a ? `${many(a, "alert")} worth a look` : "nothing worth an alert"}.${off.size ? ` ${many(off.size, "rule")} switched off.` : ""}`);
  page = 0; picked = null;
  const same = was === undefined ? undefined : report.verdicts.find((v) => v.line === was);
  const first = same ?? report.verdicts.find((v) => v.decision === "alert") ?? report.verdicts[0] ?? null;
  const at = first ? shown().indexOf(first) : -1;
  if (at >= 0) page = Math.floor(at / SLOTS);
  pick(first);
}
function take(next: string, name: string): boolean {
  const clean = next.replace(/\r\n?/g, "\n");
  if (!clean.trim()) { say("There are no lines in that.", true); return false; }
  text = clean; from = name; picked = null; classify();
  return true;
}
async function open(file: File): Promise<void> {
  if (/\.(gz|zip|xlsx?|pdf|evtx|png|jpe?g)$/i.test(file.name)) { say(`${file.name} is not plain text. Unpack or export it as .log or .txt first.`, true); return; }
  if (file.size > 8_000_000) { say(`${file.name} is over 8 MB. Try one day at a time.`, true); return; }
  try { take(await file.text(), file.name); } catch { say(`${file.name} could not be read.`, true); }
}
const load = async (name: string): Promise<Response> => {
  const r = await fetch(`${import.meta.env.BASE_URL}${name}`);
  if (!r.ok) throw new Error(name);
  return r;
};
async function sample(): Promise<void> {
  try { take(await (await load("office-auth.log")).text(), "Sample office log"); } catch { say("The sample log could not be loaded. Check your connection, or paste your own lines.", true); }
}

small.addEventListener("change", () => { const first = page * SLOTS; SLOTS = small.matches ? 6 : 9; page = Math.floor(first / SLOTS); draw(); });

/* ------------------------------------------------------------ the rules */

function rules(): void {
  if (!pack) return;
  el("rules").replaceChildren(...pack.rules.map((r) => {
    const li = make("li"), label = make("label"), box = document.createElement("input");
    box.type = "checkbox"; box.checked = true;
    box.onchange = () => { if (box.checked) off.delete(r.ruleId); else off.add(r.ruleId); classify(); };
    const words = make("span"); words.append(make("b", "", r.label), make("small", "", r.description));
    label.append(box, words, make("em", r.decision, r.threshold > 1 ? `${SAY[r.decision]} at ${r.threshold}` : SAY[r.decision]));
    li.append(label);
    return li;
  }));
}
function save(): void {
  if (!report) return;
  const q = (v: string): string => `"${(/^[=+@\t-]/.test(v) ? `'${v}` : v).replace(/"/g, '""')}"`;
  const rows = report.verdicts.map((v) => [String(v.line), v.decision, v.severity, v.ruleId, v.reason, v.pathText, v.raw].map(q).join(","));
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([["line,decision,severity,rule,reason,path,log", ...rows].join("\r\n")], { type: "text/csv" }));
  a.download = "policyguard.csv"; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

/* --------------------------------------------------------------- wiring */

el("go").onclick = nextAlert;
el("prev").onclick = () => { page -= 1; draw(); };
el("next").onclick = () => { page += 1; draw(); };
el("save").onclick = save;
el("use-sample").onclick = () => void sample();
for (const d of DECISIONS) el<HTMLInputElement>(`f-${d}`).onchange = (e) => {
  if ((e.target as HTMLInputElement).checked) hidden.delete(d); else hidden.add(d);
  page = 0; draw();
};
const file = el<HTMLInputElement>("file");
file.onchange = () => { const f = file.files?.[0]; if (f) void open(f); file.value = ""; };
const desk = el("desk");
desk.addEventListener("dragover", (e) => { e.preventDefault(); desk.classList.add("over"); });
desk.addEventListener("dragleave", (e) => { if (!desk.contains(e.relatedTarget as Node | null)) desk.classList.remove("over"); });
desk.addEventListener("drop", (e) => { e.preventDefault(); desk.classList.remove("over"); const f = e.dataTransfer?.files[0]; if (f) void open(f); });
const toggle = (show: boolean): void => { el("paste").hidden = !show; el("paste-open").setAttribute("aria-expanded", String(show)); };
el("paste-open").onclick = () => { toggle(el("paste").hidden); if (!el("paste").hidden) el("paste-box").focus(); };
el("paste").onsubmit = (e) => {
  e.preventDefault();
  if (take(el<HTMLTextAreaElement>("paste-box").value, "Your lines")) { toggle(false); desk.scrollIntoView({ behavior: calm.matches ? "auto" : "smooth" }); }
};
const links = [...document.querySelectorAll<HTMLAnchorElement>('.top nav a[href^="#"]')];
const eye = new IntersectionObserver((seen) => seen.forEach((e) => links.find((x) => x.hash === `#${e.target.id}`)?.toggleAttribute("aria-current", e.isIntersecting)), { rootMargin: "-45% 0px -50%" });
links.forEach((a) => eye.observe(el(a.hash.slice(1))));

pick(null);
try { pack = parseRulePack(await (await load("baseline.json")).json()); rules(); await sample(); } catch { say("The rules could not be loaded. Check your connection and reload the page.", true); }
