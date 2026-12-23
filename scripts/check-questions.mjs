// Sanity-checks public/questions.js so a typo can't ship a broken quiz.
import { readFileSync } from "node:fs";
import vm from "node:vm";

const read = f => readFileSync(new URL(`../public/${f}`, import.meta.url), "utf8");
const ctx = {};
vm.createContext(ctx);
vm.runInContext(read("questions.js") + "\n" + read("lessons.js") + "\n;globalThis.__out = { BANK, LESSONS, PAPERS };", ctx);
new vm.Script(read("app.js")); // app.js must at least parse
const html = read("index.html");
for (const f of ["style.css", "questions.js", "lessons.js", "app.js"]) if (!html.includes(`${f}?v=__BUILD__`)) throw new Error(`index.html must load ${f}?v=__BUILD__`);

const { BANK, LESSONS, PAPERS } = ctx.__out;
const lessonErrors = [];
for (const P of PAPERS) for (const p of P.pick) { const n = BANK.filter(q => q.q.startsWith(p)).length; if (n !== 1) lessonErrors.push(`paper ${P.id}: pick "${p.slice(0, 40)}" matches ${n} questions`); }
for (const L of LESSONS) {
  for (const p of L.pick) { const n = BANK.filter(q => q.q.startsWith(p)).length; if (n !== 1) lessonErrors.push(`week ${L.week}: pick "${p.slice(0, 40)}" matches ${n} questions`); }
  for (const b of L.blocks) if (b.ex && !b.notes?.length) lessonErrors.push(`week ${L.week}: exhibit without notes`);
}
const TOPICS = ["SEC", "NET", "CRY", "GPG", "REC", "CAP", "MSF"];
const EXAM_MIX = { SEC: 5, NET: 4, CRY: 4, GPG: 5, REC: 5, CAP: 4, MSF: 3 };
const errors = [];
const isCorrect = o => o.startsWith("*") && !o.startsWith("\\*");
const text = o => o.split(" ~~ ")[0].replace(/^\\?\*/, "");
const counts = {};
const seen = new Set();

BANK.forEach((q, i) => {
  const where = `#${i} (${(q.q || "").slice(0, 50)}…)`;
  counts[q.type] = (counts[q.type] || 0) + 1;
  if (!TOPICS.includes(q.t)) errors.push(`${where}: unknown topic "${q.t}"`);
  if (!q.q) errors.push(`${where}: missing question text`);
  if (!q.why) errors.push(`${where}: missing explanation`);
  if (seen.has(q.q)) errors.push(`${where}: duplicate question text`);
  seen.add(q.q);
  if (q.type === "mcq" || q.type === "multi") {
    const right = q.o.filter(isCorrect);
    if (q.type === "mcq" && right.length !== 1) errors.push(`${where}: needs exactly one correct option, has ${right.length}`);
    if (q.type === "multi" && right.length < 2) errors.push(`${where}: choose-all needs at least two correct options`);
    const t = q.o.map(text);
    if (new Set(t).size !== t.length) errors.push(`${where}: duplicate options`);
    q.o.filter(o => !isCorrect(o)).forEach(o => { if (!o.includes(" ~~ ")) errors.push(`${where}: wrong option "${text(o)}" has no note`); });
  } else if (q.type === "dd") {
    const gaps = q.parts.filter(Array.isArray);
    if (!gaps.length) errors.push(`${where}: no drop-downs`);
    gaps.forEach((b, k) => { if (b.filter(isCorrect).length !== 1) errors.push(`${where}: gap ${k + 1} needs exactly one correct option`); });
  } else if (q.type === "type") {
    if (!Array.isArray(q.a) || !q.a.length) errors.push(`${where}: typed question needs accepted answers`);
  } else if (q.type === "drag") {
    const ans = q.parts.filter(p => typeof p === "object").map(p => p.a);
    if (!ans.length) errors.push(`${where}: no gaps`);
    if (new Set(ans).size !== ans.length) errors.push(`${where}: two gaps share the same answer`);
    (q.extra || []).forEach(x => { if (ans.includes(x)) errors.push(`${where}: trap piece "${x}" is also an answer`); });
  } else errors.push(`${where}: unknown type "${q.type}"`);
});
// the exam builder draws this many non-past questions from each topic
const pool = BANK.filter(q => q.src !== "past");
for (const [t, n] of Object.entries(EXAM_MIX)) if (pool.filter(q => q.t === t).length < n * 2) errors.push(`not enough practice questions for ${t}`);

errors.push(...lessonErrors);
if (errors.length) { console.error(errors.join("\n")); process.exit(1); }
console.log(`OK: ${BANK.length} questions (${Object.entries(counts).map(([k, v]) => `${v} ${k}`).join(", ")}), ${BANK.filter(q => q.src === "past").length} from past papers; ${LESSONS.length} lessons (${LESSONS.map(L => `W${L.week}: ${L.blocks.length} blocks`).join(", ")})`);
