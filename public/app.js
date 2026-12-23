/* IT6011 final exam practice app. Questions live in questions.js. */
"use strict";
/* ---------- helpers ---------- */
const $ = s => document.querySelector(s);
const esc = s => String(s).replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const norm = s => String(s).replace(/\s+/g, " ").trim();
const shuffle = a => { a = a.slice(); for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
const store = {
  get(k, d) { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) {} }
};
const KEY_MISSED = "it6011_missed", KEY_HIST = "it6011_hist";
const UNIT_NAMES = { SEC: "Security basics and risk", NET: "Pen testing and network security", CRY: "Cryptography and hashing", GPG: "GPG keys and encryption", REC: "Recon and Nmap", CAP: "Netcat, tcpdump and Wireshark", MSF: "Metasploit console and scanners" };
const UNIT_SHORT = { SEC: "Basics and risk", NET: "Network security", CRY: "Crypto and hashing", GPG: "GPG", REC: "Recon and Nmap", CAP: "Capture tools", MSF: "Metasploit" };
const TYPE_NAMES = { mcq: "Multiple choice", multi: "Choose all", dd: "Drop-down", type: "Type the command", drag: "Build the command" };
const TOOLS = /(^|sudo )(sudo|nmap|nc|tcpdump|gpg|msfconsole|certutil|sha256sum|sha1sum|md5sum|nslookup|dig|ftp|file|touch|use|set|run|search|show|back|exit|info)(?=\s|$)/gm;
function hl(text) {
  // colour tool names and command-line flags; everything is escaped first
  return esc(text).replace(/(^|\s)(--?[A-Za-z][\w-]*)/g, '$1<span class="f">$2</span>').replace(TOOLS, '$1<span class="k">$2</span>');
}
const looksCmd = t => /^(sudo |nmap|nc |tcpdump|gpg|msfconsole|certutil|sha256sum|md5sum|nslookup|dig |use |set |search |show |run$|exploit$|site:|-)/.test(t) || /^[\d.:/ ]+$/.test(t) || /^[0-9A-F]{4} /.test(t) || /^[0-9a-f]{2}:/.test(t);

/* ---------- parse bank ---------- */
function parseOpt(o) {
  let note = "";
  const at = o.indexOf(" ~~ ");
  if (at >= 0) { note = o.slice(at + 4); o = o.slice(0, at); }
  if (o.startsWith("\\*")) return { t: o.slice(1), c: false, note };
  if (o.startsWith("*")) return { t: o.slice(1), c: true, note };
  return { t: o, c: false, note };
}
BANK.forEach((q, i) => {
  q.id = (q.src === "past" ? "P" : q.type.toUpperCase()) + "-" + i;
  const nl = q.q.indexOf("\n");
  q.lead = nl >= 0 ? q.q.slice(0, nl) : q.q;
  q.code = nl >= 0 ? q.q.slice(nl + 1) : "";
  // a question sentence written after the exhibit is shown under the window, not inside it
  const tail = q.code.match(/\n\n((?:What|Which|The command|How|Why)[^\n]*[?:])$/);
  q.after = tail ? tail[1] : "";
  if (tail) q.code = q.code.slice(0, tail.index);
  if (q.type === "mcq" || q.type === "multi") {
    const ps = q.o.map(parseOpt);
    q.opts = ps.map(p => p.t);
    q.rights = ps.filter(p => p.c).map(p => p.t);
    q.correct = q.rights.join("; ");
    q.notes = Object.fromEntries(ps.filter(p => p.note).map(p => [p.t, p.note]));
    q.keepOrder = q.opts.length < 4 && q.src === "past";
  } else if (q.type === "dd") {
    q.blanks = [];
    q.segs = q.parts.map(p => {
      if (Array.isArray(p)) { const ps = p.map(parseOpt); q.blanks.push({ opts: ps.map(x => x.t), ans: ps.find(x => x.c).t }); return { blank: q.blanks.length - 1 }; }
      return { text: p };
    });
  } else if (q.type === "drag") {
    q.blanks = [];
    q.segs = q.parts.map(p => {
      if (typeof p === "object") { q.blanks.push({ ans: p.a }); return { blank: q.blanks.length - 1 }; }
      return { text: p };
    });
  }
});
const byId = Object.fromEntries(BANK.map(q => [q.id, q]));
// a lesson's mini quiz = its own questions + the bank questions it picks by their opening words
LESSONS.forEach(L => {
  const picked = L.pick.map(s => BANK.find(q => q.q.startsWith(s))).filter(Boolean);
  L.qs = [...new Set([...BANK.filter(q => q.w === L.week), ...picked])];
});
const lessonById = Object.fromEntries(LESSONS.map(L => [L.id, L]));
PAPERS.forEach(P => { P.qs = P.pick.map(s => BANK.find(q => q.q.startsWith(s))).filter(Boolean); });
const paperById = Object.fromEntries(PAPERS.map(P => [P.id, P]));
const paperLabel = P => `IT6011 - ${P.title}`;
const quizLabel = L => `IT6011 - Week ${L.week} quiz`;


/* ---------- exhibits: terminal, Command Prompt, Wireshark and Zenmap windows ---------- */
// questions.js marks an exhibit with a prefix: §CMD (Windows), §WS{json} (Wireshark),
// §ZEN{json} (Zenmap). Anything else is shown as a Kali terminal. {{HIDDEN}} draws the
// red scribble the lecturer used to hide the command.
const hidden = h => h.replace(/\{\{HIDDEN\}\}/g, '<span class="redact"></span>');
function kaliLine(l) {
  let m;
  if ((m = l.match(/^(root@[\w-]+)(:[^#$]*[#$])(.*)$/))) return `<span class="p-user">${esc(m[1])}</span><span class="p-path">${esc(m[2])}</span>${hidden(esc(m[3]))}`;
  if ((m = l.match(/^(msf\d?)(?: (\w+)\(([^)]*)\))?( ?> ?)(.*)$/))) return `<span class="p-msf">${m[1]}</span>${m[2] ? ` ${esc(m[2])}(<span class="p-mod">${esc(m[3])}</span>)` : ""}${m[4]}${hidden(esc(m[5]))}`;
  if ((m = l.match(/^(meterpreter|ftp)( > ?|> ?)(.*)$/))) return `<span class="p-msf">${m[1]}</span>${m[2]}${esc(m[3])}`;
  if ((m = l.match(/^\[([*+!-])\](.*)$/))) return `<span class="st st-${{"*": "i", "+": "ok", "!": "w", "-": "bad"}[m[1]]}">[${m[1]}]</span>${esc(m[2])}`;
  return hidden(esc(l));
}
function termHTML(code) {
  const title = (code.match(/^root@([\w-]+)/m) || [0, "kali"])[1];
  return `<figure class="win kali"><div class="bar"><span class="dots"><i></i><i></i><i></i></span><span class="ttl">root@${esc(title)}: ~</span></div><div class="menu">File&nbsp; Edit&nbsp; View&nbsp; Search&nbsp; Terminal&nbsp; Help</div><pre class="kt">${code.split("\n").map(kaliLine).join("\n")}</pre></figure>`;
}
function cmdHTML(code) {
  return `<figure class="win cmd"><div class="bar"><span class="ttl">Command Prompt</span><span class="ctl">&#8212;&nbsp; &#9744;&nbsp; &#10005;</span></div><pre class="ct">${code.split("\n").map(l => hidden(esc(l))).join("\n")}</pre></figure>`;
}
function wsColor(proto, info) {
  if (/\[RST/.test(info)) return "rst";
  if (/\[(SYN|FIN)/.test(info)) return "syn";
  return { ARP: "arp", DNS: "udp", UDP: "udp", HTTP: "http", FTP: "tcp", "FTP-DATA": "tcp", TELNET: "tcp", SSH: "tcp", ICMP: "icmp", TCP: "tcp" }[proto] || "tcp";
}
function wsHTML(o) {
  const rows = o.rows.map(r => {
    const [no, time, src, dst, proto, len, info] = r;
    return `<tr class="c-${wsColor(proto, info)}${String(no) === String(o.sel) ? " sel" : ""}"><td>${no}</td><td>${esc(time)}</td><td>${esc(src)}</td><td>${esc(dst)}</td><td>${esc(proto)}</td><td>${len}</td><td>${esc(info)}</td></tr>`;
  }).join("");
  const det = (o.details || []).map(d => typeof d === "string"
    ? `<div class="tw">&#9656; ${esc(d)}</div>`
    : `<div class="tw">&#9662; ${esc(d.t)}</div>${d.items.map(x => `<div class="tw in">${esc(x)}</div>`).join("")}`).join("");
  return `<figure class="win ws"><div class="bar"><span class="ttl">${esc(o.title || "Capturing from eth0")} - Wireshark</span></div>
    <div class="menu">File&nbsp; Edit&nbsp; View&nbsp; Go&nbsp; Capture&nbsp; Analyze&nbsp; Statistics&nbsp; Telephony&nbsp; Tools&nbsp; Help</div>
    <div class="wsf ${o.filter ? "on" : ""}"><span>Filter:</span><span class="box">${o.filter ? esc(o.filter) : "Apply a display filter ..."}</span><span class="act">Expression...&nbsp; Clear&nbsp; Apply</span></div>
    <div class="wsl"><table><thead><tr><th>No.</th><th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Length</th><th>Info</th></tr></thead><tbody>${rows}</tbody></table></div>
    ${det ? `<div class="wsd">${det}</div>` : ""}${o.hex ? `<pre class="wsh">${esc(o.hex.join("\n"))}</pre>` : ""}
    <div class="wss">Packets: ${o.total || o.rows.length} &middot; Displayed: ${o.rows.length}</div></figure>`;
}
function zenHTML(o) {
  return `<figure class="win zen"><div class="bar"><span class="ttl">Zenmap</span></div><div class="menu">Scan&nbsp; Tools&nbsp; Profile&nbsp; Help</div>
    <div class="zrow"><span>Target:</span><span class="zin">${esc(o.target)}</span><span>Profile:</span><span class="zin redact-box"><span class="redact"></span></span><span class="zbtn">Scan</span><span class="zbtn">Cancel</span></div>
    <div class="zrow"><span>Command:</span><span class="zin wide">${esc(o.command)}</span></div>
    <div class="ztabs"><span class="on">Nmap Output</span><span>Ports / Hosts</span><span>Topology</span><span>Host Details</span><span>Scans</span></div>
    <pre class="zout">${esc(o.output)}</pre></figure>`;
}
function exhibitHTML(code) {
  if (code.startsWith("§WS")) return wsHTML(JSON.parse(code.slice(3)));
  if (code.startsWith("§ZEN")) return zenHTML(JSON.parse(code.slice(4)));
  if (code.startsWith("§CMD")) return cmdHTML(code.slice(4).replace(/^\n/, ""));
  return termHTML(code);
}

/* ---------- attempt state ---------- */
let lesson = null;
let A = null, view = "home", timerId = null, pickedTok = null, navOpen = false, A_settings = null;

function prep(q) {
  const p = { q, id: q.id };
  if (q.type === "mcq" || q.type === "multi") p.opts = q.keepOrder ? q.opts.slice() : shuffle(q.opts);
  if (q.type === "dd") p.bopts = q.blanks.map(b => shuffle(b.opts));
  if (q.type === "drag") p.pool = shuffle([...q.blanks.map(b => b.ans), ...q.extra]);
  return p;
}
function emptyAns(p) {
  const t = p.q.type;
  if (t === "mcq") return null;
  if (t === "multi") return [];
  if (t === "type") return "";
  return p.q.blanks.map(() => t === "dd" ? "" : null);
}
function isAnswered(p, a) {
  const t = p.q.type;
  if (t === "mcq") return a != null;
  if (t === "multi") return a.length > 0;
  if (t === "type") return norm(a) !== "";
  return a.some(x => x !== "" && x != null);
}
function blankOK(p, a, i) {
  const b = p.q.blanks[i];
  return p.q.type === "dd" ? a[i] === b.ans : a[i] != null && norm(p.pool[a[i]]) === norm(b.ans);
}
const typeOK = (q, a) => q.a.some(x => norm(x) === norm(a));
function score(p, a) {
  const q = p.q;
  if (q.type === "mcq") return a === q.correct ? 1 : 0;
  if (q.type === "multi") {
    const good = a.filter(x => q.rights.includes(x)).length, bad = a.length - good;
    return Math.max(0, (good - bad) / q.rights.length);
  }
  if (q.type === "type") return typeOK(q, a) ? 1 : 0;
  return q.blanks.filter((b, i) => blankOK(p, a, i)).length / q.blanks.length;
}
const answeredCount = () => A.qs.filter((p, k) => isAnswered(p, A.ans[k])).length;

function startAttempt(mode, list, minutes, label) {
  A = { mode, label, qs: list.map(prep), cur: 0, flags: {}, checked: {}, start: Date.now(), end: minutes ? Date.now() + minutes * 60000 : null, done: false };
  A.ans = A.qs.map(emptyAns);
  navOpen = false; view = "quiz"; render(); startTimer();
}
const pickN = (arr, n) => shuffle(arr).slice(0, n);
const EXAM_MIX = { SEC: 5, NET: 4, CRY: 4, GPG: 5, REC: 5, CAP: 4, MSF: 3 };
function buildExam() {
  const pool = BANK.filter(q => q.src !== "past");
  const list = [];
  for (const [u, n] of Object.entries(EXAM_MIX)) list.push(...pickN(pool.filter(q => q.t === u), n));
  return shuffle(list);
}

/* ---------- timer ---------- */
function timeText() {
  const left = Math.max(0, A.end - Date.now()), m = Math.floor(left / 60000), s = Math.floor(left / 1000) % 60;
  return `${m}:${String(s).padStart(2, "0")} left`;
}
function startTimer() {
  clearInterval(timerId);
  if (!A || !A.end) return;
  timerId = setInterval(() => {
    const left = A.end - Date.now();
    if (left <= 0) { clearInterval(timerId); finish(); return; }
    const el = $("#timer"); if (el) { el.textContent = timeText(); el.classList.toggle("low", left < 5 * 60000); }
  }, 500);
}

/* ---------- top bar ---------- */
function updateBar() {
  const right = $("#barright"), prog = $("#progress"), sub = $("#sub");
  if (view === "quiz" || view === "summary") {
    sub.textContent = A.label;
    right.innerHTML = `${A.end ? `<span class="chip-timer ${A.end - Date.now() < 300000 ? "low" : ""}" id="timer">${timeText()}</span>` : ""}${view === "quiz" ? `<button class="btn-qnav" data-act="togglenav" aria-expanded="${navOpen}">${A.cur + 1} of ${A.qs.length}</button>` : ""}`;
    prog.hidden = false; prog.firstElementChild.style.width = (100 * answeredCount() / A.qs.length) + "%";
  } else {
    sub.textContent = view === "review" ? A.label + ", results" : view === "key" ? "Past papers, answer key" : view === "lesson" ? `Week ${lesson.week} lesson` : view === "practical" ? "GPG practical simulator" : view === "week4lab" ? "Week 4 practical" : view === "week5lab" ? "Week 5 practical" : view === "week6lab" ? "Week 6 practical" : view === "week8lab" ? "Week 8 practical" : "Final exam practice";
    right.innerHTML = ""; prog.hidden = true;
  }
}

/* ---------- render ---------- */
let lastKey = "";
function render() {
  const app = $("#app");
  if (view === "home") app.innerHTML = homeHTML();
  else if (view === "quiz") app.innerHTML = quizHTML();
  else if (view === "summary") app.innerHTML = summaryHTML();
  else if (view === "key") app.innerHTML = keyHTML();
  else if (view === "lesson") app.innerHTML = lessonHTML();
  else if (view === "practical") { PRACTICAL.mount(app); updateBar(); bind(); lastKey = "practical"; window.scrollTo(0, 0); return; }
  else if (view === "week4lab") { WEEK4.mount(app); updateBar(); bind(); lastKey = "week4lab"; window.scrollTo(0, 0); return; }
  else if (view === "week5lab") { WEEK5.mount(app); updateBar(); bind(); lastKey = "week5lab"; window.scrollTo(0, 0); return; }
  else if (view === "week6lab") { WEEK6.mount(app); updateBar(); bind(); lastKey = "week6lab"; window.scrollTo(0, 0); return; }
  else if (view === "week8lab") { WEEK8.mount(app); updateBar(); bind(); lastKey = "week8lab"; window.scrollTo(0, 0); return; }
  else app.innerHTML = reviewHTML();
  updateBar();
  bind();
  const key = view + ":" + (A ? A.cur : "") + (lesson ? lesson.id : "");
  if (key !== lastKey) window.scrollTo(0, 0);
  lastKey = key;
}

function homeHTML() {
  const nonPast = BANK.filter(q => q.src !== "past");
  const past = BANK.filter(q => q.src === "past");
  const cnt = f => nonPast.filter(f).length;
  const missed = store.get(KEY_MISSED, []).filter(id => byId[id]);
  const hist = store.get(KEY_HIST, []).slice(-6).reverse();
  const perUnit = Object.keys(UNIT_NAMES).map(u => [u, BANK.filter(q => q.t === u).length]);
  const maxU = Math.max(...perUnit.map(x => x[1]));
  const examN = Object.values(EXAM_MIX).reduce((x, y) => x + y, 0);
  return `
  <section class="hero">
    <div class="hero-main">
      <span class="eyebrow">Built from the real past papers</span>
      <h1>Revise IT6011 with the questions that actually came up.</h1>
      <p>${BANK.length} questions: the ${past.length} rebuilt from past quizzes and finals, plus extra ones in the same style. Every answer has a reason, and every wrong option says why it's wrong.</p>
      <div class="hero-stats">
        <div><b>${BANK.length}</b><span>questions</span></div>
        <div><b>5</b><span>lab simulators</span></div>
        <div><b>2023-24</b><span>final, full paper</span></div>
      </div>
    </div>
    <div class="hero-term">
      <span class="pc-dot"></span><span class="pc-dot"></span><span class="pc-dot"></span>
      <code>└─$ nmap -sV 10.11.12.3</code>
      <code class="pc-g">21/tcp open ftp vsftpd 2.3.4</code>
      <code>└─$ nc -nv 10.11.12.3 21</code>
      <code class="pc-p">220 (vsFTPd 2.3.4)</code>
      <code>└─$ gpg --list-packets message.gpg</code>
      <code class="pc-g">algo 16 · keyid BD3C…1A10</code>
    </div>
  </section>

  <section class="weeks">
    <div class="sechead"><h2>Learn by week</h2><p>Read the lesson, then take its mini quiz. Each one follows that week's slides and labs.</p></div>
    <div class="weekgrid">${LESSONS.map(L => { const b = bestScore(L); return `<div class="weekcard">
      <div class="wc-top"><span class="wc-label">Week</span><span class="wc-n">${L.week}</span>${b != null ? `<span class="wc-best ${b >= 60 ? "ok" : "bad"}">Best ${b.toFixed(0)}%</span>` : ""}</div>
      <h3>${esc(L.title)}</h3>
      <p class="wc-short">${esc(L.short)}</p>
      <div class="wc-actions"><button class="btn primary" data-lesson="${L.id}">Lesson</button><button class="btn" data-wquiz="${L.id}" title="${L.qs.length} questions">Quiz <span class="wc-q">${L.qs.length}</span></button></div>
    </div>`; }).join("")}</div>
  </section>

  <div class="sechead"><h2>Practise for the exam</h2><p>A timed simulation, practice by topic, or the past papers with their answers.</p></div>
  <section class="modes">
    <div class="mode feature">
      <h2>Exam simulation</h2>
      <p>One question per page, a 60-minute timer and no feedback until you submit, like Moodle. Each attempt draws a new set from every topic.</p>
      <ul class="facts"><li><b>${examN}</b>questions</li><li><b>60</b>minutes</li><li><b>60%</b>to pass</li></ul>
      <ul class="tips">
        <li>Typed commands are marked like Moodle: spelling, capitals and spacing must be exact. <code>-P</code> is not <code>-p</code>.</li>
        <li>Watch for one dash versus two: <code>-cipher-algo</code> is wrong, <code>--cipher-algo</code> is right.</li>
        <li>Questions you miss go into your mistakes list so you can retry them.</li>
      </ul>
      <div class="grow"></div>
      <div><button class="btn primary" data-act="exam">Start exam</button></div>
    </div>
    <div class="mode">
      <h2>Practice with instant feedback</h2>
      <p>Answer, press Check, and read why each option is right or wrong.</p>
      <div class="fieldlabel">Topics</div>
      <div class="pills">${Object.keys(UNIT_NAMES).map(u => `<label class="pill" title="${UNIT_NAMES[u]}"><input type="checkbox" name="u" value="${u}" checked><span>${UNIT_SHORT[u]}</span></label>`).join("")}</div>
      <div class="fieldlabel">Question types</div>
      <div class="pills">${Object.keys(TYPE_NAMES).map(t => `<label class="pill"><input type="checkbox" name="ty" value="${t}" checked><span>${TYPE_NAMES[t]}</span></label>`).join("")}</div>
      <div class="row" style="margin-bottom:14px">
        <label class="check-line">Questions <select id="howmany" class="select"><option>10</option><option selected>20</option><option>30</option><option value="999">All</option></select></label>
        <label class="check-line"><input type="checkbox" id="incpast" checked> Include past-paper questions</label>
      </div>
      <div><button class="btn primary" data-act="practice">Start practice</button></div>
    </div>
    <div class="mode">
      <h2>Past papers</h2>
      <p>All ${past.length} past-paper questions: the midterm mock, the finals and the practical sets, with instant feedback. Or open the answer key to read every question with its answer. Lab tasks are marked, and the explanation says which command gives the answer.</p>
      <div class="row">
        <button class="btn" data-act="past">Start past papers</button><button class="btn" data-act="key">Answer key</button>
      </div>
      ${PAPERS.map(P => { const h = store.get(KEY_HIST, []).filter(x => x.label === paperLabel(P)); const b = h.length ? Math.max(...h.map(x => x.p)) : null; return `<div class="paper">
        <div><b>${esc(P.title)}</b><span>${esc(P.date)} · ${P.qs.length} questions in the original order${b != null ? ` · best ${b.toFixed(0)}%` : ""}</span></div>
        <button class="btn primary" data-paper="${P.id}">Take it</button>
      </div>`; }).join("")}
      <div class="paper">
        <div><b>Final 2023-24 — Part 2 (GPG) practical</b><span>The hands-on GPG section of that exam, as a terminal · 11 tasks</span></div>
        <button class="btn primary" data-act="practical">Open the terminal</button>
      </div>
      <div>
        ${missed.length ? `<button class="btn" data-act="missed">Retry ${missed.length} mistake${missed.length === 1 ? "" : "s"}</button><button class="lnk quiet" data-act="clearmissed">Clear mistakes</button>` : `<span class="empty">Questions you get wrong will be saved here to retry.</span>`}
      </div>
    </div>
  </section>

  <div class="sechead"><h2>Weekly lab simulators</h2><p>The hands-on half (Part 1) isn't multiple choice. Rehearse each week's lab in a terminal that behaves like the real Kali one.</p></div>
  <section class="labgrid">
    <div class="labcard">
      <div class="lc-term"><span class="pc-dot"></span><span class="pc-dot"></span><span class="pc-dot"></span>
        <code>└─$ nmap -sV 10.11.12.3</code><code class="pc-g">21/tcp open ftp vsftpd 2.3.4</code><code>└─$ sudo tcpdump -i eth0 port 21 -X</code><code class="pc-p">FTP: PASS msfadmin</code>
      </div>
      <div class="lc-body"><span class="wk">Week 4</span>
        <h3>Information gathering &amp; scanning</h3>
        <p>Lab 4A + 4B: run nslookup, dig, dnsrecon, whois, theHarvester and exiftool against mit.edu and stanford.edu, then capture Telnet and FTP traffic with tcpdump against Metasploitable2 and read the cleartext passwords. 13 tasks.</p>
        <div class="row"><button class="btn primary" data-act="week4lab">Open the terminal</button></div>
      </div>
    </div>
    <div class="labcard">
      <div class="lc-term"><span class="pc-dot"></span><span class="pc-dot"></span><span class="pc-dot"></span>
        <code>└─$ sudo nmap -sV -O 10.11.12.3</code><code class="pc-g">22/tcp open ssh OpenSSH 4.7p1</code><code>└─$ nc -nv 10.11.12.3 21</code><code class="pc-p">220 (vsFTPd 2.3.4)</code>
      </div>
      <div class="lc-body"><span class="wk">Week 5</span>
        <h3>Nmap &amp; Netcat</h3>
        <p>Lab 5A + 5B: connect vs SYN scans, service and OS fingerprinting, default vs all-ports (-p-), combining options, then Netcat banner grabbing and a file transfer. 12 tasks against Metasploitable2 and Windows 7.</p>
        <div class="row"><button class="btn primary" data-act="week5lab">Open the terminal</button></div>
      </div>
    </div>
    <div class="labcard">
      <div class="lc-term"><span class="pc-dot"></span><span class="pc-dot"></span><span class="pc-dot"></span>
        <code>msf6 > use auxiliary/scanner/portscan/tcp</code><code>msf6 auxiliary(portscan/tcp) > set RHOSTS 10.11.12.3</code><code class="pc-g">[+] 10.11.12.3:21 - TCP OPEN</code><code class="pc-p">[*] Auxiliary module execution completed</code>
      </div>
      <div class="lc-body"><span class="wk">Week 6</span>
        <h3>Metasploit enumeration</h3>
        <p>Lab 6a: drive msfconsole — search, use, show options, set RHOSTS, run — with the TCP port scanner, the anonymous FTP-login check and the SMTP/HTTP version scanners against Metasploitable2. Enumeration only; Labs 6b/6c stay at concept level in the Week 6 lesson. 7 tasks.</p>
        <div class="row"><button class="btn primary" data-act="week6lab">Open the terminal</button></div>
      </div>
    </div>
    <div class="labcard">
      <div class="lc-term"><span class="pc-dot"></span><span class="pc-dot"></span><span class="pc-dot"></span>
        <code>└─$ sha256sum message.txt</code><code class="pc-g">bd8067e0...06709445  message.txt</code><code>└─$ python3 demo_bcrypt.py</code><code class="pc-p">$2b$12$... (unique salt each run)</code>
      </div>
      <div class="lc-body"><span class="wk">Week 8</span>
        <h3>Cryptography basics</h3>
        <p>The crypto-basics lab: SHA-256 hashing with the avalanche effect (real hashes — change a character and watch the digest flip), bcrypt salting, data masking of a student CSV, the certutil/shasum variants, and decoding a steganography image. 7 tasks.</p>
        <div class="row"><button class="btn primary" data-act="week8lab">Open the terminal</button></div>
      </div>
    </div>
    <div class="labcard">
      <div class="lc-term"><span class="pc-dot"></span><span class="pc-dot"></span><span class="pc-dot"></span>
        <code>└─$ gpg --full-gen-key</code><code class="pc-g">pub dsa2048 ... [SC]</code><code>└─$ gpg -o secret.gpg --encrypt --recipient Tom …</code><code class="pc-p">gpg --list-packets → algo 16, keyid …</code>
      </div>
      <div class="lc-body"><span class="wk">Week 9</span>
        <h3>GPG: keys &amp; encryption</h3>
        <p>Labs 8a/8b/8c: symmetric AES256 encrypt/decrypt, generate a DSA/Elgamal key pair, revocation cert, export/import, sign a key, encrypt for a recipient, and read <code>gpg --list-packets</code>. This opens the same GPG terminal that's in the exam section. 11 tasks.</p>
        <div class="row"><button class="btn primary" data-act="practical">Open the terminal</button></div>
      </div>
    </div>
  </section>

  <section class="foot">
    <div class="panel">
      <h3>Questions per topic</h3>
      <div class="bars">${perUnit.map(([u, n]) => `<div class="bar"><span title="${UNIT_NAMES[u]}">${UNIT_SHORT[u]}</span><span class="track"><i style="width:${100 * n / maxU}%"></i></span><span class="n">${n}</span></div>`).join("")}</div>
      <p class="empty" style="margin:12px 0 0">${cnt(q => q.type === "mcq")} multiple choice, ${cnt(q => q.type === "multi")} choose-all, ${cnt(q => q.type === "dd")} drop-down, ${cnt(q => q.type === "type")} typed and ${cnt(q => q.type === "drag")} build-the-command, plus ${past.length} past-paper questions.</p>
    </div>
    <div class="panel">
      <h3>Your recent attempts</h3>
      ${hist.length ? `<table class="hist">${hist.map(h => `<tr><td>${esc(h.label.replace("IT6011 - ", ""))}</td><td class="empty">${esc(h.d)}</td><td style="color:${h.p >= 60 ? "var(--ok)" : "var(--bad)"}">${h.p.toFixed(0)}%</td></tr>`).join("")}</table>` : `<p class="empty" style="margin:0">No attempts yet. Your scores will show up here.</p>`}
    </div>
  </section>`;
}


function bestScore(L) {
  const h = store.get(KEY_HIST, []).filter(x => x.label === quizLabel(L));
  return h.length ? Math.max(...h.map(x => x.p)) : null;
}
const inline = t => esc(t).replace(/`([^`]+)`/g, "<code>$1</code>").replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>");
function blockHTML(b) {
  if (b.h) return `<h3 class="lh">${inline(b.h)}</h3>`;
  if (b.p) return `<p>${inline(b.p)}</p>`;
  if (b.ul) return `<ul class="lul">${b.ul.map(x => `<li>${inline(x)}</li>`).join("")}</ul>`;
  if (b.tip) return `<div class="callout tip"><span class="co-t">Remember</span>${inline(b.tip)}</div>`;
  if (b.warn) return `<div class="callout warn"><span class="co-t">Watch out</span>${inline(b.warn)}</div>`;
  if (b.table) {
    const [head, ...rows] = b.table;
    return `<div class="ltable"><table><tr>${head.map(c => `<th>${inline(c)}</th>`).join("")}</tr>${rows.map(r => `<tr>${r.map(c => `<td>${/^(gpg|nmap|nc|dig|nslookup|tcpdump|exiftool|whois|dnsrecon|search|use|set|show) |^(msfconsole|help|run|back|exit)$|^-[a-zA-Z]/.test(c) ? `<code>${esc(c)}</code>` : inline(c)}</td>`).join("")}</tr>`).join("")}</table></div>`;
  }
  if (b.cmd) return `<div class="lcmd"><div class="hero-sql">${hl(b.cmd)}</div><dl>${b.parts.map(([k, v]) => `<div><dt><code>${esc(k)}</code></dt><dd>${inline(v)}</dd></div>`).join("")}</dl></div>`;
  if (b.ex) return `<figure class="lex">${exhibitHTML(b.ex)}<figcaption><dl>${b.notes.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${inline(v)}</dd></div>`).join("")}</dl></figcaption></figure>`;
  return "";
}
function lessonHTML() {
  const L = lesson, i = LESSONS.indexOf(L), prev = LESSONS[i - 1], next = LESSONS[i + 1];
  const heads = L.blocks.filter(b => b.h).map(b => b.h);
  let n = 0;
  const body = L.blocks.map(b => b.h ? `<h3 class="lh" id="s${n++}">${inline(b.h)}</h3>` : blockHTML(b)).join("");
  return `<div class="toolbar"><button class="lnk" data-act="home">Back to home</button><span class="sp"></span><button class="btn primary" data-wquiz="${L.id}">Take the Week ${L.week} quiz</button></div>
  <div class="lessonwrap">
    <aside class="ltoc"><div class="ltoc-in">
      <div class="ltoc-h">In this lesson</div>
      <nav>${heads.map((h, k) => `<a href="#s${k}" data-s="${k}">${inline(h)}</a>`).join("")}</nav>
      <button class="btn primary ltoc-quiz" data-wquiz="${L.id}">Mini quiz, ${L.qs.length} questions</button>
    </div></aside>
    <article class="lesson">
      <span class="wk">Week ${L.week}</span>
      <h1>${esc(L.title)}</h1>
      <p class="lintro">${inline(L.intro)}</p>
      ${body}
      <div class="lend">
        <h3>Check what you learned</h3>
        <p class="empty">${L.qs.length} questions on this week, with instant feedback: past-paper questions from this topic plus new ones from the slides.</p>
        <div class="row"><button class="btn primary" data-wquiz="${L.id}">Start the mini quiz</button></div>
      </div>
      <div class="lnav">${prev ? `<button class="navcard" data-lesson="${prev.id}"><span>Previous: Week ${prev.week}</span><b>${esc(prev.title)}</b></button>` : "<span></span>"}${next ? `<button class="navcard next" data-lesson="${next.id}"><span>Next: Week ${next.week}</span><b>${esc(next.title)}</b></button>` : ""}</div>
    </article>
  </div>`;
}

function answerText(q) {
  if (q.type === "mcq" || q.type === "multi") return q.rights.join("\n");
  if (q.type === "type") return q.a[0];
  return q.segs.map(s => s.text != null ? s.text : q.blanks[s.blank].ans).join("");
}
function keyHTML() {
  const past = BANK.filter(q => q.src === "past");
  let h = `<div class="toolbar"><button class="lnk" data-act="home">Back to home</button><span class="sp"></span><button class="btn primary" data-act="past">Practise these with feedback</button></div>`;
  for (const u of Object.keys(UNIT_NAMES)) {
    const list = past.filter(q => q.t === u);
    if (!list.length) continue;
    h += `<h2 class="keyhead">${UNIT_NAMES[u]} <span class="empty">(${list.length})</span></h2>`;
    list.forEach((q, n) => {
      h += `<article class="qcard"><div class="qbody"><p class="qtext"><b>${n + 1}.</b> ${esc(q.lead)}</p>${q.code ? exhibitHTML(q.code) : ""}${q.after ? `<p class="qtext">${esc(q.after)}</p>` : ""}
        <div class="fb ok"><h4>${q.type === "multi" ? "Answers" : "Answer"}</h4><pre>${esc(answerText(q))}</pre><p><span class="lbl">Why:</span> ${esc(q.why || "")}</p></div></div></article>`;
    });
  }
  return h;
}

function stateOf(i) {
  const p = A.qs[i], a = A.ans[i];
  if (A.checked[i]) { const sc = score(p, a); return sc === 1 ? ["Correct", "s-ok"] : sc > 0 ? [`Partly correct, ${sc.toFixed(2)}`, "s-part"] : [isAnswered(p, a) ? "Incorrect" : "Not answered", "s-bad"]; }
  return isAnswered(p, a) ? ["Answer saved", "s-saved"] : ["Not answered yet", ""];
}

function optionsHTML(i, p, a, locked, showKey) {
  const q = p.q, multi = q.type === "multi";
  const chosen = o => multi ? a.includes(o) : o === a;
  return `<div class="opts" role="${multi ? "group" : "radiogroup"}">` + p.opts.map((o, k) => {
    let cls = "opt" + (locked ? " locked" : "");
    const right = q.rights.includes(o);
    if (!showKey && chosen(o)) cls += " sel";
    if (showKey) { if (right) cls += " is-ok"; else if (chosen(o)) cls += " is-bad"; }
    let note = "";
    if (showKey) {
      if (right) note = `<span class="note"><b>Correct.</b>${multi ? "" : " " + esc(q.why || "")}</span>`;
      else if (q.notes[o]) note = `<span class="note"><b>${chosen(o) ? "Your answer is wrong:" : "Wrong:"}</b> ${esc(q.notes[o])}</span>`;
    }
    const mono = looksCmd(o);
    return `<label class="${cls}"><input type="${multi ? "checkbox" : "radio"}" name="q${i}" value="${k}" ${chosen(o) ? "checked" : ""} ${locked ? "disabled" : ""}><span class="key">${"ABCDEFG"[k]}</span><span class="txt ${mono ? "mono" : ""}">${mono ? hl(o) : esc(o)}${note}</span></label>`;
  }).join("") + `</div>`;
}

function questionCard(i, p, locked, showKey, review) {
  const q = p.q, a = A.ans[i];
  const [st, sc] = stateOf(i);
  let h = `<article class="qcard">
    <header class="qhead">
      <div><div class="titlerow"><h2>Question ${i + 1}</h2><span class="state ${sc}">${st}</span></div><div class="sub">${UNIT_SHORT[q.t]}, ${TYPE_NAMES[q.type].toLowerCase()}${q.src === "past" ? ", from a past paper" : ""}</div></div>
      ${review ? "" : `<button class="flagbtn ${A.flags[i] ? "on" : ""}" data-act="flag">${A.flags[i] ? "Flagged" : "Flag"}</button>`}
    </header>
    <div class="qbody">`;
  h += `<p class="qtext">${esc(q.lead)}</p>`;
  if (q.code) h += exhibitHTML(q.code);
  if (q.after) h += `<p class="qtext">${esc(q.after)}</p>`;
  if (q.type === "mcq" || q.type === "multi") {
    if (q.type === "multi") h += `<p class="hint" style="margin-top:0">Select all that apply. Wrong picks cancel out right ones.</p>`;
    h += optionsHTML(i, p, a, locked, showKey);
    if (!locked && isAnswered(p, a)) h += `<div class="clear"><button class="lnk quiet" data-act="clearchoice">Clear my choice</button></div>`;
  } else if (q.type === "type") {
    const cls = showKey ? (typeOK(q, a) ? "is-ok" : "is-bad") : "";
    h += `<label class="typed"><span class="fieldlabel">Answer</span><input type="text" id="typed" class="${cls}" value="${esc(a)}" ${locked ? "disabled" : ""} autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" placeholder="Type the command exactly"></label>`;
  } else if (q.type === "dd") {
    h += `<div class="sqlbox">` + q.segs.map(s => {
      if (s.text != null) return `<span class="t">${hl(s.text)}</span>`;
      const v = a[s.blank];
      const cls = showKey ? (blankOK(p, a, s.blank) ? "is-ok" : "is-bad") : (v ? "filled" : "");
      return `<select data-b="${s.blank}" class="${cls}" aria-label="Gap ${s.blank + 1}" ${locked ? "disabled" : ""}><option value="">Choose…</option>${p.bopts[s.blank].map(o => `<option ${o === v ? "selected" : ""}>${esc(o)}</option>`).join("")}</select>`;
    }).join("") + `</div>`;
  } else {
    const used = new Set(a.filter(x => x != null));
    h += `<div class="sqlbox">` + q.segs.map(s => {
      if (s.text != null) return `<span class="t">${hl(s.text)}</span>`;
      const v = a[s.blank];
      let cls = v != null ? "filled" : "";
      if (showKey) cls = blankOK(p, a, s.blank) ? "is-ok" : "is-bad";
      else if (pickedTok != null && v == null) cls += " armed";
      return `<span class="drop ${cls}" data-b="${s.blank}" role="button" tabindex="${locked ? -1 : 0}" aria-label="Gap ${s.blank + 1}">${v != null ? esc(p.pool[v]) : `<span class="num">${s.blank + 1}</span>`}</span>`;
    }).join("") + `</div>`;
    if (!locked) {
      h += `<div class="pooltitle">Pieces</div><div class="pool" data-pool="1">${p.pool.map((t, k) => `<span class="tok ${used.has(k) ? "used" : ""} ${pickedTok === k ? "sel" : ""}" draggable="${!used.has(k)}" data-tok="${k}" role="button" tabindex="${used.has(k) ? -1 : 0}">${esc(t)}</span>`).join("")}</div>`;
      h += `<div class="hint">Drag a piece into a gap, or tap a piece and then tap a gap. Tap a filled gap to empty it.</div>`;
    }
  }
  if (showKey) h += feedbackHTML(p, a);
  return h + `</div></article>`;
}

function feedbackHTML(p, a) {
  const q = p.q, sc = score(p, a), answered = isAnswered(p, a);
  const cls = sc === 1 ? "ok" : sc > 0 ? "part" : "bad";
  if (q.type === "mcq") {
    if (sc === 1) return `<div class="fb ok"><h4>Correct</h4><p>${esc(q.why || "")}</p></div>`;
    return `<div class="fb bad"><h4>${answered ? "Incorrect" : "Not answered"}</h4>
      ${answered ? `<p><span class="lbl">You chose:</span> ${esc(a)}</p><p><span class="lbl">Why that's wrong:</span> ${esc(q.notes[a] || "It doesn't match what the question asks.")}</p>` : ""}
      <p><span class="lbl">Correct answer:</span> ${esc(q.correct)}</p>
      <p><span class="lbl">Why:</span> ${esc(q.why || "")}</p></div>`;
  }
  if (q.type === "multi") {
    const head = sc === 1 ? "Correct" : sc > 0 ? `Partly correct, ${sc.toFixed(2)}` : (answered ? "Incorrect" : "Not answered");
    return `<div class="fb ${cls}"><h4>${head}</h4><p><span class="lbl">Correct answers:</span> ${q.rights.map(esc).join("; ")}</p><p><span class="lbl">Why:</span> ${esc(q.why || "")}</p></div>`;
  }
  if (q.type === "type") {
    const ok = typeOK(q, a);
    return `<div class="fb ${ok ? "ok" : "bad"}"><h4>${ok ? "Correct" : answered ? "Incorrect" : "Not answered"}</h4>
      ${!ok && answered ? `<p><span class="lbl">You typed:</span> <code>${esc(a)}</code></p>` : ""}
      <p class="lbl" style="margin-top:8px">Expected</p><pre>${esc(q.a[0])}</pre>
      <p><span class="lbl">Why:</span> ${esc(q.why || "")}</p></div>`;
  }
  const val = i => q.type === "dd" ? a[i] : (a[i] != null ? p.pool[a[i]] : "");
  const rows = q.blanks.map((b, i) => {
    const ok = blankOK(p, a, i), v = val(i);
    return `<li><span class="g">Gap ${i + 1}</span><span>${ok ? `<span class="mark-ok">Right</span> <code>${esc(b.ans)}</code>` : `<span class="mark-bad">${v ? "Wrong" : "Empty"}</span> ${v ? `<code>${esc(v)}</code> ` : ""}should be <code>${esc(b.ans)}</code>`}</span></li>`;
  }).join("");
  const full = q.segs.map(s => s.text != null ? s.text : q.blanks[s.blank].ans).join("");
  const head = sc === 1 ? "Correct" : sc > 0 ? `Partly correct: ${q.blanks.filter((b, i) => blankOK(p, a, i)).length} of ${q.blanks.length} gaps right` : (answered ? "Incorrect" : "Not answered");
  return `<div class="fb ${cls}"><h4>${head}</h4><ul class="gaps">${rows}</ul>
    <p class="lbl" style="margin-top:12px">Full correct answer</p><pre>${esc(full)}</pre>
    <p><span class="lbl">Why:</span> ${esc(q.why || "")}</p></div>`;
}

function navHTML(i) {
  const n = A.qs.length;
  return `<aside class="qnav ${navOpen ? "open" : ""}" aria-label="Quiz navigation">
    <h3>Questions</h3>
    <div class="meta">${answeredCount()} of ${n} answered${Object.values(A.flags).filter(Boolean).length ? `, ${Object.values(A.flags).filter(Boolean).length} flagged` : ""}</div>
    <div class="grid">${A.qs.map((qp, k) => {
      let c = "qb";
      if (k === i) c += " cur";
      if (A.flags[k]) c += " flag";
      if (A.checked[k]) { const sc = score(qp, A.ans[k]); c += sc === 1 ? " r-ok" : sc > 0 ? " r-part" : " r-bad"; }
      else if (isAnswered(qp, A.ans[k])) c += " ans";
      return `<button class="${c}" data-go="${k}" aria-label="Question ${k + 1}">${k + 1}</button>`;
    }).join("")}</div>
    <div class="legend"><span><i style="background:var(--brand-soft);border-color:#A9BDE6"></i>Answered</span><span><i style="background:var(--bad);border-color:var(--bad);border-radius:50%"></i>Flagged</span>${A.mode === "practice" ? `<span><i style="background:var(--ok-soft);border-color:#93CBAA"></i>Right</span><span><i style="background:var(--bad-soft);border-color:#E3A59D"></i>Wrong</span>` : ""}</div>
    <button class="btn" data-act="tosummary">${A.mode === "practice" ? "Finish and see results" : "Finish attempt"}</button>
    <div class="links"><button class="lnk quiet" data-act="home">Leave without saving</button></div>
  </aside>`;
}

function quizHTML() {
  const i = A.cur, p = A.qs[i], n = A.qs.length;
  const practice = A.mode === "practice", locked = !!A.checked[i];
  return `<div class="attempt">
    <div>
      ${questionCard(i, p, locked, locked, false)}
      <div class="actions">
        ${i > 0 ? `<button class="btn" data-act="prev">Previous</button>` : `<span></span>`}
        <span class="sp"></span>
        ${practice && !locked ? `<button class="btn check" data-act="check">Check</button>` : ""}
        ${i < n - 1 ? `<button class="btn primary" data-act="next">Next</button>` : `<button class="btn primary" data-act="tosummary">Finish</button>`}
      </div>
    </div>
    ${navHTML(i)}
  </div>`;
}

function summaryHTML() {
  const un = A.qs.filter((p, k) => !isAnswered(p, A.ans[k])).length;
  return `<div class="sheet">
    <h2>Before you submit</h2>
    <p class="empty" style="margin:0">${un ? `${un} question${un === 1 ? " is" : "s are"} still unanswered. Unanswered questions score zero.` : "Every question has an answer."} Once you submit, you can't change your answers.</p>
    <table class="sum"><tr><th>Question</th><th>Status</th></tr>
    ${A.qs.map((p, k) => `<tr><td><button class="lnk" data-go="${k}">Question ${k + 1}</button>${A.flags[k] ? " <span style='color:var(--bad);font-size:13px'>flagged</span>" : ""}</td><td>${isAnswered(p, A.ans[k]) ? "Answer saved" : "<b style='color:var(--bad)'>Not answered</b>"}</td></tr>`).join("")}
    </table>
    <div class="row"><button class="btn" data-act="back">Back to the questions</button><button class="btn primary" data-act="finish">Submit all and finish</button></div>
  </div>`;
}

function saveMissed(p, sc) {
  const missed = new Set(store.get(KEY_MISSED, []));
  if (sc < 1) missed.add(p.id); else missed.delete(p.id);
  store.set(KEY_MISSED, [...missed]);
}
function finish() {
  clearInterval(timerId);
  A.done = true;
  A.qs.forEach((p, k) => A.checked[k] = true);
  const scores = A.qs.map((p, k) => score(p, A.ans[k]));
  A.total = scores.reduce((x, y) => x + y, 0);
  A.taken = Math.round((Date.now() - A.start) / 1000);
  A.qs.forEach((p, k) => saveMissed(p, scores[k]));
  const hist = store.get(KEY_HIST, []);
  hist.push({ d: new Date().toLocaleDateString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }), label: A.label, s: A.total, n: A.qs.length, p: 100 * A.total / A.qs.length });
  store.set(KEY_HIST, hist.slice(-30));
  A.onlyWrong = false; navOpen = false;
  view = "review"; render();
}

function reviewHTML() {
  const n = A.qs.length, pct = 100 * A.total / n, pass = pct >= 60;
  const mm = Math.floor(A.taken / 60), ss = A.taken % 60;
  const agg = {};
  A.qs.forEach((p, k) => { const u = p.q.t; agg[u] = agg[u] || [0, 0]; agg[u][0] += score(p, A.ans[k]); agg[u][1]++; });
  const wrongN = A.qs.filter((p, k) => score(p, A.ans[k]) < 1).length;
  let h = `<div class="sheet">
    <div class="result">
      <div class="ring" style="--p:${pct.toFixed(1)};--c:${pass ? "var(--ok)" : "var(--bad)"}"><div><div><b>${pct.toFixed(0)}%</b><br><span>${A.total.toFixed(1)} of ${n}</span></div></div></div>
      <div style="width:100%">
        <span class="verdict ${pass ? "pass" : "fail"}">${pass ? "Pass" : "Below the 60% pass mark"}</span>
        <h2>${pass ? "You'd pass this one." : "Not there yet."} ${wrongN ? `Go through the ${wrongN} you missed below.` : "Full marks."}</h2>
        <div class="meta">Finished in ${mm} min ${ss} s</div>
        <div class="bars">${Object.keys(UNIT_NAMES).filter(u => agg[u]).map(u => `<div class="bar"><span>${UNIT_SHORT[u]}</span><span class="track"><i style="width:${100 * agg[u][0] / agg[u][1]}%;background:${agg[u][0] / agg[u][1] >= .6 ? "var(--ok)" : "var(--bad)"}"></i></span><span class="n">${agg[u][0].toFixed(1)}/${agg[u][1]}</span></div>`).join("")}</div>
      </div>
    </div>
  </div>
  <div class="toolbar">
    <button class="btn primary" data-act="again">${A.label.includes("Exam") ? "New exam" : "Go again"}</button>
    ${wrongN ? `<button class="btn" data-act="retrywrong">Practise the ${wrongN} I missed</button>` : ""}
    <label class="check-line"><input type="checkbox" id="onlywrong" ${A.onlyWrong ? "checked" : ""}> Only show mistakes</label>
    <span class="sp"></span>
    ${A.lesson ? `<button class="lnk" data-lesson="${A.lesson}">Back to the lesson</button>` : ""}
    <button class="lnk" data-act="home">Back to home</button>
  </div>
  <div class="rlist">`;
  A.qs.forEach((p, k) => {
    if (A.onlyWrong && score(p, A.ans[k]) === 1) return;
    h += questionCard(k, p, true, true, true);
  });
  return h + `</div>`;
}

/* ---------- events ---------- */
function bind() {
  document.querySelectorAll("[data-act]").forEach(el => { el.onclick = e => { e.preventDefault(); act(el.dataset.act); }; });
  const app = $("#app");
  app.querySelectorAll("[data-go]").forEach(el => el.onclick = () => { A.cur = +el.dataset.go; pickedTok = null; navOpen = false; view = "quiz"; render(); });
  document.querySelectorAll("[data-lesson]").forEach(el => el.onclick = e => { e.preventDefault(); openLesson(el.dataset.lesson); });
  document.querySelectorAll("[data-paper]").forEach(el => el.onclick = e => { e.preventDefault(); paperQuiz(el.dataset.paper); });
  document.querySelectorAll("[data-wquiz]").forEach(el => el.onclick = e => { e.preventDefault(); weekQuiz(el.dataset.wquiz); });
  if (view === "lesson") spy();
  app.querySelectorAll(".ltoc a").forEach(a => a.onclick = e => { e.preventDefault(); const t = document.getElementById(a.getAttribute("href").slice(1)); if (t) window.scrollTo({ top: t.getBoundingClientRect().top + window.scrollY - 70, behavior: "smooth" }); });
  const ow = $("#onlywrong"); if (ow) ow.onchange = () => { A.onlyWrong = ow.checked; render(); };
  if (view !== "quiz") return;
  const i = A.cur, p = A.qs[i];
  if (A.checked[i]) return;
  app.querySelectorAll(`input[name="q${i}"]`).forEach(r => r.onchange = () => {
    const o = p.opts[+r.value];
    if (p.q.type === "multi") { const s = new Set(A.ans[i]); r.checked ? s.add(o) : s.delete(o); A.ans[i] = p.opts.filter(x => s.has(x)); }
    else A.ans[i] = o;
    render();
  });
  const typed = $("#typed");
  if (typed) {
    typed.oninput = () => { A.ans[i] = typed.value; refreshNav(); };
    typed.onkeydown = e => { if (e.key === "Enter") { e.preventDefault(); if (A.mode === "practice") act("check"); } };
  }
  app.querySelectorAll("select[data-b]").forEach(s => s.onchange = () => { A.ans[i][+s.dataset.b] = s.value; s.classList.toggle("filled", !!s.value); refreshNav(); });
  app.querySelectorAll(".tok").forEach(t => {
    t.ondragstart = e => e.dataTransfer.setData("text/plain", t.dataset.tok);
    const pick = () => { if (t.classList.contains("used")) return; const k = +t.dataset.tok; pickedTok = pickedTok === k ? null : k; render(); };
    t.onclick = pick;
    t.onkeydown = e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } };
  });
  app.querySelectorAll(".drop").forEach(d => {
    const b = +d.dataset.b;
    d.ondragover = e => { e.preventDefault(); d.classList.add("over"); };
    d.ondragleave = () => d.classList.remove("over");
    d.ondrop = e => { e.preventDefault(); place(i, b, +e.dataTransfer.getData("text/plain")); };
    const tap = () => { if (pickedTok != null) place(i, b, pickedTok); else if (A.ans[i][b] != null) { A.ans[i][b] = null; render(); } };
    d.onclick = tap;
    d.onkeydown = e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); tap(); } };
    if (A.ans[i][b] != null) { d.draggable = true; d.ondragstart = e => e.dataTransfer.setData("text/plain", A.ans[i][b]); }
  });
  const pool = app.querySelector("[data-pool]");
  if (pool) {
    pool.ondragover = e => e.preventDefault();
    pool.ondrop = e => { e.preventDefault(); const k = +e.dataTransfer.getData("text/plain"); const at = A.ans[i].indexOf(k); if (at >= 0) { A.ans[i][at] = null; render(); } };
  }
}
function place(i, b, k) {
  const a = A.ans[i], from = a.indexOf(k);
  if (from >= 0) a[from] = null;
  a[b] = k; pickedTok = null; render();
}
function refreshNav() {
  document.querySelectorAll(".qb").forEach((el, k) => { if (!A.checked[k]) el.classList.toggle("ans", isAnswered(A.qs[k], A.ans[k])); });
  const prog = $("#progress i"); if (prog) prog.style.width = (100 * answeredCount() / A.qs.length) + "%";
  const meta = document.querySelector(".qnav .meta"); if (meta) meta.textContent = `${answeredCount()} of ${A.qs.length} answered`;
}
function readSettings() {
  return { units: [...document.querySelectorAll('input[name="u"]:checked')].map(x => x.value), types: [...document.querySelectorAll('input[name="ty"]:checked')].map(x => x.value), n: +$("#howmany").value, past: $("#incpast").checked };
}
let spyObs = null;
function spy() {
  if (spyObs) spyObs.disconnect();
  if (!("IntersectionObserver" in window)) return;
  const links = [...document.querySelectorAll(".ltoc a")];
  spyObs = new IntersectionObserver(es => es.forEach(e => {
    if (!e.isIntersecting) return;
    links.forEach(a => a.classList.toggle("on", a.dataset.s === e.target.id.slice(1)));
  }), { rootMargin: "-80px 0px -70% 0px" });
  document.querySelectorAll(".lesson .lh[id]").forEach(h => spyObs.observe(h));
}
function openLesson(id) { clearInterval(timerId); A = null; lesson = lessonById[id]; view = "lesson"; render(); }
function paperQuiz(id) {
  const P = paperById[id];
  startAttempt("practice", P.qs.slice(), 0, paperLabel(P));
  A.paper = P.id;
}
function weekQuiz(id) {
  const L = lessonById[id];
  startAttempt("practice", shuffle(L.qs), 0, quizLabel(L));
  A.lesson = L.id;
}
const practicePool = s => BANK.filter(q => s.units.includes(q.t) && s.types.includes(q.type) && (s.past || q.src !== "past"));
function act(a) {
  if (a === "home") { if (view === "home") return; clearInterval(timerId); A = null; lesson = null; view = "home"; return render(); }
  if (a === "exam") return startAttempt("exam", buildExam(), 60, "IT6011 - Exam simulation");
  if (a === "past") return startAttempt("practice", BANK.filter(q => q.src === "past"), 0, "IT6011 - Past papers");
  if (a === "key") { clearInterval(timerId); A = null; view = "key"; return render(); }
  if (a === "practical") { clearInterval(timerId); A = null; lesson = null; view = "practical"; return render(); }
  if (a === "week4lab") { clearInterval(timerId); A = null; lesson = null; view = "week4lab"; return render(); }
  if (a === "week5lab") { clearInterval(timerId); A = null; lesson = null; view = "week5lab"; return render(); }
  if (a === "week6lab") { clearInterval(timerId); A = null; lesson = null; view = "week6lab"; return render(); }
  if (a === "week8lab") { clearInterval(timerId); A = null; lesson = null; view = "week8lab"; return render(); }
  if (a === "practice") {
    A_settings = readSettings();
    const list = pickN(practicePool(A_settings), A_settings.n);
    if (!list.length) return;
    return startAttempt("practice", list, 0, "IT6011 - Practice");
  }
  if (a === "missed") return startAttempt("practice", shuffle(store.get(KEY_MISSED, []).filter(id => byId[id]).map(id => byId[id])), 0, "IT6011 - Mistakes");
  if (a === "clearmissed") { store.set(KEY_MISSED, []); return render(); }
  if (!A) return;
  if (a === "togglenav") { navOpen = !navOpen; return render(); }
  if (a === "flag") { A.flags[A.cur] = !A.flags[A.cur]; return render(); }
  if (a === "clearchoice") { A.ans[A.cur] = emptyAns(A.qs[A.cur]); return render(); }
  if (a === "prev") { A.cur--; pickedTok = null; navOpen = false; return render(); }
  if (a === "next") { A.cur++; pickedTok = null; navOpen = false; return render(); }
  if (a === "check") {
    A.checked[A.cur] = true;
    const p = A.qs[A.cur];
    saveMissed(p, score(p, A.ans[A.cur]));
    return render();
  }
  if (a === "tosummary") { navOpen = false; if (A.mode === "practice") return finish(); view = "summary"; return render(); }
  if (a === "back") { view = "quiz"; return render(); }
  if (a === "finish") return finish();
  if (a === "again") {
    if (A.lesson) return weekQuiz(A.lesson);
    if (A.paper) return paperQuiz(A.paper);
    if (A.label.includes("Exam")) return act("exam");
    if (A.label.includes("Past")) return act("past");
    if (A.label.includes("Mistakes")) return act("missed");
    const s = A_settings || { units: Object.keys(UNIT_NAMES), types: Object.keys(TYPE_NAMES), n: 20, past: true };
    return startAttempt("practice", pickN(practicePool(s), s.n), 0, "IT6011 - Practice");
  }
  if (a === "retrywrong") {
    const wrong = A.qs.filter((p, k) => score(p, A.ans[k]) < 1).map(p => p.q);
    if (wrong.length) return startAttempt("practice", shuffle(wrong), 0, "IT6011 - Retry mistakes");
  }
}
window.addEventListener("keydown", e => {
  if (view !== "quiz" || /SELECT|INPUT/.test(e.target.tagName)) return;
  if (e.key === "ArrowRight" && A.cur < A.qs.length - 1) act("next");
  if (e.key === "ArrowLeft" && A.cur > 0) act("prev");
});
let rsz = null, lastW = window.innerWidth;
window.addEventListener("resize", () => {
  if (window.innerWidth === lastW) return;   // ignore the phone address bar showing/hiding
  lastW = window.innerWidth;
  clearTimeout(rsz); rsz = setTimeout(() => { const y = window.scrollY; render(); window.scrollTo(0, y); }, 200);
});
render();
