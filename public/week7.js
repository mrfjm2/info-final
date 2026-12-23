/* IT6011 Week 7 practical — Cryptography basics (hashing, bcrypt salting, data masking, stego).
   A pretend Kali terminal. sha256sum / shasum compute REAL SHA-256, so the avalanche effect works
   on any message you type. bcrypt is simulated (random salt each run). Teaching model. */

const WEEK7 = (() => {
  /* ---- real SHA-256 (sync) ---- */
  function sha256(str) {
    function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
    const K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
    let H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const bytes = [];
    for (let i = 0; i < str.length; i++) { let c = str.charCodeAt(i); if (c < 128) bytes.push(c); else if (c < 2048) { bytes.push(192 | (c >> 6), 128 | (c & 63)); } else { bytes.push(224 | (c >> 12), 128 | ((c >> 6) & 63), 128 | (c & 63)); } }
    const l = bytes.length, bitLen = l * 8;
    bytes.push(0x80); while (bytes.length % 64 !== 56) bytes.push(0);
    for (let i = 7; i >= 0; i--) bytes.push((bitLen / Math.pow(2, i * 8)) & 0xff);
    const w = new Array(64);
    for (let o = 0; o < bytes.length; o += 64) {
      for (let i = 0; i < 16; i++) w[i] = (bytes[o + i * 4] << 24) | (bytes[o + i * 4 + 1] << 16) | (bytes[o + i * 4 + 2] << 8) | bytes[o + i * 4 + 3];
      for (let i = 16; i < 64; i++) { const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3); const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10); w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0; }
      let [a, b, c, d, e, f, g, h] = H;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25), ch = (e & f) ^ (~e & g), t1 = (h + S1 + ch + K[i] + w[i]) | 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22), maj = (a & b) ^ (a & c) ^ (b & c), t2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      H = [(H[0] + a) | 0, (H[1] + b) | 0, (H[2] + c) | 0, (H[3] + d) | 0, (H[4] + e) | 0, (H[5] + f) | 0, (H[6] + g) | 0, (H[7] + h) | 0];
    }
    return H.map(x => (x >>> 0).toString(16).padStart(8, "0")).join("");
  }
  function bcryptish() { const al = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"; const r = n => Array.from({ length: n }, () => al[Math.floor(Math.random() * al.length)]).join(""); return "$2b$12$" + r(22) + r(31); }

  let st;
  const DOCX_MD5 = "aa8209b72e8c9836f03bdeb8d1022615", DOCX_SHA = "737eeda82d4b47f8ee101ae4a433b884aa6463be53b528bd78ef675c46d158c3";
  const STEGO = "Tell me who your friends are, and I'll tell you who you are.";
  const STUDENTS = "Name,StudentID,Email,Phone,Address\nAli Saleh,20251234,ali.saleh@polytechnic.bh,39001234,Bldg 7, Isa Town\nSara Ahmed,20257890,s.ahmed@polytechnic.bh,39004567,Bldg 5, Isa Town\nJohn Cruz,20250987,j.cruz@polytechnic.bh,39111222,Bldg 8, Isa Town\nMaryam Noor,20253456,m.noor@polytechnic.bh,39998877,Bldg 6, Isa Town\nHassan Ali,20250011,h.ali@polytechnic.bh,39887766,Bldg 9, Isa Town\n";
  function reset() {
    st = {
      files: {
        "my_document.docx": { kind: "docx" }, "tux.png": { kind: "img" },
        "demo_bcrypt.py": { kind: "text", text: "# bcrypt demo (already downloaded) — run it with: python3 demo_bcrypt.py" },
        "mask_students.py": { kind: "text", text: "# data-masking script (already downloaded) — run it with: python3 mask_students.py" },
        "students.csv": { kind: "text", text: STUDENTS }
      },
      done: {}, out: null, input: null, promptEl: null, pending: null
    };
  }

  const TASKS = [
    { id: "hash", t: "Hash a file (integrity)", d: "Create message.txt and compute its SHA-256 into hash1.txt.", sol: 'echo "Meet at 14:00 behind the library." > message.txt\nsha256sum message.txt > hash1.txt' },
    { id: "avalanche", t: "See the avalanche effect", d: "Change one character, hash again, and diff — the digests are completely different.", sol: 'echo "Meet at 15:00 behind the library." > message.txt\nsha256sum message.txt > hash2.txt\ndiff hash1.txt hash2.txt' },
    { id: "bcrypt", t: "bcrypt salting", d: "Run the bcrypt demo: the same password gives two different hashes, and verification returns True.", sol: "python3 demo_bcrypt.py" },
    { id: "mask", t: "Data masking", d: "Run the masking script to turn students.csv into students_masked.csv.", sol: "python3 mask_students.py\ncat students_masked.csv" },
    { id: "certutil", t: "Hash on Windows (certutil)", d: "Compute the MD5 of my_document.docx the way you would on the Windows host.", sol: "certutil -hashfile my_document.docx MD5" },
    { id: "shasum", t: "SHA-256 with shasum", d: "The Linux Hashing Activity 2 way: shasum -a 256 on a file.", sol: "shasum -a 256 message.txt" },
    { id: "stego", t: "Steganography", d: "Reveal the message hidden inside tux.png.", sol: "decode tux.png" }
  ];

  const esc = s => String(s).replace(/[&<>]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
  function line(t, cls) { const d = document.createElement("div"); d.className = "tl" + (cls ? " " + cls : ""); d.innerHTML = esc(t) === "" ? "&nbsp;" : esc(t); st.out.appendChild(d); }
  function lines(t, cls) { String(t).split("\n").forEach(l => line(l, cls)); }
  function scroll() { const t = document.getElementById("pterm"); if (t) t.scrollTop = t.scrollHeight; }
  const shellPrompt = () => { st.promptEl.textContent = "┌──(kali㉿kali)-[~/lab]\n└─$ "; st.input.type = "text"; st.input.value = ""; st.input.focus(); };
  function markDone(id) { if (st.done[id]) return; st.done[id] = true; renderTasks(); }
  function tokenize(s) { const o = []; let m; const re = /"([^"]*)"|'([^']*)'|(\S+)/g; while ((m = re.exec(s))) o.push(m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[3]); return o; }
  const base = f => (f || "").replace(/^.*\//, "").replace(/^~?\/?(lab\/)?/, "");

  function run(raw) {
    const cmd = raw.trim();
    line("└─$ " + cmd, "cmd");
    if (!cmd) return done();
    if (/^echo\s+.*>/.test(cmd)) { echoCmd(cmd); return done(); }
    // hash commands with redirection
    if (/^(sha256sum|shasum)\b/.test(cmd)) { hashCmd(cmd); return done(); }
    let p = tokenize(cmd); if (p[0] === "sudo") p = p.slice(1);
    const prog = p[0];
    const H = {
      clear: () => { st.out.innerHTML = ""; }, help: help, pwd: () => line("/home/kali/lab"),
      ls: () => lsCmd(p), cat: () => catCmd(p), mkdir: () => {}, cd: () => {}, chmod: () => {},
      diff: () => diffCmd(p), comp: () => compCmd(p), certutil: () => certutilCmd(cmd, p),
      python3: () => pyCmd(p), python: () => pyCmd(p), decode: () => decodeCmd(p), steghide: () => decodeCmd(p),
      vi: () => editAck(p), nano: () => editAck(p)
    };
    if (H[prog]) H[prog]();
    else if (/\.py$/.test(prog) || /^\.?\/|^~\//.test(prog)) pyCmd(["python3", prog]);
    else line("bash: " + prog + ": command not found", "err");
    done();
  }
  function done() { if (!st.pending) shellPrompt(); scroll(); }

  function help() {
    lines([
      "Week 7 practice terminal — cryptography basics. Commands:",
      "  echo \"text\" > file      create a file",
      "  sha256sum file          real SHA-256 (try changing one character — the hash changes completely)",
      "  shasum -a 256 file      same, the Linux 'Hashing Activity 2' way",
      "  diff a b                compare two hash files",
      "  certutil -hashfile my_document.docx MD5     the Windows-host way (MD5 or SHA256)",
      "  python3 demo_bcrypt.py  bcrypt salting demo",
      "  python3 mask_students.py  data-masking demo",
      "  decode tux.png          reveal the hidden steganography message",
      "  Also: ls, cat, clear.  Work the tasks on the right."
    ].join("\n"), "muted");
  }
  function lsCmd(p) {
    const names = Object.keys(st.files);
    if (p.includes("-l") || p.includes("-al") || p.includes("-la")) names.forEach(n => line("-rw-r--r-- 1 kali kali " + String(200 + n.length).padStart(6) + " " + n));
    else line(names.join("   "));
  }
  function catCmd(p) {
    const f = st.files[base(p[1])] || st.files[p[1]];
    if (!p[1]) return line("cat: missing operand", "err");
    if (!f) return line("cat: " + p[1] + ": No such file or directory", "err");
    if (f.kind === "docx" || f.kind === "img") return line("cat: " + p[1] + ": binary file (use a hash tool or decode)", "muted");
    lines(f.text || "");
  }
  function editAck(p) { const n = base(p[1]); if (n && !st.files[n]) st.files[n] = { kind: "text", text: "" }; line("[opened " + (p[1] || "") + " in an editor] — in this practice terminal, set file contents with echo \"...\" > " + (p[1] || "file") + " instead.", "muted"); }
  function echoCmd(cmd) {
    const m = cmd.match(/^echo\s+(.*?)\s*(>>?)\s*(\S+)\s*$/);
    if (!m) { line(tokenize(cmd).slice(1).join(" ")); return; }
    const text = m[1].replace(/^["']|["']$/g, "") + "\n", f = base(m[3]);
    const prev = m[2] === ">>" && st.files[f] && st.files[f].kind === "text" ? st.files[f].text : "";
    st.files[f] = { kind: "text", text: prev + text };
  }
  function hashCmd(cmd) {
    // strip redirection
    let outFile = null, c = cmd;
    const m = c.match(/>\s*(\S+)\s*$/); if (m) { outFile = base(m[1]); c = c.replace(/>\s*\S+\s*$/, ""); }
    const p = tokenize(c);
    const fileArg = p[p.length - 1];
    const f = st.files[base(fileArg)] || st.files[fileArg];
    if (!fileArg || fileArg === "sha256sum" || fileArg === "shasum" || fileArg.startsWith("-") || (p[0] === "shasum" && p.length < 3)) {
      if (!f) return line((p[0]) + ": need a file, e.g. " + (p[0] === "shasum" ? "shasum -a 256 message.txt" : "sha256sum message.txt"), "muted");
    }
    if (!f) return line(p[0] + ": " + fileArg + ": No such file or directory", "err");
    const hex = f.kind === "docx" ? DOCX_SHA : f.kind === "img" ? sha256("(binary image data)") : sha256(f.text);
    const outLine = hex + "  " + fileArg;
    if (outFile) { st.files[outFile] = { kind: "text", text: outLine + "\n" }; }
    else line(outLine);
    if (p[0] === "shasum") markDone("shasum");
    else if (base(fileArg) === "message.txt") markDone("hash");
  }
  function diffCmd(p) {
    const args = p.slice(1).filter(a => a[0] !== "-");
    const a = st.files[base(args[0])], b = st.files[base(args[1])];
    if (!a || !b) return line("diff: need two files that exist", "muted");
    if (a.text === b.text) line("(files are identical — no output)", "muted");
    else {
      line((a.text || "").trimEnd(), "err");
      line("---");
      line((b.text || "").trimEnd(), "ok");
      line("");
      line("(the two hashes are completely different — a one-character change flipped the whole digest: the avalanche effect)", "muted");
      markDone("avalanche");
    }
  }
  function compCmd(p) {
    const a = st.files[base(p[1])], b = st.files[base(p[2])];
    if (!a || !b) return line("comp: file not found", "err");
    line(a.text === b.text ? "Files compare OK" : "Compare error at OFFSET 0\n(files differ)");
  }
  function certutilCmd(cmd, p) {
    if (!/-hashfile/i.test(cmd)) return line("CertUtil: use  certutil -hashfile <file> MD5", "muted");
    const file = p[p.indexOf("-hashfile") + 1] || p[2];
    const algo = (p[p.length - 1] || "MD5").toUpperCase();
    const f = st.files[base(file)];
    if (!f) return line("CertUtil: " + file + ": The system cannot find the file specified.", "err");
    line(algo + " hash of " + file + ":");
    if (f.kind === "docx") line(algo === "SHA256" ? DOCX_SHA : DOCX_MD5);
    else line(algo === "SHA256" ? sha256(f.text) : "(MD5 of this file)");
    line("CertUtil: -hashfile command completed successfully.");
    markDone("certutil");
  }
  function pyCmd(p) {
    const file = base(p[1] || "");
    if (file.includes("demo_bcrypt")) return runBcrypt();
    if (file.includes("mask_student")) return runMask();
    if (!st.files[file] && !/demo_bcrypt|mask_student/.test(p[1] || "")) return line("python3: can't open file '" + (p[1] || "") + "': No such file or directory", "err");
    line("(this practice terminal runs the two lab scripts: demo_bcrypt.py and mask_students.py)", "muted");
  }
  function runBcrypt() {
    const h1 = bcryptish(), h2 = bcryptish();
    lines("=== bcrypt demo ===");
    lines("Password (demo): Poly@123");
    line("");
    lines("Salt1 (embedded in hash1): " + h1.slice(0, 29));
    lines("Hash1: " + h1);
    line("");
    lines("Salt2 (embedded in hash2): " + h2.slice(0, 29));
    lines("Hash2: " + h2);
    line("");
    lines("Are the two hashes identical? False");
    line("");
    lines("Verify password against hash1: True");
    lines("Verify password against hash2: True");
    line("");
    line("(Same password, two different salts, so two different hashes — yet both verify. That beats rainbow tables.)", "muted");
    markDone("bcrypt");
  }
  function runMask() {
    const src = st.files["students.csv"];
    if (!src) return line("Input file not found: ~/lab/students.csv", "err");
    const rows = src.text.trim().split("\n");
    const head = rows.shift();
    const maskId = s => "*".repeat(Math.max(0, s.length - 3)) + s.slice(-3);
    const initials = n => n.trim().split(/\s+/).map(w => w[0] + ".").join(" ");
    const out = ["Name,StudentID,Email,Phone,Address"];
    rows.forEach(r => { const col = r.split(","); const name = col[0], sid = (col[1] || "").trim(); out.push(initials(name) + "," + maskId(sid) + "," + sid + "@maskmail.example,XXX-XXX-XXXX,Masked Addr"); });
    st.files["students_masked.csv"] = { kind: "text", text: out.join("\n") + "\n" };
    line("Masked CSV created at: /home/kali/lab/students_masked.csv");
    lines(out.join("\n"));
    line("");
    line("(Names become initials, IDs keep only the last 3 digits, emails/phones/addresses are faked — the structure stays, the PII is gone.)", "muted");
    markDone("mask");
  }
  function decodeCmd(p) {
    const f = base(p[p.length - 1] || "");
    if (f !== "tux.png") return line("decode: give the image, e.g. decode tux.png  (stands in for the stylesuxx.github.io decoder)", "muted");
    line("[decoding the least-significant bits of tux.png — this stands in for the stylesuxx.github.io tool]", "muted");
    line("Hidden message:");
    line(STEGO, "ok");
    line("");
    line("(The message was hidden in the image's LSBs — steganography hides that a message exists, where encryption only hides its content.)", "muted");
    markDone("stego");
  }

  function renderTasks() {
    const el = document.getElementById("ptasks"); if (!el) return;
    const n = TASKS.filter(t => st.done[t.id]).length;
    el.innerHTML = '<div class="pt-head"><b>Week 7 tasks</b><span>' + n + " / " + TASKS.length + "</span></div>" +
      '<div class="pt-bar"><i style="width:' + (100 * n / TASKS.length) + '%"></i></div>' +
      TASKS.map((t, i) => '<div class="pt ' + (st.done[t.id] ? "ok" : "") + '"><div class="pt-t"><span class="pt-ck">' + (st.done[t.id] ? "✓" : (i + 1)) + "</span>" + esc(t.t) + "</div><div class=\"pt-d\">" + esc(t.d) + "</div><details><summary>Show command</summary><pre>" + esc(t.sol) + "</pre></details></div>").join("");
  }
  function onEnter() { run(st.input.value); }
  function mount(root) {
    reset();
    root.innerHTML =
      '<div class="toolbar"><button class="lnk" data-act="home">Back to home</button><span class="sp"></span><button class="lnk" id="preset">Reset terminal</button></div>' +
      '<div class="pwrap"><div class="pterm" id="pterm"><div id="pout"></div>' +
      '<div class="pline"><span class="pprompt" id="pprompt">┌──(kali㉿kali)-[~/lab]\n└─$ </span>' +
      '<input id="pin" class="pin" autocomplete="off" autocapitalize="off" spellcheck="false" autocorrect="off"></div></div>' +
      '<aside class="paside" id="ptasks"></aside></div>';
    st.out = document.getElementById("pout"); st.input = document.getElementById("pin"); st.promptEl = document.getElementById("pprompt");
    lines("Week 7 practical — Cryptography basics: hashing, bcrypt salting, data masking and steganography.", "muted");
    lines("Already in ~/lab: my_document.docx, tux.png, students.csv, demo_bcrypt.py, mask_students.py.", "muted");
    lines("sha256sum computes a real hash, so change one character and watch the whole digest change. Type 'help' for commands.", "muted");
    line("");
    renderTasks(); shellPrompt();
    st.input.addEventListener("keydown", e => { e.stopPropagation(); if (e.key === "Enter") { e.preventDefault(); onEnter(); } });
    document.getElementById("pterm").addEventListener("click", () => st.input.focus());
    document.getElementById("preset").onclick = e => { e.preventDefault(); mount(root); };
    setTimeout(() => st.input.focus(), 50);
  }
  return { mount, _sha: sha256 };
})();
