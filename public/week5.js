/* IT6011 Week 5 practical — Lab 5A + 5B (Nmap and Netcat).
   Pretend Kali terminal scanning Metasploitable2 (10.11.12.3) and Windows 7 (10.11.12.4).
   Teaching model: fixed sample output, follows the lab's steps. */

const WEEK5 = (() => {
  let st;
  function reset() { st = { files: {}, done: {}, pending: null, out: null, input: null, promptEl: null, flags: {} }; }

  // Metasploitable 2 service table (the standard nmap -sV result). extra:true = only shown by -p-.
  const MS2 = [
    [21, "ftp", "vsftpd 2.3.4"],
    [22, "ssh", "OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)"],
    [23, "telnet", "Linux telnetd"],
    [25, "smtp", "Postfix smtpd"],
    [53, "domain", "ISC BIND 9.4.2"],
    [80, "http", "Apache httpd 2.2.8 ((Ubuntu) DAV/2)"],
    [111, "rpcbind", "2 (RPC #100000)"],
    [139, "netbios-ssn", "Samba smbd 3.X - 4.X (workgroup: WORKGROUP)"],
    [445, "netbios-ssn", "Samba smbd 3.X - 4.X (workgroup: WORKGROUP)"],
    [512, "exec", "netkit-rsh rexecd"],
    [513, "login", "OpenBSD or Solaris rlogind"],
    [514, "shell", "Netkit rshd"],
    [1099, "java-rmi", "GNU Classpath grmiregistry"],
    [1524, "bindshell", "Metasploitable root shell"],
    [2049, "nfs", "2-4 (RPC #100003)"],
    [2121, "ftp", "ProFTPD 1.3.1"],
    [3306, "mysql", "MySQL 5.0.51a-3ubuntu5"],
    [3632, "distccd", "distccd v1 ((GNU) 4.2.4 (4.2.4-1ubuntu4))"],
    [5432, "postgresql", "PostgreSQL DB 8.3.0 - 8.3.7"],
    [5900, "vnc", "VNC (protocol 3.3)"],
    [6000, "X11", "(access denied)"],
    [6667, "irc", "UnrealIRCd"],
    [8009, "ajp13", "Apache Jserv (Protocol v1.3)"],
    [8180, "http", "Apache Tomcat/Coyote JSP engine 1.1"],
    [8787, "drb", "Ruby DRb RMI (Ruby 1.8)", true]
  ];
  const BANNERS = { 21: "220 (vsFTPd 2.3.4)", 22: "SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1", 25: "220 metasploitable.localdomain ESMTP Postfix (Ubuntu)" };

  const TASKS = [
    { id: "connect", t: "TCP Connect scan", d: "Run a connect scan (-sT) against Metasploitable2 and save it.", sol: "sudo nmap -sT -v -oN task1_connect.txt 10.11.12.3" },
    { id: "syn", t: "SYN scan", d: "Run a SYN (stealth) scan (-sS) against the same target.", sol: "sudo nmap -sS -v -oN task1_syn.txt 10.11.12.3" },
    { id: "fingerprint", t: "Service & OS fingerprint", d: "Detect service versions and the OS of Metasploitable2.", sol: "sudo nmap -sV -O -oN task2_fingerprint.txt 10.11.12.3" },
    { id: "win7", t: "OS detection on Windows 7", d: "Run OS detection against the Windows 7 target.", sol: "sudo nmap -O -oN task2_win7.txt 10.11.12.4" },
    { id: "allports", t: "Default vs all TCP ports", d: "Scan all 65,535 TCP ports (-p-) and see what the default scan missed.", sol: "sudo nmap -p- -oN task3_allports.txt 10.11.12.3" },
    { id: "ncftp", t: "Grab the FTP banner", d: "Connect to port 21 with Netcat and read the banner.", sol: "nc -nv 10.11.12.3 21" },
    { id: "ncssh", t: "Grab the SSH banner", d: "Connect to port 22 with Netcat and read the banner.", sol: "nc -nv 10.11.12.3 22" },
    { id: "nccheck", t: "Check a port with zero-I/O", d: "Check that port 22 is reachable without sending data (-nzv).", sol: "nc -nzv 10.11.12.3 22" },
    { id: "savebanner", t: "Save the SSH banner to a file", d: "Pipe the SSH banner into lab5b_ssh_banner.txt, then view it.", sol: '(echo | nc -nv 10.11.12.3 22) > lab5b_ssh_banner.txt\ncat lab5b_ssh_banner.txt' },
    { id: "transfer", t: "Transfer a file with Netcat", d: "Start a listener on 12345, send a sample file to it, then read it.", sol: 'nc -l -p 12345 > received_sample.txt\necho "sample" > sample_to_send.txt\nnc 10.11.12.3 12345 < sample_to_send.txt\ncat received_sample.txt' },
    { id: "combine", t: "Combine Nmap options", d: "One command: SYN scan + version detection + ports 21,22,80 + save as text.", sol: "sudo nmap -sS -sV -p 21,22,80 -oN task5_combined.txt 10.11.12.3" },
    { id: "help", t: "Know the options", d: "What do -sS, -sT, -sV, -O, -p- and -oN control?", sol: "nmap --help   (or: man nmap)" }
  ];

  const esc = s => String(s).replace(/[&<>]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
  function line(t, cls) { const d = document.createElement("div"); d.className = "tl" + (cls ? " " + cls : ""); d.innerHTML = esc(t) === "" ? "&nbsp;" : esc(t); st.out.appendChild(d); }
  function lines(t, cls) { String(t).split("\n").forEach(l => line(l, cls)); }
  function scroll() { const t = document.getElementById("pterm"); if (t) t.scrollTop = t.scrollHeight; }
  function setPrompt(p, mask) { st.promptEl.textContent = p; st.input.type = mask ? "password" : "text"; st.input.value = ""; st.input.focus(); }
  const shellPrompt = () => setPrompt("┌──(kali㉿kali)-[~]\n└─$ ", false);
  function markDone(id) { if (st.done[id]) return; st.done[id] = true; renderTasks(); }
  function tokenize(s) { const o = []; let m; const re = /"([^"]*)"|'([^']*)'|(\S+)/g; while ((m = re.exec(s))) o.push(m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[3]); return o; }

  function run(raw) {
    const cmd = raw.trim();
    line("└─$ " + cmd, "cmd");
    if (!cmd) return done();
    // handle echo "..." > file (no sudo)
    if (/^echo\s+.*>/.test(cmd) && !/\bnc\b/.test(cmd)) { echoCmd(cmd); return done(); }
    // handle nc wrapped in a subshell / pipe, e.g. (echo | nc -nv host 22) > file
    if (/\bnc\b/.test(cmd) && (/^\(/.test(cmd) || /\|\s*nc\b/.test(cmd))) { ncCmd(cmd, tokenize(cmd)); return done(); }
    let p = tokenize(cmd);
    if (p[0] === "sudo") p = p.slice(1);
    const prog = p[0];
    const H = {
      clear: () => { st.out.innerHTML = ""; }, help: help, pwd: () => line("/home/kali"),
      ls: () => line(Object.keys(st.files).length ? Object.keys(st.files).join("   ") : "(no files yet — scans you save with -oN will appear here)"),
      cat: () => catCmd(p), cd: () => {}, diff: () => diffCmd(p), man: () => manCmd(p),
      nmap: () => nmapCmd(cmd, p), nc: () => ncCmd(cmd, p), netcat: () => ncCmd(cmd, p)
    };
    if (H[prog]) H[prog](); else line("bash: " + prog + ": command not found", "err");
    done();
  }
  function done() { if (!st.pending) shellPrompt(); scroll(); }

  function help() {
    lines([
      "Week 5 practice terminal. Tools:",
      "  nmap    scan the targets (-sT, -sS, -sV, -O, -p, -p-, -oN, -v, --help)",
      "  nc      banner grab and transfer (-nv, -nzv, -l -p, < and >)",
      "  Also: cat, ls, diff, man nmap, nc -h, clear.",
      "Targets: Metasploitable2 = 10.11.12.3, Windows 7 = 10.11.12.4. Work the tasks on the right."
    ].join("\n"), "muted");
  }
  function echoCmd(cmd) {
    const m = cmd.match(/^echo\s+(.*?)\s*(>>?)\s*(\S+)\s*$/);
    if (!m) { line(tokenize(cmd).slice(1).join(" ")); return; }
    st.files[m[3]] = { kind: "text", text: m[1].replace(/^["']|["']$/g, "") };
  }
  function catCmd(p) {
    const f = st.files[p[1]];
    if (!p[1]) return line("cat: missing operand", "err");
    if (!f) return line("cat: " + p[1] + ": No such file or directory", "err");
    lines(f.text || "");
  }
  function diffCmd(p) {
    const a = st.files[p.find(x => x.includes("default"))], b = st.files[p.find(x => x.includes("allports"))];
    if (!a || !b) return line("diff: need both saved scans first (task3_default.txt and task3_allports.txt)", "muted");
    line("--- the all-ports scan also lists 8787/tcp open  drb, which the default top-1000 scan did not show.");
  }
  function manCmd(p) {
    if (p[1] === "nmap") { lines("NMAP(1)\n  -sT   TCP connect scan (completes the 3-way handshake)\n  -sS   TCP SYN / stealth scan (SYN, SYN-ACK, then RST — no full connection)\n  -sV   detect service and version on open ports\n  -O    detect the operating system (fingerprinting)\n  -p    choose ports: -p 21,22,80 or a range; -p- means all 65535\n  -oN f save output in normal text to file f;  -oX f save as XML\n  -v    verbose;  -Pn skip host discovery;  -sn ping scan (hosts up, no ports)", "muted"); markDone("help"); return; }
    line("No manual entry for " + (p[1] || "") + " here (try: man nmap)", "muted");
  }

  function nmapCmd(cmd, p) {
    if (p.includes("--help") || p.includes("-h")) { manCmd(["man", "nmap"]); return; }
    const sV = p.includes("-sV") || p.includes("-A");
    const sO = p.includes("-O") || p.includes("-A");
    const sn = p.includes("-sn");
    const allPorts = p.includes("-p-");
    const scanType = p.includes("-sS") ? "SYN" : p.includes("-sT") ? "connect" : p.includes("-sU") ? "UDP" : "default";
    const pIdx = p.findIndex(a => a === "-p");
    const portList = pIdx >= 0 ? p[pIdx + 1].split(",").map(Number) : null;
    const oIdx = p.findIndex(a => a === "-oN" || a === "-oX");
    const outFile = oIdx >= 0 ? p[oIdx + 1] : null;
    const target = p.find(a => /^\d+\.\d+\.\d+\.\d+$/.test(a)) || "10.11.12.3";
    const isWin = target.endsWith(".4");

    const L = [];
    L.push("Starting Nmap 7.94 ( https://nmap.org ) at " + new Date().toISOString().slice(0, 10) + " +03 AST");
    L.push("Nmap scan report for " + target);
    L.push("Host is up (0.00042s latency).");
    if (sn) { L.push(""); L.push("Nmap done: 1 IP address (1 host up) scanned in 0.28 seconds"); lines(L.join("\n")); if (outFile) saveScan(outFile, L); return; }

    let rows;
    if (isWin) rows = [[135, "msrpc", "Microsoft Windows RPC"], [139, "netbios-ssn", "Microsoft Windows netbios-ssn"], [445, "microsoft-ds", "Microsoft Windows 7 - 10 microsoft-ds"], [3389, "ms-wbt-server", "Microsoft Terminal Services"]];
    else rows = MS2.filter(r => allPorts || !r[3]);
    if (portList) rows = rows.filter(r => portList.includes(r[0]));

    const notShown = isWin ? (allPorts ? 65531 : 996) : (allPorts ? 65535 - rows.length : 1000 - rows.length);
    L.push("Not shown: " + notShown + " " + (scanType === "SYN" || scanType === "default" || scanType === "connect" ? "closed" : "filtered") + " tcp ports (" + (scanType === "SYN" ? "reset" : "conn-refused") + ")");
    L.push("PORT     STATE SERVICE" + (sV ? "     VERSION" : ""));
    rows.forEach(r => {
      const pt = (r[0] + "/tcp").padEnd(9);
      L.push(pt + "open  " + r[1].padEnd(sV ? 12 : 0) + (sV ? " " + r[2] : ""));
    });
    if (!isWin) L.push("MAC Address: 08:00:27:A1:B2:C3 (Oracle VirtualBox virtual NIC)");
    if (sO) {
      L.push("Device type: general purpose");
      if (isWin) { L.push("Running: Microsoft Windows 7|2008"); L.push("OS CPE: cpe:/o:microsoft:windows_7 cpe:/o:microsoft:windows_server_2008"); L.push("OS details: Microsoft Windows 7 SP0 - SP1, Windows Server 2008 SP1, or Windows 8"); }
      else { L.push("Running: Linux 2.6.X"); L.push("OS CPE: cpe:/o:linux:linux_kernel:2.6"); L.push("OS details: Linux 2.6.9 - 2.6.33"); }
      L.push("Network Distance: 1 hop");
    }
    if (sV && !isWin) L.push("Service Info: Hosts: metasploitable.localdomain, localhost; OSs: Unix, Linux; CPE: cpe:/o:linux:linux_kernel");
    L.push("");
    L.push("Nmap done: 1 IP address (1 host up) scanned in " + (allPorts ? "48.21" : sV || sO ? "21.34" : "1.90") + " seconds");
    lines(L.join("\n"));
    if (outFile) { saveScan(outFile, L); line("", ""); }

    // task completion
    if (scanType === "connect") markDone("connect");
    if (scanType === "SYN" && !portList) markDone("syn");
    if (sV && sO && !isWin) markDone("fingerprint");
    if (sO && isWin) markDone("win7");
    if (allPorts) markDone("allports");
    if (scanType === "SYN" && sV && portList) markDone("combine");
  }
  function saveScan(f, L) { st.files[f] = { kind: "text", text: L.join("\n") }; }

  function ncCmd(cmd, p) {
    if (p.includes("-h")) { lines("nc -nv <host> <port>   connect and show banner\n  -n no DNS, -v verbose, -z zero-I/O (scan only, no data), -l -p <port> listen", "muted"); return; }
    // redirections
    let outFile = null, inFile = null;
    let c = cmd;
    let m = c.match(/>\s*(\S+)\s*$/); if (m) { outFile = m[1]; c = c.replace(/>\s*\S+\s*$/, ""); }
    m = c.match(/<\s*(\S+)/); if (m) { inFile = m[1]; c = c.replace(/<\s*\S+/, ""); }
    c = c.replace(/^\(?\s*echo\s*\|\s*/, "").replace(/^\(/, "").replace(/\)\s*$/, "");
    let q = tokenize(c); if (q[0] === "sudo") q = q.slice(1);
    const flags = q.filter(a => a[0] === "-").join("");
    const listen = flags.includes("l");
    const zero = flags.includes("z");
    const host = q.find(a => /^\d+\.\d+\.\d+\.\d+$/.test(a));
    const nums = q.filter(a => /^\d+$/.test(a));

    if (listen) {
      const port = q[q.indexOf("-p") + 1] || nums[0] || "12345";
      st.flags.recvFile = outFile || null;
      st.flags.listening = port;
      line("listening on [any] " + port + " ...  (running in the background for this practice)", "muted");
      return;
    }
    const port = +(nums[nums.length - 1]);
    if (!host || !port) { line("usage: nc -nv <host> <port>   (e.g. nc -nv 10.11.12.3 22)", "muted"); return; }

    // file send
    if (inFile) {
      if (!st.files[inFile]) { line("nc: " + inFile + ": No such file or directory", "err"); return; }
      if (st.flags.recvFile) st.files[st.flags.recvFile] = { kind: "text", text: st.files[inFile].text };
      line((flags.includes("v") ? "(UNKNOWN) [" + host + "] " + port + " open\n" : "") + "", "muted");
      line("(file sent to the listener on " + host + ":" + port + ")", "muted");
      markDone("transfer");
      return;
    }

    const svc = (MS2.find(r => r[0] === port) || [, "?"])[1];
    const outLines = [];
    outLines.push("(UNKNOWN) [" + host + "] " + port + " (" + svc + ") open");
    if (!zero && BANNERS[port]) outLines.push(BANNERS[port]);
    lines(outLines.join("\n"));
    if (outFile) { st.files[outFile] = { kind: "text", text: outLines.join("\n") }; markDone("savebanner"); }
    if (!zero && port === 21) markDone("ncftp");
    if (!zero && port === 22) markDone("ncssh");
    if (zero && port === 22) markDone("nccheck");
    if (!zero) { line(""); line("(press Ctrl+C to close — nc stays connected after showing the banner)", "muted"); }
  }

  function renderTasks() {
    const el = document.getElementById("ptasks"); if (!el) return;
    const n = TASKS.filter(t => st.done[t.id]).length;
    el.innerHTML = '<div class="pt-head"><b>Week 5 tasks</b><span>' + n + " / " + TASKS.length + "</span></div>" +
      '<div class="pt-bar"><i style="width:' + (100 * n / TASKS.length) + '%"></i></div>' +
      TASKS.map((t, i) => '<div class="pt ' + (st.done[t.id] ? "ok" : "") + '"><div class="pt-t"><span class="pt-ck">' + (st.done[t.id] ? "✓" : (i + 1)) + "</span>" + esc(t.t) + "</div><div class=\"pt-d\">" + esc(t.d) + "</div><details><summary>Show command</summary><pre>" + esc(t.sol) + "</pre></details></div>").join("");
  }
  function onEnter() {
    const v = st.input.value;
    if (st.pending) {
      line(st.promptEl.textContent.replace(/\n/g, " ") + (st.input.type === "password" ? "" : v), "cmd");
      const cont = st.pending.f; if (typeof cont !== "function") { st.pending = null; shellPrompt(); return; }
      cont(v); if (!st.pending) shellPrompt(); scroll(); return;
    }
    run(v);
  }
  function mount(root) {
    reset();
    root.innerHTML =
      '<div class="toolbar"><button class="lnk" data-act="home">Back to home</button><span class="sp"></span><button class="lnk" id="preset">Reset terminal</button></div>' +
      '<div class="pwrap"><div class="pterm" id="pterm"><div id="pout"></div>' +
      '<div class="pline"><span class="pprompt" id="pprompt">┌──(kali㉿kali)-[~]\n└─$ </span>' +
      '<input id="pin" class="pin" autocomplete="off" autocapitalize="off" spellcheck="false" autocorrect="off"></div></div>' +
      '<aside class="paside" id="ptasks"></aside></div>';
    st.out = document.getElementById("pout"); st.input = document.getElementById("pin"); st.promptEl = document.getElementById("pprompt");
    lines("Week 5 practical — Nmap and Netcat (Lab 5A + 5B).", "muted");
    lines("Targets: Metasploitable2 at 10.11.12.3 and Windows 7 at 10.11.12.4, on the lab network.", "muted");
    lines("Type 'help' for the tools. Work the tasks on the right; each has the command under 'Show command'.", "muted");
    line("");
    renderTasks(); shellPrompt();
    st.input.addEventListener("keydown", e => { e.stopPropagation(); if (e.key === "Enter") { e.preventDefault(); onEnter(); } });
    document.getElementById("pterm").addEventListener("click", () => st.input.focus());
    document.getElementById("preset").onclick = e => { e.preventDefault(); mount(root); };
    setTimeout(() => st.input.focus(), 50);
  }
  return { mount };
})();
