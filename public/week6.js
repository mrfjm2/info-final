/* IT6011 Week 6 practical — Lab 6a (Metasploit enumeration only).
   An msfconsole trainer: search, use, show options, set, run, with the auxiliary scanners.
   Deliberately covers enumeration only — it does not run exploits or payloads (Lab 6b/6c).
   Teaching model: fixed sample output against Metasploitable2 (10.11.12.3). */

const WEEK6 = (() => {
  let st;
  function reset() { st = { done: {}, inMsf: false, mod: null, opts: {}, out: null, input: null, promptEl: null, pending: null }; }

  const MODULES = {
    "auxiliary/scanner/portscan/tcp": {
      defaults: { RHOSTS: "", PORTS: "1-10000", THREADS: "1", TIMEOUT: "1000", CONCURRENCY: "10" },
      required: ["RHOSTS", "PORTS", "CONCURRENCY", "THREADS", "TIMEOUT"],
      desc: { RHOSTS: "The target host(s)", PORTS: "Ports to scan (e.g. 22-25,80,110-900)", THREADS: "The number of concurrent threads", TIMEOUT: "The socket connect timeout in milliseconds", CONCURRENCY: "The number of concurrent ports to check per host" },
      run() {
        if (!st.opts.RHOSTS) return ["[-] Msf::OptionValidateError The following options failed to validate: RHOSTS"];
        const ports = [21, 22, 23, 25, 53, 80, 111, 139, 445, 512, 513, 514, 1099, 1524, 2049, 2121, 3306, 3632, 5432, 5900, 6000, 6667, 8009, 8180];
        const o = ports.map(p => "[+] " + st.opts.RHOSTS + ":           - " + st.opts.RHOSTS + ":" + p + " - TCP OPEN");
        o.push("[*] " + st.opts.RHOSTS + ":           - Scanned 1 of 1 hosts (100% complete)");
        o.push("[*] Auxiliary module execution completed");
        markDone("portscan"); return o;
      }
    },
    "auxiliary/scanner/ftp/ftp_login": {
      defaults: { RHOSTS: "", RPORT: "21", USERNAME: "", PASSWORD: "", STOP_ON_SUCCESS: "false", THREADS: "1" },
      required: ["RHOSTS", "RPORT"],
      desc: { RHOSTS: "The target host(s)", RPORT: "The target port", USERNAME: "A specific username to authenticate as", PASSWORD: "A specific password to authenticate with" },
      run() {
        if (!st.opts.RHOSTS) return ["[-] The following options failed to validate: RHOSTS"];
        const u = st.opts.USERNAME || "(none)", p = st.opts.PASSWORD || "";
        const o = ["[*] " + st.opts.RHOSTS + ":21 - Starting FTP login sweep"];
        if (/^anonymous$/i.test(u)) o.push("[+] " + st.opts.RHOSTS + ":21 - Login Successful: " + u + ":" + p);
        else o.push("[-] " + st.opts.RHOSTS + ":21 - LOGIN FAILED: " + u + ":" + p + " (Incorrect)");
        o.push("[*] " + st.opts.RHOSTS + ":21 - Scanned 1 of 1 hosts (100% complete)");
        o.push("[*] Auxiliary module execution completed");
        markDone("ftp"); return o;
      }
    },
    "auxiliary/scanner/smtp/smtp_version": {
      defaults: { RHOSTS: "", RPORT: "25", THREADS: "1" },
      required: ["RHOSTS", "RPORT"],
      desc: { RHOSTS: "The target host(s)", RPORT: "The target port" },
      run() {
        if (!st.opts.RHOSTS) return ["[-] The following options failed to validate: RHOSTS"];
        markDone("smtp");
        return ["[+] " + st.opts.RHOSTS + ":25 - 10.11.12.3:25 SMTP 220 metasploitable.localdomain ESMTP Postfix (Ubuntu)\\x0d\\x0a", "[*] " + st.opts.RHOSTS + ":25 - Scanned 1 of 1 hosts (100% complete)", "[*] Auxiliary module execution completed"];
      }
    },
    "auxiliary/scanner/http/http_version": {
      defaults: { RHOSTS: "", RPORT: "80", THREADS: "1", VHOST: "" },
      required: ["RHOSTS", "RPORT"],
      desc: { RHOSTS: "The target host(s)", RPORT: "The target port" },
      run() {
        if (!st.opts.RHOSTS) return ["[-] The following options failed to validate: RHOSTS"];
        markDone("http");
        return ["[+] " + st.opts.RHOSTS + ":80 Apache/2.2.8 (Ubuntu) DAV/2 ( Powered by PHP/5.2.4-2ubuntu5.10 )", "[*] " + st.opts.RHOSTS + ":80 - Scanned 1 of 1 hosts (100% complete)", "[*] Auxiliary module execution completed"];
      }
    }
  };

  const TASKS = [
    { id: "ping", t: "Reach the target", d: "Confirm Kali can reach Metasploitable2 at 10.11.12.3.", sol: "ping -c 4 10.11.12.3" },
    { id: "msf", t: "Start Metasploit", d: "Launch the Metasploit console.", sol: "sudo msfconsole" },
    { id: "console", t: "Find & load the TCP scanner", d: "Search for the port scanner, then load it.", sol: "search portscan\nuse auxiliary/scanner/portscan/tcp" },
    { id: "portscan", t: "Run the TCP port scan", d: "Set RHOSTS and run the scanner; record the open ports.", sol: "set RHOSTS 10.11.12.3\nrun" },
    { id: "ftp", t: "Test anonymous FTP login", d: "Use ftp_login with anonymous credentials and run it.", sol: "use auxiliary/scanner/ftp/ftp_login\nset RHOSTS 10.11.12.3\nset USERNAME anonymous\nset PASSWORD anonymous\nrun" },
    { id: "smtp", t: "Grab the SMTP version", d: "Use smtp_version to read the mail banner.", sol: "use auxiliary/scanner/smtp/smtp_version\nset RHOSTS 10.11.12.3\nrun" },
    { id: "http", t: "Grab the HTTP version", d: "Use http_version to read the web-server banner.", sol: "use auxiliary/scanner/http/http_version\nset RHOSTS 10.11.12.3\nrun" }
  ];

  const esc = s => String(s).replace(/[&<>]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
  function line(t, cls) { const d = document.createElement("div"); d.className = "tl" + (cls ? " " + cls : ""); d.innerHTML = esc(t) === "" ? "&nbsp;" : esc(t); st.out.appendChild(d); }
  function lines(t, cls) { String(t).split("\n").forEach(l => line(l, cls)); }
  function scroll() { const t = document.getElementById("pterm"); if (t) t.scrollTop = t.scrollHeight; }
  function msfPrompt() { return st.mod ? "msf6 auxiliary(" + modShort(st.mod) + ") > " : "msf6 > "; }
  function modShort(m) { return m.replace(/^auxiliary\//, "").replace(/^exploit\//, ""); }
  function promptText() { return st.inMsf ? msfPrompt() : "┌──(kali㉿kali)-[~]\n└─$ "; }
  function setPromptNow() { st.promptEl.textContent = promptText(); st.input.type = "text"; st.input.value = ""; st.input.focus(); }
  function markDone(id) { if (st.done[id]) return; st.done[id] = true; renderTasks(); }
  function tokenize(s) { const o = []; let m; const re = /"([^"]*)"|'([^']*)'|(\S+)/g; while ((m = re.exec(s))) o.push(m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[3]); return o; }

  function run(raw) {
    const cmd = raw.trim();
    line(promptText().replace(/\n/g, " ") + cmd, "cmd");
    if (!cmd) return done();
    let p = tokenize(cmd);
    if (p[0] === "sudo") p = p.slice(1);
    const prog = p[0];
    if (!st.inMsf) {
      const H = {
        clear: () => { st.out.innerHTML = ""; }, help: help, pwd: () => line("/home/kali"), ls: () => line("game.exe  Desktop  Downloads"),
        ifconfig: ifconfigCmd, ping: () => pingCmd(p), msfconsole: startMsf, msfvenom: declineOffensive,
        nmap: () => line("This Week 6 terminal focuses on Metasploit enumeration (Lab 6a). For nmap practice, use the Week 5 simulator.", "muted")
      };
      if (H[prog]) H[prog](); else line("bash: " + prog + ": command not found", "err");
    } else {
      msfCmd(cmd, p);
    }
    done();
  }
  function done() { if (!st.pending) setPromptNow(); scroll(); }

  function help() {
    lines(st.inMsf ?
      "msfconsole commands: search <term>, use <module>, show options, set <OPT> <value>, run, back, info, exit" :
      ["Week 6 practice terminal — Metasploit enumeration (Lab 6a).", "  ping -c 4 10.11.12.3    check connectivity", "  sudo msfconsole        start Metasploit, then: search, use, show options, set, run", "Target: Metasploitable2 at 10.11.12.3. Work the tasks on the right.", "Note: this trainer covers the enumeration side only. Labs 6b/6c (payloads and the vsftpd exploit) are explained in the Week 6 lesson; run those on your own lab VMs."].join("\n"), "muted");
  }
  function ifconfigCmd() { lines("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 10.11.12.2  netmask 255.255.255.0  broadcast 10.11.12.255\n        ether 08:00:27:de:1a:2b  txqueuelen 1000  (Ethernet)"); }
  function pingCmd(p) {
    const host = p.find(a => /^\d+\.\d+\.\d+\.\d+$/.test(a)) || "10.11.12.3";
    lines("PING " + host + " (" + host + ") 56(84) bytes of data.\n64 bytes from " + host + ": icmp_seq=1 ttl=64 time=0.42 ms\n64 bytes from " + host + ": icmp_seq=2 ttl=64 time=0.38 ms\n64 bytes from " + host + ": icmp_seq=3 ttl=64 time=0.40 ms\n64 bytes from " + host + ": icmp_seq=4 ttl=64 time=0.39 ms\n\n--- " + host + " ping statistics ---\n4 packets transmitted, 4 received, 0% packet loss, time 3050ms");
    if (host === "10.11.12.3") markDone("ping");
  }
  function startMsf() {
    lines("       =[ metasploit v6.3.55-dev                          ]\n+ -- --=[ 2397 exploits - 1235 auxiliary - 422 post       ]\n+ -- --=[ 1391 payloads - 46 encoders - 11 nops            ]\n+ -- --=[ 9 evasion                                        ]\n");
    lines("Metasploit tip: Use the resource command to run commands from a file\n");
    st.inMsf = true; markDone("msf");
  }
  function declineOffensive() {
    line("This Week 6 trainer covers Metasploit enumeration (Lab 6a) only.", "muted");
    line("It doesn't generate payloads or run exploits. See the Week 6 lesson for how gaining access works,", "muted");
    line("and use your own Kali + target VMs with the Lab 6b / 6c sheets for that part.", "muted");
  }

  function msfCmd(cmd, p) {
    const c = p[0];
    if (c === "exit" || c === "quit") { st.inMsf = false; st.mod = null; st.opts = {}; line(""); return; }
    if (c === "help" || c === "?") return help();
    if (c === "back") { st.mod = null; st.opts = {}; return; }
    if (c === "search") return searchCmd(p.slice(1).join(" "));
    if (c === "use") return useCmd(p[1]);
    if (c === "show") return showCmd(p[1]);
    if (c === "set") return setCmd(p[1], p.slice(2).join(" "));
    if (c === "setg") return setCmd(p[1], p.slice(2).join(" "));
    if (c === "unset") { if (st.mod && p[1]) st.opts[p[1].toUpperCase()] = ""; return; }
    if (c === "info") return infoCmd();
    if (c === "run" || c === "exploit" || c === "check") return runModule();
    line("[-] Unknown command: " + c + ".  Try: search, use, show options, set, run, back, exit", "err");
  }
  function searchCmd(term) {
    markDone("console");
    const t = term.toLowerCase();
    line("");
    line("Matching Modules");
    line("================");
    line("");
    line("   #  Name                                        Disclosure Date  Rank    Check  Description");
    line("   -  ----                                        ---------------  ----    -----  -----------");
    let rows = [];
    if (t.includes("vsftp")) {
      line("   0  exploit/unix/ftp/vsftpd_234_backdoor                        excellent  No     VSFTPD v2.3.4 Backdoor Command Execution");
      line("");
      line("(This trainer enumerates services; it doesn't run the exploit above — see the Week 6 lesson for what it does.)", "muted");
      return;
    }
    if (t.includes("portscan")) rows = [
      ["auxiliary/scanner/portscan/ack", "normal", "No", "TCP ACK Firewall Scanner"],
      ["auxiliary/scanner/portscan/ftpbounce", "normal", "No", "FTP Bounce Port Scanner"],
      ["auxiliary/scanner/portscan/syn", "normal", "No", "TCP SYN Port Scanner"],
      ["auxiliary/scanner/portscan/tcp", "normal", "No", "TCP Port Scanner"],
      ["auxiliary/scanner/portscan/xmas", "normal", "No", "TCP \"XMas\" Port Scanner"]];
    else if (t.includes("ftp") && t.includes("login")) rows = [["auxiliary/scanner/ftp/ftp_login", "normal", "No", "FTP Authentication Scanner"]];
    else if (t.includes("ftp")) rows = [["auxiliary/scanner/ftp/ftp_login", "normal", "No", "FTP Authentication Scanner"], ["auxiliary/scanner/ftp/ftp_version", "normal", "No", "FTP Version Scanner"], ["auxiliary/scanner/ftp/anonymous", "normal", "No", "Anonymous FTP Access Detection"]];
    else if (t.includes("smtp")) rows = [["auxiliary/scanner/smtp/smtp_version", "normal", "No", "SMTP Banner Grabber"], ["auxiliary/scanner/smtp/smtp_enum", "normal", "No", "SMTP User Enumeration Utility"]];
    else if (t.includes("http") && t.includes("version")) rows = [["auxiliary/scanner/http/http_version", "normal", "No", "HTTP Version Detection"]];
    else { line("[-] No results from search (try: portscan, ftp login, smtp, http version)", "err"); return; }
    rows.forEach((r, i) => line("   " + i + "  " + r[0].padEnd(43) + "                 " + r[1].padEnd(7) + " " + r[2].padEnd(6) + " " + r[3]));
    line("");
    line("Interact with a module by name or index. For example use " + rows.length + " or use " + rows[rows.length - 1][0], "muted");
  }
  function useCmd(name) {
    if (!name) return line("[-] use: specify a module name", "err");
    if (/^exploit\//.test(name) || /vsftpd|backdoor|multi\/handler/.test(name)) {
      line("[*] This Week 6 trainer loads enumeration (auxiliary scanner) modules only.", "muted");
      line("    Loading exploits and handlers (Lab 6b/6c) isn't part of it — see the Week 6 lesson, and use your own VMs.", "muted");
      return;
    }
    const key = name.replace(/^auxiliary\//, "") in {} ? name : name;
    const full = MODULES[name] ? name : (MODULES["auxiliary/" + name] ? "auxiliary/" + name : null);
    if (!full) { line("[-] Failed to load module: " + name, "err"); line("    Known here: portscan/tcp, ftp/ftp_login, smtp/smtp_version, http/http_version", "muted"); return; }
    st.mod = full; st.opts = Object.assign({}, MODULES[full].defaults);
    markDone("console");
  }
  function showCmd(what) {
    if (!st.mod) { if ((what || "").startsWith("option")) line("[-] No module selected. Use a module first, e.g. use auxiliary/scanner/portscan/tcp", "err"); else line("[*] (load a module first)", "muted"); return; }
    if (!what || what.startsWith("option")) {
      const m = MODULES[st.mod];
      line("");
      line("Module options (" + st.mod + "):");
      line("");
      line("   Name         Current Setting  Required  Description");
      line("   ----         ---------------  --------  -----------");
      Object.keys(m.defaults).forEach(k => {
        const req = m.required.includes(k) ? "yes" : "no";
        line("   " + k.padEnd(12) + " " + (st.opts[k] || "").padEnd(16) + " " + req.padEnd(9) + " " + (m.desc[k] || ""));
      });
      line("");
      markDone("console");
    } else line("[*] show " + what + " — not needed for this task", "muted");
  }
  function setCmd(opt, val) {
    if (!st.mod) return line("[-] No module selected.", "err");
    if (!opt) return line("[-] set: specify an option and a value", "err");
    const key = opt.toUpperCase();
    st.opts[key] = val;
    line(key + " => " + val);
  }
  function infoCmd() {
    if (!st.mod) return line("[*] No module selected.", "muted");
    line("       Name: " + modShort(st.mod));
    line("     Module: " + st.mod);
    line("    License: Metasploit Framework License (BSD)");
    line("       Rank: Normal");
  }
  function runModule() {
    if (!st.mod) { line("[-] Nothing to run: load an auxiliary scanner first (use …).", "err"); return; }
    MODULES[st.mod].run().forEach(l => line(l, l.startsWith("[-]") ? "err" : l.startsWith("[+]") ? "ok" : ""));
  }

  function renderTasks() {
    const el = document.getElementById("ptasks"); if (!el) return;
    const n = TASKS.filter(t => st.done[t.id]).length;
    el.innerHTML = '<div class="pt-head"><b>Week 6 tasks (Lab 6a)</b><span>' + n + " / " + TASKS.length + "</span></div>" +
      '<div class="pt-bar"><i style="width:' + (100 * n / TASKS.length) + '%"></i></div>' +
      TASKS.map((t, i) => '<div class="pt ' + (st.done[t.id] ? "ok" : "") + '"><div class="pt-t"><span class="pt-ck">' + (st.done[t.id] ? "✓" : (i + 1)) + "</span>" + esc(t.t) + "</div><div class=\"pt-d\">" + esc(t.d) + "</div><details><summary>Show command</summary><pre>" + esc(t.sol) + "</pre></details></div>").join("") +
      '<div class="pt-note">Labs 6b (payload delivery) and 6c (vsftpd exploit) aren\'t simulated here. The Week 6 lesson explains how gaining access works; run those labs on your own VMs.</div>';
  }
  function onEnter() { run(st.input.value); }
  function mount(root) {
    reset();
    root.innerHTML =
      '<div class="toolbar"><button class="lnk" data-act="home">Back to home</button><span class="sp"></span><button class="lnk" id="preset">Reset terminal</button></div>' +
      '<div class="pwrap"><div class="pterm" id="pterm"><div id="pout"></div>' +
      '<div class="pline"><span class="pprompt" id="pprompt">┌──(kali㉿kali)-[~]\n└─$ </span>' +
      '<input id="pin" class="pin" autocomplete="off" autocapitalize="off" spellcheck="false" autocorrect="off"></div></div>' +
      '<aside class="paside" id="ptasks"></aside></div>';
    st.out = document.getElementById("pout"); st.input = document.getElementById("pin"); st.promptEl = document.getElementById("pprompt");
    lines("Week 6 practical — Metasploit enumeration (Lab 6a).", "muted");
    lines("Target: Metasploitable2 at 10.11.12.3. Start with ping, then 'sudo msfconsole'.", "muted");
    lines("Inside msfconsole: search, use, show options, set RHOSTS, run. Type 'help' any time.", "muted");
    line("");
    renderTasks(); setPromptNow();
    st.input.addEventListener("keydown", e => { e.stopPropagation(); if (e.key === "Enter") { e.preventDefault(); onEnter(); } });
    document.getElementById("pterm").addEventListener("click", () => st.input.focus());
    document.getElementById("preset").onclick = e => { e.preventDefault(); mount(root); };
    setTimeout(() => st.input.focus(), 50);
  }
  return { mount };
})();
