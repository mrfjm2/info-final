/* IT6011 Week 4 practical — Lab 4A (OSINT) + Lab 4B (scanning/capture).
   A pretend Kali terminal: run the real tools against mit.edu / stanford.edu and Metasploitable2.
   Teaching model, so values are fixed samples and it only follows the lab's steps. */

const WEEK4 = (() => {
  let st;
  function reset() { st = { files: { "Bahrain Waterfront Skyline and Palms.png": { kind: "img" } }, done: {}, pending: null, out: null, input: null, promptEl: null, flags: {} }; }

  const TASKS = [
    { id: "net", t: "Check connectivity", d: "Find Kali's IP with ifconfig, then ping example.com.", sol: "ifconfig\nping -c 4 example.com" },
    { id: "google", t: "Google search operators", d: "Use site: and filetype: to find MIT cybersecurity pages and PDFs.", sol: "google site:mit.edu filetype:pdf cybersecurity" },
    { id: "nsA", t: "nslookup — A record", d: "Find the IPv4 address of mit.edu.", sol: "nslookup mit.edu" },
    { id: "nsMX", t: "nslookup — MX record", d: "Find MIT's mail server.", sol: "nslookup -type=MX mit.edu" },
    { id: "nsNS", t: "nslookup — NS record", d: "List Stanford's name servers.", sol: "nslookup -type=NS stanford.edu" },
    { id: "dig", t: "dig", d: "Query stanford.edu with dig (A, then MX and NS).", sol: "dig stanford.edu\ndig MX stanford.edu\ndig NS stanford.edu" },
    { id: "dnsrecon", t: "DNSRecon", d: "Enumerate stanford.edu's DNS records.", sol: "dnsrecon -d stanford.edu" },
    { id: "whois", t: "WHOIS", d: "Get the registration details for mit.edu.", sol: "whois mit.edu" },
    { id: "harvester", t: "theHarvester", d: "Find public email addresses for mit.edu.", sol: "theHarvester -d mit.edu -b yahoo" },
    { id: "exif", t: "ExifTool", d: "Read the metadata of the downloaded image (author, GPS, purpose).", sol: 'exiftool "Bahrain Waterfront Skyline and Palms.png"' },
    { id: "telnet", t: "Capture a Telnet session", d: "Listen on port 23, connect with telnet, and sniff the loopback with tcpdump — the typed text is in clear.", sol: "nc -l -p 23\ntelnet 127.0.0.1 23\nsudo tcpdump -i lo -X" },
    { id: "ftp", t: "Capture an FTP login", d: "Sniff port 21 while logging in to Metasploitable2 (msfadmin/msfadmin). The password shows in clear.", sol: "sudo tcpdump -i eth0 host 10.11.12.3 and port 21 -X\nftp 10.11.12.3" },
    { id: "flags", t: "Know the tcpdump flags", d: "Which flag shows hex+ASCII+Ethernet header, and which turns off name/port resolution?", sol: "-XX  (hex, ASCII and the Ethernet header)\n-nn  (no hostname or port-name resolution)" }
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
    let p = tokenize(cmd);
    if (p[0] === "sudo") p = p.slice(1);
    const prog = p[0];
    const H = {
      clear: () => { st.out.innerHTML = ""; },
      help: help, pwd: () => line("/home/kali"), ls: () => line(Object.keys(st.files).map(f => '"' + f + '"').join("   ")),
      cat: () => line("cat: use the right tool (nslookup, dig, exiftool …) to read these", "muted"),
      cd: () => {}, man: () => manCmd(p), ifconfig: () => ifconfigCmd(p), ping: () => pingCmd(p),
      google: () => googleCmd(cmd), nslookup: () => nslookupCmd(p), dig: () => digCmd(p),
      dnsrecon: () => dnsreconCmd(p), whois: () => whoisCmd(p), theHarvester: () => harvesterCmd(p), theharvester: () => harvesterCmd(p),
      exiftool: () => exifCmd(cmd, p), tcpdump: () => tcpdumpCmd(cmd, p), nc: () => ncCmd(p), netcat: () => ncCmd(p),
      telnet: () => telnetCmd(p), ftp: () => ftpCmd(p)
    };
    if (H[prog]) H[prog](); else line("bash: " + prog + ": command not found", "err");
    done();
  }
  function done() { if (!st.pending) shellPrompt(); scroll(); }

  function help() {
    lines([
      "Week 4 practice terminal. Tools you can run:",
      "  OSINT (Lab 4A):  google   nslookup   dig   dnsrecon   whois   theHarvester   exiftool",
      "  Capture (Lab 4B): tcpdump   nc   telnet   ftp   ifconfig   ping",
      "  Also: ls, man <tool>, clear. Targets: mit.edu, stanford.edu, and Metasploitable2 at 10.11.12.3.",
      "Work the task list on the right; each task has the command under 'Show command'."
    ].join("\n"), "muted");
  }
  function ifconfigCmd() {
    lines("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 10.11.12.2  netmask 255.255.255.0  broadcast 10.11.12.255\n        inet6 fe80::a00:27ff:fede:1a2b  prefixlen 64  scopeid 0x20<link>\n        ether 08:00:27:de:1a:2b  txqueuelen 1000  (Ethernet)\n\nlo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0");
    markDone("net");
  }
  function pingCmd(p) {
    const host = p.find(a => a[0] !== "-" && a !== "ping" && !/^\d+$/.test(a)) || "example.com";
    lines("PING " + host + " (93.184.216.34) 56(84) bytes of data.\n64 bytes from " + host + ": icmp_seq=1 ttl=56 time=12.3 ms\n64 bytes from " + host + ": icmp_seq=2 ttl=56 time=11.9 ms\n64 bytes from " + host + ": icmp_seq=3 ttl=56 time=12.1 ms\n64 bytes from " + host + ": icmp_seq=4 ttl=56 time=12.0 ms\n\n--- " + host + " ping statistics ---\n4 packets transmitted, 4 received, 0% packet loss, time 3005ms");
    markDone("net");
  }
  function googleCmd(cmd) {
    const q = cmd.replace(/^google\s*/, "");
    if (!q) { line("usage: google <search query>   (a stand-in for Firefox, to practise the operators)", "muted"); return; }
    line("[simulated Google results for: " + q + "]", "muted");
    if (/filetype:pdf/i.test(q)) {
      lines("1. Cybersecurity at MIT Sloan (PDF)\n   mitsloan.mit.edu › sites › default › files › cybersecurity.pdf\n2. MIT Cybersecurity Clinic — Course Outline (PDF)\n   ocw.mit.edu › courses › 6-858 › cybersecurity.pdf");
      line("filetype:pdf limited the results to PDF files only.", "muted");
    } else if (/site:/i.test(q)) {
      lines("1. Cybersecurity — MIT Computer Science & AI Lab\n   csail.mit.edu › research › cybersecurity\n2. MIT Cybersecurity at Sloan (CAMS)\n   cams.mit.edu");
      line("site:mit.edu limited the results to pages on mit.edu.", "muted");
    } else {
      lines("1. " + q + " — top result\n   example.com › ...");
    }
    markDone("google");
  }
  function nslookupCmd(p) {
    const type = (p.find(a => /^-type=/i.test(a)) || "").split("=")[1];
    const host = p.find(a => a[0] !== "-" && a !== "nslookup") || "";
    line("Server:\t\t192.168.1.1");
    line("Address:\t192.168.1.1#53");
    line("");
    if (/^MX$/i.test(type)) {
      line("Non-authoritative answer:");
      line(host + "\tmail exchanger = 10 " + (host.includes("mit") ? "mit-edu.mail.protection.outlook.com." : "mxa-00000d03.gslb.pphosted.com."));
      markDone("nsMX");
    } else if (/^NS$/i.test(type)) {
      line("Non-authoritative answer:");
      ["argus.stanford.edu.", "avallone.stanford.edu.", "atalante.stanford.edu."].forEach(n => line(host + "\tnameserver = " + n));
      markDone("nsNS");
    } else {
      line("Non-authoritative answer:");
      line("Name:\t" + host);
      line("Address: " + (host.includes("stanford") ? "171.67.215.200" : "18.9.22.169"));
      markDone("nsA");
    }
  }
  function digCmd(p) {
    const type = (p.find(a => /^(A|AAAA|MX|NS|TXT|CNAME)$/i.test(a)) || "A").toUpperCase();
    const host = p.find(a => a[0] !== "-" && a !== "dig" && !/^(A|AAAA|MX|NS|TXT|CNAME)$/i.test(a)) || "stanford.edu";
    line("; <<>> DiG 9.18.19 <<>> " + (type !== "A" ? type + " " : "") + host);
    line(";; global options: +cmd");
    line(";; Got answer:");
    line(";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: " + (12000 + host.length));
    line("");
    line(";; QUESTION SECTION:");
    line(";" + host + ".\t\t\tIN\t" + type);
    line("");
    line(";; ANSWER SECTION:");
    if (type === "MX") { line(host + ".\t3600\tIN\tMX\t10 mxa-00000d03.gslb.pphosted.com."); line(host + ".\t3600\tIN\tMX\t10 mxb-00000d03.gslb.pphosted.com."); }
    else if (type === "NS") { ["argus", "avallone", "atalante"].forEach(n => line(host + ".\t3600\tIN\tNS\t" + n + ".stanford.edu.")); }
    else if (type === "AAAA") { line(host + ".\t3600\tIN\tAAAA\t2607:f6d0:0:925a::ab43:d7c8"); }
    else { line(host + ".\t3600\tIN\tA\t" + (host.includes("stanford") ? "171.67.215.200" : "18.9.22.169")); }
    line("");
    line(";; Query time: 24 msec");
    line(";; SERVER: 192.168.1.1#53(192.168.1.1) (UDP)");
    markDone("dig");
  }
  function dnsreconCmd(p) {
    const host = p.find(a => a[0] !== "-" && a !== "dnsrecon") || (p[p.indexOf("-d") + 1]) || "stanford.edu";
    lines("[*] std: Performing General Enumeration against: " + host);
    lines("[*]      SOA argus.stanford.edu 171.64.7.77\n[*]      NS avallone.stanford.edu 171.64.7.88\n[*]      NS atalante.stanford.edu 171.64.7.99\n[*]      MX mxa-00000d03.gslb.pphosted.com 67.231.149.50\n[*]      A " + host + " 171.67.215.200\n[*]      TXT " + host + " v=spf1 include:_spf.stanford.edu ~all");
    lines("[*] Enumerating SRV Records\n[+] 0 Records Found");
    markDone("dnsrecon");
  }
  function whoisCmd(p) {
    const host = p.find(a => a[0] !== "-" && a !== "whois") || "mit.edu";
    lines("Domain Name: " + host.toUpperCase() + "\nRegistry Domain ID: ...\nRegistrar WHOIS Server: whois.educause.edu\nRegistrar: EDUCAUSE\nUpdated Date: 2024-06-18\nCreation Date: 1985-05-23\nRegistry Expiry Date: 2025-07-31\n\nRegistrant Organization: Massachusetts Institute of Technology\nRegistrant State/Province: MA\nRegistrant Country: US\n\nAdministrative Contact: Network Operations, MIT  (noc@mit.edu)\nName Server: BITSY.MIT.EDU\nName Server: USW1.AKAM.NET\n\n>>> Last update of WHOIS database: " + host + " <<<");
    markDone("whois");
  }
  function harvesterCmd(p) {
    if (p.includes("-h")) { lines("Usage: theHarvester -d <domain> -b <source>\n  -d  domain to search\n  -b  data source: baidu, bing, yahoo, duckduckgo, crtsh ...", "muted"); return; }
    const host = p[p.indexOf("-d") + 1] || "mit.edu";
    const src = p[p.indexOf("-b") + 1] || "yahoo";
    lines("*******************************************************************\n*  theHarvester 4.x  *\n*******************************************************************\n");
    lines("[*] Target: " + host + "   [*] Searching " + src + ".");
    lines("\n[*] Emails found:\n------------------\nwebmaster@" + host + "\ncommunications@" + host + "\nhelpdesk@" + host);
    lines("\n[*] Hosts found:\n------------------\nwww." + host + ":18.9.22.169\nlibrary." + host + ":18.7.29.100");
    markDone("harvester");
  }
  function exifCmd(cmd, p) {
    const target = Object.keys(st.files).find(f => cmd.includes(f)) || p.slice(1).join(" ");
    if (!st.files[target]) { line("File not found: " + (target || "(no file)"), "err"); line("Tip: run 'ls' to see the file, then: exiftool \"Bahrain Waterfront Skyline and Palms.png\"", "muted"); return; }
    lines([
      "ExifTool Version Number         : 12.76",
      "File Name                       : Bahrain Waterfront Skyline and Palms.png",
      "File Type                       : PNG",
      "Image Size                      : 1920x1080",
      "Artist                          : M. Al-Sayed",
      "Create Date                     : 2024:11:28 14:32:10",
      "Software                        : Adobe Photoshop 25.0 (Windows)",
      "Image Description               : Promotional image created for the IT6011 OSINT lab",
      "GPS Latitude                    : 26 deg 14' 7.26\" N",
      "GPS Longitude                   : 50 deg 35' 15.36\" E",
      "GPS Position                    : 26.235350, 50.587600"
    ].join("\n"));
    line("");
    line("(Author: M. Al-Sayed · Location: the GPS tags point to Manama, Bahrain · Purpose: the Image Description field.)", "muted");
    markDone("exif");
  }
  function ncCmd(p) {
    if (p.includes("-l")) {
      const port = p[p.indexOf("-p") + 1] || (p.find(a => /^\d+$/.test(a))) || "23";
      st.flags.ncPort = port;
      line("listening on [any] " + port + " ...  (running in the background for this practice)", "muted");
      return;
    }
    line("usage here: nc -l -p 23   (start a listener on the telnet port)", "muted");
  }
  function telnetCmd(p) {
    const host = p[1] || "127.0.0.1", port = p[2] || "23";
    line("Trying " + host + "...");
    line("Connected to " + host + ".");
    line("Escape character is '^]'.");
    st.flags.telnetText = [];
    st.pending = { f: telnetStep };
    setPrompt("", false);
  }
  function telnetStep(v) {
    if (/^(quit|exit|\^\])$/i.test(v.trim())) { line("Connection closed by foreign host."); st.flags.telnetDone = true; st.pending = null; markDone("telnet") && 0; shellPrompt(); return; }
    st.flags.telnetText.push(v);
    // the listener echoes it back; the point is it crosses the wire in clear
    line(v);
    setPrompt("", false);
  }
  function tcpdumpCmd(cmd, p) {
    if (p.includes("--help") || p.includes("-h")) { manCmd(["man", "tcpdump"]); markDone("flags"); return; }
    const iface = p[p.indexOf("-i") + 1] || "eth0";
    const hex = cmd.includes("-X") || cmd.includes("-XX");
    const isFtp = /port\s+21|\bftp\b|10\.11\.12\.3/.test(cmd);
    line("tcpdump: verbose output suppressed, use -v[v]... for full protocol decode");
    line("listening on " + iface + ", link-type EN10MB (Ethernet), snapshot length 262144 bytes");
    line("");
    if (isFtp) {
      lines("12:01:15.100 IP 10.11.12.2.54312 > 10.11.12.3.21: Flags [P.], ... FTP: USER msfadmin");
      lines("12:01:15.140 IP 10.11.12.3.21 > 10.11.12.2.54312: Flags [P.], ... FTP: 331 Please specify the password.");
      lines("12:01:15.210 IP 10.11.12.2.54312 > 10.11.12.3.21: Flags [P.], ... FTP: PASS msfadmin");
      lines("12:01:15.260 IP 10.11.12.3.21 > 10.11.12.2.54312: Flags [P.], ... FTP: 230 Login successful.");
      if (hex) lines("\t0x0030:  5553 4552 206d 7366 6164 6d69 6e0d 0a    USER.msfadmin..\n\t0x0030:  5041 5353 206d 7366 6164 6d69 6e0d 0a    PASS.msfadmin..", "muted");
      line("");
      line("(The username and password cross the network in clear text — FTP is not encrypted.)", "muted");
      markDone("ftp");
    } else {
      const txt = (st.flags.telnetText && st.flags.telnetText.length) ? st.flags.telnetText : ["test"];
      lines("12:00:03.441 IP localhost.41522 > localhost.telnet: Flags [P.], length " + (txt.join("").length + 2));
      txt.forEach(t => { if (hex) line("\t0x0020:  " + t.split("").map(c => c.charCodeAt(0).toString(16).padStart(2, "0")).join("").padEnd(16) + "  " + t, "muted"); else line("\tdata: " + t, "muted"); });
      line("12:00:03.441 IP localhost.telnet > localhost.41522: Flags [P.], length " + (txt.join("").length + 2));
      line("");
      line("(Whatever was typed into telnet appears here in clear text.)", "muted");
      markDone("telnet");
    }
    line("^C");
  }
  function ftpCmd(p) {
    const host = p[1] || "10.11.12.3";
    line("Connected to " + host + ".");
    line("220 (vsFTPd 2.3.4)");
    st.pending = { f: ftpName, host };
    setPrompt("Name (" + host + ":kali): ", false);
  }
  function ftpName(v) { st.pending = { f: ftpPass, user: v.trim() || "msfadmin" }; line("331 Please specify the password."); setPrompt("Password: ", true); }
  function ftpPass(v) {
    st.flags.ftpUser = st.pending.user; st.flags.ftpPass = v;
    line("230 Login successful.");
    st.pending = { f: ftpCmds };
    setPrompt("ftp> ", false);
  }
  function ftpCmds(v) {
    const c = v.trim().toLowerCase();
    if (c === "bye" || c === "quit" || c === "exit") { line("221 Goodbye."); st.pending = null; markDone("ftp"); shellPrompt(); return; }
    if (c === "ls" || c === "dir") { line("229 Entering Extended Passive Mode"); line("150 Here comes the directory listing."); lines("drwxr-xr-x  2 0  0  4096 Mar 17  2010 pub\n-rw-r--r--  1 0  0   134 Mar 17  2010 README"); line("226 Directory send OK."); return setPrompt("ftp> ", false); }
    if (c.startsWith("get ")) { line("local: " + c.slice(4) + " remote: " + c.slice(4)); line("226 Transfer complete."); return setPrompt("ftp> ", false); }
    line("?Invalid command (try: ls, get <file>, bye)"); setPrompt("ftp> ", false);
  }
  function manCmd(p) {
    const t = p[1] || "";
    if (t === "tcpdump") { lines("TCPDUMP(8)\n  -i <iface>   listen on interface (eth0, lo)\n  -X           print packet data in hex and ASCII\n  -XX          like -X, and also print the Ethernet header\n  -n           don't resolve host names;  -nn  also don't resolve port names\n  -w file      write raw packets to file;  -r file  read them back\n  -c N         stop after N packets;  -s0  capture the whole packet", "muted"); markDone("flags"); return; }
    if (t === "theHarvester") { lines("theHarvester -d <domain> -b <source>  — sources: baidu, bing, yahoo, crtsh ...", "muted"); return; }
    line(t ? "No manual entry for " + t + " in this practice terminal" : "What manual page do you want?", "muted");
  }

  function renderTasks() {
    const el = document.getElementById("ptasks"); if (!el) return;
    const n = TASKS.filter(t => st.done[t.id]).length;
    el.innerHTML = '<div class="pt-head"><b>Week 4 tasks</b><span>' + n + " / " + TASKS.length + "</span></div>" +
      '<div class="pt-bar"><i style="width:' + (100 * n / TASKS.length) + '%"></i></div>' +
      TASKS.map((t, i) => '<div class="pt ' + (st.done[t.id] ? "ok" : "") + '"><div class="pt-t"><span class="pt-ck">' + (st.done[t.id] ? "✓" : (i + 1)) + "</span>" + esc(t.t) + "</div><div class=\"pt-d\">" + esc(t.d) + "</div><details><summary>Show command</summary><pre>" + esc(t.sol) + "</pre></details></div>").join("");
  }
  function onEnter() {
    const v = st.input.value;
    if (st.pending) {
      line(st.promptEl.textContent.replace(/\n/g, " ") + (st.input.type === "password" ? "" : v), "cmd");
      const cont = st.pending.f;
      if (typeof cont !== "function") { st.pending = null; shellPrompt(); return; }
      cont(v);
      if (!st.pending) shellPrompt();
      scroll(); return;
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
    lines("Week 4 practical — OSINT (Lab 4A) and scanning/capture (Lab 4B).", "muted");
    lines("Targets: mit.edu and stanford.edu for OSINT; Metasploitable2 (10.11.12.3) for the capture tasks.", "muted");
    lines("Type 'help' for the tools, or 'ls' to see the image. Work the tasks on the right.", "muted");
    line("");
    renderTasks(); shellPrompt();
    st.input.addEventListener("keydown", e => { e.stopPropagation(); if (e.key === "Enter") { e.preventDefault(); onEnter(); } });
    document.getElementById("pterm").addEventListener("click", () => st.input.focus());
    document.getElementById("preset").onclick = e => { e.preventDefault(); mount(root); };
    setTimeout(() => st.input.focus(), 50);
  }
  return { mount };
})();
