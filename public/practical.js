/* IT6011 Part 2 — GPG practical simulator.
   A pretend Kali terminal: type real gpg commands, get realistic output, work the task list.
   It is a teaching model, not real GPG, so it is forgiving and only simulates the exam's flow. */

const PRACTICAL = (() => {
  const TODAY = new Date(2024, 0, 6);          // matches the exam: Jerry's key is made on 2024-01-06
  const fmt = d => d.toISOString().slice(0, 10);
  const addDays = (d, n) => { const x = new Date(d); x.setDate(x.getDate() + n); return x; };

  const TOM = {
    name: "Tom", email: "tom@polytechnic.bh", algo: "rsa2048", created: "2023-12-19", expires: null,
    fpr: "2BB5 8B96 D620 7270 D8A9 122C BD3C 336A 8AA8 1A10", keyid: "BD3C336A8AA81A10",
    secret: false, trust: "unknown", signed: false
  };

  let st;
  function reset() {
    st = {
      keyring: [],                 // public keys (and our own)
      files: {
        "tomkey.gpg": { kind: "key" },
        "message.gpg": { kind: "sym", pass: "P@ssw0rd", text: "This file is encrypted using Twofish." },
        "setB.sig": { kind: "sig", signer: "Tom", text: "This is SET B" }
      },
      done: {},                    // task id -> true
      pending: null,               // interactive continuation
      out: null, input: null, promptEl: null
    };
  }

  const TASKS = [
    { id: "gen", t: "Generate your key pair", d: "Real name Jerry, email jerry@polytechnic.bh, DSA and Elgamal, 2048 bits, expiry 200 days, passphrase P@ssw0rd.", sol: "gpg --full-gen-key" },
    { id: "export", t: "Export your public key", d: "Write Jerry's public key to jerry-pubkey.gpg.", sol: "gpg -o jerry-pubkey.gpg --export Jerry" },
    { id: "revoke", t: "Make a revocation certificate", d: "Create jerry.asc in case the key is ever lost.", sol: "gpg --output jerry.asc --gen-revoke Jerry" },
    { id: "import", t: "Import Tom's public key", d: "Import it from the downloaded file tomkey.gpg.", sol: "gpg --import tomkey.gpg" },
    { id: "fpr", t: "Check Tom's fingerprint", d: "Show the fingerprint of Tom's key.", sol: "gpg --fingerprint Tom" },
    { id: "sign", t: "Sign Tom's key", d: "Verify the fingerprint, then sign Tom's key with your key.", sol: "gpg --edit-key Tom   (then: fpr, sign, save)" },
    { id: "enc", t: "Encrypt a message for Tom", d: 'Put "THIS IS MY ENCRYPTED MESSAGE..." in tom-msg.txt, then encrypt it to tom-msg.gpg for tom@polytechnic.bh.', sol: 'echo "..." > tom-msg.txt\ngpg -o tom-msg.gpg --encrypt --recipient tom@polytechnic.bh tom-msg.txt' },
    { id: "dec", t: "Decrypt message.gpg", d: "It is AES256 symmetric. The passphrase is P@ssw0rd. Read the content.", sol: "gpg -o message.txt --decrypt message.gpg" },
    { id: "verify", t: "Verify setB.sig", d: 'Check whether the signature is good.', sol: "gpg --verify setB.sig" },
    { id: "recover", t: "Recover the text from setB.sig", d: "Get the plain text that was signed.", sol: "gpg --decrypt setB.sig" },
    { id: "sym", t: "Encrypt a file with AES256", d: "Put your name and ID in finals.txt, then symmetric-encrypt it to finals.gpg (AES256, password P@ssW0rd).", sol: "gpg -o finals.gpg -c --cipher-algo AES256 finals.txt" }
  ];

  const esc = s => s.replace(/[&<>]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));

  function line(text, cls) {
    const div = document.createElement("div");
    div.className = "tl" + (cls ? " " + cls : "");
    div.innerHTML = esc(text) == "" ? "&nbsp;" : esc(text);
    st.out.appendChild(div);
  }
  function lines(text, cls) { String(text).split("\n").forEach(l => line(l, cls)); }
  function scroll() { const t = document.getElementById("pterm"); if (t) t.scrollTop = t.scrollHeight; }

  function setPrompt(p, mask) {
    st.promptEl.textContent = p;
    st.input.type = mask ? "password" : "text";
    st.input.value = "";
    st.input.focus();
  }
  const shellPrompt = () => setPrompt("root@kali:~# ", false);

  function markDone(id) {
    if (st.done[id]) return;
    st.done[id] = true;
    renderTasks();
  }
  function key(name) { return st.keyring.find(k => k.name.toLowerCase() === String(name).toLowerCase() || k.email.toLowerCase() === String(name).toLowerCase()); }
  const jerry = () => st.keyring.find(k => k.secret);

  /* ---------- command handling ---------- */
  function run(raw) {
    const cmd = raw.trim();
    line("root@kali:~# " + cmd, "cmd");
    if (!cmd) return done();
    const parts = tokenize(cmd);
    const prog = parts[0];
    if (prog === "clear") { st.out.innerHTML = ""; return done(); }
    if (prog === "help") return help(), done();
    if (prog === "pwd") return line("/root"), done();
    if (prog === "ls") return ls(parts), done();
    if (prog === "cat") return cat(parts), done();
    if (prog === "echo") return echoCmd(cmd), done();
    if (prog === "rm") return rm(parts), done();
    if (prog === "touch") { parts.slice(1).forEach(f => { if (f) st.files[f] = { kind: "text", text: "" }; }); return done(); }
    if (prog === "gpg" || prog === "gpg2") return gpg(parts.slice(1), cmd), done();
    line("bash: " + prog + ": command not found", "err");
    done();
  }
  function done() { if (!st.pending) shellPrompt(); scroll(); }

  function tokenize(s) {
    const out = []; let m;
    const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
    while ((m = re.exec(s))) out.push(m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[3]);
    return out;
  }
  function help() {
    lines([
      "This is a practice terminal. Useful commands:",
      "  ls                         list files",
      "  cat <file>                 show a text file",
      '  echo "text" > file         create a file',
      "  gpg --full-gen-key         generate a key pair",
      "  gpg --list-keys            list public keys",
      "  gpg --fingerprint <name>   show a fingerprint",
      "  gpg --import <file>        import a key",
      "  gpg --export / --gen-revoke / --edit-key / --encrypt / --decrypt / --verify / --symmetric",
      "  clear                      clear the screen",
      "Work through the task list on the right. Each task has a hint and the command."
    ].join("\n"), "muted");
  }
  function ls(parts) {
    const names = Object.keys(st.files);
    if (!names.length) return;
    if (parts.includes("-l") || parts.includes("-la") || parts.includes("-al"))
      names.forEach(n => line("-rw-r--r-- 1 root root  " + String(220 + n.length * 7).padStart(5) + " " + fmt(TODAY) + " " + n));
    else line(names.join("   "));
  }
  function cat(parts) {
    const f = st.files[parts[1]];
    if (!parts[1]) return line("cat: missing file operand", "err");
    if (!f) return line("cat: " + parts[1] + ": No such file or directory", "err");
    if (f.kind === "text") lines(f.text || "");
    else line(parts[1] + ": binary/encrypted data (use gpg to read it)", "muted");
  }
  function echoCmd(cmd) {
    const m = cmd.match(/^echo\s+(.*?)\s*(>>?)\s*(\S+)\s*$/);
    if (!m) { const t = tokenize(cmd).slice(1).join(" "); return line(t); }
    const text = m[1].replace(/^["']|["']$/g, ""), file = m[3];
    const prev = m[2] === ">>" && st.files[file] && st.files[file].kind === "text" ? st.files[file].text + "\n" : "";
    st.files[file] = { kind: "text", text: prev + text };
  }
  function rm(parts) { parts.slice(1).forEach(f => { if (st.files[f]) delete st.files[f]; else if (f && f[0] !== "-") line("rm: cannot remove '" + f + "': No such file or directory", "err"); }); }

  /* ---------- gpg ---------- */
  function gpg(args, raw) {
    const has = f => args.includes(f);
    const val = f => { const i = args.indexOf(f); return i >= 0 ? args[i + 1] : null; };
    const outFile = val("-o") || val("--output");
    const positional = args.filter((a, i) => a[0] !== "-" && !((args[i - 1] || "")[0] === "-" && ["-o", "--output", "--cipher-algo", "--recipient", "-r", "-u", "--local-user"].includes(args[i - 1])));

    if (has("--full-gen-key") || has("--full-generate-key") || has("--gen-key") || has("--generate-key")) return genKey();
    if (has("--list-keys") || has("--list-public-keys") || has("-k")) return listKeys(false);
    if (has("--list-secret-keys") || has("-K")) return listKeys(true);
    if (has("--fingerprint")) return fingerprint(positional[0]);
    if (has("--import")) return importKey(positional[0]);
    if (has("--export")) return exportKey(outFile, positional[0], raw);
    if (has("--gen-revoke") || has("--generate-revocation")) return genRevoke(outFile, positional[0]);
    if (has("--edit-key")) return editKey(positional[0]);
    if (has("--encrypt") || has("-e")) return encrypt(outFile, val("--recipient") || val("-r"), positional[0]);
    if (has("--symmetric") || has("-c")) return symmetric(outFile, val("--cipher-algo"), positional[0]);
    if (has("--decrypt") || has("-d")) return decrypt(outFile, positional[0]);
    if (has("--verify")) return verify(positional[0]);
    if (has("--list-packets")) return listPackets(positional[0]);
    if (!args.length) return usage();
    line("gpg: unknown option or nothing to do. Try the hint for this task.", "err");
  }
  function usage() { lines("gpg (GnuPG) 2.2\nUsage: gpg [options] [files]\nSign, check, encrypt or decrypt.", "muted"); }
  function listPackets(file) {
    const f = st.files[file];
    if (!file) return line("gpg: --list-packets needs a file, e.g. gpg --list-packets tom-msg.gpg", "muted");
    if (!f) return line("gpg: can't open '" + file + "': No such file or directory", "err");
    if (f.kind === "sym") {
      lines("gpg: AES256.CFB encrypted data");
      lines("gpg: encrypted with 1 passphrase");
      lines(":symkey enc packet: version 4, cipher 9, aead 0, s2k 3, hash 8");
      lines("\tsalt E02B7F05620B1493, count 44040192 (245)");
      lines(":encrypted data packet:");
      lines("\tlength: 90");
      lines("\tmdc_method: 2");
      lines(":literal data packet:");
      lines('\tmode b, created ' + Math.floor(Date.now() / 1000) + ', name="' + file.replace(/\.gpg$/, "") + '"');
      line("");
      line("(cipher 9 = AES256; mdc_method 2 = SHA-1 integrity check. s2k turns the passphrase into the key.)", "muted");
      return;
    }
    if (f.kind === "enc") {
      lines(":pubkey enc packet: version 3, algo 16, keyid " + TOM.keyid);
      lines("\tdata: [2048 bits]");
      lines("\tdata: [2048 bits]");
      lines(":encrypted data packet:");
      lines("\tlength: 89");
      lines("\tmdc_method: 2");
      lines("gpg: encrypted with 2048-bit ELG-E key, ID " + TOM.keyid.slice(-8) + ", created " + TOM.created);
      line("");
      line("(algo 16 = ElGamal; keyid = the last 16 hex of the recipient's fingerprint; data [2048 bits] ×2 is the encrypted session key, not the file size.)", "muted");
      return;
    }
    if (f.kind === "sig") { lines(":signature packet: algo 1, keyid " + TOM.keyid + "\n:literal data packet:\n\tmode t, name=\"\""); return; }
    if (f.kind === "key") { lines(":public key packet:\n\tversion 4, algo 17 (DSA), created ...\n:user ID packet: \"Tom <tom@polytechnic.bh>\""); return; }
    line("gpg: " + file + ": not an OpenPGP data file", "err");
  }

  function genKey() {
    if (jerry()) { line("gpg: you already created a key in this session. Type 'gpg --list-keys' to see it.", "muted"); return; }
    lines("gpg (GnuPG) 2.2.40; Copyright (C) 2022 g10 Code GmbH\n");
    lines("Please select what kind of key you want:\n   (1) RSA and RSA\n   (2) DSA and Elgamal\n   (3) DSA (sign only)\n   (4) RSA (sign only)");
    st.pending = { f: genStep, i: 0, data: {} };
    setPrompt("Your selection? ", false);
  }
  function genStep(ans) {
    const p = st.pending, d = p.data;
    switch (p.i) {
      case 0:
        if (ans.trim() !== "2") { line("   (choose 2 for DSA and Elgamal, as the exam asks)", "muted"); setPrompt("Your selection? ", false); return; }
        d.algo = "dsa";
        lines("DSA keys may be between 1024 and 3072 bits long.");
        p.i = 1; setPrompt("What keysize do you want? (2048) ", false); return;
      case 1:
        d.bits = (ans.trim() || "2048");
        lines("Requested keysize is " + d.bits + " bits");
        lines("Please specify how long the key should be valid.\n         0 = key does not expire\n      <n>  = key expires in n days\n      <n>w = key expires in n weeks\n      <n>m = key expires in n months\n      <n>y = key expires in n years");
        p.i = 2; setPrompt("Key is valid for? (0) ", false); return;
      case 2: {
        const raw = ans.trim() || "0";
        let days = 0, mul = { w: 7, m: 30, y: 365 };
        const mm = raw.match(/^(\d+)([wmy]?)$/);
        if (mm) days = +mm[1] * (mul[mm[2]] || 1);
        d.days = days;
        d.expires = days ? addDays(TODAY, days) : null;
        lines(days ? "Key expires at " + d.expires.toDateString() : "Key does not expire at all");
        p.i = 3; setPrompt("Is this correct? (y/N) ", false); return;
      }
      case 3:
        if (!/^y/i.test(ans.trim())) { p.i = 2; setPrompt("Key is valid for? (0) ", false); return; }
        lines("\nGnuPG needs to construct a user ID to identify your key.\n");
        p.i = 4; setPrompt("Real name: ", false); return;
      case 4:
        if (ans.trim().length < 1) { setPrompt("Real name: ", false); return; }
        d.name = ans.trim();
        p.i = 5; setPrompt("Email address: ", false); return;
      case 5:
        d.email = ans.trim();
        p.i = 6; setPrompt("Comment: ", false); return;
      case 6:
        d.comment = ans.trim();
        lines('You selected this USER-ID:\n    "' + d.name + (d.comment ? " (" + d.comment + ")" : "") + " <" + d.email + '>"\n');
        p.i = 7; setPrompt("Change (N)ame, (C)omment, (E)mail or (O)kay/(Q)uit? ", false); return;
      case 7: {
        const a = ans.trim().toUpperCase();
        if (a === "N") { p.i = 4; setPrompt("Real name: ", false); return; }
        if (a === "E") { p.i = 5; setPrompt("Email address: ", false); return; }
        if (a === "C") { p.i = 6; setPrompt("Comment: ", false); return; }
        if (a === "Q") { line("Key generation cancelled.", "muted"); st.pending = null; shellPrompt(); return; }
        if (a !== "O" && a !== "") { setPrompt("Change (N)ame, (C)omment, (E)mail or (O)kay/(Q)uit? ", false); return; }
        p.i = 8; setPrompt("Enter passphrase: ", true); return;
      }
      case 8:
        d.pass = ans;
        p.i = 9; setPrompt("Repeat passphrase: ", true); return;
      case 9:
        if (ans !== d.pass) { line("gpg: passphrases do not match, try again.", "err"); p.i = 8; setPrompt("Enter passphrase: ", true); return; }
        finishGen(d); st.pending = null; shellPrompt(); scroll(); return;
    }
  }
  function finishGen(d) {
    const k = {
      name: d.name || "Jerry", email: d.email || "", algo: "dsa" + d.bits, subalgo: "elg" + d.bits,
      created: fmt(TODAY), expires: d.expires ? fmt(d.expires) : null,
      fpr: "A1D3 09B7 44F2 6C08 5E91  7B20 C4A6 3F18 92DE 55C1", keyid: "92DE55C1",
      secret: true, trust: "ultimate", signed: true
    };
    st.keyring.push(k);
    lines("\nWe need to generate a lot of random bytes. ...");
    lines("gpg: key " + k.keyid + " marked as ultimately trusted");
    lines("public and secret key created and signed.\n");
    lines("pub   " + k.algo + " " + k.created + " [SC]" + (k.expires ? " [expires: " + k.expires + "]" : ""));
    lines("      " + k.fpr.replace(/ /g, ""));
    lines("uid                      " + k.name + " <" + k.email + ">");
    lines("sub   " + k.subalgo + " " + k.created + " [E]" + (k.expires ? " [expires: " + k.expires + "]" : ""));
    markDone("gen");
  }

  function listKeys(secret) {
    const ks = st.keyring.filter(k => !secret || k.secret);
    if (!ks.length) { if (secret) line("gpg: no secret keys found", "muted"); else line("gpg: no public keys found", "muted"); return; }
    line(secret ? "/root/.gnupg/secring.gpg" : "/root/.gnupg/pubring.kbx");
    line(secret ? "----------------------" : "------------------------");
    ks.forEach(k => {
      const tag = secret ? "sec" : "pub";
      line(tag + "   " + k.algo + " " + k.created + " [SC]" + (k.expires ? " [expires: " + k.expires + "]" : ""));
      line("      " + k.fpr.replace(/ /g, ""));
      line("uid           " + (k.secret ? "[ultimate] " : "[ " + k.trust + "  ] ") + k.name + " <" + k.email + ">");
      if (k.subalgo) line((secret ? "ssb" : "sub") + "   " + k.subalgo + " " + k.created + " [E]" + (k.expires ? " [expires: " + k.expires + "]" : ""));
      line("");
    });
  }
  function fingerprint(name) {
    const k = name ? key(name) : st.keyring[0];
    if (!st.keyring.length) return line("gpg: no keys in your keyring yet", "muted");
    if (!k) return line("gpg: error reading key: No public key", "err");
    line("pub   " + k.algo + " " + k.created + " [SC]" + (k.expires ? " [expires: " + k.expires + "]" : ""));
    line("      Primary key fingerprint: " + k.fpr);
    line("uid           [" + (k.secret ? "ultimate" : k.trust) + "] " + k.name + " <" + k.email + ">");
    if (k === TOM || (k.name === "Tom")) markDone("fpr");
  }
  function importKey(file) {
    if (!file) return line("gpg: no input file", "err");
    if (!st.files[file]) return line("gpg: can't open '" + file + "': No such file or directory", "err");
    if (st.files[file].kind !== "key") return line("gpg: no valid OpenPGP data found.", "err");
    if (key("Tom")) { line("gpg: key " + TOM.keyid + ": \"Tom <tom@polytechnic.bh>\" not changed"); line("gpg: Total number processed: 1"); line("gpg:              unchanged: 1"); return; }
    st.keyring.push(Object.assign({}, TOM));
    line("gpg: key " + TOM.keyid + ": public key \"Tom <tom@polytechnic.bh>\" imported");
    line("gpg: Total number processed: 1");
    line("gpg:               imported: 1");
    markDone("import");
  }
  function exportKey(outFile, name, raw) {
    const k = name ? key(name) : jerry();
    if (!k) return line("gpg: WARNING: nothing exported", "err");
    if (!outFile) { line("gpg: (this writes the key to the screen; use -o <file> to save it)", "muted"); line("-----BEGIN PGP PUBLIC KEY BLOCK-----"); line("...", "muted"); line("-----END PGP PUBLIC KEY BLOCK-----"); return; }
    st.files[outFile] = { kind: "key" };
    line("");  // gpg is silent on success
    if (k.secret) markDone("export");
  }
  function genRevoke(outFile, name) {
    const k = name ? key(name) : jerry();
    if (!k || !k.secret) return line("gpg: secret key not available for '" + (name || "") + "'", "err");
    lines("sec  " + k.algo + "/" + k.keyid + " " + k.created + " " + k.name + " <" + k.email + ">\n");
    st.pending = { f: revokeStep, out: outFile || null, k };
    setPrompt("Create a revocation certificate for this key? (y/N) ", false);
  }
  function revokeStep(ans) {
    const p = st.pending;
    if (p.step === undefined) {
      if (!/^y/i.test(ans.trim())) { line("gpg: cancelled", "muted"); st.pending = null; return shellPrompt(); }
      lines("Please select the reason for the revocation:\n  0 = No reason specified\n  1 = Key has been compromised\n  2 = Key is superseded\n  3 = Key is no longer used\n  Q = Cancel");
      p.step = 1; return setPrompt("Your decision? ", false);
    }
    if (p.step === 1) { p.step = 2; return setPrompt("Enter an optional description; end it with an empty line:\n> ", false); }
    if (p.step === 2) { if (ans.trim() !== "") return setPrompt("> ", false); p.step = 3; return setPrompt("Is this okay? (y/N) ", false); }
    if (p.step === 3) {
      if (!/^y/i.test(ans.trim())) { line("gpg: cancelled", "muted"); st.pending = null; return shellPrompt(); }
      p.step = 4; return setPrompt("Enter passphrase: ", true);
    }
    if (p.step === 4) {
      if (p.out) st.files[p.out] = { kind: "revoke" };
      line("ASCII armored output forced.");
      line("Revocation certificate created.");
      line("");
      lines("Please move it to a medium which you can hide away; if Mallory gets\naccess to this certificate he can use it to make your key unusable.", "muted");
      markDone("revoke");
      st.pending = null; shellPrompt(); scroll();
    }
  }
  function editKey(name) {
    const k = key(name);
    if (!k) return line("gpg: key \"" + (name || "") + "\" not found", "err");
    line("gpg (GnuPG) 2.2.40; the key's details:");
    line("pub  " + k.algo + "/" + k.keyid + "  created: " + k.created + (k.expires ? "  expires: " + k.expires : "  expires: never") + "  usage: SC");
    line("     trust: " + (k.secret ? "ultimate" : k.trust) + "      validity: " + (k.secret ? "ultimate" : k.trust));
    line("[ " + (k.secret ? "ultimate" : k.trust) + " ] (1). " + k.name + " <" + k.email + ">");
    line("");
    st.pending = { f: editStep, k };
    setPrompt("gpg> ", false);
  }
  function editStep(ans) {
    const p = st.pending, k = p.k, c = ans.trim().toLowerCase();
    if (c === "" ) return setPrompt("gpg> ", false);
    if (c === "quit" || c === "q") {
      if (p.dirty) { p.askSave = true; return setPrompt("Save changes? (y/N) ", false); }
      line(""); st.pending = null; return shellPrompt();
    }
    if (p.askSave) {
      if (/^y/i.test(ans.trim()) && p.dirty) { k.signed = true; if (k.name === "Tom") markDone("sign"); }
      line(""); st.pending = null; return shellPrompt();
    }
    if (p.signConfirm) {
      p.signConfirm = false;
      if (!/^y/i.test(ans.trim())) { line("Not signed.", "muted"); return setPrompt("gpg> ", false); }
      if (!jerry()) { line("gpg: no default secret key: generate your own key first (task 1)", "err"); return setPrompt("gpg> ", false); }
      p.needPass = true; return setPrompt("Enter passphrase: ", true);
    }
    if (p.needPass) {
      p.needPass = false; p.dirty = true;
      line('"' + k.name + " <" + k.email + '>" was signed with your key \"' + jerry().keyid + '\".');
      return setPrompt("gpg> ", false);
    }
    if (c === "fpr") {
      line("pub   " + k.algo + "/" + k.keyid + " " + k.created + " " + k.name + " <" + k.email + ">");
      line(" Primary key fingerprint: " + k.fpr);
      if (k.name === "Tom") markDone("fpr");
      return setPrompt("gpg> ", false);
    }
    if (c === "sign") {
      line("");
      line("pub  " + k.algo + "/" + k.keyid + "  created: " + k.created + "    expires: " + (k.expires || "never"));
      line(" Primary key fingerprint: " + k.fpr);
      line("");
      line("     " + k.name + " <" + k.email + ">");
      line("");
      line("Are you sure that you want to sign this key with your");
      line('key "' + (jerry() ? jerry().name + " <" + jerry().email + ">" : "(no secret key)") + '"');
      line("");
      p.signConfirm = true;
      return setPrompt("Really sign? (y/N) ", false);
    }
    if (c === "list" || c === "check") { line("[ " + (k.secret ? "ultimate" : k.trust) + " ] (1). " + k.name + " <" + k.email + ">"); return setPrompt("gpg> ", false); }
    if (c === "save") {
      if (p.dirty) { k.signed = true; if (k.name === "Tom") markDone("sign"); }
      line(""); st.pending = null; return shellPrompt();
    }
    if (c === "help") { line("fpr  show fingerprint   sign  sign this key   save  save & quit   quit  leave", "muted"); return setPrompt("gpg> ", false); }
    line("Invalid command  (try: fpr, sign, save, quit)", "err");
    setPrompt("gpg> ", false);
  }
  function encrypt(outFile, recip, inFile) {
    if (!inFile) return line("gpg: no input file (put the file name last)", "err");
    if (!st.files[inFile]) return line("gpg: can't open '" + inFile + "': No such file or directory", "err");
    if (!recip) return line("gpg: no recipient: add --recipient <email>", "err");
    const k = key(recip);
    if (!k) return line("gpg: " + recip + ": skipped: No public key\ngpg: " + inFile + ": encryption failed: No public key", "err");
    if (!k.signed) {
      st.pending = { f: encStep, outFile, k, inFile };
      line("gpg: " + k.algo + "/" + k.keyid + " " + k.created + " \"" + k.name + " <" + k.email + ">\"");
      line("It is NOT certain that the key belongs to the person named");
      line("in the user ID.  If you *really* know what you are doing,");
      line("you may answer the next question with yes.");
      line("");
      return setPrompt("Use this key anyway? (y/N) ", false);
    }
    finishEnc(outFile, inFile);
  }
  function encStep(ans) {
    const p = st.pending; st.pending = null;
    if (!/^y/i.test(ans.trim())) { line("gpg: " + p.inFile + ": encryption failed: unusable public key", "err"); return shellPrompt(); }
    finishEnc(p.outFile, p.inFile); shellPrompt(); scroll();
  }
  function finishEnc(outFile, inFile) {
    const out = outFile || inFile + ".gpg";
    st.files[out] = { kind: "enc" };
    line("");  // success is silent
    markDone("enc");
  }
  function symmetric(outFile, cipher, inFile) {
    if (!inFile) return line("gpg: no input file", "err");
    if (!st.files[inFile]) return line("gpg: can't open '" + inFile + "': No such file or directory", "err");
    st.pending = { f: symStep, outFile, cipher, inFile };
    setPrompt("Enter passphrase: ", true);
  }
  function symStep(ans) {
    const p = st.pending;
    if (p.pass === undefined) { p.pass = ans; return setPrompt("Repeat passphrase: ", true); }
    if (ans !== p.pass) { line("gpg: passphrases do not match, try again.", "err"); p.pass = undefined; return setPrompt("Enter passphrase: ", true); }
    const out = p.outFile || p.inFile + ".gpg";
    st.files[out] = { kind: "sym", pass: p.pass, text: (st.files[p.inFile].text || "") };
    line(""); markDone("sym");
    st.pending = null; shellPrompt(); scroll();
  }
  function decrypt(outFile, inFile) {
    if (!inFile) return line("gpg: no input file", "err");
    const f = st.files[inFile];
    if (!f) return line("gpg: can't open '" + inFile + "': No such file or directory", "err");
    if (f.kind === "sym") { st.pending = { f: decSymStep, outFile, inFile, file: f }; return setPrompt("Enter passphrase: ", true); }
    if (f.kind === "sig") { showSigText(f, inFile, outFile); markDone("recover"); return; }
    if (f.kind === "enc") { line("gpg: encrypted with your key"); line("gpg: decryption okay"); if (outFile) st.files[outFile] = { kind: "text", text: "(message for Tom)" }; return; }
    line("gpg: no valid OpenPGP data found.", "err");
  }
  function decSymStep(ans) {
    const p = st.pending; st.pending = null;
    if (ans !== p.file.pass) { line("gpg: decryption failed: Bad session key", "err"); return shellPrompt(); }
    line("gpg: AES256.CFB encrypted data");
    line("gpg: encrypted with 1 passphrase");
    if (p.outFile) { st.files[p.outFile] = { kind: "text", text: p.file.text }; line("(decrypted to " + p.outFile + " — use 'cat " + p.outFile + "' to read it)", "muted"); }
    else lines(p.file.text);
    if (p.inFile === "message.gpg") markDone("dec");
    shellPrompt(); scroll();
  }
  function verify(file) {
    const f = st.files[file];
    if (!f) return line("gpg: can't open '" + (file || "") + "'", "err");
    if (f.kind !== "sig") return line("gpg: verify: not a signed file", "err");
    if (!key(f.signer)) { line("gpg: Signature made " + "12/20/2023 17:23:40"); line("gpg:                using RSA key " + TOM.keyid); line("gpg: Can't check signature: No public key", "err"); return; }
    line("gpg: Signature made 12/20/2023 17:23:40 Arab Standard Time");
    line("gpg:                using RSA key " + TOM.keyid);
    line('gpg: Good signature from "' + f.signer + ' <tom@polytechnic.bh>" [' + key(f.signer).trust + "]");
    markDone("verify");
  }
  function showSigText(f, file, outFile) {
    if (outFile) st.files[outFile] = { kind: "text", text: f.text };
    lines(f.text);
    line("gpg: Signature made 12/20/2023 17:23:40 Arab Standard Time");
    line("gpg:                using RSA key " + TOM.keyid);
    if (key(f.signer)) line('gpg: Good signature from "' + f.signer + ' <tom@polytechnic.bh>" [' + key(f.signer).trust + "]");
    else line("gpg: Can't check signature: No public key", "err");
  }

  /* ---------- tasks panel ---------- */
  function renderTasks() {
    const el = document.getElementById("ptasks");
    if (!el) return;
    const n = TASKS.filter(t => st.done[t.id]).length;
    el.innerHTML =
      '<div class="pt-head"><b>Part 2 tasks</b><span>' + n + " / " + TASKS.length + "</span></div>" +
      '<div class="pt-bar"><i style="width:' + (100 * n / TASKS.length) + '%"></i></div>' +
      TASKS.map((t, i) => '<div class="pt ' + (st.done[t.id] ? "ok" : "") + '">' +
        '<div class="pt-t"><span class="pt-ck">' + (st.done[t.id] ? "✓" : (i + 1)) + "</span>" + esc(t.t) + "</div>" +
        '<div class="pt-d">' + esc(t.d) + "</div>" +
        '<details><summary>Show command</summary><pre>' + esc(t.sol) + "</pre></details>" +
        "</div>").join("");
  }

  function onEnter() {
    const v = st.input.value;
    if (st.pending) {
      // echo the prompt (not the typed secret) then run the continuation
      line(st.promptEl.textContent + (st.input.type === "password" ? "" : v), "cmd");
      const cont = st.pending.f;
      if (typeof cont !== "function") { st.pending = null; shellPrompt(); return; }
      cont(v);
      if (!st.pending) {/* handler already reset the prompt */ }
      scroll();
      return;
    }
    run(v);
  }

  function mount(root) {
    reset();
    root.innerHTML =
      '<div class="toolbar"><button class="lnk" data-act="home">Back to home</button>' +
      '<span class="sp"></span><button class="lnk" id="preset">Reset terminal</button></div>' +
      '<div class="pwrap">' +
        '<div class="pterm" id="pterm"><div id="pout"></div>' +
          '<div class="pline"><span class="pprompt" id="pprompt">root@kali:~# </span>' +
          '<input id="pin" class="pin" autocomplete="off" autocapitalize="off" spellcheck="false" autocorrect="off"></div>' +
        "</div>" +
        '<aside class="paside" id="ptasks"></aside>' +
      "</div>";
    st.out = document.getElementById("pout");
    st.input = document.getElementById("pin");
    st.promptEl = document.getElementById("pprompt");
    lines("GPG practical simulator — IT6011 Part 2.", "muted");
    lines("Three files are already here: tomkey.gpg, message.gpg, setB.sig. Type 'ls' to see them, 'help' for commands.", "muted");
    lines("Work the tasks on the right. This is a practice model of gpg, so it only follows the exam's steps.", "muted");
    line("");
    renderTasks();
    shellPrompt();
    st.input.addEventListener("keydown", e => {
      e.stopPropagation();
      if (e.key === "Enter") { e.preventDefault(); onEnter(); }
    });
    document.getElementById("pterm").addEventListener("click", () => st.input.focus());
    document.getElementById("preset").onclick = e => { e.preventDefault(); mount(root); };
    setTimeout(() => st.input.focus(), 50);
  }

  return { mount };
})();
