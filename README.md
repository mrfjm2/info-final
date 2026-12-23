# info-final

Practice for IT6011 Introduction to Information Security, final exam. There are 286 questions: the 116 rebuilt from photos of past papers (the midterm mock, the final exam and the practical sets A and B), plus extra ones in the same style. Questions with a screenshot show it the way the exam does: a Kali terminal, a Windows Command Prompt, a Wireshark window with coloured packet rows, details and hex panes, or the Zenmap window. The formats copy Moodle: multiple choice, choose-all, drop-downs, typed commands and build-the-command.

There are five ways to use it:

- **Exam simulation:** 30 questions in 60 minutes, drawn from every topic (5 security basics, 4 network security, 4 crypto, 5 GPG, 5 Nmap, 4 capture tools, 3 Metasploit).
- **Practice:** filter by topic and question type, then press Check to see why each option is right or wrong.
- **Past papers:** the 116 rebuilt questions with instant feedback.
- **Answer key:** every past-paper question with its answer and the reason, grouped by topic.
- **Retry my mistakes:** questions you didn't get full marks on.

Typed answers are marked like Moodle: spelling, capitals and spacing have to match, so `nmap -sS -P 22` is wrong. Scores and the mistakes list are saved in the browser's localStorage.

Questions that came from the hands-on lab (Metasploitable 2 port counts, versions, GPG key details) say "Lab task" and the explanation gives the command that produces the answer. Questions whose answer depended on a file only that exam had (John Doe's or Jack's key fingerprint, setC.sig) were left out or turned into "which command" questions. Exploit and payload questions were left out on purpose.

It's plain HTML, CSS and JS in `public/`. The questions live in `public/questions.js`, the weekly lessons in `public/lessons.js`, and the GPG practical simulator in `public/practical.js`, the Week 4 practical in `public/week4.js`, the Week 5 practical in `public/week5.js`, the Week 6 enumeration trainer in `public/week6.js`, and and the Week 8 crypto-basics practical in `public/week8.js`.

## Local

```bash
cd public && python3 -m http.server 8080
# or
docker compose up --build    # http://localhost:8090
node scripts/check-questions.mjs   # validates the question bank
```

## Adding a question

```js
M("REC", "Question text\nterminal output, shown as a Kali window (or CMD(...), WS({...}), ZEN({...}))", ["*correct", "wrong ~~ why it's wrong", "wrong ~~ why"], "why the right one is right");
X("NET", "Choose all ...", ["*right", "*also right", "wrong ~~ why"], "why");
D("MSF", "Prompt", ["set ", ["*RHOSTS", "LHOST"], " 10.11.12.3"], "why");
T("CAP", "Type the command ...", ["tcpdump -i lo -X"], "why");
G("GPG", "Build the command ...", ["gpg ", B("--symmetric"), " notes.txt"], ["--encrypt"], "why");
```

Topics: `SEC`, `NET`, `CRY`, `GPG`, `REC`, `CAP`, `MSF`. `*` marks a correct option; for a literal asterisk write `\\*`. Add `"past"` as the last argument for a past-paper question. Every wrong option needs a ` ~~ ` note, and CI fails if one is missing.

## How it ships

This works the same way as db1-final. The difference: this repo is public and `mrfjm2/homelab-ci` is private, and GitHub won't let a public repo call a private repo's reusable workflows, so `ci.yml` has its own copy of the publish and deploy steps.

```
push to main
  → validate   (scripts/check-questions.mjs)
  → publish    ghcr.io/mrfjm2/info-final:sha-<commit>   
  → deploy     kubectl set image on K3s + smoke test + rollback   

Cloudflare Tunnel (TLS) → Traefik (K3s ingress) → Service info-final:80 → pod :8080
```

The image is `nginx-unprivileged`, which serves the static files on port 8080 and answers `/healthz` for probes. During the build, the asset URLs in `index.html` get a content hash so phones never keep an old `app.js`.

## One-time setup on the homelab

It goes live at **https://info-final.mrfjm.dev**.

`scripts/setup-homelab.sh` does steps 1 and 2 in one go on the K3s node: `sudo bash setup-homelab.sh <RUNNER_TOKEN>`. You can run it again safely. Here's what it does, step by step:

1. **Namespace, app and pull secret.** Run these on the K3s node:

   ```bash
   kubectl apply -f k8s/app.yaml -f k8s/rbac.yaml
   kubectl get secret ghcr-pull -n portfolio -o json \
     | jq 'del(.metadata.namespace,.metadata.resourceVersion,.metadata.uid,.metadata.creationTimestamp,.metadata.managedFields)' \
     | kubectl apply -n info-final -f -
   ```

   Until the first deploy sets a real image, the pod sits in `ImagePullBackOff` on the `:bootstrap` tag. That's expected.

2. **Runner and deploy access.** This follows the same pattern as db1-final. `k8s/rbac.yaml` creates a `info-final-deployer` ServiceAccount that can only get and patch `deployment/info-final`. Then:

   - Create a dedicated Linux user, `github-info-final-deploy`.
   - Under that user, run a runner scoped to this repo with the label `info-final-deploy`.
   - Give it a kubeconfig built from the `info-final-deployer-token` secret.

3. **Cloudflare Tunnel.** Add a published application `info-final.mrfjm.dev` pointing to `http://traefik.traefik.svc.cluster.local:80`. Traefik matches the `Host` header to the Ingress.

4. **Turn on deploys.** Add a repository variable `DEPLOY_ENABLED` = `true` (Settings → Secrets and variables → Actions → Variables), then re-run the workflow. Until then, the deploy job is skipped so pushes never sit waiting for a runner.

Once that's done, every push to `main` builds and deploys the site, then checks `https://info-final.mrfjm.dev/healthz` and rolls back if it fails.
