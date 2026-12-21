#!/usr/bin/env bash
# One-time homelab setup for info-final. Run it on the K3s node:
#
#   git clone https://github.com/mrfjm2/info-final && cd info-final
#   sudo bash scripts/setup-homelab.sh <RUNNER_TOKEN>
#
# Get <RUNNER_TOKEN> from github.com/mrfjm2/info-final → Settings → Actions → Runners →
# New self-hosted runner (Linux x64). It's the value after --token, and it expires after an hour.
#
# The script:
#   1. applies k8s/app.yaml and k8s/rbac.yaml (namespace, deployment, service, ingress, deployer SA)
#   2. copies the ghcr-pull secret from the portfolio namespace
#   3. creates the Linux user github-info-final-deploy with a kubeconfig that can only patch deployment/info-final
#   4. installs a repo-scoped GitHub Actions runner as that user, labelled info-final-deploy, as a systemd service
# You can run it again; every step skips work that's already done.
set -Eeuo pipefail

TOKEN="${1:-}"
REPO_URL="https://github.com/mrfjm2/info-final"
RAW="https://raw.githubusercontent.com/mrfjm2/info-final/main"
NS="info-final"
SA_SECRET="info-final-deployer-token"
RUNNER_USER="github-info-final-deploy"
RUNNER_LABEL="info-final-deploy"
RUNNER_DIR="/home/${RUNNER_USER}/actions-runner"
RUNNER_VERSION="2.338.2"
RUNNER_SHA256="baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40"

[[ $EUID -eq 0 ]] || { echo "Run with sudo."; exit 1; }
[[ -n "$TOKEN" && "$TOKEN" != "PASTE_TOKEN_HERE" ]] || { echo "Usage: sudo bash $0 <RUNNER_TOKEN>  (copy it from GitHub: Settings → Actions → Runners → New self-hosted runner)"; exit 1; }
for c in kubectl jq curl python3 tar sha256sum; do command -v "$c" >/dev/null || { echo "Missing $c"; exit 1; }; done
export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"

echo "==> 1/4 Applying manifests"
# use the checked-out files (the repo is private, so raw.githubusercontent.com returns 404)
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -f "$HERE/k8s/app.yaml" ]]; then K8S="$HERE/k8s"; else K8S="$RAW/k8s"; fi
kubectl apply -f "$K8S/app.yaml" -f "$K8S/rbac.yaml"

echo "==> 2/4 Copying the ghcr-pull secret"
kubectl get secret ghcr-pull -n portfolio -o json \
  | jq 'del(.metadata.namespace,.metadata.resourceVersion,.metadata.uid,.metadata.creationTimestamp,.metadata.managedFields)' \
  | kubectl apply -n "$NS" -f -

echo "==> 3/4 Deploy user and kubeconfig"
id "$RUNNER_USER" >/dev/null 2>&1 || useradd -m -s /bin/bash "$RUNNER_USER"
for _ in $(seq 1 30); do
  kubectl -n "$NS" get secret "$SA_SECRET" -o jsonpath='{.data.token}' 2>/dev/null | grep -q . && break
  sleep 1
done
SERVER="$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')"
CA="$(kubectl -n "$NS" get secret "$SA_SECRET" -o jsonpath='{.data.ca\.crt}')"
SA_TOKEN="$(kubectl -n "$NS" get secret "$SA_SECRET" -o jsonpath='{.data.token}' | base64 -d)"
install -d -m 700 -o "$RUNNER_USER" -g "$RUNNER_USER" "/home/${RUNNER_USER}/.kube"
umask 077
cat > "/home/${RUNNER_USER}/.kube/config" <<KUBE
apiVersion: v1
kind: Config
clusters:
- name: k3s
  cluster:
    server: ${SERVER}
    certificate-authority-data: ${CA}
users:
- name: info-final-deployer
  user:
    token: ${SA_TOKEN}
contexts:
- name: info-final
  context:
    cluster: k3s
    namespace: ${NS}
    user: info-final-deployer
current-context: info-final
KUBE
chown "$RUNNER_USER:$RUNNER_USER" "/home/${RUNNER_USER}/.kube/config"
# K3s's kubectl falls back to /etc/rancher/k3s/k3s.yaml, so point it at the deploy user's config like the workflow does
sudo -u "$RUNNER_USER" env KUBECONFIG="/home/${RUNNER_USER}/.kube/config" kubectl -n "$NS" get deployment info-final >/dev/null
echo "    deploy user can read deployment/info-final"

echo "==> 4/4 GitHub Actions runner"
if [[ -f "$RUNNER_DIR/.runner" ]]; then
  echo "    runner already configured, skipping"
else
  sudo -u "$RUNNER_USER" bash -c "
    set -e
    mkdir -p '$RUNNER_DIR' && cd '$RUNNER_DIR'
    curl -fsSL -o runner.tgz 'https://github.com/actions/runner/releases/download/v${RUNNER_VERSION}/actions-runner-linux-x64-${RUNNER_VERSION}.tar.gz'
    echo '${RUNNER_SHA256}  runner.tgz' | sha256sum -c -
    tar xzf runner.tgz && rm runner.tgz
    ./config.sh --unattended --url '$REPO_URL' --token '$TOKEN' --labels '$RUNNER_LABEL' --name \"\$(hostname)-info-final\" --replace
  "
  (cd "$RUNNER_DIR" && ./svc.sh install "$RUNNER_USER" && ./svc.sh start)
fi

echo
echo "Done. Next:"
echo "  - Cloudflare Tunnel: published application info-final.mrfjm.dev -> http://traefik.traefik.svc.cluster.local:80"
echo "  - GitHub repo variable DEPLOY_ENABLED=true, then re-run the latest workflow"
