#!/usr/bin/env bash
# Puts the public demo on a server: run as root by .github/workflows/deploy.yml, the model key on stdin.
# Idempotent. It refuses to start if a port it needs belongs to something else, and it only appends its
# own block to the Caddyfile (other sites are untouched).
set -euo pipefail
APP=/opt/halflife PORT=8009 HOST=halflife.188-245-251-229.sslip.io
cd "$APP"
export PATH="$HOME/.local/bin:$PATH"

echo "==> ports: $PORT for the monitor, 15432 16379 18081-18083 for the sandbox (127.0.0.1 only)"
ours=$(docker ps -q --filter label=com.docker.compose.project=halflife | wc -l)
for p in 15432 16379 18081 18082 18083; do
  if [ "$ours" = 0 ] && ss -ltnH "sport = :$p" | grep -q .; then echo "port $p is taken on this box"; exit 1; fi
done
if ! systemctl is-active --quiet halflife && ss -ltnH "sport = :$PORT" | grep -q .; then
  echo "port $PORT is taken on this box"; exit 1
fi

echo "==> tools"
docker compose version >/dev/null || { echo "needs Docker with Compose v2"; exit 1; }
command -v uv >/dev/null || curl -LsSf https://astral.sh/uv/install.sh | sh
uv sync --frozen --no-dev

echo "==> .env (secrets arrive on stdin, one per line; none is ever in git)"
read -r LLM_API_KEY
read -r NOTIFY_WEBHOOK || true                    # optional: Slack, or Discord .../slack
# the operator token (API answers, /v1/stop, findings) is made once on this box and kept across deploys
TOKEN=$(grep -s '^HALFLIFE_API_TOKEN=' .env | cut -d= -f2- || true)
[ -n "$TOKEN" ] || TOKEN=$(openssl rand -hex 24)
( umask 077
  printf 'LLM_BASE_URL=https://api.sarvam.ai/v2\nLLM_API_KEY=%s\nLLM_MODEL=deepseekv4.1-flash-1017\nHALFLIFE_API_TOKEN=%s\n' \
    "$LLM_API_KEY" "$TOKEN" > .env
  [ -z "$NOTIFY_WEBHOOK" ] || printf 'HALFLIFE_NOTIFY_WEBHOOK=%s\n' "$NOTIFY_WEBHOOK" >> .env )

echo "==> sandbox with fresh credentials"
systemctl stop halflife 2>/dev/null || true
.venv/bin/halflife up

echo "==> systemd: the watcher, an incident every 3 h, a daily reset"
cp deploy/halflife.service deploy/halflife-incident.service deploy/halflife-incident.timer \
   deploy/halflife-reset.service deploy/halflife-reset.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now halflife-incident.timer halflife-reset.timer
systemctl enable halflife >/dev/null 2>&1
systemctl restart halflife

echo "==> Caddy: HTTPS for $HOST"
if ! grep -q "$HOST" /etc/caddy/Caddyfile; then
  cp /etc/caddy/Caddyfile "/etc/caddy/Caddyfile.bak.$(date +%s)"
  # flush_interval -1: the monitor is a live event stream, never buffer it
  { cat /etc/caddy/Caddyfile
    printf '\n%s {\n    reverse_proxy 127.0.0.1:%s {\n        flush_interval -1\n    }\n}\n' "$HOST" "$PORT"; } > /tmp/Caddyfile.halflife
  caddy validate --config /tmp/Caddyfile.halflife --adapter caddyfile >/dev/null  # a bad block never goes live
  cat /tmp/Caddyfile.halflife > /etc/caddy/Caddyfile && rm /tmp/Caddyfile.halflife
fi
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
systemctl reload caddy

echo "==> health"
for _ in $(seq 1 45); do
  if curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then echo "up: https://$HOST"; exit 0; fi
  sleep 2
done
journalctl -u halflife -n 60 --no-pager
exit 1
