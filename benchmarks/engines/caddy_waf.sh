#!/usr/bin/env bash
# Fair baseline runner for `caddy-waf` (Caddy + Coraza v3 + pinned OWASP CRS v4.32.0 PL1).
# Listens on 127.0.0.1:18081 -> proxies to 127.0.0.1:18080 (rate-limit off, max body 16 MiB).
# Usage: caddy_waf.sh start|stop|version <work_dir>
set -euo pipefail

ACTION=${1:?usage: caddy_waf.sh start|stop|version <work_dir>}
WORK=${2:-/tmp/wafi-bench-caddy}
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
LISTEN_PORT=${BENCH_LISTEN_PORT:-18081}
BACKEND_ADDR=${BENCH_BACKEND_ADDR:-127.0.0.1:18080}
CADDY_BIN="$WORK/caddy"

case "$ACTION" in
  start)
    mkdir -p "$WORK"
    bash "$SCRIPT_DIR/setup_crs.sh" "$WORK/crs" "$WORK/waf.conf"
    if [[ ! -x "$CADDY_BIN" ]]; then
      go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
      XCADDY=$(command -v xcaddy || echo "$HOME/go/bin/xcaddy")
      "$XCADDY" build --with github.com/corazawaf/coraza-caddy/v2 --output "$CADDY_BIN"
    fi
    cat > "$WORK/Caddyfile" <<CONF
{
  auto_https off
  admin off
  order coraza_waf first
}
:${LISTEN_PORT} {
  bind 127.0.0.1
  request_body {
    max_size 16MB
  }
  coraza_waf {
    directives \`
      Include $WORK/waf.conf
    \`
  }
  reverse_proxy ${BACKEND_ADDR}
}
CONF
    nohup "$CADDY_BIN" run --config "$WORK/Caddyfile" --adapter caddyfile > "$WORK/caddy.log" 2>&1 &
    echo $! > "$WORK/caddy.pid"
    echo "[caddy-waf] started pid=$(cat "$WORK/caddy.pid") on 127.0.0.1:${LISTEN_PORT} -> ${BACKEND_ADDR}"
    ;;
  stop)
    if [[ -f "$WORK/caddy.pid" ]]; then
      kill "$(cat "$WORK/caddy.pid")" 2>/dev/null || true
      rm -f "$WORK/caddy.pid"
    fi
    ;;
  version)
    "$CADDY_BIN" version 2>/dev/null || echo "caddy+coraza"
    ;;
  *)
    echo "unknown action: $ACTION" >&2; exit 2
    ;;
esac
