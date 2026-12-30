#!/usr/bin/env bash
# Fair baseline runner for `nginx-waf` (NGINX + libmodsecurity v3 + pinned OWASP CRS v4.32.0 PL1).
# Listens on 127.0.0.1:18081 -> proxies to 127.0.0.1:18080 (rate-limit off, max body 16 MiB).
# Usage: nginx_waf.sh start|stop|version <work_dir>
set -euo pipefail

ACTION=${1:?usage: nginx_waf.sh start|stop|version <work_dir>}
WORK=${2:-/tmp/wafi-bench-nginx}
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
LISTEN_PORT=${BENCH_LISTEN_PORT:-18081}
BACKEND_ADDR=${BENCH_BACKEND_ADDR:-127.0.0.1:18080}

case "$ACTION" in
  start)
    mkdir -p "$WORK"
    bash "$SCRIPT_DIR/setup_crs.sh" "$WORK/crs" "$WORK/waf.conf"
    if ! command -v nginx >/dev/null || ! ls /etc/nginx/modules-enabled/*modsecurity* >/dev/null 2>&1; then
      sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
      sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx libnginx-mod-http-modsecurity
    fi
    cat > "$WORK/nginx.conf" <<CONF
worker_processes auto;
pid $WORK/nginx.pid;
error_log $WORK/error.log warn;
include /etc/nginx/modules-enabled/*.conf;
events { worker_connections 4096; }
http {
  access_log off;
  client_max_body_size 16m;
  client_body_temp_path $WORK/body_tmp;
  proxy_temp_path $WORK/proxy_tmp;
  fastcgi_temp_path $WORK/fcgi_tmp;
  uwsgi_temp_path $WORK/uwsgi_tmp;
  scgi_temp_path $WORK/scgi_tmp;
  server {
    listen 127.0.0.1:${LISTEN_PORT};
    modsecurity on;
    modsecurity_rules_file $WORK/waf.conf;
    location / {
      proxy_pass http://${BACKEND_ADDR};
      proxy_http_version 1.1;
      proxy_set_header Connection "";
      proxy_set_header Host \$host;
    }
  }
}
CONF
    nginx -t -c "$WORK/nginx.conf"
    nginx -c "$WORK/nginx.conf"
    echo "[nginx-waf] started on 127.0.0.1:${LISTEN_PORT} -> ${BACKEND_ADDR}"
    ;;
  stop)
    if [[ -f "$WORK/nginx.pid" ]]; then
      nginx -s quit -c "$WORK/nginx.conf" 2>/dev/null || kill "$(cat "$WORK/nginx.pid")" 2>/dev/null || true
    fi
    ;;
  version)
    nginx -v 2>&1 | head -1
    ;;
  *)
    echo "unknown action: $ACTION" >&2; exit 2
    ;;
esac
