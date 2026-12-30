#!/usr/bin/env bash
# Fair baseline runner for `openappsec-waf` (Check Point open-appsec 1.1.38).
# Uses pinned image digests + SHA-256 verified official local_policy.yaml (cloud: false).
# IMPORTANT: `start` ALWAYS wipes local state so adaptive prevent-learn never contaminates suites!
# Usage: openappsec_waf.sh start|stop|version <work_dir>
set -euo pipefail

ACTION=${1:?usage: openappsec_waf.sh start|stop|version <work_dir>}
WORK=${2:-/tmp/wafi-bench-openappsec}
LISTEN_PORT=${BENCH_LISTEN_PORT:-18081}
BACKEND_ADDR=${BENCH_BACKEND_ADDR:-127.0.0.1:18080}

OPENAPPSEC_VERSION="1.1.38"
OPENAPPSEC_AGENT="ghcr.io/openappsec/agent@sha256:e8f2ef2b33a6d96ad22a3289bceb44e5364d25691e82a8d881f682c3f015433a"
OPENAPPSEC_NGINX="ghcr.io/openappsec/nginx-attachment@sha256:91db83b58cc6e8bccdbb639577144a538e7a741cf559dc5faff0163a6f0fac46"
OPENAPPSEC_POLICY_SHA="48d3b512b8ae996ffb9dbdefdf59d57bfbe4407d3dcbeb8c14def0e709c95fd0"

case "$ACTION" in
  start)
    mkdir -p "$WORK/localconfig" "$WORK/nginx"
    if [[ ! -f "$WORK/localconfig/local_policy.yaml" ]]; then
      POL=$(curl -fsSL "https://raw.githubusercontent.com/openappsec/openappsec/${OPENAPPSEC_VERSION}/config/linux/v1beta2/prevent/local_policy.yaml")
      GOT=$(printf '%s\n' "$POL" | sha256sum | awk '{print $1}')
      if [[ "$GOT" != "$OPENAPPSEC_POLICY_SHA" ]]; then
        echo "open-appsec policy SHA-256 mismatch: $GOT != $OPENAPPSEC_POLICY_SHA" >&2
        exit 1
      fi
      printf '%s\n' "$POL" | sed 's/^\( *\)cloud: true/\1cloud: false/' > "$WORK/localconfig/local_policy.yaml"
    fi
    cat > "$WORK/nginx/default.conf" <<CONF
server {
  listen 127.0.0.1:${LISTEN_PORT};
  client_max_body_size 16m;
  access_log off;
  location / {
    proxy_pass http://${BACKEND_ADDR};
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host \$host;
  }
}
CONF
    cat > "$WORK/docker-compose.yaml" <<YAML
services:
  appsec-agent:
    image: ${OPENAPPSEC_AGENT}
    container_name: wafi-bench-appsec-agent
    environment:
      - user_email=bench@bench.test
      - autoPolicyLoad=true
      - registered_server=NGINX
    ipc: host
    volumes:
      - ${WORK}/conf:/etc/cp/conf
      - ${WORK}/data:/etc/cp/data
      - ${WORK}/logs:/var/log/nano_agent
      - ${WORK}/localconfig:/ext/appsec
      - shm-volume:/dev/shm/check-point
    command: /cp-nano-agent
  appsec-nginx:
    image: ${OPENAPPSEC_NGINX}
    container_name: wafi-bench-appsec-nginx
    ipc: host
    network_mode: host
    volumes:
      - ${WORK}/nginx:/etc/nginx/conf.d
      - shm-volume:/dev/shm/check-point
volumes:
  shm-volume:
    driver: local
    driver_opts:
      type: tmpfs
      device: tmpfs
YAML
    (cd "$WORK" && docker compose down -v -t 5 >/dev/null 2>&1 || true)
    # Mandatory clean slate per suite (files inside bind-mounts are root-owned by the container)
    sudo rm -rf "$WORK/conf" "$WORK/data" "$WORK/logs"
    mkdir -p "$WORK/conf" "$WORK/data" "$WORK/logs"
    (cd "$WORK" && docker compose up -d)
    echo "[openappsec-waf] started fresh instance v${OPENAPPSEC_VERSION} on 127.0.0.1:${LISTEN_PORT}"
    ;;
  stop)
    [[ -f "$WORK/docker-compose.yaml" ]] && (cd "$WORK" && docker compose down -v -t 5 >/dev/null 2>&1 || true)
    ;;
  version)
    echo "open-appsec ${OPENAPPSEC_VERSION}"
    ;;
  *)
    echo "unknown action: $ACTION" >&2; exit 2
    ;;
esac
