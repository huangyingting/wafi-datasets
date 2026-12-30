#!/usr/bin/env bash
# Fair baseline runner for `safeline-waf` (Chaitin SafeLine CE 9.4.7).
# Default balanced semantic protection mode, HTTP listener on :18081 -> 127.0.0.1:18080.
# Usage: safeline_waf.sh start|stop|version <work_dir>
set -euo pipefail

ACTION=${1:?usage: safeline_waf.sh start|stop|version <work_dir>}
WORK=${2:-/tmp/wafi-bench-safeline}
LISTEN_PORT=${BENCH_LISTEN_PORT:-18081}
BACKEND_ADDR=${BENCH_BACKEND_ADDR:-127.0.0.1:18080}
SAFELINE_VERSION="9.4.7"

_sl_api() {
  local method=$1 path=$2 body=${3:-}
  local m="https://127.0.0.1:9443/api"
  local key iv ct pw csrf jwt
  key=$(curl -sk "$m/open/system/key" | python3 -c "import json,sys; print(json.load(sys.stdin)['data'])")
  iv=$(openssl rand -hex 8)
  ct=$(printf %s "$(sudo cat "$WORK/sl-admin")" | openssl enc -aes-$(( ${#key} * 8 ))-cbc \
    -K "$(printf %s "$key" | xxd -p | tr -d '\n')" -iv "$(printf %s "$iv" | xxd -p | tr -d '\n')" | xxd -p | tr -d '\n')
  pw=$( (printf %s "$iv"; printf %s "$ct" | xxd -r -p) | base64 -w0)
  csrf=$(curl -sk "$m/open/auth/csrf" | python3 -c "import json,sys; print(json.load(sys.stdin)['data']['csrf_token'])")
  jwt=$(curl -sk -X POST "$m/open/auth/login" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$pw\",\"csrf_token\":\"$csrf\"}" \
    | python3 -c "import json,sys; print(json.load(sys.stdin)['data']['jwt'])")
  if [[ -n "$body" ]]; then
    curl -sk -X "$method" -H "Authorization: Bearer $jwt" -H 'Content-Type: application/json' "$m/$path" -d "$body"
  else
    curl -sk -X "$method" -H "Authorization: Bearer $jwt" "$m/$path"
  fi
}

case "$ACTION" in
  start)
    sudo mkdir -p "$WORK"
    if [[ ! -f "$WORK/docker-compose.yaml" ]]; then
      sudo curl -4fsSL -o "$WORK/sl-manager.py" https://waf-ce.chaitin.cn/release/latest/manager.py
      sudo rm -f "$WORK/sl-in" && sudo mkfifo "$WORK/sl-in" && sudo chmod 666 "$WORK/sl-in"
      sudo script -qfec "python3 $WORK/sl-manager.py --en --version ${SAFELINE_VERSION}" "$WORK/sl-install.log" < "$WORK/sl-in" >/dev/null &
      pid=$!
      exec 3> "$WORK/sl-in"
      sleep 3; echo 1 >&3; sleep 5; echo "$WORK" >&3
      wait "$pid" || true; exec 3>&-; sudo rm -f "$WORK/sl-in"
      sudo sh -c "sed 's/\x1b\[[0-9;]*m//g' '$WORK/sl-install.log' | grep -a 'Initial password' | tail -1 | sed 's/.*：//' | tr -d '\r ' > '$WORK/sl-admin'"
      sudo chmod 600 "$WORK/sl-admin"
    fi
    (cd "$WORK" && sudo docker compose up -d)
    for _ in $(seq 120); do
      curl -skf https://127.0.0.1:9443/api/open/system/key >/dev/null && break
      sleep 2
    done
    TOTAL=$(_sl_api GET "open/site?page=1&page_size=10" | python3 -c "import json,sys; print(json.load(sys.stdin)['data']['total'])")
    if [[ "$TOTAL" == "0" ]]; then
      _sl_api POST open/site "{\"server_names\":[\"*\"],\"ports\":[\"${LISTEN_PORT}\"],\"upstreams\":[\"http://${BACKEND_ADDR}\"],\"comment\":\"bench\",\"type\":0,\"load_balance\":{\"balance_type\":1}}" >/dev/null
    fi
    echo "[safeline-waf] started v${SAFELINE_VERSION} on 127.0.0.1:${LISTEN_PORT} -> ${BACKEND_ADDR}"
    ;;
  stop)
    [[ -f "$WORK/docker-compose.yaml" ]] && (cd "$WORK" && sudo docker compose down -v -t 10 >/dev/null 2>&1 || true)
    ;;
  version)
    echo "SafeLine CE ${SAFELINE_VERSION}"
    ;;
  *)
    echo "unknown action: $ACTION" >&2; exit 2
    ;;
esac
