#!/usr/bin/env bash
# Fair baseline runner for WaFi Gateway profiles:
#   - `wafi-waf`          : pinned OWASP CRS v4.32.0 PL1 (same CRS checkout as nginx/caddy), semantic off
#   - `wafi-semantic`     : WaFi's built-in wafi-semantic 13-language rules only, no CRS
#   - `wafi-crs+semantic` : pinned OWASP CRS v4.32.0 PL1 + built-in semantic rules (before REQUEST-949)
#
# The gateway assembles its own rule set from `[waf] crs`/`semantic`: its built-in engine
# settings (body processors, body-error rules 200002-200016, SecRequestBodyLimit = max_body_bytes)
# replace the shared waf.conf's engine block, whose 200002-200004 would clash with them.
# The CRS itself (crs-setup.conf.example + rules/*.conf, PL1, threshold 5) is identical.
#
# Env:
#   WAFI_GATEWAY_BIN      path to compiled `wafi-gateway` binary
#   WAFI_BENCH_PARITY=1   also load the shared waf.conf's remaining engine settings as `before_crs`
#                         (SecRequestBodyLimit 13107200, SecRequestBodyNoFilesLimit 131072,
#                         XML body processor rule 200000); off by default (the gateway as shipped)
# Usage: wafi_waf.sh start|stop|version <profile> <work_dir>
set -euo pipefail

ACTION=${1:?usage: wafi_waf.sh start|stop|version <profile> <work_dir>}
PROFILE=${2:-wafi-waf}
WORK=${3:-/tmp/wafi-bench-wafi}
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
LISTEN_PORT=${BENCH_LISTEN_PORT:-18081}
BACKEND_ADDR=${BENCH_BACKEND_ADDR:-127.0.0.1:18080}
WAFI_BIN=${WAFI_GATEWAY_BIN:-wafi-gateway}
PARITY=${WAFI_BENCH_PARITY:-0}

case "$ACTION" in
  start)
    mkdir -p "$WORK"
    bash "$SCRIPT_DIR/setup_crs.sh" "$WORK/crs" "$WORK/waf.conf"
    (umask 077 && head -c 32 /dev/urandom | base64 > "$WORK/admin.token")
    [[ -f "$WORK/keys.json" ]] || "$WAFI_BIN" keys --file "$WORK/keys.json" create --name bench >/dev/null

    case "$PROFILE" in
      wafi-waf)          CRS_TOML="crs = \"$WORK/crs\""; SEMANTIC=false ;;
      wafi-semantic)     CRS_TOML="";                     SEMANTIC=true ;;
      wafi-crs+semantic) CRS_TOML="crs = \"$WORK/crs\""; SEMANTIC=true ;;
      *)
        echo "unknown wafi profile: $PROFILE" >&2; exit 2
        ;;
    esac

    BEFORE_CRS="[]"
    if [[ "$PARITY" == "1" ]]; then
      cat > "$WORK/parity.conf" <<'CONF'
SecRequestBodyLimit 13107200
SecRequestBodyNoFilesLimit 131072
SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" \
  "id:'200000',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
CONF
      BEFORE_CRS="[\"$WORK/parity.conf\"]"
    fi

    cat > "$WORK/security-block.toml" <<'SEC'
[defaults]
waf = { mode = "block" }
SEC
    _write_wafi_toml() {
      local mode_line="$1"
      local sec_block="$2"
      cat > "$WORK/wafi.toml" <<TOML
listen = "127.0.0.1:${LISTEN_PORT}"
admin_listen = "127.0.0.1:19101"
admin_token_file = "$WORK/admin.token"
keys_file = "$WORK/keys.json"
max_body_bytes = 16777216

[edge]
requests_per_minute_per_ip = 1000000000
max_connections = 1000000
max_connections_per_ip = 1000000

[waf]
${mode_line}
${CRS_TOML}
semantic = ${SEMANTIC}
before_crs = ${BEFORE_CRS}
${sec_block}

[[sites]]
name = "bench"
kind = "proxy"
upstreams = ["http://${BACKEND_ADDR}"]
TOML
    }
    _write_wafi_toml "" $'\n[security]\npolicy_file = "'"$WORK"'/security-block.toml"'
    if ! "$WAFI_BIN" check --config "$WORK/wafi.toml" >/dev/null 2>&1; then
      _write_wafi_toml 'mode = "block"' ""
      "$WAFI_BIN" check --config "$WORK/wafi.toml" >/dev/null
    fi
    nohup "$WAFI_BIN" serve --config "$WORK/wafi.toml" > "$WORK/wafi.log" 2>&1 &
    echo $! > "$WORK/wafi.pid"
    echo "[${PROFILE}] started pid=$(cat "$WORK/wafi.pid") on 127.0.0.1:${LISTEN_PORT} -> ${BACKEND_ADDR}"
    ;;
  stop)
    if [[ -f "$WORK/wafi.pid" ]]; then
      kill "$(cat "$WORK/wafi.pid")" 2>/dev/null || true
      rm -f "$WORK/wafi.pid"
    fi
    ;;
  version)
    "$WAFI_BIN" --version 2>/dev/null || echo "wafi-gateway"
    ;;
  *)
    echo "unknown action: $ACTION" >&2; exit 2
    ;;
esac
