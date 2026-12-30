#!/usr/bin/env bash
# Fair baseline runner for `envoy-waf` (Envoy + coraza-proxy-wasm).
# Applies the exact same SecLang baseline settings (SecRuleEngine On, PL1, threshold 5,
# SecRequestBodyLimit 13107200, SecResponseBodyAccess Off, body rules 200000-200004).
# Usage: envoy_waf.sh start|stop|version <work_dir>
set -euo pipefail

ACTION=${1:?usage: envoy_waf.sh start|stop|version <work_dir>}
WORK=${2:-/tmp/wafi-bench-envoy}
LISTEN_PORT=${BENCH_LISTEN_PORT:-18081}
BACKEND_ADDR=${BENCH_BACKEND_ADDR:-127.0.0.1:18080}
BACKEND_HOST=${BACKEND_ADDR%:*}
BACKEND_PORT=${BACKEND_ADDR#*:}
ENVOY_IMAGE=${ENVOY_IMAGE:-envoyproxy/envoy:v1.31-latest}
CONTAINER="wafi-bench-envoy"

case "$ACTION" in
  start)
    mkdir -p "$WORK"
    if [[ ! -f "$WORK/coraza-proxy-wasm.wasm" ]]; then
      URL=$(curl -fsSL https://api.github.com/repos/corazawaf/coraza-proxy-wasm/releases/latest \
        | python3 -c "import json,sys; d=json.load(sys.stdin); print([a['browser_download_url'] for a in d['assets'] if a['name'].endswith('.zip')][0])")
      curl -fsSL -o "$WORK/cpw.zip" "$URL"
      unzip -o -q "$WORK/cpw.zip" -d "$WORK/cpw"
      cp "$(find "$WORK/cpw" -name '*.wasm' | head -1)" "$WORK/coraza-proxy-wasm.wasm"
    fi
    cat > "$WORK/envoy.yaml" <<YAML
static_resources:
  listeners:
  - address: { socket_address: { address: 127.0.0.1, port_value: ${LISTEN_PORT} } }
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: bench
          codec_type: AUTO
          route_config:
            virtual_hosts:
            - name: all
              domains: ["*"]
              routes: [{ match: { prefix: "/" }, route: { cluster: up } }]
          http_filters:
          - name: envoy.filters.http.wasm
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
              config:
                name: coraza
                root_id: ""
                vm_config:
                  runtime: envoy.wasm.runtime.v8
                  code: { local: { filename: /etc/envoy/coraza-proxy-wasm.wasm } }
                configuration:
                  "@type": type.googleapis.com/google.protobuf.StringValue
                  value: |
                    {"directives_map": {"default": [
                      "Include @demo-conf",
                      "SecRuleEngine On",
                      "SecRequestBodyAccess On",
                      "SecResponseBodyAccess Off",
                      "SecRequestBodyLimit 13107200",
                      "SecRequestBodyNoFilesLimit 131072",
                      "SecRequestBodyLimitAction Reject",
                      "SecAuditEngine Off",
                      "Include @crs-setup-conf",
                      "Include @owasp_crs/*.conf"
                    ]}, "default_directives": "default"}
          - name: envoy.filters.http.router
            typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router }
  clusters:
  - name: up
    type: STATIC
    circuit_breakers:
      thresholds: [{ max_connections: 1000000, max_pending_requests: 1000000, max_requests: 1000000 }]
    load_assignment:
      cluster_name: up
      endpoints: [{ lb_endpoints: [{ endpoint: { address: { socket_address: { address: ${BACKEND_HOST}, port_value: ${BACKEND_PORT} } } } }] }]
YAML
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    docker run -d --name "$CONTAINER" --network host \
      -v "$WORK/envoy.yaml:/etc/envoy/envoy.yaml:ro" \
      -v "$WORK/coraza-proxy-wasm.wasm:/etc/envoy/coraza-proxy-wasm.wasm:ro" \
      "$ENVOY_IMAGE" -c /etc/envoy/envoy.yaml --log-level warn
    echo "[envoy-waf] started container=${CONTAINER} on 127.0.0.1:${LISTEN_PORT} -> ${BACKEND_ADDR}"
    ;;
  stop)
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    ;;
  version)
    echo "$ENVOY_IMAGE + coraza-proxy-wasm"
    ;;
  *)
    echo "unknown action: $ACTION" >&2; exit 2
    ;;
esac
