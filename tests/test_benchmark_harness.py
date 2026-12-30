"""Tests for fair multi-WAF baseline config, Pre-Flight Fairness Gate, raw HTTP replayer, libinjection, and workflows."""

import http.server
import json
import socketserver
import threading
from pathlib import Path

import yaml

from wafi_datasets.core.registry import load_registry
from wafi_datasets.pipeline.replay import (
    DummyBackendServer,
    load_baseline_config,
    render_leaderboard_markdown,
    run_libinjection_suite,
    send_raw_http,
    verify_engine_fairness,
)


def _start_mock_waf(block_attacks: bool = True, rate_limit_after: int = 0):
    counter = {"n": 0}

    class MockWafHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _handle(self):
            counter["n"] += 1
            cl = int(self.headers.get("Content-Length") or 0)
            if cl > 0:
                self.rfile.read(cl)
            p = self.path.lower()
            if rate_limit_after and counter["n"] > rate_limit_after:
                status = 429
            elif block_attacks and ("union" in p or "%3cscript%3e" in p or "<script>" in p):
                status = 403
            else:
                status = 200
            self.send_response(status)
            self.send_header("Content-Length", "2")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, fmt, *args):
            pass

        do_GET = do_POST = _handle

    class Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    srv = Srv(("127.0.0.1", 0), MockWafHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def test_fairness_baseline_and_workflows_security():
    cfg = load_registry()
    base_cfg, fp = load_baseline_config(cfg.repo_root)
    assert len(fp) == 16
    assert base_cfg["common_proxy"]["max_body_bytes"] == 16777216
    assert base_cfg["crs_baseline"]["paranoia_level"] == 1
    assert base_cfg["crs_baseline"]["inbound_anomaly_threshold"] == 5

    # All non-Azure engines declared
    for eng in (
        "wafi-waf",
        "wafi-semantic",
        "wafi-crs+semantic",
        "nginx-waf",
        "caddy-waf",
        "envoy-waf",
        "openappsec-waf",
        "safeline-waf",
        "libinjection",
    ):
        assert eng in base_cfg["engines"], f"Missing engine {eng}"
    assert "azure-waf" not in base_cfg["engines"]

    # SECURITY: benchmark-wafi.yml must NEVER allow pull_request triggers
    wf_dir = cfg.repo_root / ".github" / "workflows"
    wafi_wf = yaml.safe_load((wf_dir / "benchmark-wafi.yml").read_text("utf-8"))
    triggers = wafi_wf.get("on") or wafi_wf.get(True)
    assert "pull_request" not in triggers and "pull_request_target" not in triggers
    assert "repository_dispatch" in triggers and "workflow_dispatch" in triggers

    # Competitor workflow & weekly trigger chain are valid YAML
    comp_wf = yaml.safe_load((wf_dir / "benchmark-competitors.yml").read_text("utf-8"))
    comp_triggers = comp_wf.get("on") or comp_wf.get(True)
    assert "workflow_call" in comp_triggers and "workflow_dispatch" in comp_triggers
    weekly_wf = yaml.safe_load((wf_dir / "weekly-sync.yml").read_text("utf-8"))
    assert "benchmark-competitors-on-update" in weekly_wf["jobs"]


def test_dummy_backend_and_fairness_gate_pass_and_catch_misconfig():
    with DummyBackendServer(host="127.0.0.1", port=0) as backend:
        host, port = backend.address
        st, err = send_raw_http(b"GET /ok HTTP/1.1\r\nHost: bench.test\r\n\r\n", host, port)
        assert st == 200 and err == ""

    # 1. Properly configured WAF passes all 5 Fairness Gate checks
    good = _start_mock_waf(block_attacks=True, rate_limit_after=0)
    try:
        res = verify_engine_fairness("127.0.0.1", good.server_address[1], wait_ready_sec=5)
        assert res["passed"] is True, res
    finally:
        good.shutdown()
        good.server_close()

    # 2. DetectOnly WAF (fails to block SQLi/XSS) MUST fail Fairness Gate
    detect_only = _start_mock_waf(block_attacks=False)
    try:
        res = verify_engine_fairness("127.0.0.1", detect_only.server_address[1], wait_ready_sec=1)
        assert res["passed"] is False
    finally:
        detect_only.shutdown()
        detect_only.server_close()

    # 3. Rate-limiting WAF (429 during 30-request benign burst) MUST fail Fairness Gate
    rl = _start_mock_waf(block_attacks=True, rate_limit_after=15)
    try:
        res = verify_engine_fairness("127.0.0.1", rl.server_address[1], wait_ready_sec=5)
        assert res["passed"] is False
        assert res["checks"]["no_rate_limit_burst_30"]["passed"] is False
    finally:
        rl.shutdown()
        rl.server_close()


def test_leaderboard_markdown_highlights_baseline_parity(tmp_path: Path):
    base_doc = {
        "suite": "wafi_cve_pocs",
        "engine": "wafi-crs+semantic",
        "baseline_fingerprint": "abcd1234abcd1234",
        "engine_meta": {"category": "hybrid", "crs_source": "pinned:v4.32.0"},
        "attacks": {"total": 35, "waf_tpr_pct": 97.14, "verbatim_tpr_pct": 97.14, "protocol_reject_pct": 0.0},
        "benign": {"total": 6, "waf_fpr_pct": 0.0, "verbatim_fpr_pct": 0.0, "protocol_reject_pct": 0.0},
        "conn_errors": 0,
    }
    comp_doc = {
        **base_doc,
        "engine": "nginx-waf",
        "engine_meta": {"category": "crs", "crs_source": "pinned:v4.32.0"},
        "attacks": {"total": 35, "waf_tpr_pct": 85.71, "verbatim_tpr_pct": 85.71, "protocol_reject_pct": 0.0},
    }
    (tmp_path / "wafi-crs+semantic__wafi_cve_pocs.json").write_text(json.dumps(base_doc), "utf-8")
    (tmp_path / "nginx-waf__wafi_cve_pocs.json").write_text(json.dumps(comp_doc), "utf-8")

    md = render_leaderboard_markdown(
        tmp_path, snapshot_id="20261230_v1.0", expected_baseline_fp="abcd1234abcd1234"
    )
    assert "✅ MATCH" in md
    assert "`wafi-crs+semantic`" in md and "97.14%" in md
    assert "`nginx-waf`" in md and "85.71%" in md
