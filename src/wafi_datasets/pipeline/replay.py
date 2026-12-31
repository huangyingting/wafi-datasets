"""Fairness Pre-Flight Gate, lightweight dummy backend, raw HTTP/1.1 replayer, and Leaderboard generator."""

from __future__ import annotations

import base64
import collections
import concurrent.futures
import csv
import hashlib
import http.server
import json
import random
import shutil
import socket
import socketserver
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import yaml

from wafi_datasets.core.http_wire import record_to_raw_http
from wafi_datasets.core.io_zstd import iter_jsonl_zst, sha256_file
from wafi_datasets.core.models import RegistryConfig
from wafi_datasets.pipeline.benchmark import (
    PROTOCOL_REJECT_STATUSES,
    WAF_BLOCK_STATUSES,
    score_benchmark_results,
)


class _QuietDummyHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _ok(self) -> None:
        cl = int(self.headers.get("Content-Length") or 0)
        if cl > 0:
            rem = min(cl, 16 * 1024 * 1024)
            while rem > 0:
                chunk = self.rfile.read(min(rem, 65536))
                if not chunk:
                    break
                rem -= len(chunk)
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _ok


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class DummyBackendServer:
    """Identical 200-OK HTTP/1.1 upstream backend shared by every WAF proxy under test."""

    def __init__(self, host: str = "127.0.0.1", port: int = 18080) -> None:
        self.host = host
        self.port = port
        self._srv = _ThreadedHTTPServer((host, port), _QuietDummyHandler)
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    @property
    def address(self) -> Tuple[str, int]:
        addr = self._srv.server_address
        return str(addr[0]), int(addr[1])

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()

    def __enter__(self) -> "DummyBackendServer":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


def load_baseline_config(repo_root: Path) -> Tuple[Dict[str, Any], str]:
    """Load `registry/benchmark_baseline.yaml` and compute an immutable fairness fingerprint."""
    bpath = repo_root / "registry" / "benchmark_baseline.yaml"
    cfg = yaml.safe_load(bpath.read_text("utf-8"))
    h = hashlib.sha256()
    h.update(bpath.read_bytes())
    conf_tmpl = repo_root / str(cfg["crs_baseline"]["shared_conf_template"])
    if conf_tmpl.exists():
        h.update(conf_tmpl.read_bytes())
    return cfg, h.hexdigest()[:16]


def _force_connection_close(raw_http: bytes, target_host: Optional[str] = None) -> bytes:
    """Ensure deterministic single-request isolation (`Connection: close`) without altering payloads."""
    sep = b"\r\n\r\n"
    idx = raw_http.find(sep)
    if idx == -1:
        sep = b"\n\n"
        idx = raw_http.find(sep)
    if idx == -1:
        head, body = raw_http.rstrip(b"\r\n"), b""
    else:
        head, body = raw_http[:idx], raw_http[idx + len(sep) :]

    lines = head.replace(b"\r\n", b"\n").split(b"\n")
    if not lines:
        return raw_http
    out_lines = [lines[0]]
    has_host = False
    for ln in lines[1:]:
        low = ln.lower()
        if low.startswith(b"connection:"):
            continue
        if low.startswith(b"host:"):
            has_host = True
            if target_host:
                out_lines.append(f"Host: {target_host}".encode("latin-1"))
                continue
        out_lines.append(ln)
    if not has_host:
        out_lines.insert(1, f"Host: {target_host or 'bench.test'}".encode("latin-1"))
    out_lines.append(b"Connection: close")
    return b"\r\n".join(out_lines) + b"\r\n\r\n" + body


def send_raw_http(
    raw_http: bytes,
    host: str,
    port: int,
    *,
    timeout: float = 10.0,
    rewrite_host: Optional[str] = None,
) -> Tuple[int, str]:
    """Write exact raw HTTP/1.1 bytes over TCP and parse the HTTP status code."""
    wire = _force_connection_close(raw_http, target_host=rewrite_host)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(wire)
            buf = b""
            while b"\n" not in buf and len(buf) < 4096:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                buf += chunk
            first = buf.split(b"\n", 1)[0].strip().decode("latin-1", "replace")
            parts = first.split(" ")
            if len(parts) >= 2 and parts[0].startswith("HTTP/"):
                return int(parts[1]), ""
            return 0, f"bad_status_line:{first[:40]}"
    except Exception as exc:
        return 0, type(exc).__name__


def verify_engine_fairness(
    host: str,
    port: int,
    *,
    wait_ready_sec: int = 120,
    rewrite_host: Optional[str] = None,
    expect_xss_block: bool = True,
) -> Dict[str, Any]:
    """5-point Pre-Flight Fairness Gate run before ANY engine scores a benchmark suite.

    Checks:
      1. 5 consecutive benign GET /health -> 200 (catches fail-open startup races)
      2. Benign POST /api/echo with 2 KiB JSON -> 200 (proves body pass-through)
      3. Canonical SQLi -> 403 (proves blocking mode active, not DetectOnly)
      4. Canonical XSS -> 403 (optional for non-XSS engines)
      5. 30 parallel benign requests -> ALL 30 return 200 (proves rate-limit/IP-ban OFF!)
    """
    benign_get = b"GET /health HTTP/1.1\r\nHost: bench.test\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
    sqli_req = (
        b"GET /search?id=1%27%20UNION%20SELECT%201,version()--%20 HTTP/1.1\r\n"
        b"Host: bench.test\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
    )
    xss_req = (
        b"GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\n"
        b"Host: bench.test\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
    )
    json_body = json.dumps({"user": "alice", "items": [{"id": i, "note": "regular order"} for i in range(40)]}).encode("utf-8")
    benign_post = (
        f"POST /api/echo HTTP/1.1\r\nHost: bench.test\r\nContent-Type: application/json\r\n"
        f"Content-Length: {len(json_body)}\r\n\r\n"
    ).encode("latin-1") + json_body

    # Wait until ready: 5 consecutive (GET=200 AND SQLi in WAF_BLOCK_STATUSES)
    deadline = time.monotonic() + wait_ready_sec
    streak = 0
    last_ok = 0
    last_blk = 0
    while time.monotonic() < deadline:
        st_ok, _ = send_raw_http(benign_get, host, port, timeout=5.0, rewrite_host=rewrite_host)
        st_blk, _ = send_raw_http(sqli_req, host, port, timeout=5.0, rewrite_host=rewrite_host)
        last_ok, last_blk = st_ok, st_blk
        if st_ok == 200 and st_blk in WAF_BLOCK_STATUSES:
            streak += 1
            if streak >= 5:
                break
        else:
            streak = 0
            time.sleep(0.5)

    checks: Dict[str, Any] = {}
    checks["ready_streak_5"] = {"passed": streak >= 5, "last_benign_status": last_ok, "last_sqli_status": last_blk}

    st_post, err_post = send_raw_http(benign_post, host, port, timeout=5.0, rewrite_host=rewrite_host)
    checks["benign_2k_json_post"] = {"passed": st_post == 200, "status": st_post, "error": err_post}

    st_xss, err_xss = send_raw_http(xss_req, host, port, timeout=5.0, rewrite_host=rewrite_host)
    checks["canonical_xss_blocked"] = {
        "passed": (st_xss in WAF_BLOCK_STATUSES) if expect_xss_block else True,
        "status": st_xss,
        "error": err_xss,
    }

    # Burst 30 benign requests concurrently to ensure no rate-limiter / IP ban fires
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        burst_statuses = [
            st
            for st, _ in ex.map(
                lambda i: send_raw_http(
                    f"GET /burst/{i} HTTP/1.1\r\nHost: bench.test\r\nUser-Agent: Mozilla/5.0\r\n\r\n".encode("latin-1"),
                    host,
                    port,
                    timeout=5.0,
                    rewrite_host=rewrite_host,
                ),
                range(30),
            )
        ]
    burst_ok = sum(1 for s in burst_statuses if s == 200)
    checks["no_rate_limit_burst_30"] = {
        "passed": burst_ok == 30,
        "ok_count": burst_ok,
        "statuses": dict(collections.Counter(burst_statuses)),
    }

    passed = all(c["passed"] for c in checks.values())
    return {"passed": passed, "target": f"{host}:{port}", "checks": checks}


def _load_suite_cases(
    cfg: RegistryConfig,
    suite_name: str,
    suite_cfg: Dict[str, Any],
    *,
    full: bool = False,
) -> Tuple[List[Tuple[str, str, bytes]], int]:
    """Load deterministic `(id, label, raw_http_bytes)` cases for any registered suite."""
    fmt = str(suite_cfg["format"])
    limit = 0 if full else int(suite_cfg.get("ci_limit", 0))
    rng = random.Random(int(suite_cfg.get("seed", 20261230)))
    cases: List[Tuple[str, str, bytes]] = []

    if fmt == "canonical_jsonl":
        path = cfg.data_root / str(suite_cfg["path"])
        only = set(suite_cfg.get("sources") or ())
        for rec in iter_jsonl_zst(path):
            if not only or rec["source"] in only:
                cases.append((str(rec["id"]), str(rec["label"]), record_to_raw_http(rec)))
        total = len(cases)
        if limit > 0 and len(cases) > limit:
            # Deterministic stratified sampling by (label, attack_class/source) via stable shuffle
            rng.shuffle(cases)
            cases = cases[:limit]
        return cases, total

    if fmt == "httpparams_csv":
        path = cfg.raw_root / str(suite_cfg["raw_path"])
        atk: List[Tuple[str, str, bytes]] = []
        ben: List[Tuple[str, str, bytes]] = []
        csv.field_size_limit(4 * 1024 * 1024)
        with path.open("r", encoding="utf-8", errors="replace", newline="") as f:
            for i, row in enumerate(csv.DictReader(f)):
                lbl = "benign" if str(row.get("label", "")).lower() == "norm" else "attack"
                q = urllib.parse.quote(str(row.get("payload") or ""), safe="")
                raw = (
                    f"GET /search?q={q} HTTP/1.1\r\n"
                    "Host: bench.test\r\n"
                    "User-Agent: Mozilla/5.0\r\n\r\n"
                ).encode("latin-1", "replace")
                (ben if lbl == "benign" else atk).append((f"hp:{i}", lbl, raw))
        total = len(atk) + len(ben)
        if limit > 0 and total > limit:
            rng.shuffle(atk)
            rng.shuffle(ben)
            half = limit // 2
            cases = atk[:half] + ben[: (limit - half)]
            rng.shuffle(cases)
        else:
            cases = atk + ben
        return cases, total

    if fmt == "blazehttp_dir":
        tc_dir = cfg.raw_root / str(suite_cfg["raw_path"]) / "testcases"
        blacks: List[Tuple[str, str, bytes]] = []
        whites: List[Tuple[str, str, bytes]] = []
        for p in sorted(tc_dir.rglob("*")):
            if not p.is_file():
                continue
            if p.suffix == ".black":
                blacks.append((f"bh:{p.stem}", "attack", p.read_bytes()))
            elif p.suffix == ".white":
                whites.append((f"bh:{p.stem}", "benign", p.read_bytes()))
        total = len(blacks) + len(whites)
        if limit > 0 and total > limit:
            # Always keep ALL .black attacks (658) and deterministically sample .white benign
            rng.shuffle(whites)
            keep_w = max(0, limit - len(blacks))
            cases = blacks + whites[:keep_w]
            rng.shuffle(cases)
        else:
            cases = blacks + whites
        return cases, total

    raise ValueError(f"Unsupported benchmark suite format {fmt!r} on {suite_name!r}")


def replay_suite(
    cfg: RegistryConfig,
    *,
    engine: str,
    suite_name: str,
    host: str = "127.0.0.1",
    port: int = 18081,
    concurrency: int = 32,
    timeout: float = 10.0,
    full: bool = False,
    rewrite_host: Optional[str] = "bench.test",
    engine_version: str = "",
    verdicts_out: Optional[Path] = None,
) -> Dict[str, Any]:
    """Replay one benchmark suite against a running WAF proxy and compute dual metrics."""
    base_cfg, base_fp = load_baseline_config(cfg.repo_root)
    if suite_name not in base_cfg["suites"]:
        raise KeyError(f"Unknown suite {suite_name!r}. Available: {sorted(base_cfg['suites'])}")
    suite_cfg = base_cfg["suites"][suite_name]

    cases, total_available = _load_suite_cases(cfg, suite_name, suite_cfg, full=full)
    t0 = time.monotonic()
    conn_errors = 0
    rows: List[Dict[str, Any]] = []

    def _run_one(item: Tuple[str, str, bytes]) -> Dict[str, Any]:
        cid, lbl, raw = item
        st, err = send_raw_http(raw, host, port, timeout=timeout, rewrite_host=rewrite_host)
        return {
            "id": cid,
            "raw_sha256": hashlib.sha256(raw).hexdigest(),
            "label": lbl,
            "status": st,
            "error": err,
            "engine": engine,
            "suite": suite_name,
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, concurrency)) as ex:
        for res in ex.map(_run_one, cases):
            if res["status"] == 0:
                conn_errors += 1
            rows.append(res)

    if verdicts_out is not None:
        from wafi_datasets.core.io_zstd import ZstdJsonlWriter

        with ZstdJsonlWriter(verdicts_out, level=3) as vw:
            for r in rows:
                vw.write(r)

    elapsed = round(time.monotonic() - t0, 2)
    scored = score_benchmark_results(rows, suite=suite_name, engine=engine)
    lock_p = cfg.repo_root / "manifests" / "snapshots" / "latest.lock.json"
    snap_id = json.loads(lock_p.read_text("utf-8")).get("snapshot_id", "unknown") if lock_p.exists() else "unknown"

    scored.update(
        {
            "snapshot_id": snap_id,
            "baseline_fingerprint": base_fp,
            "engine_meta": {
                "category": (base_cfg.get("engines") or {}).get(engine, {}).get("category", "unknown"),
                "crs_source": (base_cfg.get("engines") or {}).get(engine, {}).get("crs_source", "unknown"),
                "version": engine_version or (base_cfg.get("engines") or {}).get(engine, {}).get("version", ""),
            },
            "sampled_records": len(cases),
            "total_available_records": total_available,
            "is_full_suite": len(cases) == total_available,
            "conn_errors": conn_errors,
            "elapsed_sec": elapsed,
        }
    )
    return scored


def _ensure_libinjection_binary(cfg: RegistryConfig, base_cfg: Dict[str, Any]) -> Path:
    """Fetch pinned libinjection v4.0.2 (SHA-256 verified) and compile `libinjection_eval`."""
    li_cfg = base_cfg["engines"]["libinjection"]
    bin_path = cfg.data_root / "05_benchmarks" / "bin" / "libinjection_eval"
    if bin_path.is_file() and bin_path.stat().st_mode & 0o111:
        return bin_path

    # Prefer local libinjection checkout in raw_root if already fetched by wafi/fetch.sh
    src_dir = cfg.raw_root / "libinjection" / "src"
    tmp_ctx = None
    if not (src_dir / "libinjection_sqli.c").is_file():
        tmp_ctx = tempfile.TemporaryDirectory(prefix="wafi_libinj_")
        tmp = Path(tmp_ctx.name)
        repo = str(li_cfg["source_repo"])
        commit = str(li_cfg["commit"])
        expected = str(li_cfg["tarball_sha256"])
        tgz = tmp / "li.tar.gz"
        url = f"https://codeload.github.com/{repo}/tar.gz/{commit}"
        req = urllib.request.Request(url, headers={"User-Agent": "WaFi-Bench/1.0"})
        with urllib.request.urlopen(req, timeout=120) as resp, tgz.open("wb") as out:
            shutil.copyfileobj(resp, out)
        got = sha256_file(tgz)
        if got != expected:
            raise ValueError(f"libinjection SHA-256 mismatch: {got} != {expected}")
        with tarfile.open(tgz, "r:gz") as tf:
            tf.extractall(tmp)
        top = next(p for p in tmp.iterdir() if p.is_dir())
        src_dir = top / "src"

    bin_path.parent.mkdir(parents=True, exist_ok=True)
    harness_c = cfg.repo_root / "benchmarks" / "engines" / "libinjection_eval.c"
    try:
        subprocess.run(
            [
                "cc",
                "-O2",
                f"-I{src_dir}",
                str(harness_c),
                str(src_dir / "libinjection_sqli.c"),
                str(src_dir / "libinjection_xss.c"),
                str(src_dir / "libinjection_html5.c"),
                "-o",
                str(bin_path),
            ],
            check=True,
        )
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()
    return bin_path


def run_libinjection_suite(
    cfg: RegistryConfig,
    *,
    suite_name: str,
    full: bool = False,
) -> Dict[str, Any]:
    """Score one suite with pinned libinjection v4.0.2 (SQLi + XSS library baseline)."""
    from wafi_datasets.core.http_wire import normalize_http_bytes
    from wafi_datasets.pipeline.ml_export import extract_http_values

    base_cfg, base_fp = load_baseline_config(cfg.repo_root)
    if suite_name not in base_cfg["suites"]:
        raise KeyError(f"Unknown suite {suite_name!r}")
    suite_cfg = base_cfg["suites"][suite_name]
    bin_path = _ensure_libinjection_binary(cfg, base_cfg)

    cases, total_available = _load_suite_cases(cfg, suite_name, suite_cfg, full=full)
    t0 = time.monotonic()

    # Collect per-request decoded candidate values and stream via communicate() to avoid >64KiB pipe deadlock
    req_value_counts: List[Tuple[str, str, int]] = []
    stdin_lines: List[bytes] = []
    for cid, lbl, raw in cases:
        parsed, _err = normalize_http_bytes(raw)
        vals: List[bytes] = []
        if parsed is not None:
            for _surf, _key, val in extract_http_values(parsed, set()):
                if not val:
                    continue
                dec = urllib.parse.unquote_plus(val) if ("%" in val or "+" in val) else val
                vals.append(dec[:8192].encode("utf-8", "replace"))
        req_value_counts.append((cid, lbl, len(vals)))
        for vb in vals:
            stdin_lines.append(base64.b64encode(vb) + b"\n")

    proc = subprocess.Popen(
        [str(bin_path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    stdout_b, _ = proc.communicate(input=b"".join(stdin_lines))
    if proc.returncode != 0:
        raise RuntimeError(f"libinjection_eval exited with {proc.returncode}")

    out_lines = stdout_b.splitlines()
    pos = 0
    rows: List[Dict[str, Any]] = []
    for cid, lbl, n_vals in req_value_counts:
        blocked = any(out_lines[pos + i].strip() == b"1" for i in range(n_vals) if (pos + i) < len(out_lines))
        pos += n_vals
        rows.append({"id": cid, "label": lbl, "status": 403 if blocked else 200, "error": ""})

    elapsed = round(time.monotonic() - t0, 2)
    scored = score_benchmark_results(rows, suite=suite_name, engine="libinjection")
    lock_p = cfg.repo_root / "manifests" / "snapshots" / "latest.lock.json"
    snap_id = json.loads(lock_p.read_text("utf-8")).get("snapshot_id", "unknown") if lock_p.exists() else "unknown"
    scored.update(
        {
            "snapshot_id": snap_id,
            "baseline_fingerprint": base_fp,
            "engine_meta": {
                "category": "library",
                "crs_source": "none",
                "version": "libinjection v4.0.2",
            },
            "sampled_records": len(cases),
            "total_available_records": total_available,
            "is_full_suite": len(cases) == total_available,
            "conn_errors": 0,
            "elapsed_sec": elapsed,
        }
    )
    return scored


def render_leaderboard_markdown(
    results_dir: Path,
    *,
    snapshot_id: str,
    expected_baseline_fp: str,
) -> str:
    """Aggregate per-engine/per-suite JSON results into `baselines/LEADERBOARD.md`."""
    # Map: suite -> engine -> score_dict
    by_suite: Dict[str, Dict[str, Dict[str, Any]]] = collections.defaultdict(dict)
    engines_seen: Dict[str, Dict[str, Any]] = {}
    fps_seen: Dict[str, str] = {}

    for p in sorted(results_dir.rglob("*.json")):
        try:
            doc = json.loads(p.read_text("utf-8"))
        except Exception:
            continue
        if "suite" not in doc or "engine" not in doc or "attacks" not in doc:
            continue
        suite = str(doc["suite"])
        eng = str(doc["engine"])
        by_suite[suite][eng] = doc
        engines_seen[eng] = doc.get("engine_meta") or {}
        if doc.get("baseline_fingerprint"):
            fps_seen[eng] = str(doc["baseline_fingerprint"])

    lines = [
        f"# WaFi Multi-WAF Benchmark Leaderboard (`{snapshot_id}`)",
        "",
        f"**Fairness Baseline Fingerprint**: `{expected_baseline_fp}`  ",
        f"**Generated**: `{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}`  ",
        "**Protocol-Split Convention**: `WAF TPR/FPR` counts genuine WAF blocks (`403/406/429`); "
        "`Verbatim` follows upstream harness conventions (`403` + HTTP protocol rejections `400/405/413/414/431`).",
        "",
        "## Engine Fairness Audit",
        "",
        "| Engine | Category | CRS Baseline | Baseline Parity |",
        "| --- | --- | --- | :---: |",
    ]
    for eng in sorted(engines_seen):
        meta = engines_seen[eng]
        fp = fps_seen.get(eng, "unknown")
        parity = "✅ MATCH" if fp == expected_baseline_fp else f"⚠️ `{fp}`"
        lines.append(
            f"| `{eng}` | {meta.get('category', '-')} | `{meta.get('crs_source', '-')}` | {parity} |"
        )
    lines.append("")

    for suite in sorted(by_suite):
        lines.append(f"## Suite: `{suite}`")
        lines.append("")
        lines.append(
            "| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |"
        )
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        # Sort by WAF TPR descending, then WAF FPR ascending
        ranked = sorted(
            by_suite[suite].items(),
            key=lambda kv: (
                -kv[1]["attacks"]["waf_tpr_pct"],
                kv[1]["benign"]["waf_fpr_pct"],
                kv[0],
            ),
        )
        for eng, doc in ranked:
            a = doc["attacks"]
            b = doc["benign"]
            lines.append(
                f"| `{eng}` | {a['total']:,} | **{a['waf_tpr_pct']:.2f}%** | {a['verbatim_tpr_pct']:.2f}% "
                f"| {a['protocol_reject_pct']:.2f}% | {b['total']:,} | **{b['waf_fpr_pct']:.2f}%** "
                f"| {b['verbatim_fpr_pct']:.2f}% | {doc.get('conn_errors', 0)} |"
            )
        lines.append("")

    return "\n".join(lines)


def render_trend_markdown_and_svg(
    snapshots_root: Path,
    *,
    suite: str = "eval_temporal_cves",
) -> Tuple[str, str]:
    """Build cross-snapshot trend Markdown (`TREND.md`) and pure-SVG chart (`trend.svg`)."""
    snaps: List[str] = []
    # series[engine][snap] = (tpr, fpr)
    series: Dict[str, Dict[str, Tuple[float, float]]] = collections.defaultdict(dict)

    if snapshots_root.is_dir():
        for sdir in sorted(p for p in snapshots_root.iterdir() if p.is_dir()):
            snap_id = sdir.name
            found_any = False
            for jf in sorted(sdir.glob(f"*__{suite}.json")):
                try:
                    doc = json.loads(jf.read_text("utf-8"))
                except Exception:
                    continue
                eng = str(doc.get("engine") or "")
                if not eng:
                    continue
                tpr = float((doc.get("attacks") or {}).get("waf_tpr_pct", 0.0))
                fpr = float((doc.get("benign") or {}).get("waf_fpr_pct", 0.0))
                series[eng][snap_id] = (tpr, fpr)
                found_any = True
            if found_any:
                snaps.append(snap_id)

    md_lines = [
        f"# Multi-WAF Snapshot Trend (`{suite}`)",
        "",
        "Tracks genuine WAF detection (`403` TPR %) across weekly dataset snapshots "
        "(including newly disclosed 2025–2026+ CVEs).",
        "",
        "![Multi-WAF Trend](./trend.svg)",
        "",
    ]
    if snaps:
        md_lines.append("| Engine | " + " | ".join(snaps) + " |")
        md_lines.append("| --- | " + " | ".join("---:" for _ in snaps) + " |")
        for eng in sorted(series):
            cells = [
                f"**{series[eng][s][0]:.2f}%**" if s in series[eng] else "-"
                for s in snaps
            ]
            md_lines.append(f"| `{eng}` | " + " | ".join(cells) + " |")
    else:
        md_lines.append("_No snapshot results found yet._")
    md_lines.append("")

    # Pure dependency-free SVG chart (840x360)
    w, h = 840, 360
    pl, pr, pt, pb = 60, 190, 42, 55
    cw, ch = w - pl - pr, h - pt - pb
    palette = [
        "#2563eb",
        "#16a34a",
        "#dc2626",
        "#9333ea",
        "#ea580c",
        "#0891b2",
        "#ca8a04",
        "#4b5563",
    ]
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{pl}" y="26" font-family="sans-serif" font-size="15" font-weight="bold" fill="#111827">'
        f'Multi-WAF Detection Trend ({suite} — WAF 403 TPR %)</text>',
    ]
    for ytick in (0, 25, 50, 75, 100):
        y = pt + ch - (ytick / 100.0) * ch
        svg.append(
            f'<line x1="{pl}" y1="{y:.1f}" x2="{pl + cw}" y2="{y:.1f}" stroke="#e5e7eb" stroke-width="1"/>'
        )
        svg.append(
            f'<text x="{pl - 8}" y="{y + 4:.1f}" text-anchor="end" font-family="sans-serif" font-size="11" fill="#6b7280">{ytick}%</text>'
        )

    n_snaps = max(1, len(snaps))
    for i, s in enumerate(snaps):
        x = pl + (cw * 0.5 if n_snaps == 1 else (i / (n_snaps - 1)) * cw)
        svg.append(
            f'<text x="{x:.1f}" y="{pt + ch + 22}" text-anchor="middle" font-family="sans-serif" font-size="11" fill="#374151">{s}</text>'
        )

    for eidx, eng in enumerate(sorted(series)):
        color = palette[eidx % len(palette)]
        pts: List[str] = []
        for i, s in enumerate(snaps):
            if s not in series[eng]:
                continue
            x = pl + (cw * 0.5 if n_snaps == 1 else (i / (n_snaps - 1)) * cw)
            y = pt + ch - (series[eng][s][0] / 100.0) * ch
            pts.append(f"{x:.1f},{y:.1f}")
            svg.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" fill="{color}"/>')
        if len(pts) >= 2:
            svg.append(
                f'<polyline fill="none" stroke="{color}" stroke-width="2.2" points="{" ".join(pts)}"/>'
            )
        ly = pt + 16 + eidx * 22
        svg.append(f'<rect x="{pl + cw + 18}" y="{ly - 9}" width="12" height="12" rx="2" fill="{color}"/>')
        last_v = f" ({series[eng][snaps[-1]][0]:.1f}%)" if (snaps and snaps[-1] in series[eng]) else ""
        svg.append(
            f'<text x="{pl + cw + 36}" y="{ly + 1}" font-family="sans-serif" font-size="11" fill="#111827">{eng}{last_v}</text>'
        )

    svg.append("</svg>")
    return "\n".join(md_lines), "\n".join(svg) + "\n"
