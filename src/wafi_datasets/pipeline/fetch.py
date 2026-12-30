"""Declarative upstream raw data synchronization (`wafi-ds fetch`).

Supports 6 idempotent, checksum-verified fetch kinds:
  - `http_file`          : streaming single-file HTTP download + SHA-256 check
  - `http_xz`            : streaming `.xz` download + `lzma` decompression + SHA-256 check
  - `http_multi`         : multiple pinned files into a directory + per-file SHA-256 checks
  - `git_repo`           : shallow git clone/update to pinned ref or moving branch
  - `github_tarball`     : pinned GitHub codeload tarball + SHA-256 check + subpath extraction
  - `nuclei_git_and_kev` : blobless sparse-checkout of nuclei-templates years + CISA KEV feed
"""

from __future__ import annotations

import lzma
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

from wafi_datasets.core.io_zstd import sha256_file
from wafi_datasets.core.models import RegistryConfig, SourceSpec


USER_AGENT = "WaFi-Datasets-Fetch/1.0"


def _stream_download(url: str, dest: Path, timeout: int = 300) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp, tmp.open("wb") as out:
            shutil.copyfileobj(resp, out, length=1 << 20)
        tmp.replace(dest)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _fetch_http_file(spec: SourceSpec, raw_root: Path) -> Dict[str, Any]:
    fcfg = spec.fetch
    url = str(fcfg["url"])
    dest = spec.resolve_path(raw_root)
    expected_sha = fcfg.get("sha256")
    if dest.exists() and (not expected_sha or sha256_file(dest) == expected_sha):
        return {"source": spec.name, "status": "cached", "path": str(dest)}

    _stream_download(url, dest)
    got = sha256_file(dest)
    if expected_sha and got != expected_sha:
        dest.unlink(missing_ok=True)
        raise ValueError(f"SHA-256 mismatch for {spec.name}: got {got}, expected {expected_sha}")
    return {"source": spec.name, "status": "downloaded", "sha256": got}


def _fetch_http_xz(spec: SourceSpec, raw_root: Path) -> Dict[str, Any]:
    fcfg = spec.fetch
    url = str(fcfg["url"])
    dest = spec.resolve_path(raw_root)
    expected_sha = fcfg.get("sha256")
    if dest.exists() and (not expected_sha or sha256_file(dest) == expected_sha):
        return {"source": spec.name, "status": "cached", "path": str(dest)}

    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="wafi_fetch_xz_") as tmp_s:
        xz_path = Path(tmp_s) / "payload.xz"
        out_tmp = dest.with_suffix(dest.suffix + ".part")
        _stream_download(url, xz_path)
        try:
            with lzma.open(xz_path, "rb") as src_f, out_tmp.open("wb") as dst_f:
                shutil.copyfileobj(src_f, dst_f, length=1 << 20)
            out_tmp.replace(dest)
        except Exception:
            out_tmp.unlink(missing_ok=True)
            raise

    got = sha256_file(dest)
    if expected_sha and got != expected_sha:
        dest.unlink(missing_ok=True)
        raise ValueError(f"SHA-256 mismatch for {spec.name}: got {got}, expected {expected_sha}")
    return {"source": spec.name, "status": "downloaded_and_decompressed", "sha256": got}


def _fetch_http_multi(spec: SourceSpec, raw_root: Path) -> Dict[str, Any]:
    fcfg = spec.fetch
    dest_dir = raw_root / str(fcfg["dest_dir"])
    dest_dir.mkdir(parents=True, exist_ok=True)
    files_cfg: Dict[str, Dict[str, str]] = fcfg["files"]
    downloaded = 0
    cached = 0
    for fname, meta in sorted(files_cfg.items()):
        dest = dest_dir / fname
        expected_sha = meta.get("sha256")
        if dest.exists() and (not expected_sha or sha256_file(dest) == expected_sha):
            cached += 1
            continue
        _stream_download(meta["url"], dest)
        got = sha256_file(dest)
        if expected_sha and got != expected_sha:
            dest.unlink(missing_ok=True)
            raise ValueError(f"SHA-256 mismatch for {spec.name}/{fname}: got {got}, expected {expected_sha}")
        downloaded += 1
    return {
        "source": spec.name,
        "status": "downloaded" if downloaded else "cached",
        "files_cached": cached,
        "files_downloaded": downloaded,
    }


def _fetch_git_repo(spec: SourceSpec, raw_root: Path) -> Dict[str, Any]:
    fcfg = spec.fetch
    repo_url = str(fcfg["repo_url"])
    dest = raw_root / str(fcfg["dest"])
    pinned_ref = fcfg.get("ref")
    branch = str(fcfg.get("branch", "main"))

    if not (dest / ".git").exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        if pinned_ref:
            subprocess.run(["git", "clone", "--no-checkout", repo_url, str(dest)], check=True)
            subprocess.run(["git", "-C", str(dest), "checkout", str(pinned_ref)], check=True)
        else:
            subprocess.run(
                ["git", "clone", "--depth=1", "--branch", branch, repo_url, str(dest)],
                check=True,
            )
    elif not pinned_ref:
        subprocess.run(["git", "-C", str(dest), "fetch", "--depth=1", "origin", branch], check=True)
        subprocess.run(["git", "-C", str(dest), "reset", "--hard", f"origin/{branch}"], check=True)

    head = (
        subprocess.check_output(["git", "-C", str(dest), "rev-parse", "--short", "HEAD"])
        .decode("ascii")
        .strip()
    )
    return {"source": spec.name, "status": "synced", "head": head}


def _fetch_github_tarball(spec: SourceSpec, raw_root: Path) -> Dict[str, Any]:
    fcfg = spec.fetch
    repo = str(fcfg["repo"])
    commit = str(fcfg["commit"])
    expected_sha = str(fcfg["sha256"])
    dest = raw_root / str(fcfg["dest"])
    pin_file = dest / ".pin"
    pin_val = f"{repo}@{commit}"
    if pin_file.exists() and pin_file.read_text("utf-8").strip() == pin_val:
        return {"source": spec.name, "status": "cached", "pin": pin_val}

    extract_paths = [str(x) for x in (fcfg.get("extract_paths") or [])]
    top = f"{repo.split('/', 1)[1]}-{commit}"
    url = f"https://codeload.github.com/{repo}/tar.gz/{commit}"

    with tempfile.TemporaryDirectory(prefix="wafi_fetch_gh_") as tmp_s:
        tgz = Path(tmp_s) / "repo.tar.gz"
        _stream_download(url, tgz)
        got = sha256_file(tgz)
        if got != expected_sha:
            raise ValueError(f"Tarball SHA-256 mismatch for {spec.name}: got {got}, expected {expected_sha}")
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True, exist_ok=True)

        with tarfile.open(tgz, "r:gz") as tf:
            prefixes = tuple(f"{top}/{ep.rstrip('/')}" for ep in extract_paths)
            for member in tf.getmembers():
                if not member.name.startswith(top + "/"):
                    continue
                if prefixes and not any(
                    member.name == p or member.name.startswith(p + "/") for p in prefixes
                ):
                    continue
                rel = member.name[len(top) + 1 :]
                if not rel or ".." in Path(rel).parts:
                    continue
                target = dest / rel
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif member.isfile():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    src_obj = tf.extractfile(member)
                    if src_obj is not None:
                        with src_obj, target.open("wb") as out_f:
                            shutil.copyfileobj(src_obj, out_f)
    pin_file.write_text(pin_val + "\n", "utf-8")
    return {"source": spec.name, "status": "extracted", "pin": pin_val}


def _fetch_github_sparse(spec: SourceSpec, raw_root: Path) -> Dict[str, Any]:
    """Check out only `paths` of one pinned commit; Git verifies the content against the commit hash."""
    fcfg = spec.fetch
    dest, commit = raw_root / str(fcfg["dest"]), str(fcfg["commit"])

    def _git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(dest), *args], check=True, capture_output=True, text=True).stdout.strip()

    if (dest / ".git").exists() and _git("rev-parse", "HEAD") == commit:
        return {"source": spec.name, "status": "cached", "head": commit}
    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True)
    _git("init", "-q")
    _git("remote", "add", "origin", f"https://github.com/{fcfg['repo']}.git")
    _git("config", "remote.origin.promisor", "true")
    _git("config", "remote.origin.partialclonefilter", "blob:none")
    _git("sparse-checkout", "set", "--no-cone", *[str(x) for x in fcfg["paths"]])
    _git("fetch", "-q", "--depth=1", "--filter=blob:none", "origin", commit)
    _git("checkout", "-q", commit)
    return {"source": spec.name, "status": "synced", "head": commit}


def _fetch_nuclei_and_kev(spec: SourceSpec, raw_root: Path) -> Dict[str, Any]:
    fcfg = spec.fetch
    repo_url = str(fcfg["repo_url"])
    repo_path = raw_root / str(fcfg["repo_path"])
    kev_url = fcfg.get("kev_url")
    kev_path = raw_root / str(fcfg["kev_path"]) if fcfg.get("kev_path") else None
    since_y = int(fcfg.get("since_year", 2000))
    until_y = int(fcfg.get("until_year", 2026))
    sparse_paths = [f"http/cves/{y}" for y in range(since_y, until_y + 1)]
    for extra in fcfg.get("extra_sparse_paths") or []:
        if str(extra) not in sparse_paths:
            sparse_paths.append(str(extra))

    if not (repo_path / ".git").exists():
        repo_path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                "git",
                "clone",
                "--filter=blob:none",
                "--no-checkout",
                "--depth=1",
                repo_url,
                str(repo_path),
            ],
            check=True,
        )
        subprocess.run(["git", "-C", str(repo_path), "sparse-checkout", "init", "--cone"], check=True)
    subprocess.run(["git", "-C", str(repo_path), "sparse-checkout", "set", *sparse_paths], check=True)
    subprocess.run(["git", "-C", str(repo_path), "fetch", "--depth=1", "origin", "main"], check=True)
    subprocess.run(["git", "-C", str(repo_path), "reset", "--hard", "origin/main"], check=True)
    head = (
        subprocess.check_output(["git", "-C", str(repo_path), "rev-parse", "--short", "HEAD"])
        .decode("ascii")
        .strip()
    )

    kev_status = "skipped"
    if kev_url and kev_path is not None:
        kev_path.parent.mkdir(parents=True, exist_ok=True)
        kev_status = "updated"
        try:
            _stream_download(str(kev_url), kev_path, timeout=45)
        except Exception as exc:
            kev_status = f"cached ({exc})"

    return {
        "source": spec.name,
        "repo_head": head,
        "sparse_paths_count": len(sparse_paths),
        "kev_status": kev_status,
        "kev_sha256": sha256_file(kev_path) if (kev_path and kev_path.exists()) else None,
    }


def run_fetch(
    cfg: RegistryConfig,
    *,
    sources: Optional[List[str]] = None,
    track: Optional[str] = None,
) -> List[Dict[str, Any]]:
    if sources:
        selected = [cfg.sources[s] for s in sources]
    else:
        selected = [
            s
            for s in cfg.sources.values()
            if s.enabled and s.fetch and (track is None or s.track == track)
        ]

    dispatch = {
        "http_file": _fetch_http_file,
        "http_xz": _fetch_http_xz,
        "http_multi": _fetch_http_multi,
        "git_repo": _fetch_git_repo,
        "github_tarball": _fetch_github_tarball,
        "github_sparse": _fetch_github_sparse,
        "nuclei_git_and_kev": _fetch_nuclei_and_kev,
    }

    results: List[Dict[str, Any]] = []
    for spec in selected:
        if not spec.fetch:
            results.append({"source": spec.name, "status": "no_fetch_config"})
            continue
        kind = str(spec.fetch.get("kind", ""))
        fn = dispatch.get(kind)
        if fn is None:
            raise ValueError(f"Unsupported fetch kind {kind!r} on source {spec.name!r}")
        res = fn(spec, cfg.raw_root)
        print(f"[fetch] {spec.name}: {res}", flush=True)
        results.append(res)
    return results
