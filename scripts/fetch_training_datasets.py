"""
Dataset Fetcher for Milestone 6+ Supervised ML False-Positive Training.

Downloads public authoritative security datasets into `data/training/` (gitignored):
  1. FIRST.org EPSS Daily Scores CSV.gz
  2. CISA Known Exploited Vulnerabilities (KEV) JSON Catalog
  3. OWASP Benchmark Project expectedresults-1.2.csv
  4. Exploit-DB metadata CSV (files_exploits.csv)
  5. Optional NVD CVE API v2.0 paginated JSON (--nvd-pages)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT_DIR = REPO_ROOT / "data" / "training"

DATASET_URLS: Dict[str, Dict[str, str]] = {
    "epss": {
        "url": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
        "filename": "epss_scores-current.csv.gz",
        "description": "FIRST.org EPSS current daily exploit prediction scores",
    },
    "cisa_kev": {
        "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "filename": "cisa_kev.json",
        "description": "CISA Known Exploited Vulnerabilities JSON catalog",
    },
    "owasp_benchmark": {
        "url": "https://raw.githubusercontent.com/OWASP-Benchmark/BenchmarkJava/master/expectedresults-1.2.csv",
        "filename": "owasp_expectedresults-1.2.csv",
        "description": "OWASP Benchmark v1.2 ground-truth TP/FP SAST results",
    },
    "exploitdb": {
        "url": "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv",
        "filename": "exploitdb_files.csv",
        "description": "Exploit-DB public PoC metadata mapped to CVEs",
    },
}

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _atomic_write_bytes(target: Path, payload: bytes) -> str:
    """Write bytes atomically and return SHA-256 hex digest."""
    target.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(payload).hexdigest()
    tmp_path: Optional[Path] = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".dl_", suffix=".tmp", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target)
        tmp_path = None
        return digest
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def download_file(
    client: httpx.Client,
    url: str,
    dest: Path,
    force: bool = False,
) -> Dict[str, Any]:
    """Download a remote dataset artifact with atomic replacement."""
    if dest.exists() and dest.stat().st_size > 0 and not force:
        digest = hashlib.sha256(dest.read_bytes()).hexdigest()
        return {
            "status": "cached",
            "path": str(dest),
            "bytes": dest.stat().st_size,
            "sha256": digest,
        }

    resp = client.get(url, follow_redirects=True)
    resp.raise_for_status()
    content = resp.content
    if not content:
        raise ValueError(f"Empty response downloaded from {url}")
    digest = _atomic_write_bytes(dest, content)
    return {
        "status": "downloaded",
        "path": str(dest),
        "bytes": len(content),
        "sha256": digest,
    }


def fetch_nvd_pages(
    client: httpx.Client,
    dest: Path,
    pages: int = 1,
    results_per_page: int = 500,
    force: bool = False,
) -> Dict[str, Any]:
    """Fetch recent CVE entries from NVD API 2.0 (honoring NVD_API_KEY if configured)."""
    if pages <= 0:
        return {"status": "skipped", "path": str(dest), "records": 0}
    if dest.exists() and dest.stat().st_size > 0 and not force:
        existing = json.loads(dest.read_text(encoding="utf-8"))
        return {
            "status": "cached",
            "path": str(dest),
            "records": len(existing.get("vulnerabilities", [])),
        }

    api_key = os.getenv("NVD_API_KEY", "").strip()
    headers = {"apiKey": api_key} if api_key else {}
    vulnerabilities = []
    for page_idx in range(pages):
        params = {
            "startIndex": page_idx * results_per_page,
            "resultsPerPage": results_per_page,
        }
        resp = client.get(NVD_API_URL, params=params, headers=headers)
        resp.raise_for_status()
        body = resp.json()
        page_items = body.get("vulnerabilities", [])
        if not page_items:
            break
        vulnerabilities.extend(page_items)
        if page_idx + 1 < pages:
            time.sleep(0.8 if api_key else 6.2)

    payload_bytes = json.dumps({"vulnerabilities": vulnerabilities}, indent=2).encode("utf-8")
    digest = _atomic_write_bytes(dest, payload_bytes)
    return {
        "status": "downloaded",
        "path": str(dest),
        "records": len(vulnerabilities),
        "bytes": len(payload_bytes),
        "sha256": digest,
    }


def fetch_all_datasets(
    out_dir: Path = DEFAULT_OUT_DIR,
    nvd_pages: int = 1,
    force: bool = False,
    timeout: float = 45.0,
) -> Dict[str, Any]:
    """Download all configured training datasets and emit manifest.json."""
    out_dir.mkdir(parents=True, exist_ok=True)
    results: Dict[str, Any] = {
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "datasets": {},
        "errors": {},
    }

    with httpx.Client(timeout=timeout, headers={"User-Agent": "CyberTriage-AI-DatasetFetcher/1.0"}) as client:
        for key, meta in DATASET_URLS.items():
            dest = out_dir / meta["filename"]
            try:
                info = download_file(client, meta["url"], dest, force=force)
                results["datasets"][key] = {**info, "description": meta["description"]}
                print(f"[OK] {key}: {info['status']} ({info['bytes']} bytes) -> {dest}")
            except Exception as exc:
                results["errors"][key] = str(exc)
                print(f"[WARN] {key} fetch failed: {exc}")

        if nvd_pages > 0:
            nvd_dest = out_dir / "nvd_cves.json"
            try:
                nvd_info = fetch_nvd_pages(client, nvd_dest, pages=nvd_pages, force=force)
                results["datasets"]["nvd"] = nvd_info
                print(f"[OK] nvd: {nvd_info['status']} ({nvd_info.get('records', 0)} CVEs) -> {nvd_dest}")
            except Exception as exc:
                results["errors"]["nvd"] = str(exc)
                print(f"[WARN] nvd fetch failed: {exc}")

    manifest_path = out_dir / "manifest.json"
    _atomic_write_bytes(manifest_path, json.dumps(results, indent=2).encode("utf-8"))
    return results


def main() -> None:
    """CLI entry point for fetching public ML training datasets."""
    parser = argparse.ArgumentParser(description="Download public security datasets for Milestone 6 ML training")
    parser.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR), help="Target directory for downloaded datasets")
    parser.add_argument("--nvd-pages", type=int, default=1, help="Number of NVD API 2.0 pages to fetch (0 to skip)")
    parser.add_argument("--force", action="store_true", help="Re-download files even if already cached")
    args = parser.parse_args()

    res = fetch_all_datasets(
        out_dir=Path(args.out_dir),
        nvd_pages=args.nvd_pages,
        force=args.force,
    )
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
