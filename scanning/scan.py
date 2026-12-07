#!/usr/bin/env python3
"""Scan Docker images with grype and push the results to a Prometheus Pushgateway."""
import json
import logging
import os
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from prometheus_client import CollectorRegistry, Gauge, push_to_gateway, pushadd_to_gateway

# -------------------------- Config ---------------------------------------
PUSHGATEWAY_URL = os.getenv("PUSHGATEWAY_URL", "http://pushgateway:9091")
REPORT_DIR = Path(os.getenv("REPORT_DIR", "/reports"))
SCAN_INTERVAL = int(os.getenv("SCAN_INTERVAL", "86400"))  # seconds between scans; 0 = scan once and exit
SCAN_SOURCE = os.getenv("SCAN_SOURCE", "docker")  # docker | registry | "" (let grype decide)
SCAN_TIMEOUT = int(os.getenv("SCAN_TIMEOUT", "900"))  # seconds before one grype run is killed
DETAIL_SEVERITIES = [s.strip() for s in os.getenv("DETAIL_SEVERITIES", "Critical,High,Medium").split(",")]
DETAIL_MAX = int(os.getenv("DETAIL_MAX", "200"))  # max CVE rows per image, worst CVSS first
SBOMS_DIR = Path(os.environ.get("SBOMS_DIR", "/sboms"))
DB_UPDATE_ATTEMPTS = int(os.getenv("DB_UPDATE_ATTEMPTS", "3"))
DB_RETRY_WAIT = int(os.getenv("DB_RETRY_WAIT", "600"))  # seconds to wait when there is no database at all

SEVERITIES = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]
DETAIL_LABELS = ["image", "cve", "severity", "package", "version", "package_type", "fixed_in", "cvss", "url", "description"]

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger("scanner")
# -------------------------- Helpers ---------------------------------------
def severity(match: dict[str, dict]) -> str:
    value = match["vulnerability"].get("severity")
    return value if value in SEVERITIES else "Unknown"

def fix_of(match: dict[str, dict]) -> dict:
    fix: dict = match["vulnerability"].get("fix")
    if fix and any(fix.values()):
        return fix
    return {}

def idle(every: int = 3600) -> None:
    end = time.monotonic() + SCAN_INTERVAL
    while (left := end - time.monotonic()) > 0:
        log.info("Idle: next scan in %d min", left // 60)
        time.sleep(min(every, left))
# -------------------------- Prometheus Grype Queries ---------------------------------------
def gauge(registry: CollectorRegistry, name: str, doc: str, *labels: tuple[str]) -> Gauge:
    return Gauge(name, doc, ["image", *labels], registry=registry)

def add_status(registry: CollectorRegistry, image: str, ok: int) -> None:
    gauge(
        registry, 
        "grype_scan_success", 
        "1 if the last scan worked, 0 if it failed").labels(image).set(ok)
    gauge(
        registry, 
        "grype_last_scan_timestamp_seconds", 
        "Unix time of the last scan").labels(image).set(time.time())

def add_counts(registry: CollectorRegistry, image: str, matches: list[dict[str, dict]]) -> dict[str, int]:
    """Findings per severity, every severity always present (0 when none)."""
    total =  gauge(registry, "grype_vulnerabilities", "Findings per severity", "severity")
    fixable = gauge(registry, "grype_vulnerabilities_fixable", "Findings with a fix available", "severity")
    counts = {}

    for sev in SEVERITIES:
        counts[sev] = sum(severity(m) == sev for m in matches)
        total.labels(image, sev).set(counts[sev])
        fixable.labels(image, sev).set(sum(severity(m) == sev and fix_of(m).get("state") == "fixed" for m in matches))
    return counts

def add_details(registry: CollectorRegistry, image: str, matches: list[dict[str, dict]]) -> None:
    rows = {}
    for m in matches:
        vuln, artifact = m["vulnerability"], m["artifact"]
        sev = severity(m)
        if sev not in DETAIL_SEVERITIES:
            continue
        related =  m.get("relatedVulnerabilities") or []
        scores = []
        records = [vuln, *related]

        for record in records:
            cvss_list = record.get("cvss") or []
            for c in cvss_list:
                metrics = c.get("metrics") or {}
                base_score = metrics.get("baseScore")
                if base_score is not None:
                    scores.append(base_score)

        cvss = max(scores, default=0)
        description = vuln.get("description") or next((r["description"] for r in related if r.get("description")), "")
        labels = {
            "image": image, "cve": vuln["id"], "severity": sev, "package": artifact["name"],
            "version": artifact.get("version") or "", "package_type": artifact.get("type") or "",
            "fixed_in": ",".join(fix_of(m).get("versions") or []), "cvss": f"{cvss:g}",
            "url": vuln.get("dataSource") or "", "description": description[:200],
        }
        key = (labels["cve"], labels["package"], labels["version"], labels["package_type"])
        rows.setdefault(key, (SEVERITIES.index(sev), -cvss, labels))  # same CVE at several file paths = one row

    top = sorted(rows.values(), key=lambda row: row[:2])[:DETAIL_MAX]
    if top:
        info = Gauge("grype_vulnerability_info", "One row per vulnerable package and CVE", DETAIL_LABELS, registry=registry)
        for _, _, labels in top:
            info.labels(**labels).set(1)

        
def list_sboms() -> list[str]:
    """Paths of the Syft SBOMs in SBOMS_DIR (one sub-folder per image: SBOMS_DIR/<image>/sbom.syft.json)."""
    sboms = sorted(str(p) for p in SBOMS_DIR.glob("*/sbom.syft.json") if p.is_file())
    if not sboms:
        raise FileNotFoundError(f"No SBOM files found in {SBOMS_DIR}/<image>/sbom.syft.json")
    log.info("Found %d SBOM(s) in %s", len(sboms), SBOMS_DIR)
    return sboms

def image_name(sbom_path: str) -> str:
    """Original image reference stored in the SBOM, falling back to the folder name."""
    fallback = Path(sbom_path).parent.name
    try:
        with open(sbom_path) as f:
            source = json.load(f).get("source") or {}
    except (OSError, ValueError):
        return fallback
    meta = source.get("metadata") or source.get("target") or {}  # "target" = older Syft schema
    return meta.get("userInput") or source.get("name") or fallback

def run_grype(sbom_path: str) -> str:
    """Scan a Syft SBOM with grype and return the JSON report."""
    result = subprocess.run(
        ["grype", f"sbom:{sbom_path}", "-o", "json"],
        capture_output=True, text=True, check=True, timeout=SCAN_TIMEOUT
    )
    return result.stdout

def update_db() -> bool:
    """Update the grype database, retrying failed downloads. True if a usable database exists."""
    for attempt in range(1, DB_UPDATE_ATTEMPTS + 1):
        log.info("Updating vulnerability database (attempt %d/%d)", attempt, DB_UPDATE_ATTEMPTS)
        if subprocess.run(["grype", "db", "update"]).returncode == 0:
            return True
        if attempt < DB_UPDATE_ATTEMPTS:
            time.sleep(30)
    log.warning("DB update failed, checking for a cached database")
    return subprocess.run(["grype", "db", "status"]).returncode == 0

def scan(sbom_path: str) -> bool:
    """Scan one image's SBOM and push its metrics. Returns True on success."""
    image = image_name(sbom_path)
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", image)  # safe for file names and the Pushgateway URL
    group = {"instance": name}
    registry = CollectorRegistry()
    start = time.perf_counter()
    log.info("Scanning %s", image)

    try:
        report = run_grype(sbom_path)
        matches = json.loads(report)["matches"] or []
    except Exception as e:
        reason = (getattr(e, "stderr", None) or f"{type(e).__name__}: {e}").strip()
        log.error("Scan failed for %s: %s", image, reason)
        add_status(registry, image, 0)
        push_to_gateway(PUSHGATEWAY_URL, "grype", registry, grouping_key=group)
        return False

    (REPORT_DIR / f"{name}.json").write_text(report)
    counts = add_counts(registry, image, matches)
    add_details(registry, image, matches)
    add_status(registry, image, 1)
    gauge(
        registry, 
        "grype_scan_duration_seconds", 
        "Seconds the scan took").labels(image).set(time.perf_counter() - start)
    push_to_gateway(PUSHGATEWAY_URL, "grype", registry, grouping_key=group)  # PUT: replaces all of this image's metrics

    log.info("  ok: %s", ", ".join(f"{s}={n}" for s, n in counts.items() if n) or "no vulnerabilities")
    return True

def main() -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    while True:
        failed = 0
        try:
            sboms = list_sboms()
        except Exception as e:
            log.error("Could not get the image list: %s", e)
            sboms, failed = [], 0
        if not sboms:
            log.warning("No images to scan")
        if sboms and not update_db():
            log.error("No vulnerability database available, not scanning")
            if SCAN_INTERVAL <= 0:
                sys.exit(1)
            log.info("Retrying in %d min", DB_RETRY_WAIT // 60)
            time.sleep(DB_RETRY_WAIT)
            continue
        for sbom in sboms:
            try:
                ok = scan(sbom)
            except Exception as e:
                log.error("Could not push metrics for %s: %s", image_name(sbom), e)
                ok = False
            failed += not ok
        log.info("Cycle done: %d images, %d failed", len(sboms), failed)

        if SCAN_INTERVAL <= 0:
            sys.exit(1 if failed else 0)
        idle()

if __name__ == "__main__":
    main()