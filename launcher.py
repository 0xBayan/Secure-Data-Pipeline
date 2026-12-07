"""One-click launcher for the secure data pipeline.

Stages (steps 4-7 run on first launch, or whenever versions.env / a local image changed):
  1. preflight    - docker, compose, secrets
  2. renovate     - check for new versions -> renovate/output/versions.env
  3. build        - build the local images
  4. pull + scan  - pull third-party images (docker login dhi.io first for DHI), scan every image with a throwaway Grype container, drop CVEs that a DHI's own VEX
                    statements mark "not_affected", write a report, abort on CRITICAL
  5. registry     - (started on every launch) retag + push local images to it
  6. sbom + sign  - sbom-signer: SBOM for every image, sign + verify the registry images
  7. start        - monitoring + pipeline stacks
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

# --------------------------------------------------------------------------- #
# Configuration - adjust to your project
# --------------------------------------------------------------------------- #
BASE_DIR = Path(__file__).resolve().parent

VERSIONS_FILE = BASE_DIR / "renovate" / "output" / "versions.env"
ENV_FILE = BASE_DIR / ".env"
SECRETS_DIR = BASE_DIR / ".secrets"

ROOT_COMPOSE = BASE_DIR / "docker-compose.yml"
MONITORING_COMPOSE = BASE_DIR / "monitoring" / "docker-compose.yml"
SCANNING_COMPOSE = BASE_DIR / "scanning" / "docker-compose.yml"
RENOVATE_COMPOSE = BASE_DIR / "renovate" / "docker-compose.yml"
SBOM_COMPOSE = BASE_DIR / "sbom-signer" / "docker-compose.yml"

# Compose files whose `build:` services (pushed to the registry and signed).
LOCAL_BUILD_COMPOSES = (ROOT_COMPOSE, SCANNING_COMPOSE, RENOVATE_COMPOSE, SBOM_COMPOSE)

# sbom-signer/docker-compose.yml
SBOM_SERVICE = "sbom-signer"
REGISTRY_SERVICE = "registry"
SOCKET_PROXY_SERVICE = "docker-socket-proxy"
SBOM_DIR = BASE_DIR / "sbom-signer" / "sbom-output"   # holds <image>/sbom.syft.json + report.json
SBOM_FILE = "sbom.syft.json"

# Must match LOCAL_REGISTRY in sbom_signer.py: it only signs tags that start with this host.
REGISTRY = "localhost:5000"
REGISTRY_URL = "http://127.0.0.1:5000/v2/"             # health check, from the host

REPORT_DIR = BASE_DIR / "reports"
STATE_FILE = BASE_DIR / ".launcher_state.json"

# Grype runs in a throwaway container.
# entry to versions.env; otherwise this fallback is used (and a warning is logged).
GRYPE_DEP_NAME = "dhi.io/grype"
GRYPE_FALLBACK_IMAGE = "anchore/grype:latest"
GRYPE_CACHE_VOLUME = "launcher-grype-cache"            # keeps the vulnerability DB between runs

# Docker Hardened Images
DHI_REGISTRY = "dhi.io"
# True  = abort the launch if a DHI's VEX statements can't be fetched.
# False = warn and scan without them
VEX_REQUIRED = False

BLOCKING_SEVERITIES = {"Critical"}                     # abort the launch on these
REPORTED_SEVERITIES = ("Critical", "High")
PULL_RETRIES = 3
REGISTRY_WAIT_SECONDS = 30
SECRETS = [
    "cosign.key",                                                                                                                                 
    "cosign.pub",                                                                                                                              
    "cosign_password",
    "dhi_password",                                                                                                                            
    "dhi_user",                                                                                                                               
    "grafana_admin_password",
    "postgres_superuser_password",
    "redis_acl",                                                                                                                
    "redis_default_password",
    "redis_exporter_password",                                                                                                                     
    "redis_worker_password",
    "redis_generator_password",
    "worker_db_password",
]
# Substrings of `docker pull` errors that retrying cannot fix.
AUTH_ERROR_HINTS = ("unauthorized", "authentication required", "access to the resource is denied", "denied:", "401")

logger = logging.getLogger("launcher")


class StageError(RuntimeError):
    """A stage failed and the launch must stop."""


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def run(cmd: list[str], *, capture: bool = False, check: bool = True,
        cwd: Path | None = None) -> subprocess.CompletedProcess:
    """Run a command. Raises StageError on failure when check=True."""
    logger.debug("$ %s", " ".join(cmd))
    try:
        result = subprocess.run(
            cmd, check=False, text=True, cwd=cwd,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
        )
    except FileNotFoundError as exc:
        raise StageError(f"command not found: {cmd[0]}") from exc
    if check and result.returncode != 0:
        detail = (result.stderr or "").strip()[-500:] if capture else ""
        raise StageError(f"`{' '.join(cmd)}` exited with {result.returncode} {detail}")
    return result


def compose(file: Path, *args: str, capture: bool = False, check: bool = True) -> subprocess.CompletedProcess:
    """docker compose with the project .env and the renovate-generated versions."""
    cmd = ["docker", "compose", "-f", str(file)]
    if ENV_FILE.exists():
        cmd += ["--env-file", str(ENV_FILE)]
    if VERSIONS_FILE.exists():
        cmd += ["--env-file", str(VERSIONS_FILE)]   # !later file wins
    cmd += list(args)
    return run(cmd, capture=capture, check=check, cwd=file.parent)


def file_hash(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


def safe_name(text: str) -> str:
    text = re.sub(r":[^@]*@", "_", text)
    return re.sub(r"[^A-Za-z0-9_.-]", "_", text)


def registry_of(image: str) -> str:
    """Registry host of an image reference (docker.io when none is given)."""
    first = image.split("/", 1)[0]
    if "/" in image and ("." in first or ":" in first or first == "localhost"):
        return first
    return "docker.io"


def is_dhi(image: str) -> bool:
    return registry_of(image) == DHI_REGISTRY


def is_auth_error(stderr: str) -> bool:
    text = stderr.lower()
    return any(hint in text for hint in AUTH_ERROR_HINTS)


def load_state() -> dict:
    try:
        return json.loads(STATE_FILE.read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def save_state(state: dict) -> None:
    STATE_FILE.write_text(json.dumps(state, indent=2))


def image_id(ref: str) -> str:
    return run(["docker", "image", "inspect", "--format", "{{.Id}}", ref],
               capture=True).stdout.strip()

def sbom_folders(image: str) -> list[str]:
    """Folder names sbom_signer.py may have used for an image, most specific first. """
    names = [safe_name(image)]
    if "@" in image:
        names.append(safe_name(image.split("@", 1)[0]))
    return names

def sbom_path(image: str) -> Path:
    """The SBOM file of an image: the first candidate folder that exists.

    When none exists, the last candidate is returned (it does not exist) so callers can
    report it.
    """
    candidates = [SBOM_DIR / name / SBOM_FILE for name in sbom_folders(image)]
    return next((path for path in candidates if path.is_file()), candidates[-1])

# --------------------------------------------------------------------------- #
# versions.env parsing
# --------------------------------------------------------------------------- #
VERSION_PATTERN = re.compile(
    r"# renovate: datasource=(?P<datasource>\S+) depName=(?P<depName>\S+)\r?\n"
    r"[A-Z0-9_]+=(?P<currentValue>[^@\s]+)(@(?P<currentDigest>sha256:[a-f0-9]+))?"
)


def parse_versions(versions_file: Path = VERSIONS_FILE) -> dict[str, str]:
    """{image reference: depName} for every docker entry (tag, plus digest when present)."""
    if not versions_file.exists():
        raise StageError(f"{versions_file} not found - did renovate run?")
    text = versions_file.read_text(encoding="utf-8")
    images: dict[str, str] = {}
    for m in VERSION_PATTERN.finditer(text):
        if m["datasource"] != "docker":
            continue
        ref = f"{m['depName']}:{m['currentValue']}"
        if m["currentDigest"]:
            ref += f"@{m['currentDigest']}"
        images[ref] = m["depName"]        
    if not images:
        raise StageError(f"no images found in {versions_file}")
    return images


def get_images(versions_file: Path = VERSIONS_FILE) -> list[str]:
    return list(parse_versions(versions_file))


def grype_image() -> str:
    pinned = next((ref for ref, dep in parse_versions().items() if dep == GRYPE_DEP_NAME), None)
    if pinned:
        return pinned
    logger.warning("%s is not in versions.env - using unpinned %s", GRYPE_DEP_NAME, GRYPE_FALLBACK_IMAGE)
    return GRYPE_FALLBACK_IMAGE


# --------------------------------------------------------------------------- #
# Stages
# --------------------------------------------------------------------------- #
def preflight() -> None:
    if not shutil.which("docker"):
        raise StageError("docker is not installed or not on PATH")
    run(["docker", "info"], capture=True)            # daemon reachable?
    run(["docker", "compose", "version"], capture=True)
    for compose_file in (ROOT_COMPOSE, MONITORING_COMPOSE, SCANNING_COMPOSE, RENOVATE_COMPOSE, SBOM_COMPOSE):
        if not compose_file.exists():
            raise StageError(f"missing {compose_file}")
    for secret in SECRETS:
        if not (SECRETS_DIR / secret).is_file():
            raise StageError(f"missing secret {SECRETS_DIR / secret}")


def run_renovate() -> bool:
    """Run the renovate container to completion. Returns True if versions.env changed."""
    before = file_hash(VERSIONS_FILE)
    logger.info("Checking for new versions with renovate...")
    # Foreground `up` blocks until the container exits - no need to poll the file.
    compose(RENOVATE_COMPOSE, "up", "--abort-on-container-exit")
    compose(RENOVATE_COMPOSE, "down", check=False)
    after = file_hash(VERSIONS_FILE)
    if after is None:
        raise StageError("renovate finished but produced no versions.env")
    changed = before != after
    logger.info("versions.env %s", "updated" if changed else "unchanged")
    return changed


def local_images() -> list[str]:
    """Image names of every `build:` service in LOCAL_BUILD_COMPOSES."""
    images: set[str] = set()
    for compose_file in LOCAL_BUILD_COMPOSES:
        out = compose(compose_file, "config", "--format", "json", capture=True).stdout
        data = json.loads(out)
        project = data.get("name", compose_file.parent.name)
        for name, service in data.get("services", {}).items():
            if "build" in service:
                images.add(service.get("image") or f"{project}-{name}")
    return sorted(images)


def build_local_images() -> list[str]:
    logger.info("Building local images...")
    for compose_file in LOCAL_BUILD_COMPOSES:
        compose(compose_file, "build")
    images = local_images()
    if not images:
        logger.warning("no `build:` services found - nothing local to sign")
    return images


def fingerprint(local: list[str]) -> str:
    """Changes when versions.env changes or any local image is rebuilt with new content."""
    digest = hashlib.sha256(file_hash(VERSIONS_FILE).encode())
    for image in sorted(local):
        digest.update(image_id(image).encode())
    return digest.hexdigest()


def pull_images(images: list[str]) -> None:
    failed = []
    for image in images:
        for attempt in range(1, PULL_RETRIES + 1):
            logger.info("Pulling %s (attempt %d/%d)", image, attempt, PULL_RETRIES)
            result = run(["docker", "pull", image], capture=True, check=False)
            if result.returncode == 0:
                break
            error = (result.stderr or "").strip()
            if is_auth_error(error):
                # Retrying cannot fix a missing or expired login.
                raise StageError(
                    f"not authorized to pull {image}. "
                    f"Run `docker login {registry_of(image)}` and start the launcher again.\n"
                    f"  {error[-300:]}")
            logger.warning("pull failed: %s", error[-200:])
            time.sleep(2 * attempt)
        else:
            failed.append(image)
    if failed:
        raise StageError("could not pull: " + ", ".join(failed))


# ----- VEX (Docker Hardened Images) -------------------------------------------
def vex_tooling_ready(images: list[str]) -> bool:
    """True when DHI images are present and `docker scout` can fetch their VEX statements."""
    if not any(is_dhi(i) for i in images):
        return False
    if run(["docker", "scout", "version"], capture=True, check=False).returncode == 0:
        return True
    message = ("Docker Scout CLI (>= 1.18.3) not found: VEX statements of DHI images "
               "cannot be fetched, so CVEs they mark not-affected will still be reported")
    if VEX_REQUIRED:
        raise StageError(message)
    logger.warning(message)
    return False


def fetch_vex(image: str) -> Path | None:
    """Download the VEX document of one DHI image. Needs `docker login dhi.io`, and network
    access to registry.scout.docker.com. Returns None when it can't be fetched."""
    vex_dir = REPORT_DIR / "vex"
    vex_dir.mkdir(parents=True, exist_ok=True)
    target = vex_dir / f"{safe_name(image)}.json"
    # `registry://` makes Scout look at the registry copy even though the image exists locally.
    result = run(["docker", "scout", "vex", "get", f"registry://{image}", "--output", str(target)], capture=True, check=False)
    if result.returncode == 0 and target.is_file():
        return target
    message = f"could not fetch VEX for {image}: {(result.stderr or '').strip()[-200:]}"
    if VEX_REQUIRED:
        raise StageError(message)
    logger.warning("%s - scanning without it", message)
    return None


def load_vex_ids(path: Path) -> frozenset[str]:
    """Vulnerability ids that an OpenVEX document marks as `not_affected` (upper-cased)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise StageError(f"unreadable VEX file {path}") from exc
    ids: set[str] = set()
    for statement in data.get("statements") or []:
        if statement.get("status") != "not_affected":
            continue
        vuln = statement.get("vulnerability") or {}
        # OpenVEX v0.2 uses an object; some earlier drafts used a plain string.
        names = [vuln] if isinstance(vuln, str) else [vuln.get("name"), *(vuln.get("aliases") or [])]
        ids.update(n.upper() for n in names if n)
    return frozenset(ids)


# ----- Grype: one throwaway container per scan --------------------------------
def _grype_run(image: str, mounts: list[str], env: dict[str, str], args: list[str]) -> list[str]:
    cmd = [
        "docker", "run", "--rm", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "-v", f"{GRYPE_CACHE_VOLUME}:/cache", 
        "-e", "GRYPE_DB_CACHE_DIR=/cache", 
        "--user", "0:0",
        ]
    for mount in mounts:
        cmd += ["-v", mount]
    for key, value in env.items():
        cmd += ["-e", f"{key}={value}"]
    return cmd + [image, *args]


def scan_images(images: list[str]) -> tuple[dict[str, list[dict]], dict[str, list[dict]]]:
    """Scan the Syft SBOM of each image with Grype."""
    missing = [image for image in images if not sbom_path(image).is_file()]
    if missing:
        tried = "\n  ".join(f"{image}  ->  {' or '.join(sbom_folders(image))}" for image in missing)
        raise StageError(f"no SBOM found in {SBOM_DIR} for {len(missing)} image(s); looked for these "
                         f"folders:\n  {tried}\n"
                         "Compare with the folder names there. Two references to the same image id "
                         "share one SBOM, named after one tag.")

    grype = grype_image()
    logger.info("Updating the Grype vulnerability database (%s)...", grype)
    run(_grype_run(grype, [], {}, ["db", "update"]))

    raw_dir = REPORT_DIR / "grype"
    raw_dir.mkdir(parents=True, exist_ok=True)
    vex_ready = vex_tooling_ready(images)
    findings: dict[str, list[dict]] = {}
    suppressed: dict[str, list[dict]] = {}

    for image in images:
        logger.info("Scanning the SBOM of %s", image)
        in_container = "/sboms/" + sbom_path(image).relative_to(SBOM_DIR).as_posix()
        result = run(
            _grype_run(grype, [f"{SBOM_DIR}:/sboms:ro"], {"GRYPE_DB_AUTO_UPDATE": "false"},
                       [f"sbom:{in_container}", "-o", "json", "-q"]),
            capture=True,
        )
        (raw_dir / f"{safe_name(image)}.json").write_text(result.stdout, encoding="utf-8")

        vex_ids: frozenset[str] = frozenset()
        if vex_ready and is_dhi(image):
            vex_file = fetch_vex(image)
            if vex_file:
                vex_ids = load_vex_ids(vex_file)
        findings[image], suppressed[image] = parse_grype(result.stdout, image, vex_ids)
        if suppressed[image]:
            logger.info("  %d finding(s) suppressed by the image's VEX statements", len(suppressed[image]))
    return findings, suppressed


def parse_grype(output: str, image: str, vex_not_affected: frozenset[str] = frozenset()) -> tuple[list[dict], list[dict]]:
    """Split Grype's Critical/High matches into (findings, suppressed-by-VEX)."""
    try:
        matches = json.loads(output).get("matches") or []
    except json.JSONDecodeError as exc:
        raise StageError(f"Grype returned invalid JSON for {image}") from exc
    findings: list[dict] = []
    suppressed: list[dict] = []
    for m in matches:
        vuln = m["vulnerability"]
        if vuln["severity"] not in REPORTED_SEVERITIES:
            continue
        row = {
            "id": vuln["id"],
            "severity": vuln["severity"],
            "package": m["artifact"]["name"],
            "installed": m["artifact"]["version"],
            "fixed_in": ", ".join(vuln.get("fix", {}).get("versions") or []) or "-",
        }
        # A CVE may be listed under an alias (GHSA-..., CVE-...) - check all known ids.
        ids = {vuln["id"].upper(), *(r["id"].upper() for r in m.get("relatedVulnerabilities") or [])}
        (suppressed if ids & vex_not_affected else findings).append(row)
    return findings, suppressed


def write_report(findings: dict[str, list[dict]], suppressed: dict[str, list[dict]] | None = None) -> Path:
    suppressed = suppressed or {}
    REPORT_DIR.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    path = REPORT_DIR / f"vulnerability-report-{stamp}.md"
    order = {s: i for i, s in enumerate(REPORTED_SEVERITIES)}
    count = lambda fs, sev: sum(f["severity"] == sev for f in fs) 
    all_findings = [f for fs in findings.values() for f in fs]
    total_suppressed = sum(len(fs) for fs in suppressed.values())
    lines = [f"# Vulnerability report - {stamp}", "",
             f"**Critical: {count(all_findings, 'Critical')} | High: {count(all_findings, 'High')}**"
             f" across {len(findings)} images "
             f"({total_suppressed} more suppressed by DHI VEX statements)", "",
             "| Image | Critical | High | Suppressed (VEX) |", "|---|---|---|---|"]
    for name, fs in findings.items():
        lines.append(f"| {name} | {count(fs, 'Critical')} | {count(fs, 'High')} "
                     f"| {len(suppressed.get(name, []))} |")
    for name, fs in findings.items():
        if not fs:
            continue
        lines += ["", f"## {name}", "",
                  "| Severity | CVE | Package | Installed | Fixed in |", "|---|---|---|---|---|"]
        for f in sorted(fs, key=lambda x: order[x["severity"]]):
            lines.append(f"| {f['severity']} | {f['id']} | {f['package']} | "
                         f"{f['installed']} | {f['fixed_in']} |")
    if total_suppressed:
        lines += ["", "## Suppressed by VEX (not_affected)", "",
                  "Declared not exploitable by the image publisher's VEX statements "
                  "(the launcher does not verify their signature). "
                  "Listed here so the filtering can be reviewed.", "",
                  "| Image | Severity | CVE | Package |", "|---|---|---|---|"]
        for name, fs in suppressed.items():
            for f in sorted(fs, key=lambda x: order[x["severity"]]):
                lines.append(f"| {name} | {f['severity']} | {f['id']} | {f['package']} |")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def gate(findings: dict[str, list[dict]], suppressed: dict[str, list[dict]], allow_vulns: bool) -> None:
    report = write_report(findings, suppressed)
    logger.info("Report written to %s", report)
    blocking = [f for fs in findings.values() for f in fs if f["severity"] in BLOCKING_SEVERITIES]
    highs = sum(f["severity"] == "High" for fs in findings.values() for f in fs)
    if highs:
        logger.warning("%d HIGH vulnerabilities found (see report)", highs)
    if blocking and not allow_vulns:
        raise StageError(f"{len(blocking)} blocking vulnerabilities - launch aborted (rerun with --allow-vulns to override)")
    if blocking:
        logger.warning("%d blocking vulnerabilities ignored (--allow-vulns)", len(blocking))


# ----- Local registry ---------------------------------------------------------
def start_registry() -> None:
    logger.info("Starting the local registry...")
    compose(SBOM_COMPOSE, "up", "-d", REGISTRY_SERVICE)
    deadline = time.monotonic() + REGISTRY_WAIT_SECONDS
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(REGISTRY_URL, timeout=2) as response:
                if response.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            time.sleep(1)
    raise StageError(f"registry did not answer on {REGISTRY_URL} within {REGISTRY_WAIT_SECONDS}s")


def registry_ref(image: str) -> str:
    """localhost:5000/<name>:<tag> - the only prefix sbom_signer.py will sign."""
    if image.startswith(f"{REGISTRY}/"):
        return image
    name = image.rsplit("/", 1)[-1]          # drop any other registry / namespace
    return f"{REGISTRY}/{name if ':' in name else name + ':latest'}"


def push_local_images(images: list[str]) -> list[str]:
    """Retag (if needed) and push local images. Returns the registry references."""
    pushed = []
    for image in images:
        target = registry_ref(image)
        if target != image:
            run(["docker", "tag", image, target])
            logger.info("Tagged %s -> %s (set `image: %s` in your compose file to run the signed copy)", image, target, target)
        logger.info("Pushing %s", target)
        run(["docker", "push", target])
        pushed.append(target)
    return pushed


# ----- SBOM + signing (existing sbom-signer service) ---------------------------
def check_signer_report(report_file: Path, step: str, pushed: list[str] = ()) -> list[str]:
    """Problems found in sbom-signer's report.json after one step ("sbom" or "sign").

    Each run overwrites report.json and marks the step it did not run as "skipped", so only
    the fields of the step that just ran are checked. Empty list = all good.
    """
    if not report_file.is_file():
        return [f"{report_file} was not written"]
    report = json.loads(report_file.read_text())
    if step not in report.get("steps", ["sbom", "sign"]):      # old reports had no "steps"
        return [f"{report_file} does not cover the {step} step (steps: {report.get('steps')})"]
    results = {r["image"]: r for r in report["images"]}

    if step == "sbom":
        return [f"SBOM failed: {name}" for name, r in results.items() if r["sbom"] != "ok"]

    # step == "sign": a failed signature or verification anywhere is a problem, and every image
    # we just pushed must be signed and verified (images that were never pushed are only skipped)
    problems: dict[str, str] = {}              # one message per image
    for name, r in results.items():
        if "failed" in (r["sign"], r["verify"]):
            problems[name] = f"{name}: sign={r['sign']} verify={r['verify']}"
    for ref in pushed:
        r = results.get(ref)
        if r is None:
            problems[ref] = f"not processed by sbom-signer: {ref}"
        elif ref not in problems and (r["sign"] != "ok" or r["verify"] != "ok"):
            problems[ref] = f"{ref}: sign={r['sign']} verify={r['verify']} {r.get('note', '')}".strip()
    return list(problems.values())


def _run_signer_step(step: str, pushed: list[str]) -> None:
    """One run of the sbom-signer service with --sbom or --sign, then check its report."""
    report_file = SBOM_DIR / "report.json"
    SBOM_DIR.mkdir(parents=True, exist_ok=True)
    report_file.unlink(missing_ok=True)       # a crash must not leave the previous step's report to be read
    try:
        # -T: no TTY, so it also works when started from a shortcut or a scheduler.
        result = compose(SBOM_COMPOSE, "run", "--rm", "-T", SBOM_SERVICE, f"--{step}", check=False)
    finally:
        # `run` starts its dependencies and leaves them up; the registry stays, the
        # Docker API proxy has no reason to keep running.
        compose(SBOM_COMPOSE, "stop", SOCKET_PROXY_SERVICE, check=False)
    problems = check_signer_report(report_file, step, pushed)
    if problems:
        raise StageError(f"sbom-signer --{step} reported problems:\n  " + "\n  ".join(problems))
    if result.returncode != 0:
        raise StageError(f"sbom-signer --{step} exited with {result.returncode} (see {SBOM_DIR}/*/*.log)")


def generate_sboms() -> None:
    logger.info("Generating SBOMs for every image...")
    _run_signer_step("sbom", [])


def sign_images(pushed: list[str]) -> None:
    logger.info("Signing and verifying the registry images...")
    _run_signer_step("sign", pushed)


def start_stack() -> None:
    # !Order important
    logger.info("Starting pipeline stack...")
    compose(ROOT_COMPOSE, "up", "-d")
    logger.info("Starting monitoring stack...")
    compose(MONITORING_COMPOSE, "up", "-d")
    logger.info("Starting Grype scanner...")
    compose(SCANNING_COMPOSE, "up", "-d")


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def main() -> int:
    parser = argparse.ArgumentParser(description="Secure pipeline launcher")
    parser.add_argument("--force", action="store_true", help="re-run all checks even if nothing changed")
    parser.add_argument("--skip-renovate", action="store_true", help="don't check for new versions")
    parser.add_argument("--allow-vulns", action="store_true", help="start even with blocking vulnerabilities")
    parser.add_argument("--no-start", action="store_true", help="run checks only, don't start the stack")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(name)s %(levelname)-7s %(message)s", 
        datefmt="%H:%M:%S"
        )

    try:
        preflight()
        if not args.skip_renovate:
            run_renovate()

        local = build_local_images()
        state = load_state()
        current = fingerprint(local)

        # Always make sure the registry is up (no-op when it already runs): the stack may
        # read from it, and the signing stage needs it.
        start_registry()

        if args.force or state.get("verified_fingerprint") != current:
            third_party = get_images()
            pull_images(third_party)
            generate_sboms()
            findings, suppressed = scan_images(third_party + local)
            gate(findings, suppressed, args.allow_vulns)
            pushed = push_local_images(local)
            sign_images(pushed)
            state["verified_fingerprint"] = current
            save_state(state)
        else:
            logger.info("Nothing changed since the last verified launch - skipping scan and signing")

        if not args.no_start:
            start_stack()
        logger.info("Done.")
        return 0
    except StageError as exc:
        logger.error("%s", exc)
        return 1
    except KeyboardInterrupt:
        logger.error("interrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())