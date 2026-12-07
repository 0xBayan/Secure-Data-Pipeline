#!/usr/bin/env python3
"""SBOM + signing for the images on the Docker host.

Steps (pick with flags):
  --sbom   generate the SBOM of every image
  --sign   sign + verify the images of our registry (needs the cosign keys, not the SBOMs)
"""
import argparse
import json
import logging
import os
import re
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# -------------------------- Config ---------------------------------------
DOCKER_HOST = os.getenv("DOCKER_HOST", "tcp://docker-socket-proxy:2375")  # also read by syft itself
OUTPUT_DIR = Path(os.getenv("OUTPUT_DIR", "/output"))
LOCAL_REGISTRY = os.getenv("LOCAL_REGISTRY", "localhost:5000")  # our registry, as Docker names our images (what you `docker push` to)
LOCAL_REGISTRY_INTERNAL = os.getenv("LOCAL_REGISTRY_INTERNAL", "registry:5000")  # same registry, as seen from this container
REGISTRY_INSECURE = os.getenv("REGISTRY_INSECURE", "true").lower() == "true"  # local registry speaks plain HTTP (no TLS)
COSIGN_KEY = os.getenv("COSIGN_KEY", "/run/secrets/cosign_key")
COSIGN_PUB = os.getenv("COSIGN_PUB", "/run/secrets/cosign_pub")  # used to verify our own signatures
COSIGN_PASSWORD_FILE = os.getenv("COSIGN_PASSWORD_FILE", "/run/secrets/cosign_password")  # used when COSIGN_PASSWORD is not set
SIGN_TLOG = os.getenv("SIGN_TLOG", "false").lower() == "true"  # false = offline signing, nothing sent to the public Rekor log
# syft-json is Syft's native format and the one Grype reads with the most detail (`grype sbom:<dir>/sbom.syft.json`).
# Other formats (spdx-json, cyclonedx-json) can be added here, comma-separated.
SBOM_FORMATS = [f.strip() for f in os.getenv("SBOM_FORMATS", "syft-json").split(",") if f.strip()]
CMD_TIMEOUT = int(os.getenv("CMD_TIMEOUT", "600"))  # seconds before one syft/cosign run is killed
RUN_INTERVAL = int(os.getenv("RUN_INTERVAL", "0"))  # seconds between runs; 0 = run once and exit
SIGNING_CONFIG = Path("/tmp/offline-signing-config.json")  # created at start-up when SIGN_TLOG=false

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger("sbom-signer")
# -------------------------- Helpers ---------------------------------------
def reason(e: Exception) -> str:
    """Readable failure reason: the command's stderr when there is one."""
    stderr = getattr(e, "stderr", None)
    if isinstance(stderr, bytes):
        stderr = stderr.decode(errors="replace")
    return (stderr or f"{type(e).__name__}: {e}").strip()

def last_line(text: str) -> str:
    lines = text.splitlines()
    return lines[-1] if lines else ""

def signing_env() -> dict:
    """Environment for `cosign sign`: the key password comes from the secret file unless COSIGN_PASSWORD is already set."""
    env = os.environ.copy()
    if "COSIGN_PASSWORD" not in env and Path(COSIGN_PASSWORD_FILE).is_file():
        env["COSIGN_PASSWORD"] = Path(COSIGN_PASSWORD_FILE).read_text(encoding="utf-8-sig").rstrip("\r\n")
    return env

def run(cmd: list[str], log_file: Path, env: dict | None = None) -> str:
    """Run a command, save its stderr (or the failure reason) to log_file, return stdout. Raises on failure."""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=CMD_TIMEOUT, env=env)
    except Exception as e:
        log_file.write_text(reason(e))
        raise
    log_file.write_text(result.stderr)
    return result.stdout

def attempt(image: str, step: str, func, *args) -> bool:
    """Run one step; log and swallow any failure so the next image still gets processed."""
    try:
        func(*args)
        return True
    except Exception as e:
        log.error("[%s] %s failed: %s", image, step, last_line(reason(e)))
        return False

def quietly(func, *args) -> bool:
    """Like attempt() but silent: used for 'is it already signed?' checks."""
    try:
        func(*args)
        return True
    except Exception:
        return False

def idle() -> None:
    log.info("Idle: next run in %d min", RUN_INTERVAL // 60)
    time.sleep(RUN_INTERVAL)
# -------------------------- Images ---------------------------------------
def is_ours(tag: str) -> bool:
    return tag.startswith(f"{LOCAL_REGISTRY}/")

def list_images() -> list[dict]:
    """Every tagged image on the Docker host (via the socket proxy): one entry per image, classified by origin."""
    api = DOCKER_HOST.replace("tcp://", "http://", 1)
    with urllib.request.urlopen(f"{api}/images/json", timeout=20) as response:
        listing = json.load(response)

    images = []
    for img in listing:
        tags = [t for t in img.get("RepoTags") or [] if t != "<none>:<none>"]
        if not tags:
            continue
        digests = img.get("RepoDigests") or []

        def digest_for(tag: str) -> str | None:
            repo = tag.rsplit(":", 1)[0]  # only a digest from the same repository is usable
            return next((d for d in digests if d.split("@")[0] == repo), None)

        # prefer our own tag, then a tag that has a registry digest
        tag = sorted(tags, key=lambda t: (not is_ours(t), digest_for(t) is None, t))[0]
        images.append({"tag": tag, "digest": digest_for(tag), "origin": "internal" if is_ours(tag) else "other"})

    log.info("Docker returned %d image(s), %d tagged", len(listing), len(images))
    return sorted(images, key=lambda i: i["tag"])
# -------------------------- Syft / Cosign ---------------------------------------
def prepare_offline_signing() -> None:
    """Create a signing config without transparency log, so signing needs no internet."""
    SIGNING_CONFIG.unlink(missing_ok=True)
    run(["cosign", "signing-config", "create", "--out", str(SIGNING_CONFIG)], Path("/tmp/signing-config.log"))

def registry_flags() -> list[str]:
    return ["--allow-http-registry"] if REGISTRY_INSECURE else []  # NOT --allow-insecure-registry: that one is only about TLS certificates

def internal_ref(digest: str) -> str:
    """Digest reference as this container reaches the registry (localhost:5000 -> registry:5000)."""
    return digest.replace(LOCAL_REGISTRY, LOCAL_REGISTRY_INTERNAL, 1)

def generate_sbom(tag: str, out_dir: Path) -> None:
    """One file per format, e.g. sbom.syft.json (for Grype), sbom.spdx.json, sbom.cyclonedx.json."""
    cmd = ["syft", f"docker:{tag}", "-q"]
    for fmt in SBOM_FORMATS:
        cmd += ["-o", f"{fmt}={out_dir / ('sbom.' + fmt.replace('-json', '.json'))}"]
    run(cmd, out_dir / "syft.log")

def sign_image(ref: str, out_dir: Path) -> None:
    flags = [*registry_flags(), *([] if SIGN_TLOG else ["--signing-config", str(SIGNING_CONFIG)])]
    run(["cosign", "sign", "--key", COSIGN_KEY, "--yes", *flags, ref], out_dir / "cosign-sign.log", env=signing_env())

def verify_ours(ref: str, out_dir: Path) -> None:
    flags = [*registry_flags(), *([] if SIGN_TLOG else ["--insecure-ignore-tlog"])]
    output = run(["cosign", "verify", "--key", COSIGN_PUB, *flags, ref], out_dir / "cosign-verify.log")
    (out_dir / "cosign-verify.json").write_text(output)
# -------------------------- Processing ---------------------------------------
def handle_internal(result: dict, out_dir: Path, can_verify: bool) -> None:
    tag, digest = result["image"], result["digest"]
    if not digest:
        result["sign"] = "skipped"
        result["note"] = f"not pushed yet: run `docker push {tag}`"
        log.warning("[%s] %s", tag, result["note"])
        return
    ref = internal_ref(digest)
    if can_verify and quietly(verify_ours, ref, out_dir):
        result.update(sign="ok", verify="ok", note="already signed")
        return
    result["sign"] = "ok" if attempt(tag, "signing", sign_image, ref, out_dir) else "failed"
    if result["sign"] == "ok" and can_verify:
        result["verify"] = "ok" if attempt(tag, "verification", verify_ours, ref, out_dir) else "failed"

def process(image: dict, can_verify: bool, do_sbom: bool = True, do_sign: bool = True) -> dict:
    tag = image["tag"]
    out_dir = OUTPUT_DIR / re.sub(r"[^A-Za-z0-9_.-]", "_", tag)  # safe for file names
    out_dir.mkdir(parents=True, exist_ok=True)
    # "skipped" = that step was not asked for in this run (a step that ran is "ok" or "failed")
    result = {"image": tag, "origin": image["origin"], "digest": image["digest"],
              "sbom": "skipped", "sign": "n/a", "verify": "skipped"}
    log.info("Processing %s (%s)", tag, image["origin"])

    if do_sbom:
        result["sbom"] = "ok" if attempt(tag, "SBOM", generate_sbom, tag, out_dir) else "failed"
    if image["origin"] == "internal":
        if do_sign:
            handle_internal(result, out_dir, can_verify)
        else:
            result["sign"] = "skipped"
    return result

def run_once(can_verify: bool, do_sbom: bool = True, do_sign: bool = True) -> int:
    """One full pass over the images. Returns the number of failures."""
    try:
        images = list_images()
    except Exception as e:
        log.error("Could not get the image list: %s", e)
        return 1
    if not do_sbom:
        images = [i for i in images if i["origin"] == "internal"]  # signing only concerns our images
        if not images:
            log.error("No images from our registry (%s) to sign", LOCAL_REGISTRY)
            return 1
    elif not images:
        log.error("No tagged images found on the Docker host")
        return 1

    results = [process(image, can_verify, do_sbom, do_sign) for image in images]
    steps = [name for name, on in (("sbom", do_sbom), ("sign", do_sign)) if on]
    report = {"generated_at": datetime.now(timezone.utc).isoformat(), "steps": steps, "images": results}
    (OUTPUT_DIR / "report.json").write_text(json.dumps(report, indent=2))

    failed = [r["image"] for r in results if "failed" in (r["sbom"], r["sign"], r["verify"])]
    ours = sum(r["origin"] == "internal" for r in results)
    log.info("Cycle done: %d images (%d ours, %d other), %d failed", len(results), ours, len(results) - ours, len(failed))
    for name in failed:
        log.error("  failed: %s", name)
    return len(failed)

def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SBOM generation and image signing")
    parser.add_argument("--sbom", action="store_true", help="generate an SBOM for every image on the Docker host")
    parser.add_argument("--sign", action="store_true", help="sign and verify the images of our registry")
    args = parser.parse_args(argv)
    if not (args.sbom or args.sign):
        args.sbom = args.sign = True  # no flag: do both, as before
    return args

def main() -> None:
    args = parse_args()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    can_verify = False
    if args.sign:  # the keys and the signing setup are only needed for signing
        if not Path(COSIGN_KEY).is_file():
            log.error("Cosign private key not found at %s", COSIGN_KEY)
            sys.exit(2)
        can_verify = Path(COSIGN_PUB).is_file()
        if not can_verify:
            log.warning("Cosign public key not found at %s: our signatures will not be verified", COSIGN_PUB)
        try:
            if not SIGN_TLOG:
                prepare_offline_signing()
        except Exception as e:
            log.error("Setup failed: %s", reason(e))
            sys.exit(2)
    log.info("Steps: %s", ", ".join(s for s, on in (("sbom", args.sbom), ("sign", args.sign)) if on))

    while True:
        failed = run_once(can_verify, args.sbom, args.sign)
        if RUN_INTERVAL <= 0:
            sys.exit(1 if failed else 0)
        idle()

if __name__ == "__main__":
    main()