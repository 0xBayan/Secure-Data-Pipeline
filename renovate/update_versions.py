#!/usr/bin/env python3
"""Check versions.env with Renovate and write an updated copy.

Reads   $REPO_DIR/versions.env    (your project, mounted read-only)
Writes  $OUTPUT_DIR/versions.env  (updated copy; original is never touched)

Lines look like   POSTGRES_TAG=16.4@sha256:<digest>   (the @sha256 part is added by this script).

Images from Docker Hub need no login:      # renovate: datasource=docker depName=postgres
Docker Hardened Images (dhi.io) need one:   # renovate: datasource=docker depName=dhi.io/postgres
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(os.environ.get("REPO_DIR", "/repo"))
OUTPUT = Path(os.environ.get("OUTPUT_DIR", "/output"))
ENV_FILE = os.environ.get("ENV_FILE", "versions.env")
ALLOW_MAJOR = os.environ.get("ALLOW_MAJOR", "false").lower() == "true"
DHI_HOST = os.environ.get("DHI_HOST", "dhi.io")
REPORT = Path("/tmp/renovate-report.json")


def secret(name):
    """Value of $NAME, or the contents of the file named in $NAME_FILE (for Docker secrets)."""
    value = os.environ.get(name)
    path = os.environ.get(f"{name}_FILE")
    if not value and path and Path(path).is_file():
        value = Path(path).read_text(encoding="utf-8-sig").strip()
    return value or None


def host_rules():
    """Login for the Docker Hardened Images registry. Docker Hub images need no rule."""
    user, password = secret("DHI_USER"), secret("DHI_PASSWORD")
    if user and password:
        return [{"matchHost": DHI_HOST, "hostType": "docker", "username": user, "password": password}]
    return []

# Tells Renovate how to read the annotated lines in versions.env:
#   # renovate: datasource=docker depName=postgres
#   POSTGRES_TAG=16.4@sha256:<digest>
# Renovate only extracts and looks up here (local mode never writes files); this script writes the result,
RENOVATE_CONFIG = {
    "enabledManagers": ["custom.regex"],
    "packageRules": [
        {"matchDatasources": ["docker"], "pinDigests": True}
    ],
    "customManagers": [
        {
            "customType": "regex",
            "managerFilePatterns": [f"/(^|/){re.escape(ENV_FILE)}$/"],
            "matchStrings": [
                r"# renovate: datasource=(?<datasource>\S+) depName=(?<depName>\S+)\r?\n"
                r"[A-Z0-9_]+=(?<currentValue>[^@\s]+)(@(?<currentDigest>sha256:[a-f0-9]+))?"
            ],
        }
    ],
}


def run_renovate():
    """Run Renovate in local mode; it only reads files and writes a JSON report."""
    env = dict(os.environ)
    env["RENOVATE_CONFIG"] = json.dumps({**RENOVATE_CONFIG, "hostRules": host_rules()})
    env.setdefault("LOG_LEVEL", "warn")
    subprocess.run(
        ["renovate", "--platform=local", "--report-type=file", f"--report-path={REPORT}"],
        cwd=REPO,
        env=env,
        check=True,
    )


def find_files(node):
    """Yield every package-file entry (it has 'packageFile' and 'deps') in the report."""
    if isinstance(node, dict):
        if "packageFile" in node and "deps" in node:
            yield node
        for value in node.values():
            yield from find_files(value)
    elif isinstance(node, list):
        for item in node:
            yield from find_files(item)


def pick_update(dep: dict):
    """Choose the new (tag, digest) for one dependency, or None.

    A new minor/patch version (major only if allowed) wins. Otherwise, if the tag stays the same but Renovate
    has a digest to add ("pinDigest") or refresh ("digest"), keep the tag and use that digest.
    """
    current = dep["currentValue"]
    by_type = {u.get("updateType"): u for u in dep.get("updates", [])}
    wanted = ["major", "minor", "patch"] if ALLOW_MAJOR else ["minor", "patch"]
    for kind in wanted:
        if kind in by_type:
            update = by_type[kind]
            return update["newValue"], update.get("newDigest")
    if "major" in by_type:
        print(f"  skipped major update to {by_type['major']['newValue']} (set ALLOW_MAJOR=true to accept)")
    for kind in ("digest", "pinDigest"):
        if kind in by_type and by_type[kind].get("newDigest"):
            return by_type[kind].get("newValue") or current, by_type[kind]["newDigest"]
    return None

def collect_updates(report):
    """Return {(image, current_tag): (new_tag, new_digest)} for everything that has an update."""
    result = {}
    for file in find_files(report):
        if not file["packageFile"].endswith(ENV_FILE):
            continue
        for dep in file["deps"]:
            if "currentValue" not in dep:
                continue
            new = pick_update(dep)
            if new:
                result[(dep["depName"], dep["currentValue"])] = new
    return result

def apply_updates(lines, updates):
    """Rewrite the value line under each '# renovate:' comment as VAR=tag@digest when an update exists."""
    changed = 0
    for i, line in enumerate(lines[:-1]):
        match = re.match(r"# renovate: .*depName=(\S+)", line)
        if not match:
            continue
        var, _, value = lines[i + 1].partition("=")
        old = value.strip()
        current = old.split("@", 1)[0]
        update = updates.get((match.group(1), current))
        if not update:
            continue
        new_tag, new_digest = update
        if new_tag != current and not new_digest:
            print(f"  {var}: no digest found for {new_tag}, writing the tag only")
        new = new_tag + (f"@{new_digest}" if new_digest else "")
        if new != old:
            print(f"  {var}: {old} -> {new}")
            lines[i + 1] = f"{var}={new}"
            changed += 1
    return changed


def main():
    source = REPO / ENV_FILE
    if not source.exists():
        sys.exit(f"ERROR: {source} not found. Mount your project folder at {REPO}.")

    if f"depName={DHI_HOST}/" in source.read_text() and not host_rules():
        sys.exit(f"ERROR: {ENV_FILE} has {DHI_HOST} images but DHI_USER / DHI_PASSWORD are not set.")

    print("Running Renovate...")
    run_renovate()
    if not REPORT.exists():
        sys.exit("ERROR: Renovate did not produce a report. Re-run with LOG_LEVEL=debug.")
    updates = collect_updates(json.loads(REPORT.read_text()))
    lines = source.read_text().splitlines()

    print("Updates:")
    changed = apply_updates(lines, updates)
    if not changed:
        print("  none, everything is up to date")

    OUTPUT.mkdir(parents=True, exist_ok=True)
    target = OUTPUT / ENV_FILE
    target.write_text("\n".join(lines) + "\n")
    print(f"\nWrote {target} ({changed} change(s))")


if __name__ == "__main__":
    main()
