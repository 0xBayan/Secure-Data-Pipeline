# Secure Data Pipeline

> A sensor data pipeline built with **Docker security best practices**: hardened containers, isolated networks, a verified supply chain and full observability. It runs fully local, with no CI service.

## Why this project

- **Least privilege:** non-root users (a few documented root exceptions), all capabilities dropped, read-only filesystems, per-service credentials.
- **Network isolation:** services only reach the peers they need, over internal networks.
- **Trusted images:** Docker Hardened Images (DHI) pinned by digest, an SBOM for every image, local images signed with Cosign, everything scanned with Grype before launch.
- **Visibility:** metrics, logs and vulnerability results in four Grafana dashboards.

## Architecture

![Architecture diagram](images/docker-secure-data-pipeline.png)

| Stage | What it does |
|---|---|
| **Data Pipeline** | Simulated sensors → Redis Stream → worker cleans the data → PostgreSQL |
| **Monitoring** | Prometheus metrics and Loki logs shown in Grafana |
| **Scanning** | Grype scans the SBOMs periodically and pushes results as metrics |
| **Supply chain** | Local registry, Syft SBOMs and Cosign signatures (`sbom-signer`) |
| **Launcher** | Host script that updates, builds, scans, signs and starts everything |

## OWASP Docker Security Cheat Sheet mapping

Based on the [OWASP Docker Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html).

| Recommendation | How it is applied |
|---|---|
| Don't expose the Docker socket | Only read-only **socket proxies** get the socket (`:ro`). The monitoring proxy uses `POST=0` and only the sections cAdvisor and Alloy need; the `sbom-signer` proxy allows only `IMAGES=1` and is stopped after each launcher step |
| Run as non-root | Images use `65532` (generator, worker, sbom-signer, renovate-updater) or `1001` (Grype scanner); `pushgateway` uses `65534`; Postgres, Redis, Prometheus and Grafana use their DHI default user. **Root exceptions:** `socket-proxy`, `cadvisor`, `loki`, `alloy`, and the launcher's throwaway Grype container |
| Limit capabilities | `cap_drop: [ALL]` on the pipeline, monitoring and scanning stacks. `cap_add: [DAC_OVERRIDE]` only on `loki` and `alloy` |
| Prevent privilege escalation | `no-new-privileges:true` on the same services |
| Network segmentation | Internal networks `queue`, `db`, `monitoring`, `scanning`. Only `frontend` (Prometheus, Grafana) publishes ports, on `127.0.0.1`; the registry is also bound to `127.0.0.1:5000` |
| Limit resources | `pids_limit` and `ulimits` on hardened services; `cpus`/`mem_limit` on most application services; Redis `maxmemory`/`maxclients`; Postgres `max_connections` |
| Read-only filesystem | `read_only: true` with `tmpfs`; writable volumes only where data must persist |
| Scan images | Syft SBOMs + Grype gate with VEX in the launcher, then periodic scans |
| Keep images updated | Renovate updates `versions.env`; images pinned by digest, mostly DHI (not DHI: `docker-socket-proxy`, cAdvisor, `redis_exporter`) |
| Use secrets | Docker secrets (`./.secrets/*`) read from files, never plain env values |
| Logging | `json-file` with rotation; central logs via Alloy → Loki |
| seccomp / AppArmor, rootless | Not touched, Docker defaults |

## Requirements

- Docker Desktop `4.90.0`, Docker Engine `29.7.2`, Compose `v5.5.1` (developed on Windows)
- Python 3.15 for the launcher (standard library only; older versions untested)
- `docker login dhi.io` once, with your Docker account
- *(Optional)* Docker Scout CLI **1.18.3+**, to download VEX statements of DHI images
- Cosign, to generate the signing key pair once (can run from a container)
- Free ports on `127.0.0.1`: `5000` (registry), `3000` (Grafana), `9090` (Prometheus)

## Quick start

Run from the repository root. Commands are for bash; in PowerShell use a backtick instead of `\` and `${PWD}` instead of `$PWD`.

```bash
git clone https://github.com/0xBayan/Secure-Data-Pipeline.git
cd Secure-Data-Pipeline

# 1. Secrets: one file per secret in .secrets/
#    dhi_user, dhi_password, grafana_admin_password, postgres_superuser_password,
#    worker_db_password, redis_default_password, redis_generator_password,
#    redis_worker_password, redis_exporter_password, redis_acl,
#    cosign.key, cosign.pub, cosign_password
mkdir -p .secrets
echo "<a-strong-password>" > .secrets/worker_db_password   # repeat for each password

# Redis ACL: replace every <...-sha256-hash> with the SHA-256 of the matching password file
cp redis_acl.example .secrets/redis_acl

# Cosign key pair (COSIGN_TAG comes from versions.env)
docker run --rm -e COSIGN_PASSWORD='<your-cosign-password>' \
  -v "$PWD:/keys" -w /keys dhi.io/cosign:<COSIGN_TAG> generate-key-pair
mv cosign.key cosign.pub .secrets/
echo '<your-cosign-password>' > .secrets/cosign_password

# 2. Log in and launch
docker login dhi.io
python launcher.py
# or, skipping Renovate and not blocking on Critical findings:
python launcher.py --skip-renovate --allow-vulns
```

Open **Grafana** at <http://127.0.0.1:3000> (user `admin`, password from `.secrets/grafana_admin_password`). Only the data sources are provisioned; import the dashboard JSON files with **Dashboards → New → Import**.

**To stop**, in this order (networks are shared between stacks):

```bash
docker compose -p grype-scanner  down   # Grype scanner
docker compose -p monitoring     down   # Monitoring
docker compose -p secure-pipeline down  # Data pipeline
docker compose -p sbom-signer    down   # Local registry
```

Add `-v` to also delete the volumes.

## Settings files

| File | Purpose | Location |
|---|---|---|
| `.env` | Runtime settings (below) | Repo root |
| `versions.env` | Image tags and digests, each under a `# renovate:` comment | Source `renovate/versions.env`; the launcher and Compose read `renovate/output/versions.env` |
| `redis_acl.example` | Redis ACL users | Copy to `.secrets/redis_acl` |

| `.env` variable | Default | Use |
|---|---|---|
| `POSTGRES_USER`, `POSTGRES_DB` | required | Superuser and database name |
| `WORKER_DB_USER` | `worker` | Least-privilege role used by the worker |
| `REDIS_PORT` | `6379` | Host port declared by Redis |
| `REDIS_MAXMEMORY` | `100mb` | Redis `maxmemory` |
| `EVENTS_IN_SECOND`, `MAX_EVENTS`, `SEED` | `5`, `10000`, `10` | Generator (`MAX_EVENTS=0` = run until stopped) |

The examples contain **placeholder passwords only**. Keep real secrets out of Git.

## Project structure

```text
.
├── launcher.py                # host launcher
├── docker-compose.yml         # pipeline: warehouse, db-init, redis, generator, worker
├── .env  /  redis_acl.example
├── db/                        # 01-init.sql (tables), 02-roles.sql (worker role)
├── pipeline/                  # data_generator/, worker/
├── monitoring/                # compose, prometheus/, loki/, alloy/, grafana/provisioning/datasources/
├── scanning/                  # Grype scanner (Dockerfile, scan.py, compose)
├── renovate/                  # Renovate updater, versions.env, output/versions.env (generated)
├── sbom-signer/               # registry, socket proxy, Syft + Cosign, sbom-output/ (generated)
├── reports/                   # vulnerability reports, grype/, vex/ (generated)
├── .launcher_state.json       # fingerprint of the last verified launch (generated)
└── .secrets/                  # local secrets (git-ignored)
```

## 1. Data Pipeline

```
data-generator → Redis Stream "events" → worker → PostgreSQL
```

- **data-generator:** 5 simulated sensors (°C/°F, different time-zone offsets). About 5% of events are deliberately invalid (missing field, wrong type, bad timestamp, unknown metric, wrong unit, impossible value, truncated JSON, oversized) and about 2% are temperature anomalies. It pauses while the stream holds 10,000+ entries. Settings come from the environment (`EVENTS_IN_SECOND`, `MAX_EVENTS`, `SEED`); CLI flags override them.
- **worker:** reads the stream with a consumer group in batches, cleans each event and writes one transaction per batch. Entries are acknowledged and deleted only after the commit; `stream_id` is unique, so retries are safe. Settings: `BATCH_SIZE` (10), `WINDOW` (300 s), `CONSUMER_NAME` (keep it stable so a recreated container picks up its own unfinished entries).
- **Cleaning:** oversized, malformed, no `device_id`, unknown metric or uninferable unit → table `rejected_events`. Anomalous values are replaced by the nearest good reading of the same sensor within the window (`repaired`); missing value, metric or timestamp are filled in (`imputed`). With no neighbouring reading the event is rejected.
- **warehouse (PostgreSQL):** tables `readings` and `rejected_events`, created by the one-shot `db-init` container on every `up` (idempotent); the worker starts after it succeeds.
- **Security:** Redis ACL users with minimal commands (`generator`, `worker`, `exporter`, `healthcheck`), `noeviction`, AOF, `maxclients 5`. PostgreSQL uses `scram-sha-256`, logs connections but not statements; the worker role can only `SELECT`/`INSERT`/`UPDATE`. Services sit on the internal `queue` and `db` networks. Python images are built in two stages: a `-dev` image installs the pinned dependencies, and only the result is copied into the shell-less runtime image (non-root).

## 2. Monitoring

| Component | Role |
|---|---|
| **cAdvisor** | Container CPU, memory and network metrics (root, host cgroups) |
| **redis-exporter** | Redis and `events` stream metrics, own ACL user |
| **Prometheus** | Collects cAdvisor, redis-exporter and Pushgateway; 15 days retention on `tmpfs` (lost on restart) |
| **Pushgateway** | Receives Grype scan metrics |
| **Alloy → Loki** | Collects and stores container logs |
| **Grafana** | Dashboards on `127.0.0.1`; sign-up, anonymous access and analytics disabled |
| **socket-proxy** | Read-only filtered Docker API for cAdvisor and Alloy |

All share the internal `monitoring` network. `redis-exporter` also joins `queue`; `alloy` and `pushgateway` join `scanning`; `prometheus` and `grafana` join `frontend`.

## 3. Scanning

A Python service (user `scanner`, read-only filesystem, no Docker socket) that scans the Syft SBOMs in `sbom-signer/sbom-output/` with **Grype** every 5 hours (`SCAN_INTERVAL=18000`) and pushes metrics to the Pushgateway: findings per severity, how many are fixable, CVE detail rows (Critical/High/Medium, worst 200 per image) and scan status, time and duration. It joins `scanning`; the `default` network is used only to update the vulnerability database.

It **only reports** and does **not** apply VEX, so its numbers can be higher than the launcher report. SBOMs are regenerated only when the launcher runs.

## 4. Dashboards
Import each JSON file in `monitoring/grafana/dashboards/` into Grafana once:
 
1. Open Grafana at <http://127.0.0.1:3000> and log in.
2. Go to **Dashboards → New → Import**.
3. Click **Upload dashboard JSON file** and select the file.
4. Choose the **Prometheus** data source when asked (for the Docker monitoring dashboard this is the `DS_PROMETHEUS` input), then click **Import**.
5. Repeat for each dashboard file.

| Dashboard | Source | Shows |
|---|---|---|
| **Docker monitoring** | cAdvisor | Running containers, CPU, memory, network |
| **Redis & Streams Overview** | redis-exporter | Status, clients, memory, throughput, latency, stream length, pending, lag |
| **Docker Image Vulnerabilities (Grype)** | Pushgateway | Findings by severity and image, fixable, CVE details, scanner health |
| **Logs** | Loki | Container logs |

## 5. Launcher

`python launcher.py` stops at the first failing step:

1. **Preflight:** Docker, Compose, compose files and secret files.
2. *(Optional)* **Renovate** updates `renovate/output/versions.env`.
3. **Build** the local images of the pipeline, scanning, renovate and sbom-signer compose files.
4. Start the **local registry** (`localhost:5000`).

Steps 5-8 run on the first launch and whenever `versions.env` or a local image changed (or with `--force`):

5. **Pull** the images listed in `versions.env` (3 attempts; an auth error stops at once).
6. **SBOMs** with Syft for every tagged image on the Docker host (`sbom-signer --sbom`).
7. **Grype gate** with VEX filtering: an unsuppressed `Critical` finding stops the launch; `High` is only reported.
8. **Push** local images, then **sign** (Cosign) and **verify** them (`sbom-signer --sign`).
9. **Start** the stacks: pipeline, monitoring, Grype scanner.

| Option | Effect |
|---|---|
| `--force` | Re-run pull, SBOM, scan and signing |
| `--skip-renovate` | Skip the update (`renovate/output/versions.env` must exist) |
| `--allow-vulns` | Continue despite blocking findings |
| `--no-start` | Run the checks only (the registry still starts) |
| `-v` | Debug output |

Exit codes: `0` success, `1` a step failed, `130` interrupted. Generated files: `reports/`, `sbom-signer/sbom-output/`, `.launcher_state.json`, `launcher.log`.

### `versions.env`

Every third-party is defined . Each entry needs a comment above it:

```env
# renovate: datasource=docker depName=dhi.io/postgres
POSTGRES_TAG=<version>@sha256:<digest>
```

- The launcher runs every `docker compose` command with `--env-file .env --env-file renovate/output/versions.env`. A service's `env_file:` does **not** fill `${...}` in compose files or `build.args`; if you run Compose by hand, pass both flags before the subcommand.
- **Renovate** runs in a container started by the launcher, reads `renovate/versions.env` and writes an updated copy to `renovate/output/versions.env`; the source is never modified. Its configuration is embedded in `renovate/update_versions.py`. Only minor and patch updates are applied (`ALLOW_MAJOR=true` allows majors); digests are refreshed. `dhi.io` images need the `dhi_user` and `dhi_password` secrets.
- Review with `diff (Get-Content renovate/versions.env) (Get-Content renovate/output/versions.env)`.

### How Grype checks the images

1. Grype scans the **SBOM** of each image (read-only), not the running container. Its image is pinned through `GRYPE_TAG`.
2. It runs in a **throwaway container** (`--cap-drop ALL`, `no-new-privileges`, removed after each run), as root so it can write its database cache volume.
3. For DHI images, the launcher downloads the publisher's **VEX** document (`docker scout vex get`) and removes `not_affected` findings; they are listed separately in the report. If the VEX cannot be fetched, it warns and scans without it (`VEX_REQUIRED = True` makes that an error).
4. Any remaining `Critical` finding aborts the launch (`BLOCKING_SEVERITIES`, `--allow-vulns` overrides). The report is `reports/vulnerability-report-<timestamp>.md`.

### Local registry and signing

`sbom-signer/docker-compose.yml` defines the **registry** (Harbor image, `127.0.0.1:5000`, plain HTTP, volume `registry-data`), a read-only **docker-socket-proxy**, and **sbom-signer**. Local images are retagged `localhost:5000/<name>:<tag>` and pushed; the compose files already use these names, so the stacks run the signed copy.

- `--sbom`: Syft SBOM for every tagged image on the host → `sbom-output/<image-name>/sbom.syft.json`.
- `--sign`: signs the registry images with Cosign and verifies them with `cosign.pub`. Third-party images are never signed.
- It writes `sbom-output/report.json`, which the launcher reads.
- Variables: `LOCAL_REGISTRY`, `LOCAL_REGISTRY_INTERNAL`, `REGISTRY_INSECURE`, `SIGN_TLOG` (`false` = offline, nothing sent to the public Rekor log), `RUN_INTERVAL` (`0` = run once), `SBOM_FORMATS`.

## Security note

**Focus:** Docker-level hardening of a data pipeline: container isolation, secrets, a verified image supply chain and monitoring. It is a single-user local lab, not a production setup.


