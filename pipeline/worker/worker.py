from __future__ import annotations

import argparse
import json
import logging
import math
import os
import signal
import socket
import sys
import threading
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import redis
from sqlalchemy import create_engine, extract, func, inspect, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.engine import URL, Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from models import Base, Reading, RejectedEvent

log = logging.getLogger("worker")

METRIC_UNITS = {"temperature": ("C", "F"), "humidity": ("%",)}
UNIT_TO_METRIC = {"C": "temperature", "F": "temperature", "%": "humidity"}
MAX_PAYLOAD_BYTES = 2048  # real events are ~150 bytes
TEMP_C_RANGE = (-20.0, 50.0)  # outside this (in Celsius) => anomaly
HUMIDITY_RANGE = (0.0, 100.0)
RETRY_DELAY_SECONDS = 2.0

Entry = tuple[str, dict[str, str]]  # (stream id, fields)


class Reject(Exception):
    """The event cannot be saved; `reason` goes to rejected_events."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason

# ---------------------- cleaning ------------------------------------

def parse_timestamp(text: Any) -> Optional[datetime]:
    if not isinstance(text, str):
        return None
    try:
        moment = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:  # no offset given: assume UTC
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def arrival_time(stream_id: str) -> datetime:
    """Redis entry IDs look like '<milliseconds>-<seq>'."""
    return datetime.fromtimestamp(int(stream_id.split("-")[0]) / 1000, tz=timezone.utc)


def parse_value(raw: Any) -> Optional[float]:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        number = float(raw)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def is_anomaly(metric: str, unit: str, value: float) -> bool:
    if metric == "temperature":
        value = (value - 32.0) * 5.0 / 9.0 if unit == "F" else value  # to Celsius
        low, high = TEMP_C_RANGE
    else:
        low, high = HUMIDITY_RANGE
    return not low <= value <= high


def nearest_reading(session: Session, device_id: str, metric: str, unit: str, moment: datetime, window: float) -> Optional[Reading]:
    """Closest-in-time good reading of the same sensor (before or after)."""
    span = timedelta(seconds=window)
    stmt = (
        select(Reading)
        .where(
            Reading.device_id == device_id,
            Reading.metric == metric,
            Reading.unit == unit,
            Reading.status == "ok",  # never copy from an already repaired row
            Reading.event_time.between(moment - span, moment + span),
        )
        .order_by(func.abs(extract("epoch", Reading.event_time - moment)))
        .limit(1)
    )
    return session.scalars(stmt).first()


def last_known_unit(session: Session, device_id: str, metric: str) -> Optional[str]:
    stmt = (
        select(Reading.unit)
        .where(Reading.device_id == device_id, Reading.metric == metric)
        .order_by(Reading.event_time.desc())
        .limit(1)
    )
    return session.scalar(stmt)


def clean(session: Session, stream_id: str, payload: str, window: float) -> dict[str, Any]:
    """Return the column values for a Reading, or raise Reject."""
    if len(payload.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise Reject("oversized")
    try:
        event = json.loads(payload)
    except json.JSONDecodeError:
        raise Reject("malformed_json")
    if not isinstance(event, dict):
        raise Reject("not_an_object")

    notes: list[str] = []

    device_id = event.get("device_id")
    if not isinstance(device_id, str) or not device_id.strip():
        raise Reject("missing_device_id")
    device_id = device_id.strip()

    raw_unit = event.get("unit")
    unit = str(raw_unit).strip().upper() if raw_unit is not None else None

    metric = event.get("metric")
    if metric is None:
        metric = UNIT_TO_METRIC.get(unit)
        if metric is None:
            raise Reject("missing_metric")
        notes.append(f"metric inferred from unit {unit}")
    elif not isinstance(metric, str) or metric not in METRIC_UNITS:
        raise Reject("unknown_metric")

    event_time = parse_timestamp(event.get("timestamp"))
    if event_time is None:
        event_time = arrival_time(stream_id)
        notes.append("timestamp replaced by arrival time")

    if unit not in METRIC_UNITS[metric]:
        fixed = "%" if metric == "humidity" else last_known_unit(session, device_id, metric)
        if fixed is None:
            raise Reject("cannot_infer_unit")
        notes.append(f"unit {raw_unit!r} replaced by {fixed}")
        unit = fixed

    status = "ok"
    value = parse_value(event.get("value"))
    problem = None
    if value is None:
        problem, status, no_neighbor = "missing value", "imputed", "no_neighbor_for_missing_value"
    elif is_anomaly(metric, unit, value):
        problem, status, no_neighbor = f"anomalous value {value}", "repaired", "no_neighbor_for_anomaly"
    if problem:
        near = nearest_reading(session, device_id, metric, unit, event_time, window)
        if near is None:
            raise Reject(no_neighbor)
        notes.append(f"{problem} replaced by {near.value} from {near.event_time.isoformat()}")
        value = near.value
    elif notes:
        status = "imputed"

    return {
        "stream_id": stream_id, "device_id": device_id, "metric": metric, "value": value,
        "unit": unit, "event_time": event_time, "status": status, "note": "; ".join(notes) or None,
    }


# -------------------------- processing --------------------------------------

def handle_entry(session: Session, stream_id: str, fields: dict[str, str], window: float) -> str:
    """Save one entry. Returns the outcome: ok / repaired / imputed / rejected:<why>."""
    payload = fields.get("payload")
    try:
        if payload is None:
            raise Reject("no_payload")
        row = clean(session, stream_id, payload, window)
    except Reject as rejected:
        reason = rejected.reason
    except SQLAlchemyError:
        raise  # database trouble: roll back the whole batch and retry
    except Exception:  # a bug on one odd event must not block the stream forever
        log.exception("Unexpected error on %s", stream_id)
        reason = "processing_error"
    else:
        session.execute(insert(Reading).values(**row).on_conflict_do_nothing(index_elements=["stream_id"]))
        return row["status"]

    session.execute(
        insert(RejectedEvent)
        .values(stream_id=stream_id, reason=reason, raw_payload=(payload or str(fields))[:2000])
        .on_conflict_do_nothing(index_elements=["stream_id"])
    )
    return f"rejected:{reason}"


def process_batch(engine: Engine, entries: list[Entry], window: float) -> Counter[str]:
    outcomes: Counter[str] = Counter()
    with Session(engine) as session, session.begin():  # one transaction: all rows or none
        for stream_id, fields in entries:
            outcomes[handle_entry(session, stream_id, fields, window)] += 1
    return outcomes


def finish(client: redis.Redis, stream: str, group: str, ids: list[str]) -> None:
    """Mark entries as done (XACK) and delete them from the stream (XDEL)."""
    pipe = client.pipeline()
    pipe.xack(stream, group, *ids)
    pipe.xdel(stream, *ids)
    pipe.execute()


def run(client: redis.Redis, engine: Engine, args: argparse.Namespace, stop: threading.Event) -> Counter[str]:
    try:
        client.xgroup_create(args.stream, args.group, id="0", mkstream=True)
    except redis.ResponseError as exc:
        if "BUSYGROUP" not in str(exc):  # group already exists: fine
            raise

    totals: Counter[str] = Counter()
    backlog_done = False  # first drain our own unfinished entries ("0"), then new ones (">")
    while not stop.is_set():
        try:
            response = client.xreadgroup(
                args.group, args.consumer, {args.stream: ">" if backlog_done else "0"},
                count=args.batch_size, block=2000,
            )
            entries: list[Entry] = response[0][1] if response else []
            if not entries:
                backlog_done = True
                continue

            outcomes = process_batch(engine, entries, args.window)
            finish(client, args.stream, args.group, [stream_id for stream_id, _ in entries])
            totals.update(outcomes)
            log.info("batch of %d: %s", len(entries), dict(outcomes))
        except (redis.RedisError, SQLAlchemyError) as exc:
            log.error("%s: %s - retrying in %.0fs", type(exc).__name__, exc, RETRY_DELAY_SECONDS)
            backlog_done = False  # unfinished entries are still pending; read them again
            stop.wait(RETRY_DELAY_SECONDS)
    return totals


# ------------------------- setup ---------------------------------------
class Args(argparse.Namespace):
    stream: str
    group: str
    consumer: str
    batch_size: int
    window: float
    env_file: str

def build_engine() -> Engine:
    missing = [k for k in ("POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD_FILE") if not os.getenv(k)]
    if missing:
        sys.exit(f"Missing in environment: {', '.join(missing)}")
    password_file = os.getenv("POSTGRES_PASSWORD_FILE", "/run/secrets/worker_db_password")
    with open(password_file, 'r', encoding='utf-8') as f:
        postgres_password = f.read().strip()
    url = URL.create(
        "postgresql+psycopg2",
        username=os.getenv("POSTGRES_USER"),
        password=postgres_password,
        host=os.getenv("POSTGRES_HOST", "127.0.0.1"),
        port=int(os.getenv("POSTGRES_PORT", "5432")),
        database=os.getenv("POSTGRES_DB"),
    )
    return create_engine(url, pool_pre_ping=True)


def parse_args() -> Args:
    p = argparse.ArgumentParser(description="Consume sensor events from Redis, clean them, store them in Postgres.")
    p.add_argument("--stream", default="events", help="Redis stream name")
    p.add_argument("--group", default="workers", help="Redis consumer group")
    p.add_argument("--consumer", default=f"worker-{socket.gethostname()}", help="consumer name; keep it stable so a restart picks up its own unfinished entries")
    p.add_argument("--batch-size", type=int, default=50, help="entries per Postgres transaction")
    p.add_argument("--window", type=float, default=300.0, help="max seconds away a neighbouring reading may be to repair a value")
    p.add_argument("--env-file", default=".env", help="file with REDIS_* and POSTGRES_* settings")
    return p.parse_args(namespace=Args())


def main() -> None:
    args = parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", stream=sys.stderr)

    engine = build_engine()
    try:
        existing = set(inspect(engine).get_table_names())
    except SQLAlchemyError as exc:
        sys.exit(f"Cannot connect to Postgres: {exc}")
    missing_tables = set(Base.metadata.tables) - existing
    if missing_tables:
        sys.exit(f"Missing tables in Postgres: {', '.join(sorted(missing_tables))} (run init.sql)")

    host = os.getenv("REDIS_HOST", "127.0.0.1")
    port = int(os.getenv("REDIS_PORT", "6379"))
    password_file = os.getenv("REDIS_PASSWORD_FILE", "/run/secrets/redis_worker_password")
    with open(password_file, 'r', encoding='utf-8') as f:
        password = f.read().strip()

    client = redis.Redis(
        host=host, 
        port=port, 
        password=password, 
        username=os.getenv("REDIS_USERNAME", "worker"), 
        decode_responses=True
        )
    try:
        client.ping()
    except redis.RedisError as exc:
        sys.exit(f"Cannot connect to Redis at {host}:{port}: {exc}")

    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())  # finish the current batch, then exit

    log.info("Worker %s started on stream %r", args.consumer, args.stream)
    try:
        totals = run(client, engine, args, stop)
    except redis.RedisError as exc:
        sys.exit(f"Redis error: {exc}")

    log.info("Stopped. Totals:")
    for outcome, n in sorted(totals.items()):
        log.info("  %-34s %d", outcome, n)


if __name__ == "__main__":
    main()