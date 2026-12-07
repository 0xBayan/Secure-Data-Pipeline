from __future__ import annotations

from datetime import datetime, timedelta, timezone
from dataclasses import dataclass, field
from typing import Optional, Protocol, Callable
from collections import Counter

import argparse
import time
import json
import random
import logging
import redis
import sys
import os

logging.basicConfig(
    level=logging.INFO,
    stream=sys.stdout,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger("generator")

REQUIRED_FIELDS = ("device_id", "metric", "value", "unit", "timestamp")
OVERSIZED_PAD_BYTES = 8 * 1024
INVALID_KINDS = (
    "missing_field",
    "wrong_type",
    "bad_timestamp",
    "unknown_metric",
    "bad_unit",
    "impossible_value",
    "malformed_json",
    "oversized",
)
METRICS = ("temperature", "humidity")
@dataclass
class Device:
    """A simulated sensor with its own baseline, unit and timestamp style."""

    device_id: str
    temp_unit: str # "C" or "F"
    tz_offset_minutes: int # devices report local time with an offset; 0 => "Z"
    temp_base_c: float
    hum_base: float
    temp_c: float = 0.0
    hum: float = 0.0

    def __post_init__(self) -> None:
        self.temp_c = self.temp_base_c
        self.hum = self.hum_base

@dataclass
class GeneratedEvent:
    payload: str  # exactly what gets pushed to Redis
    kind: str  # "valid", "anomaly" or "invalid:<reason>" (local statistics only)

class Args(argparse.Namespace):
    rate: float
    count: int
    seed: int | None
    stream: str
    env_file: str
    dry_run: bool

def make_devices(count: int, rng: random.Random) -> list[Device]:
    if count < 1:
        raise ValueError("Devices must be >= 1")
    offsets = (0, 0, 60, 120, -300)
    devices = []
    for i in range(1, count + 1):
        devices.append(
            Device(
                device_id=f"sensor-{i:03d}",
                temp_unit="F" if rng.random() < 0.3 else "C",
                tz_offset_minutes=rng.choice(offsets),
                temp_base_c=rng.uniform(15.0, 28.0),
                hum_base=rng.uniform(35.0, 65.0),
            )
        )
    return devices
def format_timestamp(moment: datetime, offset_minutes: int) -> str:
    """ISO-8601 with a 'Z' for UTC devices and an explicit offset otherwise."""
    tz = timezone(timedelta(minutes=offset_minutes))
    text = moment.astimezone(tz).isoformat(timespec="seconds")
    return text.replace("+00:00", "Z") if offset_minutes == 0 else text

def c_to_f(celsius: float) -> float:
    return celsius * 9.0 / 5.0 + 32


class EventGenerator:
    def __init__(
            self, 
            devices: int = 5,
            seed: Optional[int] = None,
            bad_ratio: float = 0.05,
            anomaly_ratio: float = 0.02
    ) -> None:
        if not 0.0 <= bad_ratio <= 1.0:
            raise ValueError("bad_ratio must be between 0 and 1")
        if not 0.0 <= anomaly_ratio <= 1.0:
            raise ValueError("anomaly_ratio must be between 0 and 1")
        if bad_ratio + anomaly_ratio > 1.0:
            raise ValueError("bad_ratio + anomaly_ratio must not exceed 1")

        self.rng           = random.Random(seed)
        self.devices       = make_devices(devices, self.rng)
        self.bad_ratio     = bad_ratio
        self.anomaly_ratio = anomaly_ratio

    def _reading(self, device: Device, metric: str) -> dict:
        if metric == "temperature":
            device.temp_c += (device.temp_base_c - device.temp_c) * 0.1
            device.temp_c += self.rng.gauss(0.0, 0.3)
            value = c_to_f(device.temp_c) if device.temp_unit == "F" else device.temp_c
            unit = device.temp_unit
        else:
            device.hum += (device.hum_base - device.hum) * 0.1
            device.hum += self.rng.gauss(0.0, 0.8)
            device.hum = min(max(device.hum, 5.0), 95.0)
            value = device.hum
            unit = "%"
        return {
            "device_id": device.device_id,
            "metric": metric,
            "value": round(value, 1),
            "unit": unit,
            "timestamp": "", # filled by the caller
        }
    
    def _anomaly(self, device: Device):
        event = self._reading(device, "temperature")
        spike_c = (
            self.rng.uniform(60.0, 90.0)
            if self.rng.random() > 0.7
            else self.rng.uniform(-40.0, -25.0)
        )
        value = c_to_f(spike_c) if device.temp_unit == "F" else spike_c
        event["value"] = value
        return event

    def _make_invalid(self, kind: str, event: dict) -> str:
        if kind == "missing_field":
            del event[self.rng.choice(REQUIRED_FIELDS)]
        elif kind == "wrong_type":
            event["value"] = self.rng.choice(["N/A", "21.7abc", "", "null"])
        elif kind == "bad_timestamp":
            event["timestamp"] = self.rng.choice(
                ["not-a-timestamp", "2026-13-45T99:99:99Z", "yesterday", ""]
            )
        elif kind == "unknown_metric":
            event["metric"] = self.rng.choice(["pressure", "co2", "voltage"])
        elif kind == "bad_unit":
            event["unit"] = "%" if event["metric"] == "temperature" else "C"
        elif kind == "impossible_value":
            # relative humidity above 100 % cannot be a real reading
            event["metric"], event["unit"] = "humidity", "%"
            event["value"] = round(self.rng.uniform(120.0, 400.0), 1)
        elif kind == "malformed_json":
            text = json.dumps(event)
            return text[: self.rng.randint(10, max(11, len(text) - 5))]  # truncated
        elif kind == "oversized":
            event["note"] = "x" * OVERSIZED_PAD_BYTES
        else:
            raise ValueError(f"unknown invalid kind: {kind}")
        return json.dumps(event)

    def next(self, now: datetime) -> GeneratedEvent:
        if now.tzinfo is None:
            raise ValueError("`now` must be timezone-aware")
        device = self.rng.choice(self.devices)
        roll = self.rng.random()

        if roll < self.bad_ratio:
            kind = self.rng.choice(INVALID_KINDS)
            event = self._reading(device, self.rng.choice(METRICS))
            event["timestamp"] = format_timestamp(now, device.tz_offset_minutes)
            return GeneratedEvent(self._make_invalid(kind, event), f"invalid:{kind}")
        if roll < self.bad_ratio + self.anomaly_ratio:
            event = self._anomaly(device)
            event["timestamp"] = format_timestamp(now, device.tz_offset_minutes)
            return GeneratedEvent(json.dumps(event), "anomaly")

        metric = self.rng.choice(METRICS)
        event = self._reading(device, metric)
        event["timestamp"] = format_timestamp(now, device.tz_offset_minutes)
        return GeneratedEvent(json.dumps(event), "valid")

# Sinks (where events go)

class Sink(Protocol):
    def push(self, payload) -> None: ...
    def depth(self) -> int: ...

class RedisSink:
    def __init__(self, client, stream):
        self.client, self.stream = client, stream

    def push(self, payload: str) -> None:
        self.client.xadd(self.stream, {"payload": payload})

    def depth(self) -> int:
        return int(self.client.xlen(self.stream))

class PrintSink:
    """--dry-run: write payloads to stdout, one per line. No Redis needed."""

    def __init__(self, stream=None) -> None:
        self.stream = stream or sys.stdout

    def push(self, payload: str) -> None:
        self.stream.write(payload + "\n")

    def depth(self) -> int:
        return 0


# Run loop

@dataclass
class Stats:
    sent: int = 0
    pauses: int = 0
    kinds: Counter = field(default_factory=Counter)

def run(
        gen: EventGenerator,
        sink: Sink, 
        rate: float = 5.0, 
        count: int = 0, 
        max_queue_len=10_000,
        start: Optional[datetime] = None, 
        step_seconds: float = 1.0, 
        sleep: Callable[[float], None] =time.sleep
        ) -> Stats:
    stats = Stats()
    pause = 1.0 / rate if rate > 0 else 0

    try:
        while count == 0 or stats.sent < count:
            # 1. Don't let the queue grow without bound.
            while max_queue_len > 0 and sink.depth() >= max_queue_len:
                log.warning("Queue is full; waiting for the worker to catch up")
                stats.pauses += 1
                sleep(0.5)

            # 2. Make and push one event.
            if start is not None:
                now = start + timedelta(seconds=stats.sent * step_seconds)
            else:
                now = datetime.now(timezone.utc)
            event = gen.next(now)
            sink.push(event.payload)
            log.info(f"Event pushed: {event}")
            # 3. Bookkeeping.
            stats.sent += 1
            stats.kinds[event.kind] += 1

            # 4. Wait to hit the requested rate.
            sleep(pause)
    except KeyboardInterrupt:
        pass  # Ctrl-C is the normal way to stop an endless run
    return stats
        
def parse_args() -> Args:
    p = argparse.ArgumentParser(description="Generate sensor events and send them to a Redis stream.")
    p.add_argument("--rate", type=float, default=5, help="events per second (0 = as fast as possible)")
    p.add_argument("--count", type=int, default=0, help="stop after this many events (0 = until Ctrl-C)")
    p.add_argument("--seed", type=int, help="same seed = same events")
    p.add_argument("--stream", default="events", help="Redis stream name")
    p.add_argument("--env-file", default=".env", help="file with REDIS_PASSWORD etc.")
    p.add_argument("--dry-run", action="store_true", help="print events instead of sending them")
    return p.parse_args(namespace=Args())


def main() -> None:
    args = parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", stream=sys.stderr)

    if args.dry_run:
        sink = PrintSink()
    else:
        host = os.getenv("REDIS_HOST", "127.0.0.1")
        port = int(os.getenv("REDIS_PORT", "6379"))
        password_file = os.getenv("REDIS_PASSWORD_FILE", "/run/secrets/redis_generator_password")
        with open(password_file, 'r', encoding='utf-8') as f:
            password = f.read().strip()
        log.error(f"password_set={bool(password)}")
        client = redis.Redis(
            host=host, 
            port=port, 
            password=password, 
            username=os.getenv("REDIS_USERNAME", "generator"),
            decode_responses=True
            )
        try:
            client.ping()
        except redis.RedisError as exc:
            sys.exit(f"Cannot connect to Redis at {host}:{port}: {exc}")
        sink = RedisSink(client, args.stream)

    try:
        stats = run(EventGenerator(seed=args.seed), sink, rate=args.rate, count=args.count)
    except redis.RedisError as exc:
        sys.exit(f"Redis error: {exc}")

    log.info("Done: sent %d events", stats.sent)
    for kind, n in sorted(stats.kinds.items()):
        log.info("  %-26s %d", kind, n)


if __name__ == "__main__":
    main()


