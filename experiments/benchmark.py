"""Reproducible microbenchmark of local packet processing, not an HTTP benchmark.

Run from the repository root: python experiments/benchmark.py
The output contains synthetic data only and no cryptographic keys.
"""
import csv
import json
import math
import os
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import cryptography
from cryptography.fernet import Fernet
from crypto_module import EdgeSecurityModule

COUNT = 1000
WARMUP = 100


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def packet(i):
    return {
        "packet_id": f"{i:010d}", "device_id": "CAM-01",
        "timestamp": "2026-12-07T00:00:00+00:00", "car_number": "DEMO123",
        "owner_iin": "000000000001", "owner_phone": "+70001234567",
        "location": {"lat": 52.2873, "lon": 76.9671},
    }


def percentile(values, q):
    return sorted(values)[math.ceil(len(values) * q) - 1]


def main():
    module = EdgeSecurityModule(Fernet.generate_key(), os.urandom(32))
    for i in range(WARMUP):
        module.protect_packet(packet(i))
    rows = []
    example = packet(0)
    protected = module.protect_packet(example)
    assert json.loads(module.decrypt_file(protected["encrypted_payload"].encode()))["location"] == example["location"]
    assert example["owner_iin"] not in encode(protected).decode()
    assert example["car_number"] not in encode(protected).decode()
    for i in range(COUNT):
        raw = packet(i)
        # Alternate order to reduce a systematic fixed-order effect.
        results = {}
        for label in (("raw", "protected") if i % 2 == 0 else ("protected", "raw")):
            start = time.perf_counter_ns()
            data = module.protect_packet(raw) if label == "protected" else raw
            wire = encode({"mode": "packet", "protected": label == "protected", "data": data})
            results[label] = ((time.perf_counter_ns() - start) / 1_000_000, len(wire))
        rows.append((i, *results["raw"], *results["protected"]))
    raw_times = [r[1] for r in rows]
    protected_times = [r[3] for r in rows]
    output = ROOT / "experiments" / "results"
    output.mkdir(parents=True, exist_ok=True)
    with (output / "measurements.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["sample", "raw_ms", "raw_json_bytes", "protected_ms", "protected_json_bytes"])
        writer.writerows(rows)
    summary = {
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "samples_per_scenario": COUNT,
        "warmup_protected_operations": WARMUP,
        "platform": platform.platform(),
        "processor": platform.processor(),
        "python": platform.python_version(),
        "cryptography": cryptography.__version__,
        "scope": "Single-process packet transformation and JSON encoding, no network, no key generation.",
        "raw": {"median_ms": statistics.median(raw_times), "p95_ms": percentile(raw_times, .95), "bytes": rows[0][2]},
        "protected": {"median_ms": statistics.median(protected_times), "p95_ms": percentile(protected_times, .95), "bytes": rows[0][4]},
    }
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
