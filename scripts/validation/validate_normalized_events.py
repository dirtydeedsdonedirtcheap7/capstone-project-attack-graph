
import json
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[2]

INPUT = (
    ROOT / "data" / "normalized" /
    "ocsf-3001" / "normalized_test_events.json"
)

with INPUT.open("r", encoding="utf-8") as f:
    events = json.load(f)

print("=" * 60)
print("NORMALIZED EVENT VALIDATION")
print("=" * 60)

errors = []
warnings = []

for index, event in enumerate(events, 1):

    required = [
        "event_id",
        "eventTime",
        "eventSource",
        "eventName",
        "status",
        "simulation",
        "telemetryType"
    ]

    missing = [key for key in required if key not in event]

    if missing:
        errors.append(f"Event {index}: Missing {missing}")

    if event.get("eventSource") == "unknown":
        errors.append(f"Event {index}: Unknown event source")

    if event.get("simulation") is True:
        if event.get("telemetryType") != "SIMULATED":
            errors.append(f"Event {index}: Incorrect simulation label")

        if not event.get("groundTruth"):
            warnings.append(f"Event {index}: Missing ground truth")

    if event.get("expectedOutcome") == "ACCESS_DENIED":
        if event.get("status") == "SUCCESS":
            warnings.append(
                f"Event {index}: Expected denial but actual result succeeded"
            )

print(f"\nTotal events: {len(events)}")

print("\nEvent distribution:")
for status, count in Counter(
    e.get("status", "UNKNOWN") for e in events
).items():
    print(f"  {status}: {count}")

print("\nSimulation distribution:")
for label, count in Counter(
    e.get("telemetryType", "UNKNOWN") for e in events
).items():
    print(f"  {label}: {count}")

print("\nERRORS:")
for error in errors:
    print("  ERROR:", error)

print("\nWARNINGS:")
for warning in warnings:
    print("  WARNING:", warning)

if errors:
    print("\nVALIDATION FAILED")
else:
    print("\nSTRUCTURAL VALIDATION PASSED")

print("=" * 60)
