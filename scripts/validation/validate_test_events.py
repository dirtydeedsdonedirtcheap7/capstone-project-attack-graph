
import json
from pathlib import Path
from collections import Counter

PROJECT_ROOT = Path(__file__).resolve().parents[2]

TEST_EVENTS_DIR = (
    PROJECT_ROOT / "data" / "raw" / "test-events"
)

CONTROLLED_DIR = TEST_EVENTS_DIR / "controlled"
SIMULATED_DIR = TEST_EVENTS_DIR / "simulated"

REQUIRED_FIELDS = [
    "eventName",
    "eventSource",
]

def load_events(file_path):
    with file_path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    if isinstance(data, list):
        return data

    if isinstance(data, dict):
        # Support common wrapper structures.
        for key in ("Records", "events", "Events"):
            if isinstance(data.get(key), list):
                return data[key]

        return [data]

    raise ValueError("Unexpected JSON structure")


def validate_file(file_path, category):
    print(f"\nChecking: {file_path.name}")

    try:
        events = load_events(file_path)
    except Exception as exc:
        print(f"  INVALID JSON: {exc}")
        return

    if not events:
        print("  WARNING: No events found")
        return

    print(f"  JSON: VALID")
    print(f"  Events: {len(events)}")

    for index, event in enumerate(events, start=1):
        if not isinstance(event, dict):
            print(f"  Event {index}: INVALID event structure")
            continue

        missing = [
            field for field in REQUIRED_FIELDS
            if not event.get(field)
        ]

        if missing:
            print(f"  Event {index}: Missing {missing}")

        event_name = event.get("eventName", "UNKNOWN")
        event_source = event.get("eventSource", "UNKNOWN")

        error_code = (
            event.get("errorCode")
            or event.get("error_code")
        )

        status = (
            "DENIED" if error_code
            else "SUCCESS_OR_UNCONFIRMED"
        )

        print(
            f"  Event {index}: "
            f"{event_name} | {event_source} | "
            f"{status} | Error: {error_code}"
        )

        if category == "simulated":
            simulated = (
                event.get("simulated") is True
                or str(event.get("simulation_status", "")).lower()
                == "simulated"
                or str(event.get("scenario_type", "")).lower()
                == "simulated"
            )

            if not simulated:
                print(
                    f"  WARNING: Event {index} "
                    "has no recognized simulated label"
                )


def main():
    print("=" * 60)
    print("AWS CLOUD ATTACK GRAPH - EVENT VALIDATION")
    print("=" * 60)

    for directory, category in [
        (CONTROLLED_DIR, "controlled"),
        (SIMULATED_DIR, "simulated"),
    ]:
        print(f"\n--- {category.upper()} EVENTS ---")

        if not directory.exists():
            print(f"Directory missing: {directory}")
            continue

        files = sorted(directory.glob("*.json"))

        if not files:
            print("No JSON files found")
            continue

        for file_path in files:
            validate_file(file_path, category)

    print("\nValidation completed.")
    print("Review all warnings before normalization.")


if __name__ == "__main__":
    main()
