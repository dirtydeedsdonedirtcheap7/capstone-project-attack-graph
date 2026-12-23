
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

RAW = ROOT / "data" / "raw" / "test-events"
OUTPUT = ROOT / "data" / "normalized" / "ocsf-3001"

OUTPUT.mkdir(parents=True, exist_ok=True)

SERVICE_MAP = {
    "s3": "s3.amazonaws.com",
    "iam": "iam.amazonaws.com",
    "lambda": "lambda.amazonaws.com",
    "sts": "sts.amazonaws.com",
    "AssumeRole": "sts.amazonaws.com",
    "ListBuckets": "s3.amazonaws.com",
    "GetObject": "s3.amazonaws.com",
    "ListRoles": "iam.amazonaws.com",
    "GetPolicy": "iam.amazonaws.com",
    "ListFunctions": "lambda.amazonaws.com",
}


def get_simulated_status(event):
    details = event.get("details", {})
    result = details.get("result")

    if result == "AccessDenied":
        return "FAILURE", "AccessDenied"

    return "UNKNOWN", None


def normalize_event(event):

    event_name = event.get("event_name") or event.get("eventName", "UNKNOWN")

    service = event.get("service")

    event_source = (
        SERVICE_MAP.get(service)
        or SERVICE_MAP.get(event_name)
        or "unknown"
    )

    simulation = event.get("simulation", False)

    if simulation:
        status, error_code = get_simulated_status(event)
    else:
        status = event.get("status", "UNKNOWN")
        error_code = event.get("error_code")

    response = event.get("response", {})

    metadata = response.get("ResponseMetadata", {})
    http_status = metadata.get("HTTPStatusCode")

    normalized = {
        "event_id": event.get("event_id"),
        "eventTime": event.get("timestamp"),
        "eventSource": event_source,
        "eventName": event_name,
        "source": event.get("source"),
        "simulation": simulation,
        "status": status,
        "errorCode": error_code,
        "httpStatusCode": http_status,
        "expectedOutcome": event.get("expected_outcome"),
        "scenario": event.get("scenario"),
        "groundTruth": event.get("ground_truth"),
        "details": event.get("details"),
        "response": response,
        "telemetryType": "SIMULATED" if simulation else "CONTROLLED"
    }

    return normalized


def main():

    files = list(RAW.rglob("*.json"))

    if not files:
        print("No JSON fixtures found.")
        return

    results = []

    for file in files:

        print(f"Processing: {file.name}")

        with file.open("r", encoding="utf-8") as f:
            events = json.load(f)

        if isinstance(events, dict):
            events = [events]

        for event in events:
            normalized = normalize_event(event)
            results.append(normalized)

    output_file = OUTPUT / "normalized_test_events.json"

    with output_file.open("w", encoding="utf-8") as f:
        json.dump(results, f, indent=4, default=str)

    print("\nNormalization completed.")
    print(f"Total events: {len(results)}")
    print(f"Output: {output_file}")


if __name__ == "__main__":
    main()
