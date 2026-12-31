"""API timestamps must be timezone-aware UTC (regression: naive strings).

Storage is naive UTC; browsers parse a zone-less ISO string as LOCAL time,
which made the dashboard show runs hours in the future. Every timestamp the
API emits must therefore carry the UTC offset.
"""

import json
from datetime import datetime, timezone

from backend.tests.conftest import base_run_config


def _is_aware_utc(value: str) -> bool:
    assert value.endswith("+00:00") or value.endswith("Z"), value
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    assert parsed.tzinfo is not None
    assert parsed.utcoffset().total_seconds() == 0
    return True


def _create_run(client, cert_fixtures):
    return client.post(
        "/api/test-runs",
        data={"config": json.dumps(base_run_config())},
        files={"issuer_cert": ("issuer.pem", cert_fixtures["ca_pem"])},
    )


def test_run_timestamps_are_utc_aware(app_client, cert_fixtures):
    run_id = _create_run(app_client, cert_fixtures).json()["id"]

    detail = app_client.get(f"/api/test-runs/{run_id}").json()
    assert _is_aware_utc(detail["created_at"])

    listing = app_client.get("/api/test-runs").json()
    entry = next(r for r in (listing["items"] if isinstance(listing, dict) else listing) if r["id"] == run_id)
    assert _is_aware_utc(entry["created_at"])


def test_stream_event_timestamps_are_utc_aware(app_client, cert_fixtures):
    run_id = _create_run(app_client, cert_fixtures).json()["id"]
    # Wait for terminal state so the replay includes a run_status snapshot.
    import time

    for _ in range(100):
        if app_client.get(f"/api/test-runs/{run_id}").json()["status"] in (
            "completed", "failed", "cancelled", "timed_out",
        ):
            break
        time.sleep(0.1)

    with app_client.stream("GET", f"/api/test-runs/{run_id}/stream/sse") as stream:
        for line in stream.iter_lines():
            if line.startswith("data: ") and line != "data: {}":
                event = json.loads(line[len("data: "):])
                snapshot = event.get("data") or {}
                if event.get("type") == "run_status" and snapshot.get("created_at"):
                    assert _is_aware_utc(snapshot["created_at"])
                    break
            if line.startswith("event: end"):
                raise AssertionError("no run_status event with created_at seen")


def test_export_timestamps_are_utc_aware(app_client, cert_fixtures):
    run_id = _create_run(app_client, cert_fixtures).json()["id"]
    import time

    for _ in range(100):
        if app_client.get(f"/api/test-runs/{run_id}").json()["status"] in (
            "completed", "failed", "cancelled", "timed_out",
        ):
            break
        time.sleep(0.1)

    export = app_client.get(f"/api/test-runs/{run_id}/export/json").json()
    run = export["run"]
    assert _is_aware_utc(run["created_at"])
    for result in export["results"]:
        if result.get("started_at"):
            assert _is_aware_utc(result["started_at"])
    for log in export.get("logs", []):
        if log.get("ts"):
            assert _is_aware_utc(log["ts"])
