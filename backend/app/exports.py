"""JSON and CSV export builders for completed (or in-flight) runs."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any, Dict, List

from .orm import Result, Run, RunEvent, utc_json_default

def _iso(dt: "datetime | None") -> "str | None":
    """Aware UTC ISO-8601 for exports; stored values are naive UTC."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


CSV_COLUMNS = [
    "id",
    "category",
    "name",
    "status",
    "message",
    "duration_ms",
    "started_at",
    "ended_at",
    "details",
]


def build_json_export(run: Run, results: List[Result], events: List[RunEvent]) -> Dict[str, Any]:
    return {
        "run": {
            "id": run.id,
            "name": run.name,
            "ocsp_url": run.ocsp_url,
            "status": run.status,
            "created_at": _iso(run.created_at),
            "started_at": _iso(run.started_at),
            "finished_at": _iso(run.finished_at),
            "totals": run.totals,
            "latency": json.loads(run.latency_json) if run.latency_json else None,
            "error": run.error,
            "config": run.config,
        },
        "results": [
            {
                "id": r.id,
                "category": r.category,
                "name": r.name,
                "status": r.status,
                "message": r.message,
                "details": r.details,
                "started_at": _iso(r.started_at),
                "ended_at": _iso(r.ended_at),
                "duration_ms": r.duration_ms,
            }
            for r in results
        ],
        "logs": [
            {"seq": e.seq, "ts": _iso(e.ts), **e.payload}
            for e in events
            if e.type == "log"
        ],
    }


def build_csv_export(results: List[Result]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS)
    writer.writeheader()
    for r in results:
        writer.writerow(
            {
                "id": r.id,
                "category": r.category,
                "name": r.name,
                "status": r.status,
                "message": r.message,
                "duration_ms": r.duration_ms,
                "started_at": _iso(r.started_at) or "",
                "ended_at": _iso(r.ended_at) or "",
                "details": json.dumps(r.details, default=utc_json_default),
            }
        )
    return buffer.getvalue()
