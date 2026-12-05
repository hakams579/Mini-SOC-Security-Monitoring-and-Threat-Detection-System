"""CSV log ingestion and validation helpers."""

from __future__ import annotations

import csv
from datetime import datetime
from pathlib import Path
from typing import Callable, TypeVar

from src.models import AuthEvent, NetworkEvent

T = TypeVar("T")


def parse_timestamp(raw: str) -> datetime:
    """Parse ISO-8601 or common space-delimited timestamps."""
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    for fmt in (None, "%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            if fmt is None:
                return datetime.fromisoformat(cleaned)
            return datetime.strptime(cleaned, fmt)
        except ValueError:
            continue
    raise ValueError(f"Unsupported timestamp format: {raw!r}")


def _load_csv_rows(
    path: Path,
    required_columns: set[str],
    row_builder: Callable[[dict[str, str]], T],
) -> tuple[list[T], list[str]]:
    """Read a CSV file into typed events while collecting non-fatal row warnings."""
    if not path.exists():
        return [], [f"Log file not found: {path}"]

    events: list[T] = []
    warnings: list[str] = []

    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            return [], [f"Empty or headerless CSV file: {path}"]

        missing = required_columns - set(reader.fieldnames)
        if missing:
            missing_list = ", ".join(sorted(missing))
            return [], [f"{path}: missing required columns: {missing_list}"]

        for line_num, raw_row in enumerate(reader, start=2):
            row = {k: (v or "").strip() for k, v in raw_row.items() if k is not None}
            try:
                events.append(row_builder(row))
            except (ValueError, KeyError) as exc:
                warnings.append(f"{path.name}:{line_num}: skipped malformed row ({exc})")

    return events, warnings


def load_auth_events(path: Path) -> tuple[list[AuthEvent], list[str]]:
    """Load authentication CSV logs into sorted AuthEvent objects."""
    required = {"timestamp", "username", "source_ip", "event_type", "status"}

    def build(row: dict[str, str]) -> AuthEvent:
        if not row["username"] or not row["source_ip"]:
            raise ValueError("username and source_ip must be non-empty")
        return AuthEvent(
            timestamp=parse_timestamp(row["timestamp"]),
            username=row["username"],
            source_ip=row["source_ip"],
            event_type=row["event_type"].upper(),
            status=row["status"].upper(),
            auth_method=row.get("auth_method", "").upper(),
            location=row.get("location") or "Unknown",
            device=row.get("device") or "unknown",
        )

    events, warnings = _load_csv_rows(path, required, build)
    events.sort(key=lambda e: e.timestamp)
    return events, warnings


def load_network_events(path: Path) -> tuple[list[NetworkEvent], list[str]]:
    """Load network/firewall CSV logs into sorted NetworkEvent objects."""
    required = {"timestamp", "source_ip", "dest_ip", "dest_port", "protocol", "action"}

    def build(row: dict[str, str]) -> NetworkEvent:
        dest_port = int(row["dest_port"])
        if not (0 <= dest_port <= 65535):
            raise ValueError(f"port out of range: {dest_port}")
        bytes_out = int(row.get("bytes_out") or 0)
        return NetworkEvent(
            timestamp=parse_timestamp(row["timestamp"]),
            source_ip=row["source_ip"],
            dest_ip=row["dest_ip"],
            dest_port=dest_port,
            protocol=row["protocol"].upper(),
            action=row["action"].upper(),
            bytes_out=max(0, bytes_out),
            service=row.get("service") or "unknown",
        )

    events, warnings = _load_csv_rows(path, required, build)
    events.sort(key=lambda e: e.timestamp)
    return events, warnings
