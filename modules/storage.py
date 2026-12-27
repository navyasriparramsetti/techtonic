"""Persistent JSON storage for scan history and community scam reports."""

from __future__ import annotations

import json
from pathlib import Path

from .config import DATA_DIR, HISTORY_FILE, LAST_RESULT_FILE, REPORTS_FILE


def _ensure_data_dir() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def _read_json(path: Path, default):
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _write_json(path: Path, payload) -> None:
    _ensure_data_dir()
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def load_scan_history() -> list[dict]:
    data = _read_json(HISTORY_FILE, [])
    return data if isinstance(data, list) else []


def save_scan_history(history: list[dict]) -> None:
    _write_json(HISTORY_FILE, history)


def append_scan_history(result: dict) -> list[dict]:
    history = load_scan_history()
    history.append(result)
    save_scan_history(history)
    return history


def delete_scan_entry(index_from_newest: int, history: list[dict]) -> list[dict]:
    """Delete an item by index in reversed (newest-first) order."""
    if not history:
        return history
    actual_idx = len(history) - 1 - index_from_newest
    if 0 <= actual_idx < len(history):
        updated = history[:actual_idx] + history[actual_idx + 1 :]
        save_scan_history(updated)
        return updated
    return history


def load_last_result() -> dict | None:
    data = _read_json(LAST_RESULT_FILE, None)
    return data if isinstance(data, dict) else None


def save_last_result(result: dict | None) -> None:
    if result is None:
        if LAST_RESULT_FILE.is_file():
            LAST_RESULT_FILE.unlink()
        return
    _write_json(LAST_RESULT_FILE, result)


def load_scam_reports() -> list[dict]:
    data = _read_json(REPORTS_FILE, [])
    return data if isinstance(data, list) else []


def save_scam_report(report: dict) -> list[dict]:
    reports = load_scam_reports()
    reports.append(report)
    _write_json(REPORTS_FILE, reports)
    return reports
