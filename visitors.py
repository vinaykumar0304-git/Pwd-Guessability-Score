"""Persistent visitor counter.

Render's free instances have no persistent disk, so the count is kept in an
external counter service (Abacus, https://abacus.jasoncameron.dev: free, no
sign-up). Set COUNTER_URL to use a different Abacus-compatible service, or
COUNTER_NAMESPACE / COUNTER_KEY to start a separate count.

A visitor is counted once per browser per day (tracked by a cookie that holds
no personal data). Calls are made in the background and cached, so the page
never waits on the counter service.
"""
from __future__ import annotations

import os
import threading
import time

import requests

BASE = os.environ.get("COUNTER_URL", "https://abacus.jasoncameron.dev").rstrip("/")
NAMESPACE = os.environ.get("COUNTER_NAMESPACE", "pwd-guessability-score")
KEY = os.environ.get("COUNTER_KEY", "visitors")
COOKIE = "pgs_seen"
COOKIE_MAX_AGE = 24 * 3600
CACHE_SECONDS = 30

_lock = threading.Lock()
_cache = {"value": None, "at": 0.0}


def _call(action: str) -> int | None:
    try:
        r = requests.get(f"{BASE}/{action}/{NAMESPACE}/{KEY}", timeout=4,
                         headers={"User-Agent": "password-guestimate-score"})
        if r.status_code == 404 and action == "get":
            return 0
        r.raise_for_status()
        return int(r.json()["value"])
    except (requests.RequestException, ValueError, KeyError, TypeError):
        return None


def _store(value: int | None) -> None:
    if value is None:
        return
    with _lock:
        if _cache["value"] is None or value >= _cache["value"]:
            _cache["value"] = value
        _cache["at"] = time.monotonic()


def record_visit() -> None:
    """Count a new visitor without blocking the request."""
    def run():
        v = _call("hit")
        _store(v)
    threading.Thread(target=run, daemon=True).start()


def current() -> int | None:
    with _lock:
        fresh = time.monotonic() - _cache["at"] < CACHE_SECONDS
        value = _cache["value"]
    if fresh and value is not None:
        return value
    _store(_call("get"))
    with _lock:
        return _cache["value"]
