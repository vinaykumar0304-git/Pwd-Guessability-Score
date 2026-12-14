"""Password personal-info risk scorer: Flask web app.

Local:       python app.py   then open http://127.0.0.1:5000
Production:  gunicorn -c gunicorn.conf.py app:app
"""
from __future__ import annotations

import logging
import os
import threading
import time
from collections import defaultdict, deque

from flask import Flask, jsonify, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix

from extractor import extract_from_urls
import visitors
from scorer import PersonalItem, score_password

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 256 * 1024
# Behind Render/nginx: trust one proxy hop for client IP and scheme.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
PRODUCTION = os.environ.get("FLASK_ENV") == "production" or bool(os.environ.get("RENDER"))

# Simple per-IP sliding-window rate limits (per worker process).
LIMITS = {"score": (30, 60), "extract": (6, 60)}  # (requests, seconds)
_hits: dict = defaultdict(deque)
_hits_lock = threading.Lock()


def rate_limited(bucket: str) -> bool:
    n, window = LIMITS[bucket]
    key = (bucket, request.remote_addr or "?")
    now = time.monotonic()
    with _hits_lock:
        q = _hits[key]
        while q and now - q[0] > window:
            q.popleft()
        if len(q) >= n:
            return True
        q.append(now)
        if len(_hits) > 10000:  # keep memory bounded
            _hits.clear()
    return False

# Werkzeug's access log only records method + path (never bodies), but keep it quiet anyway.
logging.getLogger("werkzeug").setLevel(logging.WARNING)

FIELD_CATEGORIES = {
    "self": "Your name",
    "partner": "Partner/spouse",
    "children": "Child",
    "parents": "Parent",
    "siblings": "Sibling",
    "friends": "Friend",
    "pets": "Pet",
    "places": "Place",
    "other": "Other",
}


@app.after_request
def no_store(resp):
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    if PRODUCTION:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp


@app.before_request
def force_https():
    if PRODUCTION and request.scheme != "https" and request.path != "/healthz":
        from flask import redirect
        return redirect(request.url.replace("http://", "https://", 1), code=301)


@app.get("/healthz")
def healthz():
    return "ok"


@app.get("/")
def index():
    resp = app.make_response(render_template("index.html"))
    if not request.cookies.get(visitors.COOKIE):
        visitors.record_visit()
        resp.set_cookie(visitors.COOKIE, "1", max_age=visitors.COOKIE_MAX_AGE,
                        secure=PRODUCTION, httponly=True, samesite="Lax")
    return resp


@app.get("/favicon.ico")
def favicon():
    return app.send_static_file("favicon.ico")


@app.get("/apple-touch-icon.png")
@app.get("/apple-touch-icon-precomposed.png")
def apple_touch_icon():
    return app.send_static_file("icons/apple-touch-icon.png")


@app.get("/api/visitors")
def api_visitors():
    return jsonify(count=visitors.current())


def _items_from_payload(data: dict) -> list[PersonalItem]:
    items: list[PersonalItem] = []
    info = data.get("info") or {}
    for key, cat in FIELD_CATEGORIES.items():
        for v in info.get(key) or []:
            if isinstance(v, str) and v.strip():
                items.append(PersonalItem(cat, v.strip()[:100], "word"))
    for d in info.get("dates") or []:
        if isinstance(d, dict) and str(d.get("value", "")).strip():
            label = str(d.get("label") or "Date")[:40]
            items.append(PersonalItem(f"Date: {label}", str(d["value"]).strip()[:40], "date"))
    for t in data.get("extracted") or []:
        if isinstance(t, dict) and str(t.get("value", "")).strip():
            kind = "date" if t.get("kind") == "date" else "word"
            items.append(PersonalItem(str(t.get("category", "From page"))[:40], str(t["value"])[:100], kind))
    return items[:500]


@app.post("/api/score")
def api_score():
    if rate_limited("score"):
        return jsonify(error="Too many requests. Please wait a minute."), 429
    data = request.get_json(silent=True) or {}
    password = data.get("password") or ""
    if not isinstance(password, str) or len(password) > 256:
        return jsonify(error="Password must be text up to 256 characters."), 400
    result = score_password(password, _items_from_payload(data), bool(data.get("check_breach")))
    del password, data  # don't keep it around longer than needed
    return jsonify(result.__dict__)


@app.post("/api/extract")
def api_extract():
    if rate_limited("extract"):
        return jsonify(error="Too many page reads. Please wait a minute.", tokens=[], sources=[]), 429
    data = request.get_json(silent=True) or {}
    urls = data.get("urls") or []
    if not isinstance(urls, list):
        return jsonify(error="urls must be a list"), 400
    return jsonify(extract_from_urls([str(u) for u in urls]))


if __name__ == "__main__":
    # Bind to localhost only: this is a personal self-check tool.
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)))
