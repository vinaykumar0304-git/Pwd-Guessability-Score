import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from scorer import PersonalItem, score_password, find_personal_matches, parse_date
from extractor import extract_tokens, _check_host, FetchError
import pytest

INFO = [PersonalItem("Child", "Aarav"), PersonalItem("Pet", "Bruno"),
        PersonalItem("Place", "Hyderabad"), PersonalItem("Date: My birthday", "1990-03-12", "date")]

def cats(pw):
    m, _ = find_personal_matches(pw, INFO)
    return {x.category for x in m}

def test_exact_name_and_year():
    assert cats("Aarav1990!") == {"Child", "Date: My birthday"}

def test_leetspeak():
    assert "Child" in cats("@@r4v#2024")

def test_reversed():
    assert "Pet" in cats("onurb!!77")

def test_date_formats():
    for pw in ["xx1203xx", "xx0312xx", "q12031990", "march90", "Mar12"]:
        assert "Date: My birthday" in cats(pw), pw

def test_place_matched_case_insensitive():
    assert "Place" in cats("HYDERABAD#1")

def test_personal_password_scores_low():
    r = score_password("Aarav@1990", INFO)
    assert r.score < 40 and r.verdict_level == "bad"

def test_random_passphrase_scores_high():
    r = score_password("velvet-orbit-cactus-lantern-92", INFO)
    assert r.score >= 70 and not r.personal_matches

def test_common_password_low():
    assert score_password("password123", []).score < 20

def test_parse_date_formats():
    assert parse_date("12/03/1990").month == 3
    assert parse_date("March 12, 1990").day == 12
    assert parse_date("12 Mar 1990").year == 1990

def test_extract_tokens():
    html = """<html><head><title>Priya Sharma - About</title>
    <script type="application/ld+json">{"@type":"Person","name":"Priya Sharma","birthDate":"1992-07-04","birthPlace":{"name":"Pune"}}</script>
    </head><body><h1>Hi, I'm Priya</h1><p>Mom to Kabir, born 4 July 1992. Our dog Simba loves the beach. @priya_s</p></body></html>"""
    vals = {t["value"] for t in extract_tokens(html)}
    assert {"Priya Sharma", "1992-07-04", "Pune", "Kabir", "Simba", "priya_s"} <= vals

@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://localhost/", "file:///etc/passwd", "http://169.254.169.254/", "http://10.0.0.1/"])
def test_ssrf_blocked(url):
    with pytest.raises(FetchError):
        _check_host(url)

def test_hibp_parsing(monkeypatch):
    import hashlib, scorer
    suffix = hashlib.sha1(b"hunter2").hexdigest().upper()[5:]
    class R:
        text = f"0000000000000000000000000000000000A:0\r\n{suffix}:17043\r\n"
        def raise_for_status(self): pass
    sent = {}
    def fake_get(url, **kw):
        sent["url"] = url; return R()
    monkeypatch.setattr(scorer.requests, "get", fake_get)
    res = scorer.score_password("hunter2", [], check_breach=True)
    assert res.breach["count"] == 17043 and res.score <= 5
    assert sent["url"].endswith(hashlib.sha1(b"hunter2").hexdigest().upper()[:5])  # only prefix sent


def test_visitor_counter(monkeypatch):
    import visitors, app as appmod
    calls = []
    def fake(action):
        calls.append(action); return 41 if action == "get" else 42
    monkeypatch.setattr(visitors, "_call", fake)
    monkeypatch.setattr(visitors, "_cache", {"value": None, "at": 0.0})
    c = appmod.app.test_client()
    r = c.get("/")
    assert visitors.COOKIE in r.headers.get("Set-Cookie", "")
    import time; time.sleep(0.2)
    assert "hit" in calls
    assert c.get("/api/visitors").get_json()["count"] == 42
    calls.clear()
    c.get("/")  # cookie set: not counted again
    time.sleep(0.1)
    assert "hit" not in calls
