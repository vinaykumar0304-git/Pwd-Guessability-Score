"""Password scoring: baseline strength + personal-info matching + optional breach check.

The password is only ever held in memory for the duration of a call.
Nothing in this module logs, prints or stores it.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import date

import requests
from zxcvbn import zxcvbn

MIN_TOKEN_LEN = 3  # shorter word tokens cause too many false matches

# 1:1 leetspeak substitutions (keeps string length, so positions line up).
LEET_MAP = {
    "4": "a", "@": "a", "8": "b", "(": "c", "3": "e", "6": "g", "9": "g",
    "1": "i", "!": "i", "|": "i", "0": "o", "5": "s", "$": "s", "7": "t",
    "+": "t", "2": "z",
}
# Characters with a second plausible reading.
LEET_ALT = {"1": "l", "|": "l", "9": "q", "7": "l"}

MONTHS = ["january", "february", "march", "april", "may", "june", "july",
          "august", "september", "october", "november", "december"]


@dataclass
class PersonalItem:
    """Something the user told us (or we extracted) about themselves."""
    category: str      # e.g. "Child", "Pet", "Date", "Place"
    value: str         # what the user typed, shown back in the report
    kind: str = "word"  # "word" or "date"


@dataclass
class Match:
    category: str
    value: str
    matched_as: str   # the variant found in the password
    how: str          # "exact", "reversed", "leetspeak", "date format"
    start: int
    end: int


@dataclass
class Result:
    score: int
    verdict: str
    verdict_level: str          # "good", "weak", "bad"
    strength: dict
    personal_matches: list = field(default_factory=list)
    personal_coverage: float = 0.0
    breach: dict | None = None
    reasons: list = field(default_factory=list)
    suggestions: list = field(default_factory=list)


# --------------------------------------------------------------------------
# Variant generation
# --------------------------------------------------------------------------

def _norm_word(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def word_variants(value: str) -> set[str]:
    """Lowercased forms of a name/place/word, including each part of a multi-word value."""
    out = set()
    full = _norm_word(value)
    if len(full) >= MIN_TOKEN_LEN:
        out.add(full)
    for part in re.split(r"[\s\-_.,'/]+", value):
        p = _norm_word(part)
        if len(p) >= MIN_TOKEN_LEN:
            out.add(p)
    # initials of multi-word values, e.g. "New York City" -> "nyc"
    parts = [p for p in re.split(r"\s+", value.strip()) if p]
    if len(parts) >= 3:
        out.add("".join(p[0] for p in parts).lower())
    return out


def parse_date(value: str) -> date | None:
    value = value.strip()
    pats = [
        (r"^(\d{4})-(\d{1,2})-(\d{1,2})$", ("y", "m", "d")),
        (r"^(\d{1,2})[/.\-](\d{1,2})[/.\-](\d{4})$", ("d", "m", "y")),  # assume DD/MM/YYYY
    ]
    for pat, order in pats:
        m = re.match(pat, value)
        if m:
            parts = dict(zip(order, map(int, m.groups())))
            try:
                return date(parts["y"], parts["m"], parts["d"])
            except ValueError:
                # maybe MM/DD/YYYY
                try:
                    return date(parts["y"], parts["d"], parts["m"])
                except ValueError:
                    return None
    m = re.match(r"^(\d{1,2})\s+([A-Za-z]+)\.?,?\s+(\d{4})$", value)  # 12 March 1990
    if not m:
        m2 = re.match(r"^([A-Za-z]+)\.?\s+(\d{1,2}),?\s+(\d{4})$", value)  # March 12, 1990
        if m2:
            m = m2
            mon, d, y = m2.group(1), int(m2.group(2)), int(m2.group(3))
        else:
            return None
    else:
        d, mon, y = int(m.group(1)), m.group(2), int(m.group(3))
    mon = mon.lower()
    for i, name in enumerate(MONTHS):
        if name.startswith(mon[:3]):
            try:
                return date(y, i + 1, d)
            except ValueError:
                return None
    return None


def date_variants(d: date) -> set[str]:
    """Common ways a date ends up inside a password."""
    y4, y2 = f"{d.year:04d}", f"{d.year % 100:02d}"
    dd, mm = f"{d.day:02d}", f"{d.month:02d}"
    ds, ms = str(d.day), str(d.month)
    mon = MONTHS[d.month - 1]
    v = {
        y4,
        dd + mm, mm + dd,
        dd + mm + y4, mm + dd + y4, y4 + mm + dd, y4 + dd + mm,
        dd + mm + y2, mm + dd + y2, y2 + mm + dd,
        ds + ms + y4, ms + ds + y4, ds + ms + y2, ms + ds + y2,
        mm + y4, mm + y2, y4 + mm,
        mon, mon[:3], mon + y4, mon[:3] + y4, mon + dd, mon[:3] + dd, dd + mon, dd + mon[:3],
        mon + ds, ds + mon, ds + mon[:3], mon[:3] + ds,
    }
    # 2-digit year alone only when it is not trivially common in passwords
    v.add(y2)
    return {x for x in v if len(x) >= 2}


def build_tokens(items: list[PersonalItem]) -> list[tuple[str, PersonalItem]]:
    tokens: list[tuple[str, PersonalItem]] = []
    for it in items:
        if not it.value or not it.value.strip():
            continue
        if it.kind == "date":
            d = parse_date(it.value)
            if d:
                tokens += [(t, it) for t in date_variants(d)]
            else:
                # a bare year or free-form number
                n = _norm_word(it.value)
                if len(n) >= 2:
                    tokens.append((n, it))
        else:
            tokens += [(t, it) for t in word_variants(it.value)]
    # longest first so the most specific match wins
    tokens.sort(key=lambda t: -len(t[0]))
    return tokens


# --------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------

def _deleet_forms(pw_lower: str) -> list[str]:
    primary = "".join(LEET_MAP.get(c, c) for c in pw_lower)
    alt = "".join(LEET_ALT.get(c, LEET_MAP.get(c, c)) for c in pw_lower)
    return [f for f in dict.fromkeys([primary, alt]) if f != pw_lower]


def find_personal_matches(password: str, items: list[PersonalItem]) -> tuple[list[Match], float]:
    pw = password.lower()
    if not pw:
        return [], 0.0
    forms = [(pw, "exact"), (pw[::-1], "reversed")]
    forms += [(f, "leetspeak") for f in _deleet_forms(pw)]
    covered = [False] * len(pw)
    matches: list[Match] = []
    seen = set()

    for token, item in build_tokens(items):
        is_digits = token.isdigit()
        for form, how in forms:
            # Digit tokens must match the raw password, not the de-leeted one (0->o etc.)
            if is_digits and how == "leetspeak":
                continue
            start = form.find(token)
            while start != -1:
                end = start + len(token)
                if how == "reversed":
                    s, e = len(pw) - end, len(pw) - start
                else:
                    s, e = start, end
                # skip if already fully explained by a longer match
                if not all(covered[s:e]):
                    key = (item.category, item.value, s, e)
                    if key not in seen:
                        seen.add(key)
                        label = how
                        if item.kind == "date" and how == "exact":
                            label = "date format"
                        matches.append(Match(item.category, item.value, password[s:e], label, s, e))
                    for i in range(s, e):
                        covered[i] = True
                start = form.find(token, start + 1)

    coverage = len(_merge_spans(matches)) / len(pw) if matches else 0.0
    return matches, round(coverage, 3)


def _merge_spans(matches: list[Match]):
    pos = set()
    for m in matches:
        pos.update(range(m.start, m.end))
    return pos


# --------------------------------------------------------------------------
# Breach check (Have I Been Pwned, k-anonymity)
# --------------------------------------------------------------------------

def hibp_count(password: str, timeout: float = 6.0) -> dict:
    """Return {'checked': bool, 'count': int, 'error': str|None}.

    Only the first 5 hex chars of the SHA-1 hash leave this machine.
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        r = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"Add-Padding": "true", "User-Agent": "password-risk-scorer"},
            timeout=timeout,
        )
        r.raise_for_status()
    except requests.RequestException as exc:
        return {"checked": False, "count": 0, "error": type(exc).__name__}
    for line in r.text.splitlines():
        h, _, cnt = line.partition(":")
        if h.strip() == suffix:
            n = int(cnt.strip() or 0)
            if n > 0:  # padding entries have count 0
                return {"checked": True, "count": n, "error": None}
    return {"checked": True, "count": 0, "error": None}


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------

def _guesses_to_points(log10: float) -> int:
    # 10^4 guesses ~ 0 pts, 10^14+ guesses ~ 100 pts (offline slow-hash territory)
    return max(0, min(100, round((log10 - 4) * 10)))


def score_password(password: str, items: list[PersonalItem], check_breach: bool = False) -> Result:
    if not password:
        return Result(0, "Enter a password to score", "bad", {})

    pw_trunc = password[:128]  # zxcvbn gets slow on very long input
    base = zxcvbn(pw_trunc)
    tokens = sorted({t for t, _ in build_tokens(items) if len(t) >= MIN_TOKEN_LEN})
    personal = zxcvbn(pw_trunc, user_inputs=tokens) if tokens else base

    matches, coverage = find_personal_matches(password, items)

    base_pts = _guesses_to_points(base["guesses_log10"])
    pts = _guesses_to_points(personal["guesses_log10"])
    reasons, suggestions = [], []

    if len(password) < 12:
        pts = min(pts, 60)
        reasons.append(f"Only {len(password)} characters long; 12 or more is recommended.")

    if matches:
        # Each matched personal item is something an attacker who knows you would try first.
        distinct = {(m.category, m.value) for m in matches}
        pts -= round(coverage * 50) + 5 * (len(distinct) - 1)
        if coverage >= 0.5:
            pts = min(pts, 25)
        elif coverage > 0:
            pts = min(pts, 55)
        names = ", ".join(sorted({f"{c}: {v}" for c, v in distinct}))
        reasons.append(f"{round(coverage * 100)}% of the password is built from your personal info ({names}).")
        suggestions.append("Remove names, dates and places linked to you; leetspeak and reversing do not hide them.")

    breach = None
    if check_breach:
        breach = hibp_count(password)
        if breach["count"] > 0:
            pts = min(pts, 5)
            reasons.append(f"Seen {breach['count']:,} times in known data breaches.")
            suggestions.append("Never use a password that appears in breach lists.")

    pts = max(0, min(100, pts))
    if personal["feedback"].get("warning"):
        reasons.append(personal["feedback"]["warning"])
    suggestions += personal["feedback"].get("suggestions", [])
    if pts < 70 and not any("passphrase" in s.lower() for s in suggestions):
        suggestions.append("Try a random passphrase of 4 to 5 unrelated words, or use a password manager.")

    if pts >= 70:
        verdict, level = "Safe to use", "good"
    elif pts >= 40:
        verdict, level = "Weak: not recommended", "weak"
    else:
        verdict, level = "Do not use", "bad"

    ct = personal["crack_times_display"]
    strength = {
        "zxcvbn_score": personal["score"],
        "guesses_log10": round(float(personal["guesses_log10"]), 2),
        "baseline_points": base_pts,
        "crack_time_online": ct["online_no_throttling_10_per_second"],
        "crack_time_offline_fast": ct["offline_fast_hashing_1e10_per_second"],
        "length": len(password),
    }
    return Result(
        score=pts, verdict=verdict, verdict_level=level, strength=strength,
        personal_matches=[m.__dict__ for m in matches], personal_coverage=coverage,
        breach=breach, reasons=list(dict.fromkeys(reasons)),
        suggestions=list(dict.fromkeys(suggestions)),
    )
