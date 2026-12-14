# Password Guestimate Score

A small local web app that tells you whether a password could be guessed by someone who knows
you, the way a social-engineering attacker would: by trying your kids' names, your pet, your
birthday, your hometown, and so on.

It gives a **0–100 score**, a verdict (**Safe to use** / **Weak: not recommended** / **Do not use**),
and a table of which of your personal details were found in the password.

## How it scores

1. **Baseline strength** with [zxcvbn](https://github.com/dwolfhub/zxcvbn-python): estimated guesses,
   common-password lists, keyboard patterns, sequences, repeats and dictionary words.
2. **Personal-info matching.** Every detail you enter is expanded into variants and searched for in
   the password:
   - names and places: case-insensitive, each word of a multi-word value, initials (`New York City` → `nyc`)
   - leetspeak (`K4bir`, `@arav`, `Hyd3rabad`) and reversed text (`onurb`)
   - dates: `1990`, `90`, `1203`, `0312`, `12031990`, `120390`, `1231990`, `mar12`, `march90`, and more
   The details are also fed to zxcvbn as user inputs, so its guess estimate reflects an attacker who knows them.
   The score is reduced by how much of the password is personal info, and capped at 25 when half or more is.
3. **Breach check (optional)** with the Have I Been Pwned
   [k-anonymity range API](https://haveibeenpwned.com/API/v3#PwnedPasswords). Only the first 5 hex
   characters of the SHA-1 hash are sent, with response padding on. A breached password is capped at 5.
4. Passwords under 12 characters are capped at 60.

Verdict: 70–100 Safe to use, 40–69 Weak, 0–39 Do not use.

## Reading your public pages

You can paste links to **your own** public pages (personal site, blog, public profile). The app
fetches just those pages and pulls out candidate details: schema.org Person data (name, birth date,
birthplace), the page title and meta description, headings, dates, years, `@handles`, and frequent
capitalised words (likely names and places). They show up as chips; remove any that aren't about you,
then score.

**Why it doesn't search or scrape social media for you.** This is deliberately a self-assessment
tool. It does not search the internet for a person or crawl social networks:

- Most platforms (Facebook, Instagram, LinkedIn, X, TikTok) forbid scraping in their terms and block
  it technically. Their pages usually need a login, so a fetch returns little or an HTTP 403.
- A tool that collects names, birthdays and family members of anyone you type in works as a doxxing
  tool. Keeping input to details you provide and pages you own avoids that.

Tip: the best "scrape" is your own memory. Open your profiles, look at what's public (kids' names in
posts, birthday wishes, check-ins, pet photos) and type those into the form.

## Privacy and safety

- The password is sent only from your browser to this app, held in memory for the
  request, and never written to disk or logs. Responses are sent with `Cache-Control: no-store`.
- Run locally, the server binds to localhost. Hosted, it is served over HTTPS only.
- URL fetching refuses non-http(s) schemes, non-standard ports and private/internal IP addresses
  (also after redirects), caps pages at 2 MB, and reads at most 5 URLs per request.
- Page content is rendered with `textContent` only, so fetched text can't inject HTML into the UI.

## Run it

Requires Python 3.10+.

```bash
cd password-risk-scorer
python -m venv .venv
# macOS/Linux:
source .venv/bin/activate
# Windows:
.venv\Scripts\activate
pip install -r requirements-dev.txt
python app.py
```

Open http://127.0.0.1:5000. Use `PORT=8080 python app.py` to change the port.

Run the tests with `python -m pytest -q`.

## Deploy

The repo is ready for [Render](https://render.com) (free plan):

1. In Render, choose **New > Blueprint** and pick this repository. `render.yaml` sets everything up.
2. Render builds with `pip install -r requirements.txt` and runs `gunicorn -c gunicorn.conf.py app:app`.
3. You get an HTTPS URL like `https://password-guestimate-score.onrender.com`. Free services sleep after
   idle time, so the first visit can take up to a minute.

Any Docker host works too: `docker build -t pwscore . && docker run -p 10000:10000 pwscore`.

In production (`FLASK_ENV=production` or on Render) the app redirects HTTP to HTTPS, sends HSTS and a
strict Content-Security-Policy, writes no access log, and rate-limits each IP
(30 scores and 6 page reads a minute).

## Visitor counter

The count at the top right is the number of unique visitors, counted once per browser per day using a
cookie that holds no personal data. Render's free plan has no persistent disk, so the count is stored
in [Abacus](https://abacus.jasoncameron.dev), a free counter service that needs no account. Set
`COUNTER_NAMESPACE`/`COUNTER_KEY` to start a separate count, or `COUNTER_URL` for another
Abacus-compatible service. If the service is unreachable the counter shows a dash; the app keeps working.

## Files

| File | What it does |
|---|---|
| `app.py` | Flask app: page, `POST /api/score`, `POST /api/extract` |
| `scorer.py` | Strength, variant generation, personal-info matching, HIBP check, final score |
| `extractor.py` | Safe fetching of user-supplied URLs and token extraction |
| `visitors.py` | Visitor counter |
| `templates/index.html`, `static/` | Single-page UI (vanilla JS, no build step) |
| `gunicorn.conf.py`, `Dockerfile`, `render.yaml` | Production config |
| `tests/test_scorer.py` | Unit tests |

## Limitations

- zxcvbn's dictionaries are mostly English; names from other languages are only caught if you enter them.
- Ambiguous dates like `04/07/1992` are read as day/month. The date picker avoids this.
- Short tokens (under 3 letters) are ignored to avoid false matches, except date fragments.
- A 2-digit year like `90` can match by coincidence; check the table to see what was matched.
