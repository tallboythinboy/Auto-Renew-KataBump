#!/usr/bin/env python3
"""KataBump free-tier renewer — pure HTTP (no browser), for GitHub Actions.

Why pure HTTP works: the dashboard's auth is a plain session cookie
(kata_t + katabump_s) and the only anti-bot on /renew is Altcha, a local
proof-of-work widget that is solvable in Python. Cloudflare only gates on
cf_clearance + a user-agent that matches the Chromium major in sec-ch-ua.

Secrets / env needed:
  KATA_COOKIES   raw cookie header copied from a logged-in browser, e.g.
                 "kata_t=...; katabump_s=...; cf_clearance=..."
                 (multi-line "name=value" also accepted)
  KATA_SERVER_ID default 437602
  KATA_UA        optional user-agent override (default Chrome 148 / Linux)

Renewal window: the dashboard allows renewing only ~2 days before expiry and
rejects earlier with "Sie können Ihren Server noch nicht verlängern ...".

Exit codes: 0 renewed / nothing to do, 2 not yet renewable, 1 error.
"""
import base64
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://dashboard.katabump.com"
SERVER_ID = os.environ.get("KATA_SERVER_ID", "437602")
EDIT_URL = f"{BASE}/servers/edit?id={SERVER_ID}"
CHROME = os.environ.get("KATA_CHROME", "148")
UA = os.environ.get("KATA_UA") or (
    f"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    f"Chrome/{CHROME}.0.0.0 Safari/537.36")

HEADERS = {
    "Accept": ("text/html,application/xhtml+xml,application/xml;q=0.9,"
               "image/avif,image/webp,image/apng,*/*;q=0.8"),
    "Accept-Language": "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7",
    "sec-ch-ua": (f'"Chromium";v="{CHROME}", "Google Chrome";v="{CHROME}", '
                  '"Not/A)Brand";v="99"'),
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Linux"',
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
}


def log(msg):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}", flush=True)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def parse_cookies(raw):
    raw = raw.strip()
    if raw.startswith("["):
        return {d["name"]: d["value"] for d in json.loads(raw)}
    jar = {}
    for part in re.split(r"[;\n]+", raw):
        part = part.strip()
        if not part or part.startswith("#"):
            continue
        name, _, val = part.partition("=")
        if name.strip():
            jar[name.strip()] = val.strip()
    return jar


def fetch(url, jar, data=None, extra_headers=None, referer=None):
    body = urllib.parse.urlencode(data).encode() if data else None
    req = urllib.request.Request(url, data=body,
                                 method="POST" if data else "GET")
    for k, v in HEADERS.items():
        req.add_header(k, v)
    req.add_header("User-Agent", UA)
    if body:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        req.add_header("X-Requested-With", "XMLHttpRequest")
        req.add_header("Sec-Fetch-Mode", "cors")
        req.add_header("Sec-Fetch-Site", "same-origin")
        req.add_header("Accept", "application/json, text/javascript, */*; q=0.01")
    if referer:
        req.add_header("Referer", referer)
    if jar:
        req.add_header("Cookie", "; ".join(f"{k}={v}" for k, v in jar.items()))
    for k, v in (extra_headers or {}).items():
        req.add_header(k, v)
    try:
        r = OPENER.open(req, timeout=45)
        return r.status, r.headers, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf-8", "replace")


def solve_altcha(challenge_url, jar):
    """Altcha proof-of-work: sha256(salt + number) == challenge."""
    code, _, txt = fetch(challenge_url, jar,
                         extra_headers={"Accept": "application/json"})
    if code != 200:
        raise RuntimeError(f"challenge HTTP {code}")
    payload = json.loads(txt)
    salt, target = payload["salt"], payload["challenge"]
    algo = payload.get("algorithm", "SHA-256").replace("-", "").lower()
    maxnum = int(payload.get("maxnumber") or 100000)
    for n in range(maxnum + 1):
        if hashlib.new(algo, f"{salt}{n}".encode()).hexdigest() == target:
            solution = {
                "algorithm": payload.get("algorithm", "SHA-256"),
                "challenge": target,
                "number": n,
                "salt": salt,
                "signature": payload.get("signature", ""),
            }
            return base64.b64encode(json.dumps(solution).encode()).decode()
    raise RuntimeError("altcha unsolved")


def parse_expiry(html):
    m = re.search(r"Ablauf</[^>]+>\s*<[^>]*>\s*(\d{4}-\d{2}-\d{2})", html)
    if not m:
        m = re.search(r"Ablauf\s*(\d{4}-\d{2}-\d{2})", html)
    return m.group(1) if m else None


def main():
    raw = os.environ.get("KATA_COOKIES", "")
    if not raw.strip():
        log("ERROR KATA_COOKIES missing")
        return 1
    jar = parse_cookies(raw)

    code, _, html = fetch(EDIT_URL, jar)
    if code != 200 or "Serverdetails" not in html:
        log(f"ERROR not authenticated (HTTP {code}) — refresh KATA_COOKIES")
        return 1

    before = parse_expiry(html)
    auto = re.search(r"Automatische Verlängerung</[^>]+>\s*<[^>]*>\s*(\w+)", html)
    log(f"expiry={before} auto_renew={auto.group(1) if auto else '?'}")

    csrf = None
    for pat in (r'name="csrf"\s+value="([^"]+)"',
                r'name="csrf-token"\s+content="([^"]+)"',
                r'name="_token"\s+value="([^"]+)"',
                r'"csrfToken"\s*:\s*"([^"]+)"'):
        m = re.search(pat, html)
        if m:
            csrf = m.group(1)
            break

    altcha = ""
    m = re.search(r'challengeurl="([^"]+)"|"challengeUrl"\s*:\s*"([^"]+)"',
                  html, re.I)
    ch_url = (m.group(1) or m.group(2)) if m else f"{BASE}/api-client/altcha-challenge"
    if not ch_url.startswith("http"):
        ch_url = BASE + ("" if ch_url.startswith("/") else "/") + ch_url
    try:
        altcha = solve_altcha(ch_url, jar)
        log("altcha solved")
    except Exception as e:
        log(f"WARN altcha failed ({e!r}) — trying without token")

    data = {"csrf": csrf, "altcha": altcha}
    code, hdrs, txt = fetch(f"{BASE}/api-client/renew?id={SERVER_ID}", jar,
                            data=data, referer=EDIT_URL)
    loc = hdrs.get("location") or txt[:200]
    log(f"renew POST -> {code} {str(loc)[:140]}")

    if "renew-error=" in str(loc):
        raw_err = str(loc).split("renew-error=")[1].split("&")[0]
        err = urllib.parse.unquote_plus(raw_err)
        if "noch nicht verl" in err:
            log(f"SKIP {err[:120]}")
            return 2
        log(f"ERROR {err[:160]}")
        return 1

    code, _, html2 = fetch(EDIT_URL, jar)
    after = parse_expiry(html2)
    log(f"after expiry={after}")
    if after and after != before:
        log(f"OK renewed {before} -> {after}")
        return 0
    log(f"NO CHANGE before={before} after={after}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
