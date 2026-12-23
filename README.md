# Auto-Renew-KataBump

Keeps a KataBump **Free** server alive.

* Free plan must be renewed every 4 days; the dashboard opens the renewal window
  ~2 days before expiry and rejects earlier with
  `Sie können Ihren Server noch nicht verlängern ... ab dem <date>`.
* The renewer is **pure HTTP** — no browser, no xvfb, no chromedriver.
  Auth is a session cookie; the only anti-bot on `/renew` is Altcha
  (a local proof-of-work) which is solved in Python.

## Secrets

| Secret | Meaning |
| --- | --- |
| `KATA_COOKIES` | raw cookie header from a logged-in browser: `kata_t=...; katabump_s=...; cf_clearance=...` |
| `TG_TOKEN` | Telegram bot token (optional) |
| `TG_CHAT_ID` | Telegram chat id (optional) |

## Variables

| Variable | Meaning |
| --- | --- |
| `KATA_SERVER_ID` | server id, e.g. `437602` |
| `KATA_CHROME` | Chromium major used for `sec-ch-ua` / UA, e.g. `148` |

> The user-agent must match the Chromium major in `sec-ch-ua`, otherwise the
> dashboard answers `302 -> /auth/login` even with valid cookies.

## Notes

* `KATABUMP_LAST_RENEW` is written back after a successful renew and gates runs
  to one attempt per 60 h.
* The `katabump_s` cookie expires in ~1 week — refresh `KATA_COOKIES` when the
  workflow reports "not authenticated".
