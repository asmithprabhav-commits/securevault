# SecureVault

A small Streamlit login vault built to practise **secure authentication**: bcrypt password hashing, password-strength rules, account lockout, role-based admin access and an audit log, all with automated tests.

## Problem

Login systems written for class projects often store weak or plain-text passwords, let anyone guess endlessly, and decide who is an admin by username. Each of these is a real-world vulnerability.

## Solution

SecureVault keeps the app small but gets those basics right:

| Threat | Defence |
|---|---|
| Stolen database | Passwords stored only as **bcrypt** hashes (salted, deliberately slow) |
| Weak passwords | **zxcvbn** strength check (score ≥ 3 of 4) that also rejects passwords built from the username |
| Account takeover by re-registering | Usernames are unique, and an existing account can never be overwritten |
| Password guessing | **Lockout** after 5 failed logins within 15 minutes (configurable); a successful login resets the count |
| Username enumeration | A missing user still costs a full bcrypt check, so response time doesn't reveal which usernames exist |
| Privilege escalation | Admin is a **role** set only from the server's command line. Registering the name `admin` gives no special rights |
| Over-long input | bcrypt's 72-byte limit is enforced with a clear message instead of a crash; usernames and reviews are length-limited |
| Content injection | Reviews are shown as plain text: Markdown links and images in user input are never rendered |
| Accountability | **Audit log** of registrations, logins, failures, lockouts, logouts and role changes, visible in the Admin Panel |

## Features

- Register and sign in with strength feedback
- Dashboard with **Reviews** and a small **Password Cracking Simulator** (a toy showing why simple checksums make bad hashes)
- **Admin Panel** (admin role only) showing the audit log
- Admin command line: `create-admin`, `promote`, `demote`

## Architecture

```mermaid
flowchart LR
    U[Browser] --> UI[app.py<br/>Streamlit pages]
    UI --> C[securevault/core.py<br/>register · login · lockout · roles · reviews]
    CLI[python -m securevault<br/>create-admin / promote] --> C
    C --> H[bcrypt + zxcvbn]
    C --> DB[(SQLite<br/>users · audit_logs · reviews)]
```

All security logic lives in `securevault/core.py` (no Streamlit code), so it's unit-tested directly. Each call opens its own SQLite connection, so simultaneous users never share a cursor.

## Getting started

Python 3.11 or newer.

```bash
git clone https://github.com/asmithprabhav-commits/securevault.git
cd securevault
pip install -r requirements.txt
python -m securevault create-admin your_admin_name     # asks for the password (input hidden)
streamlit run app.py
```

Then open http://localhost:8501: register a normal account, or sign in as your admin to see the Admin Panel.

Settings (optional; see `.env.example`): `SECUREVAULT_DB`, `SECUREVAULT_MAX_FAILED`, `SECUREVAULT_LOCK_MINUTES`.

**Upgrading an existing `secure_vault.db`:** the app adds the new `role` column automatically and marks every existing account as a normal user, including one called `admin`. Run `python -m securevault promote <name>` for the real admin.

## Testing

```bash
pip install -r requirements-dev.txt
pytest -v
```

**23 tests:**
- **Core security logic:**
  - account takeover is blocked;
  - weak, empty, invalid and over-long input is rejected;
  - sign-ups never become admin;
  - promote and demote work, and old databases migrate safely;
  - the admin CLI works;
  - lockout, counter reset and expiry behave correctly;
  - unknown users still run bcrypt;
  - review validation and order.
- **The real Streamlit page,** run headlessly:
  - registration;
  - the wrong-password message;
  - the Admin Panel only for the admin role;
  - review Markdown is not rendered.

CI runs on Python 3.11, 3.12 and 3.13, plus `ruff`, a `pip-audit` dependency scan and CodeQL code scanning. Latest local run: **23 passed** (Python 3.12, Windows).

## Limitations

- **Lockout is per username,** so someone can deliberately lock a known user out for 15 minutes. Production systems add per-IP limits and CAPTCHA or step-up checks.
- **SQLite and in-process sessions** suit one server only.
- **No password reset, MFA or session timeout yet.**
- **Use HTTPS** if deployed. Streamlit itself doesn't provide it.

## Future improvements

- TOTP two-factor authentication
- Per-IP rate limiting alongside the per-account lockout
- Password reset flow with expiring tokens

## Contributing

Pull requests are welcome. Run `ruff check .` and `pytest` first. Report vulnerabilities privately (see [SECURITY.md](SECURITY.md)).
