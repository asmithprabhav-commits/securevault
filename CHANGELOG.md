# Changelog

## 1.1.0 (unreleased)

### Security
- **Admin access is a role, not a username.** Previously, whoever registered `admin` first got the Admin Panel. Sign-ups are now always normal users, and admins are created with `python -m securevault create-admin`.
- Account lockout after 5 failed logins in 15 minutes (configurable), logged as `LOGIN_LOCKED`.
- Unknown usernames still run a bcrypt check, so response time no longer reveals which accounts exist.
- Passwords over bcrypt's 72-byte limit are rejected with a message (bcrypt 5 would otherwise raise an error).
- Reviews are rendered as plain text (no Markdown link or image injection), with length limits and empty reviews rejected.
- A separate SQLite connection per operation instead of one cursor shared across all sessions.

### Changed
- Code moved out of `project3/`: the UI is now `app.py`, and the logic is in the `securevault/` package.
- Pinned dependencies, tests (23), CI on Python 3.11, 3.12 and 3.13, pip-audit, CodeQL, Dependabot, README, SECURITY.md.

## 1.0.1
- Registering an existing username no longer overwrites its password (account takeover fix). Strong passwords required. Failed logins logged.
