# MediConnect

**Track:** Good Health & Well-being
**Assignment:** Develop one idea and incorporate one web security technique to safeguard user/server data.

## The problem

Lakshmi is 68 and lives with Type 2 diabetes. She manages her household during
the day and often forgets her afternoon medication in the middle of chores.
Her daughter calls to remind her when she can, but there's no shared,
reliable record of what was actually taken versus what was just reminded.

This is a composite of several personas from the Code for Communities brief
(elderly patients on daily medication, with a caregiver checking in
remotely) — the "medication adherence and caregiving" cluster.

## What it builds

MediConnect is a small Flask web app where a caregiver:

1. Creates an account for the person they care for.
2. Adds each medicine with its dosage and time of day (morning / afternoon /
   evening / night).
3. Sees the day laid out as a **pillbox** — one compartment per time slot —
   and marks a dose "given" once it's actually confirmed taken.

Every medicine record is private to the caregiver account that created it.

**Design note carried over from the brief:** the "Ask about" section for
similar teams flags that a "medicine taken" tap is a *self-report*, not a
verified dose. This app doesn't claim otherwise — "Mark given" records that
a caregiver confirmed it, not that a sensor detected it, and the copy is
worded to reflect that.

## The security technique: password hashing + session-based authentication

This is the headline requirement for the assignment, implemented in `app.py`:

| What | Where | Why it matters |
|---|---|---|
| Passwords are hashed with `werkzeug.security.generate_password_hash` (PBKDF2-SHA256, salted) before being written to SQLite | `register()` | If the database were ever leaked, no one's actual password is exposed — only irreversible salted hashes. |
| Login compares hashes with `check_password_hash`, never the raw password | `login()` | The plaintext password only exists briefly in server memory during the request; it's never stored or logged. |
| Every sensitive route is wrapped in `@login_required`, which checks a signed session cookie | `dashboard`, `add_medicine`, `mark_taken`, `delete_medicine` | Prevents anyone from reaching another family's data by guessing a URL while logged out. |
| Every query that touches medicine rows also filters by `user_id` | `mark_taken()`, `delete_medicine()`, `dashboard()` | Prevents one *logged-in* caregiver from reading or editing another caregiver's rows, even by guessing an id. |
| `SESSION_COOKIE_HTTPONLY` and `SESSION_COOKIE_SAMESITE=Lax` | `app.config` | Blunts session-cookie theft via XSS and basic cross-site request forgery. |

Two smaller protections came along for free and are worth mentioning if
asked:
- All SQL uses `?` placeholders (parameterized queries) instead of string
  concatenation, which also rules out SQL injection.
- Jinja2 (Flask's template engine) auto-escapes every variable printed in
  a template, which rules out reflected XSS from medicine names, dosages,
  etc.

## Running it

```bash
python -m venv venv
source venv/bin/activate        # on Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Then open `http://127.0.0.1:5000`. The first run creates `mediconnect.db`
automatically (SQLite, no separate database server needed).

## What to change before this touches real data

`SECRET_KEY` is hard-coded for local demo purposes — in any real deployment
it must be loaded from an environment variable, generated with
`secrets.token_hex(32)`, and never committed to source control. The app
should also run behind HTTPS in production, since even hashed session
cookies can be intercepted over plain HTTP.

## Team notes / demo script

1. Register a caregiver account.
2. Show the empty pillbox, then add two or three medicines across different
   time slots.
3. Mark one "given" and show the state change.
4. Log out, then try to visit `/dashboard` directly — show the redirect to
   login.
5. Open `app.py` and point at the three `# SECURITY:` comments to explain
   the hashing and access-control logic in under a minute.
