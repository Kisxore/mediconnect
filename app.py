"""
MediConnect — a medicine reminder & tracker built for caregivers of elderly
patients (e.g. a daughter managing her 72-year-old mother's blood-pressure
tablets, based on the "medicine reminder for elderly patients" idea from the
Code for Communities brief).

WEB SECURITY TECHNIQUE DEMONSTRATED: Password hashing + session-based login
authentication.

  - Passwords are never stored or compared in plaintext. `generate_password_hash`
    salts and hashes every password (PBKDF2-SHA256) before it touches the
    database, so a stolen database never reveals anyone's real password.
  - `check_password_hash` re-hashes the login attempt with the stored salt
    and compares digests — the plaintext password is never held anywhere
    except briefly in memory during the request.
  - Every protected route is wrapped in `@login_required`, which checks a
    signed, HTTP-only session cookie rather than trusting anything the
    client claims about who it is.
  - Every database query that touches a specific user's rows also filters
    by `user_id`, so one logged-in caregiver can never read or modify
    another family's medicine data just by guessing a URL.

A second layer of protection (SQL injection prevention) comes for free
because every query uses "?" parameter placeholders instead of string-
concatenated SQL — worth mentioning in your submission notes even though
password auth is the headline technique.
"""

import os
import sqlite3
from datetime import date
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, session, flash, g
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# SECURITY: read from the environment in production (set on the host, e.g.
# Render) so the real value is never hard-coded or committed to source
# control. Falls back to a dev-only placeholder for local runs.
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-secret-change-me")

# SECURITY: cookie hardening.
# HTTPONLY   -> client-side JavaScript cannot read the session cookie, which
#               blunts session-hijacking even if an XSS bug slips through.
# SAMESITE   -> the cookie is not sent on most cross-site requests, which
#               blunts basic CSRF attacks against logged-in caregivers.
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

DATABASE = "mediconnect.db"
TIME_SLOTS = ["Morning", "Afternoon", "Evening", "Night"]


# ---------------------------------------------------------------- database --

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DATABASE)
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            elder_name    TEXT NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS medicines (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id         INTEGER NOT NULL,
            name            TEXT NOT NULL,
            dosage          TEXT NOT NULL,
            time_of_day     TEXT NOT NULL,
            last_taken_date TEXT,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
        """
    )
    db.commit()
    db.close()


# -------------------------------------------------------------- auth guard --

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


# ------------------------------------------------------------------ routes --

@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        elder_name = request.form.get("elder_name", "").strip()

        if not username or not password or not elder_name:
            flash("Please fill in every field.")
            return render_template("register.html")

        if len(password) < 8:
            flash("Choose a password with at least 8 characters.")
            return render_template("register.html")

        db = get_db()
        existing = db.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if existing is not None:
            flash("That username is already taken.")
            return render_template("register.html")

        # SECURITY: hash + salt before the password ever reaches storage.
        password_hash = generate_password_hash(password)

        db.execute(
            "INSERT INTO users (username, password_hash, elder_name) VALUES (?, ?, ?)",
            (username, password_hash, elder_name),
        )
        db.commit()
        flash("Account created — please log in.")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        # SECURITY: constant-shape check — we don't reveal whether the
        # username or the password was wrong, and the comparison happens on
        # hashes, never on the raw password.
        if user is None or not check_password_hash(user["password_hash"], password):
            flash("Incorrect username or password.")
            return render_template("login.html")

        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["elder_name"] = user["elder_name"]
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You've been logged out.")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    rows = db.execute(
        "SELECT * FROM medicines WHERE user_id = ? ORDER BY time_of_day",
        (session["user_id"],),
    ).fetchall()

    today = date.today().isoformat()
    schedule = {slot: [] for slot in TIME_SLOTS}
    for row in rows:
        schedule.setdefault(row["time_of_day"], []).append(row)

    return render_template(
        "dashboard.html",
        schedule=schedule,
        time_slots=TIME_SLOTS,
        today=today,
        elder_name=session.get("elder_name"),
    )


@app.route("/medicines/add", methods=["POST"])
@login_required
def add_medicine():
    name = request.form.get("name", "").strip()
    dosage = request.form.get("dosage", "").strip()
    time_of_day = request.form.get("time_of_day", "")

    if not name or not dosage or time_of_day not in TIME_SLOTS:
        flash("Please give a medicine name, dosage, and a valid time of day.")
        return redirect(url_for("dashboard"))

    db = get_db()
    # SECURITY: "?" placeholders — user input is bound as data, never
    # concatenated into the SQL string, so it can't be used to inject SQL.
    db.execute(
        "INSERT INTO medicines (user_id, name, dosage, time_of_day) VALUES (?, ?, ?, ?)",
        (session["user_id"], name, dosage, time_of_day),
    )
    db.commit()
    flash(f"Added {name} to the {time_of_day.lower()} schedule.")
    return redirect(url_for("dashboard"))


@app.route("/medicines/<int:medicine_id>/taken", methods=["POST"])
@login_required
def mark_taken(medicine_id):
    db = get_db()
    # SECURITY: user_id is included in the WHERE clause, so a logged-in
    # caregiver can only ever touch rows that belong to their own account —
    # guessing another family's medicine id in the URL has no effect.
    db.execute(
        "UPDATE medicines SET last_taken_date = ? WHERE id = ? AND user_id = ?",
        (date.today().isoformat(), medicine_id, session["user_id"]),
    )
    db.commit()
    return redirect(url_for("dashboard"))


@app.route("/medicines/<int:medicine_id>/delete", methods=["POST"])
@login_required
def delete_medicine(medicine_id):
    db = get_db()
    db.execute(
        "DELETE FROM medicines WHERE id = ? AND user_id = ?",
        (medicine_id, session["user_id"]),
    )
    db.commit()
    flash("Medicine removed.")
    return redirect(url_for("dashboard"))


# Runs on import, so the database exists whether the app is started with
# `python app.py` (local dev) or imported by a production server like
# gunicorn, which never executes the __main__ block below.
init_db()

if __name__ == "__main__":
    app.run(debug=True)