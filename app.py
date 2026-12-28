"""Mini Bank (secure version) for Computer Security coursework.

Security features included:
- Server-side allow-list input validation and basic sanitization
- Salted password hashing with Werkzeug (never plain text)
- Account lockout for 5 minutes after 5 failed password or 2FA code tries
- Two-factor authentication (2FA):
    1. Offline: TOTP authenticator app codes (pyotp)
    2. Online:  6-digit one-time code sent by email (smtplib), valid 5 minutes
- Parameterized SQL queries, HTML output escaping, CSRF tokens,
  secure session cookie flags, and HTTP security headers
"""
import os
import re
import secrets
import smtplib
import sqlite3
import time
from email.message import EmailMessage

import pyotp
from flask import Flask, abort, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash


def load_env_file(path=".env"):
    """Load simple KEY=VALUE lines from a local .env file without extra packages."""
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), path)
    if not os.path.exists(env_path):
        return
    with open(env_path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            # Existing terminal environment variables still take priority
            if key and key not in os.environ:
                os.environ[key] = value


load_env_file()

app = Flask(__name__)
app.config.update(
    # Read signing key from environment if set; otherwise create a random one on start
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    DATABASE="bank.db",
    SESSION_COOKIE_HTTPONLY=True,   # JavaScript cannot read the session cookie
    SESSION_COOKIE_SAMESITE="Lax",  # Helps stop cross-site request forgery
)

MAX_FAILS = 5             # Lock account after 5 wrong password or 2FA tries
LOCK_SECONDS = 900        # 15-minute lockout duration (900 seconds)
EMAIL_OTP_SECONDS = 300   # Email one-time code expires after 5 minutes

# Used when a username does not exist so checking takes a similar amount of time
DUMMY_HASH = generate_password_hash("dummy-password")


def db():
    """Open the SQLite database once per request and ensure required columns exist."""
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("""CREATE TABLE IF NOT EXISTS users(
            username TEXT PRIMARY KEY,
            email TEXT,
            password TEXT,
            totp TEXT,
            fails INTEGER DEFAULT 0,
            locked_until REAL DEFAULT 0,
            last_step INTEGER DEFAULT 0,
            email_otp_hash TEXT DEFAULT '',
            email_otp_expires REAL DEFAULT 0)""")
        # Safely upgrade older bank.db files that were created before email OTP
        existing_cols = {
            row["name"] for row in g.db.execute("PRAGMA table_info(users)").fetchall()
        }
        if "email_otp_hash" not in existing_cols:
            g.db.execute("ALTER TABLE users ADD COLUMN email_otp_hash TEXT DEFAULT ''")
        if "email_otp_expires" not in existing_cols:
            g.db.execute("ALTER TABLE users ADD COLUMN email_otp_expires REAL DEFAULT 0")
        # Enforce one account per email address at the database level
        g.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email)")
    return g.db


@app.teardown_appcontext
def close_db(_):
    """Close the database connection at the end of every request."""
    if "db" in g:
        g.db.close()


def get_user(name):
    """Look up a user safely using a parameterized query (input is never SQL)."""
    return db().execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()


def get_user_by_email(email):
    """Look up a user by email using a parameterized query (input is never SQL)."""
    return db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()


def validate(username, email, password):
    """Allow-list validation: only accept expected characters and lengths."""
    errors = []
    if not re.fullmatch(r"[A-Za-z0-9_ ]{3,30}", username):
        errors.append("Username: 3-30 letters, digits, spaces or underscores.")
    if len(email) > 254 or not re.fullmatch(r"[\w.+-]+@[\w-]+(\.[\w-]+)+", email):
        errors.append("Enter a valid email address.")
    if not (
        8 <= len(password) <= 128
        and re.search(r"[A-Za-z]", password)
        and re.search(r"\d", password)
    ):
        errors.append("Password: 8-128 characters with a letter and a digit.")
    return errors


def smtp_configured():
    """Return True when all required SMTP environment variables are present."""
    return bool(
        os.environ.get("SMTP_HOST", "").strip()
        and os.environ.get("SMTP_USER", "").strip()
        and os.environ.get("SMTP_PASSWORD", "")
    )


def send_otp_message(to_email, otp, purpose="sign-in"):
    """Send a 6-digit OTP using SMTP env vars (or print to local terminal)."""
    if smtp_configured():
        try:
            send_email_otp(to_email, otp, purpose=purpose)
        except smtplib.SMTPRecipientsRefused:
            # Never show the OTP in the terminal when email mode is active
            print(f"[EMAIL OTP] not sent - email not found: {to_email}", flush=True)
            raise
        except (smtplib.SMTPException, OSError) as exc:
            print(f"[EMAIL OTP] not sent - email error for {to_email}: {exc}", flush=True)
            raise
        # Email succeeded: log only status, never the secret OTP code
        print(f"[EMAIL OTP] sent to {to_email}", flush=True)
        return "email"

    # Local fallback when SMTP is not configured: print to server terminal only (never in HTML)
    label = "LOCAL REG OTP" if purpose == "registration" else "LOCAL OTP"
    print(
        f"[{label}] email={to_email} code={otp} (expires in 5 minutes)",
        flush=True,
    )
    return "local"


def issue_email_otp(user):
    """Create a 6-digit login OTP, store only its hash, and email it (or print locally)."""
    otp = f"{secrets.randbelow(1_000_000):06d}"
    expires = time.time() + EMAIL_OTP_SECONDS
    db().execute(
        "UPDATE users SET email_otp_hash=?, email_otp_expires=? WHERE username=?",
        (generate_password_hash(otp), expires, user["username"]),
    )
    db().commit()

    return send_otp_message(user["email"], otp, purpose="sign-in")


def send_email_otp(to_email, otp, purpose="sign-in"):
    """Send a 6-digit one-time code using SMTP settings from environment variables."""
    host = os.environ.get("SMTP_HOST", "").strip()
    port = int(os.environ.get("SMTP_PORT", "587"))
    user = os.environ.get("SMTP_USER", "").strip()
    password = os.environ.get("SMTP_PASSWORD", "")
    sender = os.environ.get("SMTP_FROM", "").strip() or user

    # Never hardcode email passwords; fail clearly if settings are missing
    if not (host and user and password):
        raise RuntimeError(
            "Email 2FA is not configured. Set SMTP_HOST, SMTP_USER, and SMTP_PASSWORD."
        )

    msg = EmailMessage()
    if purpose == "registration":
        msg["Subject"] = "Confirm your Mini Bank registration"
        msg.set_content(
            f"Your Mini Bank registration verification code is: {otp}\n\n"
            "Enter this code to finish creating your account. It expires in 5 minutes."
        )
    else:
        msg["Subject"] = "Your Mini Bank verification code"
        msg.set_content(
            f"Your Mini Bank one-time sign-in code is: {otp}\n\n"
            "This code expires in 5 minutes. If you did not try to sign in, ignore this email."
        )
    msg["From"] = sender
    msg["To"] = to_email

    with smtplib.SMTP(host, port, timeout=10) as server:
        server.starttls()           # Encrypt the SMTP connection before login
        server.login(user, password)
        server.send_message(msg)


@app.before_request
def csrf_protect():
    """Require a matching random CSRF token on every POST request."""
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and not secrets.compare_digest(
        request.form.get("csrf", "").encode(), session["csrf"].encode()
    ):
        abort(400)


@app.after_request
def security_headers(resp):
    """Send browser security headers to reduce XSS, clickjacking, and caching risks."""
    resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def record_failure(user):
    """Count a failed password or 2FA code attempt and lock for 15 minutes at 5 tries."""
    fails = user["fails"] + 1
    locked = time.time() + LOCK_SECONDS if fails >= MAX_FAILS else 0
    if locked:
        # Also clear any active email OTP when an account gets locked
        db().execute(
            "UPDATE users SET fails=0, locked_until=?, email_otp_hash='', email_otp_expires=0 "
            "WHERE username=?",
            (locked, user["username"]),
        )
    else:
        db().execute(
            "UPDATE users SET fails=? WHERE username=?",
            (fails, user["username"]),
        )
    db().commit()
    return bool(locked), max(0, MAX_FAILS - fails)


def remaining_lock_seconds(user):
    """Return whole seconds left in a lockout, or 0 if not locked."""
    if not user or user["locked_until"] <= time.time():
        return 0
    return max(1, int(user["locked_until"] - time.time()))


@app.route("/")
def home():
    """Simple welcome page shown only after password AND 2FA succeed."""
    if "user" not in session:
        return redirect(url_for("login"))
    return render_template("page.html", view="home")


@app.route("/register", methods=["GET", "POST"])
def register():
    """Step 1 of registration: validate input and send OTP before saving to DB."""
    errors = []
    info = session.pop("flash_info", None) if request.method == "GET" else None
    if request.method == "POST":
        # Basic sanitization: trim whitespace and lowercase email; keep password exact
        name = " ".join(request.form.get("username", "").split())
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        errors = validate(name, email, password)
        if not errors:
            if get_user(name):
                errors = ["That username is not available."]
            elif get_user_by_email(email):
                errors = ["Existing customer. That email address is already registered."]
            else:
                otp = f"{secrets.randbelow(1_000_000):06d}"
                try:
                    # User is NOT saved in the database until this OTP is verified
                    mode = send_otp_message(email, otp, purpose="registration")
                except (RuntimeError, smtplib.SMTPException, OSError):
                    errors = [
                        "Could not send the verification code to that email. "
                        "Account was not created."
                    ]
                else:
                    # Store only hashed password and hashed OTP in session until verified
                    session["pending_reg"] = {
                        "username": name,
                        "email": email,
                        "password_hash": generate_password_hash(password),
                        "totp": pyotp.random_base32(),
                        "otp_hash": generate_password_hash(otp),
                        "otp_expires": time.time() + EMAIL_OTP_SECONDS,
                        "fails": 0,
                        "mode": mode,
                    }
                    return redirect(url_for("register_verify"))
    return render_template("page.html", view="register", errors=errors)


@app.route("/register/verify", methods=["GET", "POST"])
def register_verify():
    """Step 2 of registration: save user in SQLite only after OTP matches."""
    pending = session.get("pending_reg")
    if not pending:
        return redirect(url_for("register"))

    errors = []
    info = None
    if request.method == "GET":
        info = (
            f"A 6-digit code was sent to {pending['email']}. Enter it to finish registering."
            if pending.get("mode") == "email"
            else "Local mode: enter the 6-digit registration OTP printed in the server terminal."
        )

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        if pending["otp_expires"] <= time.time():
            errors = ["That code has expired. Request a new code or register again."]
        elif check_password_hash(pending["otp_hash"], code):
            try:
                db().execute(
                    "INSERT INTO users(username,email,password,totp) VALUES(?,?,?,?)",
                    (
                        pending["username"],
                        pending["email"],
                        pending["password_hash"],
                        pending["totp"],
                    ),
                )
                db().commit()
            except sqlite3.IntegrityError:
                session.pop("pending_reg", None)
                msg = (
                    "Existing customer. That email address is already registered."
                    if get_user_by_email(pending["email"])
                    else "That username is not available."
                )
                return render_template("page.html", view="register", errors=[msg])
            session.pop("pending_reg", None)
            return redirect(url_for("login"))
        else:
            pending["fails"] = pending.get("fails", 0) + 1
            if pending["fails"] >= MAX_FAILS:
                session.pop("pending_reg", None)
                return render_template(
                    "page.html",
                    view="register",
                    errors=["Too many wrong verification codes. Please register again."],
                )
            session["pending_reg"] = pending
            errors = ["Invalid verification code. Please try again."]

    return render_template("page.html", view="register_verify", errors=errors, info=info)


@app.route("/register/resend-otp", methods=["POST"])
def register_resend_otp():
    """Send a fresh registration OTP without creating the account yet."""
    pending = session.get("pending_reg")
    if not pending:
        return redirect(url_for("register"))

    otp = f"{secrets.randbelow(1_000_000):06d}"
    try:
        mode = send_otp_message(pending["email"], otp, purpose="registration")
    except (RuntimeError, smtplib.SMTPException, OSError):
        return render_template(
            "page.html",
            view="register_verify",
            errors=["Could not send a new verification code. Please check your email and try again."],
        )

    pending["otp_hash"] = generate_password_hash(otp)
    pending["otp_expires"] = time.time() + EMAIL_OTP_SECONDS
    pending["fails"] = 0
    pending["mode"] = mode
    session["pending_reg"] = pending
    msg = (
        f"A new 6-digit code was sent to {pending['email']}. It expires in 5 minutes."
        if mode == "email"
        else "Local mode: a new 6-digit registration OTP was printed in the server terminal."
    )
    return render_template("page.html", view="register_verify", info=msg)


@app.route("/login", methods=["GET", "POST"])
def login():
    """Step 1 of sign-in: check email and hashed password, then require 2FA."""
    errors = []
    lock_seconds = 0
    info = session.pop("flash_info", None)
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        user = get_user_by_email(email)
        password = request.form.get("password", "")[:128]
        # Always run password hash check (dummy hash if user not found)
        ok = check_password_hash(user["password"] if user else DUMMY_HASH, password)
        if user and user["locked_until"] > time.time():
            lock_seconds = remaining_lock_seconds(user)
        elif user:
            if ok:
                session.clear()  # Prevents session fixation
                session["pending"] = user["username"]
                # Automatically issue a fresh 6-digit OTP on each valid password login
                try:
                    mode = issue_email_otp(user)
                    if mode == "email":
                        session["flash_info"] = (
                            f"A 6-digit code was sent to {user['email']}. It expires in 5 minutes."
                        )
                except (RuntimeError, smtplib.SMTPException, OSError):
                    db().execute(
                        "UPDATE users SET email_otp_hash='', email_otp_expires=0 WHERE username=?",
                        (user["username"],),
                    )
                    db().commit()
                return redirect(url_for("verify"))
            locked, tries_left = record_failure(user)
            if locked:
                lock_seconds = LOCK_SECONDS
            else:
                unit = "try" if tries_left == 1 else "tries"
                errors = [
                    f"Sign-in failed. {tries_left} {unit} left before a 15-minute lock."
                ]
        if not lock_seconds and not errors:
            errors = ["Sign-in failed. After 5 failed tries an account locks for 15 minutes."]
    return render_template(
        "page.html", view="login", errors=errors, info=info, lock_seconds=lock_seconds
    )


@app.route("/send-email-otp", methods=["POST"])
def send_email_otp_route():
    """Generate a fresh 6-digit OTP and send it by email (or print to local terminal)."""
    user = get_user(session.get("pending", ""))
    if not user or user["locked_until"] > time.time():
        session.clear()
        return redirect(url_for("login"))

    try:
        mode = issue_email_otp(user)
    except RuntimeError as exc:
        # Remove stored hash if sending failed so no unused code stays active
        db().execute(
            "UPDATE users SET email_otp_hash='', email_otp_expires=0 WHERE username=?",
            (user["username"],),
        )
        db().commit()
        return render_template("page.html", view="verify", errors=[str(exc)])
    except (smtplib.SMTPException, OSError):
        db().execute(
            "UPDATE users SET email_otp_hash='', email_otp_expires=0 WHERE username=?",
            (user["username"],),
        )
        db().commit()
        return render_template(
            "page.html",
            view="verify",
            errors=["Could not send the email code right now. Use your authenticator app or try again."],
        )

    msg = (
        f"A 6-digit code was sent to {user['email']}. It expires in 5 minutes."
        if mode == "email"
        else "Local mode: a 6-digit OTP was printed in the server terminal. It expires in 5 minutes."
    )
    return render_template("page.html", view="verify", info=msg)


@app.route("/verify", methods=["GET", "POST"])
def verify():
    """Step 2 of sign-in: accept either a TOTP app code or a valid email OTP."""
    user = get_user(session.get("pending", ""))
    if not user or user["locked_until"] > time.time():
        session.clear()
        return redirect(url_for("login"))

    errors = []
    info = session.pop("flash_info", None) if request.method == "GET" else None
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        step = int(time.time() // 30)

        # Offline 2FA: authenticator app (TOTP), refusing reuse within the same 30s window
        totp_ok = step > user["last_step"] and pyotp.TOTP(user["totp"]).verify(code)

        # Online 2FA: 6-digit code emailed earlier, valid for 5 minutes and single-use
        email_ok = (
            not totp_ok
            and bool(user["email_otp_hash"])
            and user["email_otp_expires"] > time.time()
            and check_password_hash(user["email_otp_hash"], code)
        )

        if totp_ok or email_ok:
            new_step = step if totp_ok else user["last_step"]
            db().execute(
                "UPDATE users SET fails=0, last_step=?, email_otp_hash='', email_otp_expires=0 "
                "WHERE username=?",
                (new_step, user["username"]),
            )
            db().commit()
            session.clear()  # Start a fresh authenticated session
            session["user"] = user["username"]
            return redirect(url_for("home"))

        locked, _ = record_failure(user)
        if locked:
            session.clear()
            return render_template(
                "page.html",
                view="login",
                errors=[],
                lock_seconds=LOCK_SECONDS,
            )
        errors = ["Code rejected. Try a new code or request one by email."]
    return render_template("page.html", view="verify", errors=errors, info=info)


@app.route("/logout", methods=["POST"])
def logout():
    """Clear the session and return to the login page."""
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    # Bind to 127.0.0.1 only so the app is reachable only on this computer
    app.run(host="127.0.0.1", port=5000, debug=False)
