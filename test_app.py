"""Run: python test_app.py  (checks every security feature in app.py)"""
import io
import os
import re
import tempfile
import time
from contextlib import redirect_stdout
from unittest.mock import MagicMock, patch

import pyotp

from app import app, db, get_user

# Keep automated tests offline even if a local .env file has SMTP credentials
for _k in ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM"):
    os.environ.pop(_k, None)

# Use a fresh temporary database so tests never touch your real bank.db
app.config["DATABASE"] = os.path.join(tempfile.mkdtemp(), "test.db")
c = app.test_client()


def get_csrf():
    c.get("/login")
    with c.session_transaction() as s:
        return s["csrf"]


def post(url, **data):
    data["csrf"] = get_csrf()
    return c.post(url, data=data)


# 1. Input validation & output escaping (XSS blocked)
bad_reg = post("/register", username="<script>alert(1)</script>", email="x", password="1")
assert b"Username:" in bad_reg.data
assert b"valid email" in bad_reg.data
assert b"Password:" in bad_reg.data
assert b"<script>alert(1)</script>" not in bad_reg.data

class FakeSMTP:
    def __init__(self, host, port, timeout=10):
        self.host = host
        self.port = port

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def starttls(self):
        pass

    def login(self, user, password):
        assert user == "sender@example.com"
        assert password == "app-password-from-env"

    def send_message(self, msg):
        sent_messages.append(msg)


sent_messages = []
smtp_env = {
    "SMTP_HOST": "smtp.example.com",
    "SMTP_PORT": "587",
    "SMTP_USER": "sender@example.com",
    "SMTP_PASSWORD": "app-password-from-env",
}


class FailingSMTP(FakeSMTP):
    def send_message(self, msg):
        raise __import__("smtplib").SMTPRecipientsRefused({"abel@example.com": (550, b"User unknown")})


def register_with_otp(username, email, password):
    """Helper: register via email OTP and return the final /register/verify response."""
    buf = io.StringIO()
    with redirect_stdout(buf):
        r = post("/register", username=username, email=email, password=password)
    assert r.status_code == 302
    assert r.location.endswith("/register/verify")
    code = re.search(r"code=(\d{6})", buf.getvalue()).group(1)
    return post("/register/verify", code=code)


# 2. If registration email OTP cannot be sent, user MUST NOT be saved in DB
good = dict(username="abel", email="abel@example.com", password="Sunrise2025pass")
fail_reg_buf = io.StringIO()
with patch.dict(os.environ, smtp_env), patch("app.smtplib.SMTP", FailingSMTP), redirect_stdout(fail_reg_buf):
    fail_reg = post("/register", **good)
assert b"Account was not created" in fail_reg.data
assert "not sent - email not found" in fail_reg_buf.getvalue()
with app.app_context():
    assert get_user("abel") is None

# 2b. Before OTP is entered, user is NOT yet in DB; wrong OTP keeps them out of DB
reg_buf = io.StringIO()
with redirect_stdout(reg_buf):
    reg_step1 = post("/register", **good)
assert reg_step1.status_code == 302
assert reg_step1.location.endswith("/register/verify")
with app.app_context():
    assert get_user("abel") is None
reg_otp = re.search(r"code=(\d{6})", reg_buf.getvalue()).group(1)
assert b"Invalid verification code" in post("/register/verify", code="000000").data
with app.app_context():
    assert get_user("abel") is None

# Correct OTP inserts the user with hashed password and redirects cleanly to /login
reg_step2 = post("/register/verify", code=reg_otp)
assert reg_step2.status_code == 302
assert reg_step2.location.endswith("/login")

# 8-character password (minimum boundary) and spaced usernames are also accepted
bob_resp = register_with_otp("yeabsira Teklu", "bob@example.com", "Abcdef12")
assert bob_resp.status_code == 302
assert bob_resp.location.endswith("/login")
with app.app_context():
    user = get_user("abel")
    assert user is not None
    assert user["password"] != good["password"]

# Duplicate username rejected before sending OTP
assert b"not available" in post("/register", **good).data

# Duplicate email with a different username & password rejected as Existing customer
assert b"Existing customer" in post(
    "/register", username="other_user", email=good["email"], password="OtherPass99"
).data

# 3. Security headers & cookie settings (use a fresh client so Set-Cookie is sent)
fresh_resp = app.test_client().get("/login")
assert "default-src 'self'" in fresh_resp.headers["Content-Security-Policy"]
assert fresh_resp.headers["X-Frame-Options"] == "DENY"
assert fresh_resp.headers["X-Content-Type-Options"] == "nosniff"
assert fresh_resp.headers["Cache-Control"] == "no-store"
cookie_header = fresh_resp.headers.get("Set-Cookie", "")
assert "HttpOnly" in cookie_header
assert "SameSite=Lax" in cookie_header

# 4. CSRF protection blocks POST without token on every POST route
for path in ("/register", "/register/verify", "/register/resend-otp", "/login", "/verify", "/send-email-otp", "/logout"):
    assert c.post(path, data={}).status_code == 400

# 5. SQL injection blocked on login (now uses email)
login_creds = dict(email=good["email"], password=good["password"])
assert b"Sign-in failed" in post("/login", email="' OR '1'='1' --", password="x").data

# 6. Offline 2FA (TOTP) works once and refuses replay inside the same 30s step
assert post("/login", **login_creds).location.endswith("/verify")
totp_code = pyotp.TOTP(user["totp"]).now()
assert post("/verify", code=totp_code).location.endswith("/")
assert b"Welcome, abel" in c.get("/").data

# Logout clears session
assert post("/logout").location.endswith("/login")
assert c.get("/").location.endswith("/login")

# Replay check: same TOTP code cannot be reused
assert post("/login", **login_creds).location.endswith("/verify")
assert b"Code rejected" in post("/verify", code=totp_code).data

# 7. Online 2FA (local fallback): without SMTP env vars, stores only hash and leaks nothing in HTML
for key in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD"):
    os.environ.pop(key, None)
local_otp_resp = post("/send-email-otp")
assert b"server terminal" in local_otp_resp.data
assert b'action="/verify"' in local_otp_resp.data
body_text = local_otp_resp.data.decode("utf-8", errors="ignore").replace('placeholder="000000"', "")
assert not re.search(r"\b\d{6}\b", body_text)
with app.app_context():
    assert get_user("abel")["email_otp_hash"] != ""

# 8. Online 2FA (Email OTP): sends code with env vars, stores only hash, expires in 5 min
sent_messages.clear()
stdout_buf = io.StringIO()
with patch.dict(os.environ, smtp_env), patch("app.smtplib.SMTP", FakeSMTP), redirect_stdout(stdout_buf):
    assert b"sent to abel@example.com" in post("/send-email-otp").data

assert len(sent_messages) == 1
otp_match = re.search(r"\b(\d{6})\b", sent_messages[0].get_content())
assert otp_match is not None
email_otp = otp_match.group(1)

# Terminal must say "sent to ..." and must NOT print the OTP code when email mode is active
term_out = stdout_buf.getvalue()
assert "sent to abel@example.com" in term_out
assert email_otp not in term_out

# Failed email delivery must print "not sent" and never print the OTP code
fail_buf = io.StringIO()
with patch.dict(os.environ, smtp_env), patch("app.smtplib.SMTP", FailingSMTP), redirect_stdout(fail_buf):
    assert b"Could not send" in post("/send-email-otp").data
assert "not sent - email not found" in fail_buf.getvalue()
assert not re.search(r"\b\d{6}\b", fail_buf.getvalue())

# Restore valid email OTP for the expiry and single-use checks below
with patch.dict(os.environ, smtp_env), patch("app.smtplib.SMTP", FakeSMTP):
    assert b"sent to abel@example.com" in post("/send-email-otp").data
email_otp = re.search(r"\b(\d{6})\b", sent_messages[-1].get_content()).group(1)

with app.app_context():
    u = get_user("abel")
    assert u["email_otp_hash"] and u["email_otp_hash"] != email_otp
    assert u["email_otp_expires"] > time.time() + 240  # ~5 minutes

# Wrong email OTP rejected
assert b"Code rejected" in post("/verify", code="000000").data

# Expired email OTP rejected
with app.app_context():
    db().execute("UPDATE users SET email_otp_expires=? WHERE username=?", (time.time() - 1, "abel"))
    db().commit()
assert b"Code rejected" in post("/verify", code=email_otp).data

# Fresh email OTP succeeds once and cannot be reused
with app.app_context():
    from werkzeug.security import generate_password_hash
    db().execute(
        "UPDATE users SET fails=0, locked_until=0, email_otp_hash=?, email_otp_expires=? "
        "WHERE username=?",
        (generate_password_hash(email_otp), time.time() + 300, "abel"),
    )
    db().commit()
assert post("/verify", code=email_otp).location.endswith("/")
assert b"Welcome, abel" in c.get("/").data
post("/logout")
assert post("/login", **login_creds).location.endswith("/verify")
assert b"Code rejected" in post("/verify", code=email_otp).data

# 9. Lockout after 5 failed 2FA code attempts (15-minute countdown)
with app.app_context():
    db().execute("UPDATE users SET fails=0, locked_until=0 WHERE username=?", ("abel",))
    db().commit()
for _ in range(4):
    assert b"Code rejected" in post("/verify", code="123456").data
lock_2fa_resp = post("/verify", code="123456")
assert b"Please wait" in lock_2fa_resp.data
assert b'data-countdown="900"' in lock_2fa_resp.data
assert b"Please wait" in post("/login", **login_creds).data  # still locked

# 10. Lockout after 5 failed password attempts (15-minute countdown)
with app.app_context():
    db().execute("UPDATE users SET fails=0, locked_until=0 WHERE username=?", ("abel",))
    db().commit()
for left in (4, 3, 2, 1):
    resp = post("/login", email=good["email"], password="wrong")
    assert f"{left} {'try' if left == 1 else 'tries'} left".encode() in resp.data
fifth_fail = post("/login", email=good["email"], password="wrong")
assert b"Please wait" in fifth_fail.data
assert b'data-countdown="900"' in fifth_fail.data
retry_locked = post("/login", **login_creds)  # still locked even with right password
assert b"Please wait" in retry_locked.data
assert b"data-countdown=" in retry_locked.data

print("All security checks passed")
