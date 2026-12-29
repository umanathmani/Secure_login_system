
from flask import Flask, render_template, request, redirect, url_for, session
from flask_bcrypt import Bcrypt
from twilio.rest import Client
from dotenv import load_dotenv

import sqlite3
import os
import secrets
from datetime import datetime

from security.risk_engine import calculate_risk


# =========================================================
# CONFIGURATION
# =========================================================

load_dotenv()

app = Flask(__name__)

app.secret_key = os.getenv(
    "SECRET_KEY",
    "secure-login-system-secret-key"
)

bcrypt = Bcrypt(app)


# =========================================================
# OTP CONFIGURATION
# =========================================================

OTP_MODE = os.getenv("OTP_MODE", "demo").lower()

TWILIO_ACCOUNT_SID = os.getenv("TWILIO_ACCOUNT_SID")
TWILIO_AUTH_TOKEN = os.getenv("TWILIO_AUTH_TOKEN")

TWILIO_VERIFY_SERVICE_SID = os.getenv(
    "TWILIO_VERIFY_SERVICE_SID"
)

twilio_client = None

if TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN:
    twilio_client = Client(
        TWILIO_ACCOUNT_SID,
        TWILIO_AUTH_TOKEN
    )


# =========================================================
# DATABASE
# =========================================================

def get_db():
    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE,
            password TEXT NOT NULL,
            phone TEXT,
            phone_verified INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            is_locked INTEGER DEFAULT 0
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            status TEXT,
            ip_address TEXT,
            device TEXT,
            login_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            risk_score INTEGER DEFAULT 0,
            risk_level TEXT DEFAULT 'LOW'
        )
    """)

    user_columns = [
        row["name"]
        for row in cursor.execute(
            "PRAGMA table_info(users)"
        ).fetchall()
    ]

    if "is_locked" not in user_columns:
        cursor.execute("""
            ALTER TABLE users
            ADD COLUMN is_locked INTEGER DEFAULT 0
        """)

    if "phone" not in user_columns:
        cursor.execute("""
            ALTER TABLE users
            ADD COLUMN phone TEXT
        """)

    if "phone_verified" not in user_columns:
        cursor.execute("""
            ALTER TABLE users
            ADD COLUMN phone_verified INTEGER DEFAULT 0
        """)

    conn.commit()
    conn.close()


# =========================================================
# RECORD LOGIN ATTEMPTS
# =========================================================

def record_attempt(
    username,
    status,
    ip_address,
    device,
    risk_score=0,
    risk_level="LOW"
):
    conn = get_db()
    cursor = conn.cursor()

    login_time = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    cursor.execute("""
        INSERT INTO login_history (
            username,
            status,
            ip_address,
            device,
            login_time,
            risk_score,
            risk_level
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        username,
        status,
        ip_address,
        device,
        login_time,
        risk_score,
        risk_level
    ))

    conn.commit()
    conn.close()


# =========================================================
# COUNT FAILED ATTEMPTS
# =========================================================

def get_recent_failed_attempts(username):
    conn = get_db()
    cursor = conn.cursor()

    last_reset = cursor.execute("""
        SELECT id
        FROM login_history
        WHERE username = ?
          AND status IN ('SUCCESS', 'RECOVERY')
        ORDER BY id DESC
        LIMIT 1
    """, (username,)).fetchone()

    if last_reset:
        result = cursor.execute("""
            SELECT COUNT(*)
            FROM login_history
            WHERE username = ?
              AND status = 'FAILED'
              AND id > ?
        """, (
            username,
            last_reset["id"]
        )).fetchone()
    else:
        result = cursor.execute("""
            SELECT COUNT(*)
            FROM login_history
            WHERE username = ?
              AND status = 'FAILED'
        """, (username,)).fetchone()

    conn.close()

    return result[0]


# =========================================================
# NEW DEVICE CHECK
# =========================================================

def is_new_device(username, current_device):
    conn = get_db()

    previous = conn.execute("""
        SELECT device
        FROM login_history
        WHERE username = ?
          AND status = 'SUCCESS'
        ORDER BY id DESC
        LIMIT 1
    """, (username,)).fetchone()

    conn.close()

    if not previous:
        return True

    return previous["device"] != current_device


# =========================================================
# NEW IP CHECK
# =========================================================

def is_new_ip(username, current_ip):
    conn = get_db()

    previous = conn.execute("""
        SELECT ip_address
        FROM login_history
        WHERE username = ?
          AND status = 'SUCCESS'
        ORDER BY id DESC
        LIMIT 1
    """, (username,)).fetchone()

    conn.close()

    if not previous:
        return True

    return previous["ip_address"] != current_ip


# =========================================================
# UNUSUAL LOGIN TIME CHECK
# =========================================================

def is_unusual_login_time(username):
    conn = get_db()

    previous = conn.execute("""
        SELECT login_time
        FROM login_history
        WHERE username = ?
          AND status = 'SUCCESS'
        ORDER BY id DESC
        LIMIT 1
    """, (username,)).fetchone()

    conn.close()

    if not previous:
        return False

    try:
        previous_time = datetime.strptime(
            previous["login_time"],
            "%Y-%m-%d %H:%M:%S"
        )

        current_time = datetime.now()

        difference = abs(
            current_time.hour - previous_time.hour
        )

        difference = min(difference, 24 - difference)

        return difference > 2

    except (ValueError, TypeError):
        return False


# =========================================================
# SEND OTP - DEMO + TWILIO VERIFY
# =========================================================

def send_otp(phone):

    if not phone:
        print("OTP ERROR: Phone number is missing.")
        return False

    # DEMO MODE

    if OTP_MODE == "demo":

        demo_otp = str(
            secrets.randbelow(900000) + 100000
        )

        session["demo_otp"] = demo_otp
        session["demo_otp_phone"] = phone

        print("\n================================")
        print("       SECURE LOGIN SYSTEM")
        print("================================")
        print("DEMO OTP:", demo_otp)
        print("Registered phone:", phone)
        print("================================\n")

        return True

    # TWILIO VERIFY MODE

    if OTP_MODE == "twilio":

        if not twilio_client or not TWILIO_VERIFY_SERVICE_SID:
            print("OTP ERROR: Twilio configuration is missing.")
            return False

        try:
            verification = (
                twilio_client.verify.v2
                .services(TWILIO_VERIFY_SERVICE_SID)
                .verifications.create(
                    to=phone,
                    channel="sms"
                )
            )

            return verification.status == "pending"

        except Exception as error:
            print("OTP SEND ERROR:", error)
            return False

    print("OTP ERROR: Invalid OTP_MODE.")
    return False


# =========================================================
# VERIFY OTP - DEMO + TWILIO VERIFY
# =========================================================

def verify_otp(phone, otp):

    if not phone or not otp:
        return False

    # DEMO MODE

    if OTP_MODE == "demo":

        saved_otp = session.get("demo_otp")
        saved_phone = session.get("demo_otp_phone")

        if (
            saved_otp
            and saved_phone == phone
            and secrets.compare_digest(otp, saved_otp)
        ):

            session.pop("demo_otp", None)
            session.pop("demo_otp_phone", None)

            print("DEMO OTP VERIFIED SUCCESSFULLY")

            return True

        print("DEMO OTP VERIFICATION FAILED")

        return False

    # TWILIO VERIFY MODE

    if OTP_MODE == "twilio":

        if not twilio_client or not TWILIO_VERIFY_SERVICE_SID:
            print("OTP ERROR: Twilio configuration is missing.")
            return False

        try:
            result = (
                twilio_client.verify.v2
                .services(TWILIO_VERIFY_SERVICE_SID)
                .verification_checks.create(
                    to=phone,
                    code=otp
                )
            )

            return result.status == "approved"

        except Exception as error:
            print("OTP VERIFY ERROR:", error)
            return False

    return False


# =========================================================
# HOME
# =========================================================

@app.route("/")
def home():
    return redirect(url_for("login"))


# =========================================================
# REGISTER
# =========================================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "GET":
        return render_template("register.html")

    username = request.form.get(
        "username", ""
    ).strip()

    email = request.form.get(
        "email", ""
    ).strip()

    phone = request.form.get(
        "phone", ""
    ).strip()

    password = request.form.get("password", "")

    if not username or not password:
        return render_template(
            "register.html",
            error="Username and password are required."
        )

    if not email:
        email = username.lower() + "@secure-login.local"

    conn = get_db()
    cursor = conn.cursor()

    existing = cursor.execute("""
        SELECT id
        FROM users
        WHERE username = ? OR email = ?
    """, (username, email)).fetchone()

    if existing:
        conn.close()

        return render_template(
            "register.html",
            error="Username or email already exists."
        )

    hashed_password = bcrypt.generate_password_hash(
        password
    ).decode("utf-8")

    try:
        cursor.execute("""
            INSERT INTO users (
                username,
                email,
                password,
                phone,
                phone_verified,
                is_locked
            )
            VALUES (?, ?, ?, ?, 0, 0)
        """, (
            username,
            email,
            hashed_password,
            phone or None
        ))

        conn.commit()

    except sqlite3.IntegrityError:
        conn.close()

        return render_template(
            "register.html",
            error="Username or email already exists."
        )

    conn.close()

    if phone:

        session["registration_username"] = username
        session["registration_phone"] = phone

        if send_otp(phone):
            return redirect(
                url_for("verify_registration")
            )

        return render_template(
            "register.html",
            error=(
                "Account created, but OTP could not be sent. "
                "Please check OTP configuration."
            )
        )

    return redirect(url_for("login"))


# =========================================================
# VERIFY REGISTRATION OTP
# =========================================================

@app.route("/verify-registration", methods=["GET", "POST"])
def verify_registration():

    username = session.get("registration_username")
    phone = session.get("registration_phone")

    if not username or not phone:
        return redirect(url_for("register"))

    if request.method == "GET":
        return render_template(
            "verify_registration.html"
        )

    otp = request.form.get("otp", "").strip()

    if verify_otp(phone, otp):

        conn = get_db()

        conn.execute("""
            UPDATE users
            SET phone_verified = 1
            WHERE username = ?
        """, (username,))

        conn.commit()
        conn.close()

        session.pop("registration_username", None)
        session.pop("registration_phone", None)

        return redirect(url_for("login"))

    return render_template(
        "verify_registration.html",
        error="Invalid OTP. Please try again."
    )


# =========================================================
# RESEND REGISTRATION OTP
# =========================================================

@app.route("/resend-registration-otp", methods=["POST"])
def resend_registration_otp():

    username = session.get("registration_username")
    phone = session.get("registration_phone")

    if not username or not phone:
        return redirect(url_for("register"))

    if send_otp(phone):
        return redirect(url_for("verify_registration"))

    return render_template(
        "verify_registration.html",
        error="Unable to resend OTP. Please try again."
    )


# =========================================================
# ACCOUNT RECOVERY - REQUEST OTP
# =========================================================

@app.route("/recover", methods=["GET", "POST"])
def recover():

    if request.method == "GET":
        return render_template("recover.html")

    username = request.form.get(
        "username", ""
    ).strip()

    conn = get_db()

    user = conn.execute("""
        SELECT *
        FROM users
        WHERE username = ?
    """, (username,)).fetchone()

    conn.close()

    if not user:
        return render_template(
            "recover.html",
            error="Username not found."
        )

    if not user["phone"]:
        return render_template(
            "recover.html",
            error="No registered phone number found."
        )

    if user["phone_verified"] != 1:
        return render_template(
            "recover.html",
            error="Registered phone number is not verified."
        )

    if send_otp(user["phone"]):

        session["recovery_username"] = username

        return redirect(url_for("recovery_otp"))

    return render_template(
        "recover.html",
        error="Unable to send recovery OTP. Please try again."
    )


# =========================================================
# VERIFY RECOVERY OTP AND UNLOCK ACCOUNT
# =========================================================

@app.route("/recovery-otp", methods=["GET", "POST"])
def recovery_otp():

    username = session.get("recovery_username")

    if not username:
        return redirect(url_for("recover"))

    conn = get_db()

    user = conn.execute("""
        SELECT *
        FROM users
        WHERE username = ?
    """, (username,)).fetchone()

    conn.close()

    if not user:
        session.pop("recovery_username", None)
        return redirect(url_for("recover"))

    if request.method == "GET":
        return render_template("verify_otp.html")

    otp = request.form.get("otp", "").strip()

    if not verify_otp(user["phone"], otp):

        return render_template(
            "verify_otp.html",
            error="Invalid recovery OTP. Please try again."
        )

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        UPDATE users
        SET is_locked = 0
        WHERE username = ?
    """, (username,))

    recovery_time = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    cursor.execute("""
        INSERT INTO login_history (
            username,
            status,
            ip_address,
            device,
            login_time,
            risk_score,
            risk_level
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        username,
        "RECOVERY",
        "Recovery",
        "Recovery OTP",
        recovery_time,
        0,
        "LOW"
    ))

    conn.commit()
    conn.close()

    session.pop("recovery_username", None)
    session.pop("otp_username", None)
    session.pop("otp_ip", None)
    session.pop("otp_device", None)
    session.pop("risk_score", None)
    session.pop("risk_level", None)
    session.pop("risk_reasons", None)

    return redirect(url_for("login"))


# =========================================================
# LOGIN
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "GET":
        return render_template("login.html")

    username = request.form.get(
        "username", ""
    ).strip()

    password = request.form.get("password", "")

    ip_address = request.remote_addr or "Unknown"

    device = request.headers.get(
        "User-Agent", "Unknown"
    )

    conn = get_db()

    user = conn.execute("""
        SELECT *
        FROM users
        WHERE username = ?
    """, (username,)).fetchone()

    conn.close()

    if not user:

        record_attempt(
            username or "Unknown",
            "FAILED",
            ip_address,
            device,
            0,
            "LOW"
        )

        return render_template(
            "login.html",
            error="Invalid username or password."
        )

    if user["is_locked"] == 1:

        return render_template(
            "login.html",
            error=(
                "Your account is locked. "
                "Please use account recovery."
            )
        )

    password_correct = bcrypt.check_password_hash(
        user["password"],
        password
    )

    # WRONG PASSWORD

    if not password_correct:

        failed_attempts = (
            get_recent_failed_attempts(username) + 1
        )

        new_device = is_new_device(
            username, device
        )

        new_ip = is_new_ip(
            username, ip_address
        )

        unusual_time = is_unusual_login_time(
            username
        )

        risk = calculate_risk(
            new_device=new_device,
            new_ip=new_ip,
            unusual_time=unusual_time,
            failed_attempts=failed_attempts,
            unusual_location=False
        )

        record_attempt(
            username,
            "FAILED",
            ip_address,
            device,
            risk["score"],
            risk["level"]
        )

        print("FAILED ATTEMPTS:", failed_attempts)
        print("FAILED RISK SCORE:", risk["score"])
        print("FAILED RISK LEVEL:", risk["level"])
        print("FAILED RISK REASONS:", risk["reasons"])

        if failed_attempts >= 5:

            conn = get_db()

            conn.execute("""
                UPDATE users
                SET is_locked = 1
                WHERE username = ?
            """, (username,))

            conn.commit()
            conn.close()

            return render_template(
                "login.html",
                error=(
                    "Account locked after 5 failed attempts. "
                    "Please use account recovery."
                )
            )

        return render_template(
            "login.html",
            error=(
                f"Invalid password. "
                f"Failed attempts: {failed_attempts}/5"
            )
        )

    # CORRECT PASSWORD - CALCULATE RISK

    new_device = is_new_device(username, device)
    new_ip = is_new_ip(username, ip_address)

    unusual_time = is_unusual_login_time(username)

    failed_attempts = get_recent_failed_attempts(
        username
    )

    risk = calculate_risk(
        new_device=new_device,
        new_ip=new_ip,
        unusual_time=unusual_time,
        failed_attempts=failed_attempts,
        unusual_location=False
    )

    risk_score = risk["score"]
    risk_level = risk["level"]
    risk_reasons = risk["reasons"]

    print("RISK SCORE:", risk_score)
    print("RISK LEVEL:", risk_level)
    print("RISK REASONS:", risk_reasons)

    session.clear()

    session["username"] = username
    session["new_device"] = new_device
    session["risk_score"] = risk_score
    session["risk_level"] = risk_level
    session["risk_reasons"] = risk_reasons

    session["pending_ip"] = ip_address
    session["pending_device"] = device

    session["device_status"] = (
        "NEW DEVICE DETECTED"
        if new_device
        else "RECOGNIZED DEVICE"
    )

    # LOW RISK - DIRECT LOGIN

    if risk_level == "LOW":

        record_attempt(
            username,
            "SUCCESS",
            ip_address,
            device,
            risk_score,
            risk_level
        )

        return redirect(url_for("dashboard"))

    # MEDIUM / HIGH RISK - OTP REQUIRED

    phone = user["phone"]

    if not phone:

        session.clear()

        return render_template(
            "login.html",
            error=(
                "Additional verification is required, "
                "but no registered phone number is available."
            )
        )

    if user["phone_verified"] != 1:

        session.clear()

        return render_template(
            "login.html",
            error=(
                "Your registered phone number is not verified."
            )
        )

    if send_otp(phone):

        session["otp_username"] = username
        session["otp_ip"] = ip_address
        session["otp_device"] = device

        return redirect(
            url_for("verify_otp_page")
        )

    session.clear()

    return render_template(
        "login.html",
        error="Unable to send OTP. Please try again."
    )


# =========================================================
# VERIFY LOGIN OTP
# =========================================================

@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp_page():

    username = session.get("otp_username")

    if not username:
        return redirect(url_for("login"))

    if request.method == "GET":
        return render_template("verify_otp.html")

    otp = request.form.get("otp", "").strip()

    conn = get_db()

    user = conn.execute("""
        SELECT *
        FROM users
        WHERE username = ?
    """, (username,)).fetchone()

    conn.close()

    if not user or user["is_locked"] == 1:

        session.clear()

        return redirect(url_for("login"))

    if verify_otp(user["phone"], otp):

        ip_address = session.get(
            "otp_ip", "Unknown"
        )

        device = session.get(
            "otp_device", "Unknown"
        )

        risk_score = session.get(
            "risk_score", 0
        )

        risk_level = session.get(
            "risk_level", "LOW"
        )

        record_attempt(
            username,
            "SUCCESS",
            ip_address,
            device,
            risk_score,
            risk_level
        )

        session.pop("otp_username", None)
        session.pop("otp_ip", None)
        session.pop("otp_device", None)

        return redirect(url_for("dashboard"))

    return render_template(
        "verify_otp.html",
        error="Invalid OTP. Please try again."
    )


# =========================================================
# DASHBOARD
# =========================================================

@app.route("/dashboard")
def dashboard():

    if "username" not in session:
        return redirect(url_for("login"))

    username = session["username"]

    conn = get_db()

    current_login = conn.execute("""
        SELECT *
        FROM login_history
        WHERE username = ?
          AND status = 'SUCCESS'
        ORDER BY id DESC
        LIMIT 1
    """, (username,)).fetchone()

    history = conn.execute("""
        SELECT *
        FROM login_history
        WHERE username = ?
        ORDER BY id DESC
        LIMIT 10
    """, (username,)).fetchall()

    conn.close()

    current_ip = (
        current_login["ip_address"]
        if current_login else "Not available"
    )

    current_device = (
        current_login["device"]
        if current_login else "Not available"
    )

    current_login_time = (
        current_login["login_time"]
        if current_login else "Not available"
    )

    risk_score = session.get("risk_score", 0)
    risk_level = session.get("risk_level", "LOW")

    risk_reasons = session.get(
        "risk_reasons", []
    )

    new_device = session.get(
        "new_device", False
    )

    device_status = (
        "NEW DEVICE DETECTED"
        if new_device
        else "RECOGNIZED DEVICE"
    )

    return render_template(
        "dashboard.html",
        username=username,
        current_ip=current_ip,
        current_device=current_device,
        current_login_time=current_login_time,
        new_device=new_device,
        device_status=device_status,
        risk_score=risk_score,
        risk_level=risk_level,
        risk_reasons=risk_reasons,
        history=history
    )


# =========================================================
# LOGOUT
# =========================================================

@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("login"))


# =========================================================
# START APPLICATION
# =========================================================

if __name__ == "__main__":

    init_db()

    app.run(debug=True)
