from flask import (
    Flask, request, render_template, redirect,
    url_for, session, flash, jsonify, g, abort
)
from flask import g
from datetime import timedelta
import sqlite3
import os
import re
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from flask_wtf import CSRFProtect

# =========================
# WAF IMPORTS (UNCHANGED)
# =========================
from waf.interceptor import intercept_request
from waf.rule_engine import analyze_with_rules
from waf.ml_engine import analyze_with_ml
from waf.decision_engine import hybrid_decision
from waf.rate_limiter import is_ip_blocked, record_failed_attempt

from flask import Flask, render_template, request, redirect, url_for, session, flash
import sqlite3
from datetime import datetime
import hmac
import hashlib
import uuid
from datetime import datetime


PAYMENT_SECRET = "super_secure_mock_secret_key"

ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "admin123"

# =========================
# APP CONFIG
# =========================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database.db")

app = Flask(__name__)
app.secret_key = "securecart-secret-key"

csrf = CSRFProtect(app)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=False,   # True in production HTTPS
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30)
)

def get_blocked_count():
    log_file = os.path.join(BASE_DIR, "logs", "blocked_queries.log")

    if not os.path.exists(log_file):
        return 0

    with open(log_file, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()


    return len(lines)
# =========================
# DATABASE HELPERS
# =========================
def get_db():
    conn = sqlite3.connect(
        DB_PATH,
        timeout=30,
        check_same_thread=False
    )
    conn.row_factory = sqlite3.Row
    return conn


MAX_QTY_PER_ITEM = 10
MAX_CART_ABUSE_ATTEMPTS = 5

# =========================
# DATABASE INIT
# =========================
def init_db():
    conn = get_db()
    cur = conn.cursor()

    # LOGIN ATTEMPTS
    cur.execute("""
    CREATE TABLE IF NOT EXISTS login_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        attempts INTEGER DEFAULT 0,
        last_attempt TEXT,
        is_blocked INTEGER DEFAULT 0
    )
    """)

    # USERS
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fullname TEXT,
            username TEXT UNIQUE,
            password TEXT,
            created_at TEXT
        )
    """)

    # PRODUCTS
    cur.execute("""
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            price REAL,
            image TEXT,
            category TEXT
        )
    """)

    # SAFE MIGRATION
    try:
        cur.execute("ALTER TABLE products ADD COLUMN category TEXT DEFAULT 'gadgets'")
    except:
        pass

    # SECURITY INCIDENTS
    cur.execute("""
        CREATE TABLE IF NOT EXISTS security_incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            reason TEXT,
            timestamp TEXT
        )
    """)

    # ✅ ADD THIS — ORDERS TABLE
    cur.execute("""
CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    total_amount REAL,
    status TEXT DEFAULT 'Processing',
    estimated_delivery TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
)
""")

    cur.execute("""
CREATE TABLE IF NOT EXISTS order_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER,
    product_id INTEGER,
    quantity INTEGER,
    price REAL
)
""")
    
    cur.execute("""
CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id TEXT,
    amount REAL,
    status TEXT,
    timestamp TEXT
)
""")


    conn.commit()
    conn.close()

def enable_wal_mode():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
    finally:
        conn.close()

init_db()
enable_wal_mode()

# =========================
# INPUT VALIDATION
# =========================
def is_safe_input(value: str) -> bool:
    pattern = r"(--|;|'|\"|\bor\b|\band\b|\bunion\b|\bselect\b|\binsert\b|\bupdate\b|\bdelete\b|\bdrop\b|\bexec\b|\bxp_)"
    return not re.search(pattern, value.lower())


def get_safe_count():
    log_file = "blockedqueries.log"

    if not os.path.exists(log_file):
        return 0

    with open(log_file, "r", encoding="utf-8") as f:
        blocked = len(f.readlines())

    # Example logic
    return blocked * 5   # assume 5 safe per 1 blocked

# =========================
# WAF ENTRY POINT
# =========================
# def secure_route(f):
#     @wraps(f)
#     def wrapper(*args, **kwargs):
#         if "user_id" not in session:
#             session.pop("_flashes", None)
#             flash("🚫 Please login to continue", "danger")
#             return redirect(url_for("login"))
#         return f(*args, **kwargs)
#     return wrapper

def secure_route(f):
    @wraps(f)
    def wrapper(*args, **kwargs):

        # Allow admin routes to use their own authentication
        if request.path.startswith("/admin"):
            return f(*args, **kwargs)

        # Normal user protection
        if not session.get("user_id"):
            return redirect(url_for("login"))

        return f(*args, **kwargs)

    return wrapper

def get_login_attempt(username):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT attempts, is_blocked FROM login_attempts WHERE username=?",
        (username,)
    )
    row = cur.fetchone()
    conn.close()
    return row

def record_login_failure(username):
    conn = get_db()
    cur = conn.cursor()

    cur.execute(
        "SELECT attempts FROM login_attempts WHERE username=?",
        (username,)
    )
    row = cur.fetchone()

    if row:
        attempts = row[0] + 1
        is_blocked = 1 if attempts >= 7 else 0

        cur.execute("""
            UPDATE login_attempts
            SET attempts=?, is_blocked=?, last_attempt=?
            WHERE username=?
        """, (attempts, is_blocked, datetime.now(), username))
    else:
        cur.execute("""
            INSERT INTO login_attempts (username, attempts, last_attempt)
            VALUES (?, 1, ?)
        """, (username, datetime.now()))

    conn.commit()
    conn.close()

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():

    if request.method == "POST":

        username = request.form.get("username")
        password = request.form.get("password")

        print("Entered Username:", username)
        print("Entered Password:", password)

        if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
            session["is_admin"] = True
            return redirect(url_for("security_dashboard"))
        else:
            return render_template("admin_login.html", error="Invalid credentials")

    return render_template("admin_login.html")


def reset_login_attempts(username):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "DELETE FROM login_attempts WHERE username=?",
        (username,)
    )
    conn.commit()
    conn.close()

@app.route("/create_order", methods=["POST"])
@secure_route
def create_order():
    print("CREATE ORDER ROUTE HIT")


    cart = session.get("cart")

    if not cart or len(cart) == 0:
        return jsonify({"error": "Cart empty"}), 400

    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"error": "Unauthorized"}), 401

    # ✅ Create DB connection FIRST
    conn = get_db()
    cur = conn.cursor()

    total_amount = 0

    # 🔐 Recalculate price from DATABASE (not session)
    for pid, item in cart.items():

        qty = item.get("qty", 0)

        if qty <= 0 or qty > 10:
            conn.close()
            return jsonify({"error": "Invalid quantity"}), 400

        # ✅ Now cur is defined
        cur.execute("SELECT price FROM products WHERE id = ?", (pid,))
        product = cur.fetchone()

        if not product:
            conn.close()
            return jsonify({"error": "Invalid product detected"}), 400

        db_price = product["price"]
        total_amount += db_price * qty

    # Insert order
    cur.execute("""
        INSERT INTO orders (user_id, total_amount, status, created_at)
        VALUES (?, ?, ?, ?)
    """, (user_id, total_amount, "Pending", datetime.now()))

    order_id = cur.lastrowid

    conn.commit()
    conn.close()

    

    session["order_id"] = order_id
    session["amount"] = total_amount

    return jsonify({
        "order_id": order_id,
        "amount": total_amount
    })


# @app.before_request
# def global_rate_limit():
#     if is_ip_blocked(request.remote_addr):
#         return "Too many malicious attempts. Access blocked.", 403
@app.before_request
def global_rate_limit():
    return


@app.before_request
def initialize_cart():
    if "cart" not in session:
        session["cart"] = {}
# @app.before_request
# def initialize_cart():
#     session.setdefault("cart", {})

@app.before_request
def enforce_authentication():
    public_routes = {"login", "register", "index", "static", "admin_login"}

    if request.endpoint is None:
        return

    # 🔥 Allow all admin routes to use their own auth
    if request.path.startswith("/admin"):
        return

    if request.endpoint in public_routes:
        return

    if "user_id" not in session:
        session.pop("_flashes", None)
        return redirect(url_for("login"))


# @app.before_request
# def waf_entry_point():

#     # Allow admin routes to handle their own auth
#     if request.path.startswith("/admin"):
#         return

#     # 🔥 Skip WAF for export endpoint (prevents double logging)
#     if request.path == "/export_incident":
#         return

#     intercept_request()

#     if request.method == "POST":
#         waf_block = run_waf_if_needed()
#         if waf_block:
#             return waf_block
@app.before_request
def waf_entry_point():

    if request.path == "/export_incident":
        return

    intercept_request()

    # ✅ ONLY run WAF for requests that actually have payload
    if request.method == "POST" or request.args:
        waf_block = run_waf_if_needed()
        if waf_block:
            return waf_block


@app.after_request
def set_secure_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com"
    return response


# =========================
# OPTIONAL WAF EXECUTION
# =========================
def run_waf_if_needed():

    incident_id = str(uuid.uuid4())[:8]

    # ===============================
    # PAYMENT-SPECIFIC BLOCKS
    # ===============================
    if hasattr(g, "payment_sqli_detected") and g.payment_sqli_detected:
        return render_template(
            "security_incident.html",
            incident_id=incident_id,
            ip_address=request.remote_addr,
            payload=g.payload,
            attack_type="Payment SQL Injection",
            threat_score=95,
            ml_confidence=95.0,
            risk_level="High",
            total_blocked=get_blocked_count()
        ), 403

    if hasattr(g, "header_tampering_detected") and g.header_tampering_detected:
        return render_template(
            "security_incident.html",
            incident_id=incident_id,
            ip_address=request.remote_addr,
            payload=g.payload,
            attack_type="Header Tampering Attempt",
            threat_score=90,
            ml_confidence=90.0,
            risk_level="High",
            total_blocked=get_blocked_count()
        ), 403

    if hasattr(g, "amount_tampering_detected") and g.amount_tampering_detected:
        return render_template(
            "security_incident.html",
            incident_id=incident_id,
            ip_address=request.remote_addr,
            payload=g.payload,
            attack_type="Payment Amount Tampering",
            threat_score=92,
            ml_confidence=92.0,
            risk_level="High",
            total_blocked=get_blocked_count()
        ), 403

    # ===============================
    # IP BLOCKING
    # ===============================
    if is_ip_blocked(g.client_ip):
        return jsonify({"status": "blocked"}), 403

    # ===============================
    # HYBRID ANALYSIS
    # ===============================
    rule_result = analyze_with_rules(g.payload)
    ml_score = analyze_with_ml(g.payload)
    decision = hybrid_decision(rule_result, ml_score)

    # ===============================
    # IF BLOCKED
    # ===============================
    if decision["decision"] == "BLOCK":

        payload_lower = g.payload.lower()

        # ===== Attack Classification =====
        if "union" in payload_lower:
            attack_type = "Union-Based SQL Injection"
        elif " or " in payload_lower:
            attack_type = "Boolean-Based SQL Injection"
        elif "sleep" in payload_lower:
            attack_type = "Time-Based SQL Injection"
        elif "--" in payload_lower:
            attack_type = "Comment Injection"
        elif "drop" in payload_lower:
            attack_type = "Destructive SQL Injection"
        else:
            attack_type = "Generic SQL Injection Attempt"

        # ===== Risk Calculation =====
        threat_score = decision["rule_score"] + int(decision["ml_score"] * 100)
        ml_confidence = round(decision["ml_score"] * 100, 2)

        if threat_score > 70:
            risk_level = "High"
        elif threat_score > 40:
            risk_level = "Medium"
        else:
            risk_level = "Low"

        # ===== Log to File =====
        if request.path.startswith("/admin"):
            LOG_PATH = os.path.join(BASE_DIR, "logs", "admin_blocked_queries.log")
        else:
            LOG_PATH = os.path.join(BASE_DIR, "logs", "blocked_queries.log")

        with open(LOG_PATH, "a", encoding="utf-8", errors="ignore") as f:
             f.write(
        f"{datetime.now()} | {request.remote_addr} | "
        f"{attack_type} | Risk:{risk_level} | {g.payload}\n"
    )


        record_failed_attempt(g.client_ip)

        # ===== Log to Database =====
        conn = get_db()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO security_incidents 
            (user_id, reason, risk_level, ip_address, timestamp)
            VALUES (?, ?, ?, ?, ?)
        """, (
            session.get("user_id"),
            attack_type,
            risk_level,
            g.client_ip,
            datetime.now()
        ))

        conn.commit()
        conn.close()

        # ===== Render Incident Page =====
        if request.path.startswith("/admin"):
            return render_template(
        "admin_security_incident.html",
        incident_id=incident_id,
        ip_address=request.remote_addr,
        payload=g.payload,
        attack_type=attack_type,
        threat_score=threat_score,
        ml_confidence=ml_confidence,
        risk_level=risk_level
    ), 403
        else:
            return render_template(
            "security_incident.html",
            incident_id=incident_id,
            ip_address=request.remote_addr,
            payload=g.payload,
            attack_type=attack_type,
            threat_score=threat_score,
            ml_confidence=ml_confidence,
            risk_level=risk_level,
            total_blocked=get_blocked_count()
        ), 403

    return None


# @app.route("/export_incident", methods=["POST"])
# def export_incident():
#     incident = {
#         "Incident ID": request.form.get("incident_id"),
#         "Payload": request.form.get("payload"),
#         "Attack Type": request.form.get("attack_type"),
#         "Threat Score": request.form.get("threat_score"),
#         "IP Address": request.remote_addr,
#         "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
#     }

#     return jsonify(incident)

from flask import Response
import json
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfbase import pdfmetrics
from io import BytesIO

@app.route("/export_incident", methods=["POST"])
def export_incident():

    incident = {
        "Incident ID": request.form.get("incident_id"),
        "Attack Type": request.form.get("attack_type"),
        "Payload": request.form.get("payload"),
        "Threat Score": request.form.get("threat_score"),
        "IP Address": request.remote_addr,
        "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }

    export_type = request.form.get("type")  # json or pdf

    # =========================
    # JSON EXPORT
    # =========================
    if export_type == "json":

        json_data = json.dumps(incident, indent=4)

        return Response(
            json_data,
            mimetype="application/json",
            headers={
                "Content-Disposition":
                f"attachment; filename=incident_{incident['Incident ID']}.json"
            }
        )

    # =========================
    # PDF EXPORT
    # =========================
    if export_type == "pdf":

        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib import colors
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.lib.units import inch
        from reportlab.lib.pagesizes import A4
        from reportlab.lib import fonts
        import hashlib

        buffer = BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=A4)

        elements = []
        styles = getSampleStyleSheet()

    # ================================
    # Calculate Risk Level
    # ================================
        score = float(incident["Threat Score"])

        if score >= 70:
            risk_level = "HIGH"
            risk_color = colors.red
        elif score >= 40:
            risk_level = "MEDIUM"
            risk_color = colors.orange
        else:
            risk_level = "LOW"
            risk_color = colors.green

    # ================================
    # Digital Integrity Hash
    # ================================
        hash_value = hashlib.sha256(
        f"{incident['Incident ID']}{incident['Timestamp']}".encode()
    ).hexdigest()[:16]

    # ================================
    # Custom Styles
    # ================================
        header_style = ParagraphStyle(
        'header',
        parent=styles['Heading1'],
        textColor=colors.darkblue,
        fontSize=22
    )

        section_style = ParagraphStyle(
        'section',
        parent=styles['Heading3'],
        textColor=colors.black
    )

        normal_style = styles["Normal"]

    # ================================
    # HEADER
    # ================================
        elements.append(Paragraph("SECURECART", header_style))
        elements.append(Spacer(1, 0.1 * inch))
        elements.append(Paragraph(
        "Web Application Firewall – Security Incident Report",
        styles["Italic"]
    ))
        elements.append(Spacer(1, 0.4 * inch))

    # ================================
    # Risk Banner
    # ================================
        risk_table = Table(
        [[f"THREAT LEVEL: {risk_level}"]],
        colWidths=[450]
    )

        risk_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), risk_color),
        ('TEXTCOLOR', (0, 0), (-1, -1), colors.white),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('FONTNAME', (0, 0), (-1, -1), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 14),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 10),
        ('TOPPADDING', (0, 0), (-1, -1), 10),
    ]))

        elements.append(risk_table)
        elements.append(Spacer(1, 0.4 * inch))

    # ================================
    # INCIDENT OVERVIEW
    # ================================
        elements.append(Paragraph("Incident Overview", section_style))
        elements.append(Spacer(1, 0.2 * inch))

        elements.append(Paragraph(f"<b>Incident ID:</b> {incident['Incident ID']}", normal_style))
        elements.append(Paragraph(f"<b>Date & Time:</b> {incident['Timestamp']}", normal_style))
        elements.append(Paragraph(f"<b>Source IP:</b> {incident['IP Address']}", normal_style))
        elements.append(Spacer(1, 0.3 * inch))

    # ================================
    # THREAT ANALYSIS
    # ================================
        elements.append(Paragraph("Threat Analysis", section_style))
        elements.append(Spacer(1, 0.2 * inch))

        elements.append(Paragraph(f"<b>Attack Type:</b> {incident['Attack Type']}", normal_style))
        elements.append(Paragraph(f"<b>Threat Score:</b> {incident['Threat Score']} / 100", normal_style))
        elements.append(Spacer(1, 0.3 * inch))

    # ================================
    # PAYLOAD
    # ================================
        elements.append(Paragraph("Malicious Payload Evidence", section_style))
        elements.append(Spacer(1, 0.2 * inch))

        elements.append(Paragraph(
        f"<font name='Courier'>{incident['Payload']}</font>",
        normal_style
    ))

        elements.append(Spacer(1, 0.4 * inch))

    # ================================
    # SYSTEM RESPONSE
    # ================================
        elements.append(Paragraph("System Response", section_style))
        elements.append(Spacer(1, 0.2 * inch))

        elements.append(Paragraph("<b>Final Decision:</b> BLOCKED", normal_style))
        elements.append(Paragraph(
        "The request was automatically detected and prevented by SecureCart’s Hybrid Rule-Based and Machine Learning Engine.",
        normal_style
    ))
        elements.append(Spacer(1, 0.5 * inch))

    # ================================
    # FOOTER
    # ================================
        elements.append(Paragraph(
        "Generated By: SecureCart Hybrid SQL Injection Detection & Prevention Framework",
        styles["Italic"]
    ))

        elements.append(Paragraph(
        f"Digital Integrity Hash: {hash_value}",
        styles["Italic"]
    ))

        elements.append(Paragraph(
        "This report is system-generated and intended for audit and forensic analysis purposes.",
        styles["Italic"]
    ))

        doc.build(elements)
        buffer.seek(0)

        return Response(
        buffer,
        mimetype="application/pdf",
        headers={
            "Content-Disposition":
            f"attachment; filename=SecureCart_Incident_{incident['Incident ID']}.pdf"
        }
    )

    return "Invalid export type", 400


# =========================
# AUTH HELPER
# =========================
def login_required():
    return "user_id" in session

# =========================
# ROUTES
# =========================

@app.route("/")
def index():
    return redirect(url_for("login"))

# ---------- REGISTER ----------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        fullname = request.form.get("fullname", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        if not all(is_safe_input(x) for x in [fullname, username, password]):
            flash("Suspicious input detected", "danger")
            return redirect(url_for("register"))

        conn = get_db()
        cur = conn.cursor()

        cur.execute("SELECT id FROM users WHERE username=?", (username,))
        if cur.fetchone():
            conn.close()
            flash("Username already exists", "danger")
            return redirect(url_for("login"))

        hashed_pw = generate_password_hash(password)

        cur.execute("""
            INSERT INTO users (fullname, username, password, created_at)
            VALUES (?, ?, ?, ?)
        """, (fullname, username, hashed_pw, str(datetime.now())))

        conn.commit()
        conn.close()

        flash("Registration successful. Please login.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")

# ---------- LOGIN ----------
@app.route("/login", methods=["GET", "POST"])
def login():

    if session.get("user_id"):
        return redirect(url_for("home"))
    session.pop("_flashes", None)

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        if not is_safe_input(username):
            flash("Suspicious input blocked", "danger")
            return redirect(url_for("login"))

        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT id, fullname, password FROM users WHERE username=?", (username,))
        user = cur.fetchone()
        conn.close()

        attempt = get_login_attempt(username)

        if attempt and attempt[1] == 1:
            flash("🚫 Account temporarily blocked due to multiple failed attempts.", "danger")
            return redirect(url_for("login"))

        if user and check_password_hash(user[2], password):
            session["user_id"] = user[0]
            session["fullname"] = user[1]
            session["cart"] = {}
            return redirect(url_for("home"))

        record_login_failure(username)

        attempt = get_login_attempt(username)

        if attempt:
            remaining = max(0, 7 - attempt[0])   # ✅ FIXED INDEX
        else:
            remaining = 7

        if remaining <= 0:
             flash("🚫 Account blocked after multiple failed attempts.", "danger")
        else:
              flash(f"⚠ Invalid credentials. {remaining} attempts remaining.", "warning")
    return render_template("login.html")
# ---------- HOME ----------
# @app.route("/home")
# @secure_route
# def home():
#     if not login_required():
#         return redirect(url_for("login"))
#     return render_template(
#         "home.html",
#         fullname=session.get("fullname")
#     )

@app.route('/home')
def home():
    if "fullname" not in session:
        return redirect(url_for("login"))
    

    blocked_count = get_blocked_count()
    safe_count = get_safe_count()

    return render_template(
        "home.html",
        fullname=session["fullname"],
        blocked_count=blocked_count,
        safe_count=safe_count
    )


# @app.route("/category/<string:cat>")
# @secure_route
# def category_page(cat):
#     conn = get_db()
#     cur = conn.cursor()

#     cur.execute(
#         "SELECT id, name, price, image FROM products WHERE category=?",
#         (cat,)
#     )

#     products = cur.fetchall()
#     conn.close()

#     return render_template("category.html", products=products, category=cat)

@app.route("/category/<cat>")
@secure_route
def category_page(cat):

    session["last_category"] = cat   # 🔥 store last visited category

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT id, name, price, image FROM products WHERE category=?",
        (cat,)
    )
    products = cur.fetchall()
    conn.close()

    return render_template("category.html", products=products, category=cat)

@app.route("/account")
@secure_route
def account():

    user_id = session["user_id"]

    conn = get_db()
    cur = conn.cursor()

    # Get user details
    cur.execute("SELECT fullname, username, created_at FROM users WHERE id=?", (user_id,))
    user = cur.fetchone()

    # Order stats
    cur.execute("SELECT COUNT(*) FROM orders WHERE user_id=?", (user_id,))
    total_orders = cur.fetchone()[0]

    cur.execute("SELECT COUNT(*) FROM orders WHERE user_id=? AND status='Cancelled'", (user_id,))
    cancelled_orders = cur.fetchone()[0]

    cur.execute("SELECT COUNT(*) FROM orders WHERE user_id=? AND status='Processing'", (user_id,))
    active_orders = cur.fetchone()[0]

    conn.close()

    return render_template(
        "account.html",
        user=user,
        total_orders=total_orders,
        cancelled_orders=cancelled_orders,
        active_orders=active_orders
    )

@app.route("/orders")
@secure_route
def orders():
    user_id = session["user_id"]

    conn = get_db()
    cur = conn.cursor()

    # Get orders
    cur.execute("""
    SELECT id, total_amount, created_at, status
    FROM orders 
    WHERE user_id=? 
    ORDER BY created_at DESC
""", (user_id,))

    orders = cur.fetchall()

    full_orders = []

    for order in orders:
        order_id = order["id"]

        cur.execute("""
            SELECT p.name, oi.quantity, oi.price, p.image
            FROM order_items oi
            JOIN products p ON oi.product_id = p.id
            WHERE oi.order_id=?
        """, (order_id,))

        items = cur.fetchall()

        full_orders.append({
    "id": order_id,
    "total": order["total_amount"],
    "date": order["created_at"],
    "status": order["status"],
    "items": items
})


    conn.close()

    return render_template("orders.html", orders=full_orders)

@app.route("/cancel_order/<int:order_id>", methods=["POST"])
@secure_route
def cancel_order(order_id):

    user_id = session["user_id"]

    conn = get_db()
    cur = conn.cursor()

    # Make sure order belongs to logged-in user
    cur.execute("SELECT status FROM orders WHERE id=? AND user_id=?", (order_id, user_id))
    order = cur.fetchone()

    if not order:
        flash("Order not found or unauthorized", "danger")
        return redirect(url_for("orders"))

    if order["status"] != "Processing":
        flash("Only Processing orders can be cancelled", "warning")
        return redirect(url_for("orders"))

    cur.execute("UPDATE orders SET status='Cancelled' WHERE id=?", (order_id,))
    conn.commit()
    conn.close()

    flash("Order cancelled successfully", "success")
    return redirect(url_for("orders"))


@app.route("/process_payment", methods=["POST"])
def process_payment():

    order_id = session.get("order_id")
    amount = session.get("amount")

    if not order_id or not amount:
        return jsonify({"error": "Invalid session"}), 400

    # 🔐 Generate HMAC signature
    message = f"{order_id}|{amount}".encode()
    signature = hmac.new(
        PAYMENT_SECRET.encode(),
        message,
        hashlib.sha256
    ).hexdigest()

    return jsonify({
        "order_id": order_id,
        "amount": amount,
        "signature": signature
    })

# @app.route("/verify_payment", methods=["POST"])
# @secure_route
# def verify_payment():

#     data = request.json

#     if not data:
#         return jsonify({"status": "Invalid data"}), 400

#     received_signature = data.get("signature")
#     order_id = data.get("order_id")
#     amount = data.get("amount")

#     if not received_signature or not order_id or not amount:
#         return jsonify({"status": "Missing fields"}), 400

#     message = f"{order_id}|{float(amount)}".encode()

#     expected_signature = hmac.new(
#         PAYMENT_SECRET.encode(),
#         message,
#         hashlib.sha256
#     ).hexdigest()

#     if hmac.compare_digest(received_signature, expected_signature):

#         conn = get_db()
#         cur = conn.cursor()

#         cur.execute("""
#             INSERT INTO transactions (order_id, amount, status, timestamp)
#             VALUES (?, ?, ?, ?)
#         """, (order_id, amount, "SUCCESS", datetime.now()))

#         conn.commit()
#         conn.close()

#         return jsonify({"status": "Payment Successful"})

#     return jsonify({"status": "Tampering Detected"}), 400
@app.route("/verify_payment", methods=["POST"])
@secure_route
def verify_payment():

    data = request.json

    if not data:
        return jsonify({"status": "Invalid data"}), 400

    received_signature = data.get("signature")
    order_id = data.get("order_id")
    frontend_amount = data.get("amount")

    if not received_signature or not order_id or not frontend_amount:
        return jsonify({"status": "Missing fields"}), 400

    conn = get_db()
    cur = conn.cursor()

    # 🔐 1️⃣ Verify order exists
    cur.execute("""
    SELECT total_amount, user_id, status
    FROM orders 
    WHERE id=?
""", (order_id,))


    order = cur.fetchone()

    if not order:
        conn.close()
        return jsonify({"status": "Invalid order"}), 400
    
    # 🔥 Replay protection using order status
    if order["status"] == "Paid":
        conn.close()
        return jsonify({"status": "Replay attack detected"}), 400


    db_amount = float(order["total_amount"])
    db_user = order["user_id"]

    # 🔐 2️⃣ Verify order belongs to logged-in user
    if db_user != session["user_id"]:
        conn.close()
        return jsonify({"status": "Unauthorized order access"}), 403

    # 🔐 3️⃣ Verify frontend amount matches DB
    if float(frontend_amount) != db_amount:
        conn.close()
        return jsonify({"status": "Amount tampering detected"}), 400

    # 🔐 4️⃣ Regenerate signature using DB amount
    message = f"{order_id}|{db_amount}".encode()

    expected_signature = hmac.new(
        PAYMENT_SECRET.encode(),
        message,
        hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(received_signature, expected_signature):
        conn.close()
        return jsonify({"status": "Signature mismatch - Tampering detected"}), 400

    # 🔐 5️⃣ Prevent double payment
    cur.execute("""
        SELECT id FROM transactions WHERE order_id=?
    """, (order_id,))

    if cur.fetchone():
        conn.close()
        return jsonify({"status": "Payment already processed"}), 400

    # ✅ 6️⃣ Insert transaction record
    cur.execute("""
        INSERT INTO transactions (order_id, amount, status, timestamp)
        VALUES (?, ?, ?, ?)
    """, (order_id, db_amount, "SUCCESS", datetime.now()))

    # Update order status to Processing
    # 🔥 Mark order as Paid (final state)
    cur.execute("""
    UPDATE orders 
    SET status='Paid' 
    WHERE id=?
""", (order_id,))


    conn.commit()
    conn.close()

    session["cart"] = {}

    return jsonify({"status": "Payment Successful"})

@app.route("/settings")
@secure_route
def settings():
    return render_template("settings.html")

@app.route("/checkout-page")
@secure_route
def checkout_page():
    cart = session.get("cart", {})
    total = sum(item["price"] * item["qty"] for item in cart.values())
    return render_template("checkout.html", cart=cart, total=total)

# @app.route("/checkout", methods=["POST"])
# @secure_route
# def checkout():
#     user_id = session["user_id"]
#     cart = session.get("cart", {})

#     if not cart:
#         flash("Cart is empty!", "danger")
#         return redirect(url_for("cart"))

#     address = request.form.get("address")
#     payment = request.form.get("payment")

#     conn = get_db()
#     cur = conn.cursor()

#     total = sum(item["price"] * item["qty"] for item in cart.values())

#     cur.execute("""
#         INSERT INTO orders (user_id, total_amount, status, estimated_delivery, created_at)
#         VALUES (?, ?, 'Processing', ?, ?)
#     """, (
#         user_id,
#         total,
#         (datetime.now()).strftime("%Y-%m-%d"),
#         datetime.now().strftime("%Y-%m-%d %H:%M:%S")
#     ))

#     order_id = cur.lastrowid

#     for pid, item in cart.items():
#         cur.execute("""
#             INSERT INTO order_items (order_id, product_id, quantity, price)
#             VALUES (?, ?, ?, ?)
#         """, (order_id, pid, item["qty"], item["price"]))

#     conn.commit()
#     conn.close()

#     session["cart"] = {}

#     flash("Order placed successfully!", "success")
#     return redirect(url_for("order_success", order_id=order_id))

@app.route("/checkout", methods=["GET", "POST"])
@secure_route
def checkout():
    if request.method == "POST":
        payment = request.form.get("payment")

        if payment == "cod":
            return redirect(url_for("cod_payment"))

        elif payment == "card":
            return redirect(url_for("card_payment"))

        elif payment == "upi":
            return redirect(url_for("upi_payment"))

        else:
            flash("Please select a payment method", "danger")
            return redirect(url_for("checkout"))

    cart = session.get("cart", {})
    total = sum(item["price"] * item["qty"] for item in cart.values())

    return render_template("checkout.html", cart=cart, total=total)

@app.route("/payment/cod", methods=["GET", "POST"])
@secure_route
def cod_payment():

    cart = session.get("cart")

    if not cart or len(cart) == 0:
        return redirect(url_for("cart"))

    # ✅ CREATE DB CONNECTION FIRST
    conn = get_db()
    cur = conn.cursor()

    secure_total = 0

    for pid, item in cart.items():
        cur.execute("SELECT price FROM products WHERE id = ?", (pid,))
        product = cur.fetchone()

        if not product:
            conn.close()
            return "Invalid product detected", 400

        db_price = product["price"]
        secure_total += db_price * item["qty"]

    total = secure_total

    if request.method == "POST":

        user_id = session["user_id"]

        cur.execute(
            "INSERT INTO orders (user_id, total_amount, status, created_at) VALUES (?, ?, ?, ?)",
            (user_id, total, "Processing", datetime.now())
        )

        order_id = cur.lastrowid

        for pid, item in cart.items():
            cur.execute(
                "INSERT INTO order_items (order_id, product_id, quantity, price) VALUES (?, ?, ?, ?)",
                (order_id, pid, item["qty"], item["price"])
            )

        conn.commit()
        conn.close()

        session["cart"] = {}

        return redirect(url_for("order_success"))

    conn.close()
    return render_template("cod_payment.html", total=total)

@app.route("/order-success")
@secure_route
def order_success():
    return render_template("order_success.html")


@app.route("/payment-success")
@secure_route
def payment_success():
    return render_template("payment_success.html")

@app.route("/payment/card", methods=["GET"])
@secure_route
def card_payment():

    if g.payment_sqli_detected:
        return render_template("security_incident.html"), 403

    if g.header_tampering_detected:
        return render_template("security_incident.html"), 403

    if g.amount_tampering_detected: 
        return render_template("security_incident.html"), 403

    cart = session.get("cart", {})

    if not cart:
        return redirect(url_for("cart"))

    # Only display total (NOT final validation here)
    total = sum(item["price"] * item["qty"] for item in cart.values())

    return render_template("card_payment.html", total=total)

@app.route("/payment/upi", methods=["GET", "POST"])
@secure_route
def upi_payment():

    if g.payment_sqli_detected:
        return "Blocked: Payment SQL Injection Detected", 403

    if g.header_tampering_detected:
        return "Blocked: Suspicious Header Detected", 403

    if g.amount_tampering_detected:
        return "Blocked: Amount Tampering Detected", 403

    cart = session.get("cart")

    if not cart or len(cart) == 0:
        return redirect(url_for("cart"))

    # ✅ FIX: Create DB connection BEFORE using cur
    conn = get_db()
    cur = conn.cursor()

    secure_total = 0

    for pid, item in cart.items():
        cur.execute("SELECT price FROM products WHERE id = ?", (pid,))
        product = cur.fetchone()

        if not product:
            conn.close()
            return "Invalid product detected", 400

        db_price = product["price"]
        secure_total += db_price * item["qty"]

    total = secure_total

    if request.method == "POST":

        user_id = session["user_id"]

        cur.execute(
            "INSERT INTO orders (user_id, total_amount, status, created_at) VALUES (?, ?, ?, ?)",
            (user_id, total, "Processing", datetime.now())
        )

        order_id = cur.lastrowid

        for pid, item in cart.items():
            cur.execute(
                "INSERT INTO order_items (order_id, product_id, quantity, price) VALUES (?, ?, ?, ?)",
                (order_id, pid, item["qty"], item["price"])
            )

        conn.commit()
        conn.close()

        session["cart"] = {}

        return jsonify({"status": "success"})

    # ✅ FIX: Close connection for GET request
    conn.close()

    return render_template("upi_payment.html", total=total)
# @app.route("/payment/cod", methods=["GET", "POST"])
# @secure_route
# def cod_payment():

#     cart = session.get("cart", {})
#     total = sum(item["price"] * item["qty"] for item in cart.values())

#     if request.method == "POST":

#         if not cart:
#             return jsonify({"error": "Cart empty"}), 400

#         user_id = session["user_id"]

#         conn = get_db()
#         cur = conn.cursor()

#         cur.execute(
#             "INSERT INTO orders (user_id, total_amount, status, created_at) VALUES (?, ?, ?, ?)",
#             (user_id, total, "Processing", datetime.now())
#         )

#         order_id = cur.lastrowid
#         if session.get("order_submitted"):
#              abort(400)

#         session["order_submitted"] = True
        
#         for pid, item in cart.items():
#             cur.execute(
#                 "INSERT INTO order_items (order_id, product_id, quantity, price) VALUES (?, ?, ?, ?)",
#                 (order_id, pid, item["qty"], item["price"])
#             )

#         conn.commit()
#         conn.close()

#         session.pop("order_submitted", None)

#         session["cart"] = {}

#         return jsonify({"status": "Order Placed"})

#     return render_template("cod_payment.html", total=total)


# @app.route("/payment/card", methods=["GET", "POST"])
# @secure_route
# def card_payment():

#     cart = session.get("cart", {})
#     total = sum(item["price"] * item["qty"] for item in cart.values())

#     if request.method == "POST":

#         user_id = session["user_id"]

#         conn = get_db()
#         cur = conn.cursor()

#         if session.get("order_submitted"):
#           abort(400)

#         session["order_submitted"] = True


#         cur.execute(
#             "INSERT INTO orders (user_id, total_amount, status, created_at) VALUES (?, ?, ?, ?)",
#             (user_id, total, "Processing", datetime.now())
#         )

#         order_id = cur.lastrowid

#         for pid, item in cart.items():
#             cur.execute(
#                 "INSERT INTO order_items (order_id, product_id, quantity, price) VALUES (?, ?, ?, ?)",
#                 (order_id, pid, item["qty"], item["price"])
#             )

#         conn.commit()
#         conn.close()

#         session.pop("order_submitted", None)


#         session["cart"] = {}  # clear AFTER order created

#         return redirect(url_for("order_success", order_id=order_id))

#     return render_template("card_payment.html", total=total)


# @app.route("/payment/upi", methods=["GET", "POST"])
# @secure_route
# def upi_payment():

#     cart = session.get("cart", {})
#     total = sum(item["price"] * item["qty"] for item in cart.values())

#     if request.method == "POST":

#         user_id = session["user_id"]

#         conn = get_db()
#         cur = conn.cursor()
#         if session.get("order_submitted"):
#              abort(400)

#         session["order_submitted"] = True


#         cur.execute(
#             "INSERT INTO orders (user_id, total_amount, status, created_at) VALUES (?, ?, ?, ?)",
#             (user_id, total, "Processing", datetime.now())
#         )

#         order_id = cur.lastrowid

#         for pid, item in cart.items():
#             cur.execute(
#                 "INSERT INTO order_items (order_id, product_id, quantity, price) VALUES (?, ?, ?, ?)",
#                 (order_id, pid, item["qty"], item["price"])
#             )

#         conn.commit()
#         conn.close()

#         session.pop("order_submitted", None)

#         session["cart"] = {}

#         return redirect(url_for("order_success", order_id=order_id))

#     return render_template("upi_payment.html", total=total)

@app.route("/place-cod-order", methods=["POST"])
@secure_route
def place_cod_order():

    user_id = session["user_id"]
    cart = session.get("cart", {})

    if not cart:
        flash("Cart is empty!", "danger")
        return redirect(url_for("cart"))

    conn = get_db()
    cur = conn.cursor()

    total = sum(item["price"] * item["qty"] for item in cart.values())

    cur.execute(
        "INSERT INTO orders (user_id, total_amount, status, created_at) VALUES (?, ?, ?, ?)",
        (user_id, total, "Processing", datetime.now())
    )

    order_id = cur.lastrowid

    for pid, item in cart.items():
        cur.execute(
            "INSERT INTO order_items (order_id, product_id, quantity, price) VALUES (?, ?, ?, ?)",
            (order_id, pid, item["qty"], item["price"])
        )

    conn.commit()
    conn.close()

    session["cart"] = {}   # clear cart after order

    flash("🎉 Order placed successfully (Cash on Delivery)", "success")
    return redirect(url_for("orders"))


# @app.route("/order-success/<int:order_id>")
# @secure_route
# def order_success(order_id):
#     return render_template("order_success.html", order_id=order_id)


# # ---------- PRODUCTS LIST ----------
# @app.route("/products")
# @secure_route
# def products():
#     if not login_required():
#         flash("🚫 Login required to access products", "danger")
#         return redirect(url_for("login"))

#     # ✅ RESET BLOCK ON NORMAL PAGE LOAD
#     session.pop("security_block", None)

#     conn = get_db()
#     cur = conn.cursor()
#     cur.execute("SELECT id, name, price, image FROM products")
#     rows = cur.fetchall()
#     conn.close()

#     return render_template("products.html", products=rows)


# # ---------- PRODUCT DETAIL ----------
# @app.route("/product/<int:pid>")
# @secure_route
# def product_detail(pid):
#     if not login_required():
#         return redirect(url_for("login"))

#     # 🚫 BLOCK ACCESS AFTER MALICIOUS ACTIVITY
#     if session.get("security_block"):
#         flash("🚫 Access denied due to suspicious activity.", "danger")
#         return redirect(url_for("products"))

#     conn = get_db()
#     cur = conn.cursor()
#     cur.execute("SELECT id, name, price, image FROM products WHERE id=?", (pid,))
#     product = cur.fetchone()
#     conn.close()

#     if product is None:
#         abort(404)

#     return render_template("product_detail.html", product=product)

# def product_exists(pid):
#     conn = get_db()
#     cur = conn.cursor()
#     cur.execute("SELECT 1 FROM products WHERE id=?", (pid,))
#     exists = cur.fetchone() is not None
#     conn.close()
#     return exists

# ---------- SEARCH ----------
# @app.route("/search")
# @secure_route
# def search():
#     q = request.args.get("q", "").strip()

#     # 🚫 MALICIOUS INPUT
#     if q and not is_safe_input(q):
#         # 1️⃣ Record the malicious attempt FIRST
#         record_failed_attempt(g.client_ip)

#         # 2️⃣ If IP exceeded limit → BLOCK
#         if is_ip_blocked(g.client_ip):
#             flash("🚫 Too many malicious attempts. You are temporarily blocked.", "danger")
#             return redirect(url_for("logout"))

#         # 3️⃣ Otherwise show detection + metrics
#         rule_result = analyze_with_rules(q)
#         ml_score = analyze_with_ml(q)
#         decision = hybrid_decision(rule_result, ml_score)

#         risk_info = {
#             "threat_score": decision["rule_score"] + int(decision["ml_score"] * 100),
#             "confidence": decision["decision"]
#         }

#         flash("🚫 Malicious search query detected. Request blocked.", "danger")

#         return render_template(
#             "products.html",
#             products=[],
#             risk_info=risk_info
#         )

#     # ✅ SAFE SEARCH
#     conn = get_db()
#     cur = conn.cursor()

#     # if q:
#     #     cur.execute(
#     #         "SELECT id, name, price, image FROM products WHERE name LIKE ?",
#     #         (f"%{q}%",)
#     #     )
#     # else:
#     #     cur.execute("SELECT id, name, price, image FROM products")

#     # products = cur.fetchall()
#     # conn.close()
#     search_key = normalize_text(request.form['search'])

#     products = cursor.execute("SELECT * FROM products").fetchall()

#     filtered_products = [
#     p for p in products
#     if search_key in normalize_text(p['name'])
# ]


#     return render_template("products.html", products=products)

@app.route("/search")
@secure_route
def search():

    waf_block = run_waf_if_needed()
    if waf_block:
        return waf_block

    q = request.args.get("q", "").strip()

    # 🚫 MALICIOUS INPUT
    if q and not is_safe_input(q):

        record_failed_attempt(g.client_ip)

        if is_ip_blocked(g.client_ip):
            flash("🚫 Too many malicious attempts. You are temporarily blocked.", "danger")
            return redirect(url_for("logout"))

        rule_result = analyze_with_rules(q)
        ml_score = analyze_with_ml(q)
        decision = hybrid_decision(rule_result, ml_score)

        risk_info = {
            "threat_score": decision["rule_score"] + int(decision["ml_score"] * 100),
            "confidence": decision["decision"]
        }

        return render_template(
            "search.html",
            products=[],
            query=q,
            risk_info=risk_info
        )

    # ✅ SAFE SEARCH
    conn = get_db()
    cur = conn.cursor()

    if q:
        cur.execute("""
            SELECT id, name, price, image
            FROM products
            WHERE LOWER(name) LIKE ?
        """, (f"%{q.lower()}%",))

        filtered_products = cur.fetchall()
    else:
        filtered_products = []

    conn.close()

    return render_template(
        "search.html",
        products=filtered_products,
        query=q
    )

# ---------- ADD TO CART ----------
@app.route("/add-to-cart/<int:pid>", methods=["POST"])
@secure_route
def add_to_cart(pid):
    if not login_required():
        return redirect(url_for("login"))

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT name, price, image FROM products WHERE id=?",
        (pid,)
    )
    product = cur.fetchone()
    conn.close()

    if not product:
        flash("Product not found", "danger")
        return redirect(url_for("category_page", cat="gadgets"))

    name, price, image = product

    # ✅ ALWAYS initialize cart safely
    if "cart" not in session:
        session["cart"] = {}

    cart = session["cart"]
    pid = str(pid)

    if pid in cart:
      if cart[pid]["qty"] < MAX_QTY_PER_ITEM:
        cart[pid]["qty"] += 1
      else:
        flash("Maximum quantity limit reached", "warning")

    else:
        cart[pid] = {
            "name": name,
            "price": price,
            "image": image or "default.png",
            "qty": 1
        }

    session["cart"] = cart
    flash("Product added to cart", "success")
    return redirect(url_for("cart"))

@app.route("/update_quantity/<pid>/<action>", methods=["POST"])
@secure_route
def update_quantity(pid, action):
    if not login_required():
        return redirect(url_for("login"))
    if not product_exists(pid):
        flash("Tampered cart request blocked", "danger")
        return redirect(url_for("cart"))

    pid = str(pid)
    cart = session.get("cart", {})

    if pid in cart:
        if action == "inc":
            if cart[pid]["qty"] < MAX_QTY_PER_ITEM:
                  cart[pid]["qty"] += 1

        elif action == "dec":
            cart[pid]["qty"] -= 1
            if cart[pid]["qty"] <= 0:
                del cart[pid]

    session["cart"] = cart
    return redirect(url_for("cart"))

@app.route("/update_quantity_text/<pid>", methods=["POST"])
@secure_route
def update_quantity_text(pid):

    cart = session.get("cart", {})
    session.setdefault("cart_abuse_count", 0)

    try:
        qty = int(request.form.get("quantity"))

        # 🚫 If quantity exceeds limit
        if qty > MAX_QTY_PER_ITEM:

            session["cart_abuse_count"] += 1
            attempts = session["cart_abuse_count"]

            if attempts >= MAX_CART_ABUSE_ATTEMPTS:
                flash("🚫 Cart abuse detected. You have been logged out.", "danger")
                session.clear()
                return redirect(url_for("login"))

            flash(
                f"⚠ Quantity limit exceeded. "
                f"Attempt {attempts}/{MAX_CART_ABUSE_ATTEMPTS}.",
                "warning"
            )

            # 🔥 STAY ON SAME PAGE
            return redirect(url_for("cart"))

        # 🚫 Negative quantity
        if qty < 0:
            session["cart_abuse_count"] += 1
            attempts = session["cart_abuse_count"]

            flash(
                f"🚫 Invalid quantity. Attempt {attempts}/{MAX_CART_ABUSE_ATTEMPTS}.",
                "danger"
            )
            return redirect(url_for("cart"))

    except:
        session["cart_abuse_count"] += 1
        attempts = session["cart_abuse_count"]

        flash(
            f"🚫 Invalid input. Attempt {attempts}/{MAX_CART_ABUSE_ATTEMPTS}.",
            "danger"
        )
        return redirect(url_for("cart"))

    # ✅ VALID → reset counter
    session["cart_abuse_count"] = 0

    pid = str(pid)
    if pid in cart:
        if qty == 0:
            del cart[pid]
        else:
            cart[pid]["qty"] = qty

    session["cart"] = cart

    flash("Quantity updated successfully", "success")
    return redirect(request.referrer)


@app.route("/remove-from-cart/<pid>", methods=["POST"])
@secure_route
def remove_from_cart(pid):

    cart = session.get("cart", {})
    pid = str(pid)

    if pid in cart:
        del cart[pid]
        session["cart"] = cart
        flash("Item removed from cart", "info")

    return redirect(url_for("cart"))

# ---------- CART ----------
@app.route("/cart")
@secure_route
def cart():
    if not login_required():
        return redirect(url_for("login"))

    cart = session.get("cart", {})
    total = sum(item["price"] * item["qty"] for item in cart.values())
    return render_template("cart.html", cart=cart, total=total)

@app.route("/logout")
def logout():
    session.clear()
    response = redirect(url_for("login"))
    response.delete_cookie("session")
    return response


def normalize_text(text):
    return re.sub(r'[^a-z0-9]', '', text.lower())

@app.route("/admin/security-dashboard")
def security_dashboard():

    # Only admin session should be checked
    if not session.get("is_admin"):
        abort(403)
        
    # ✅ Admin allowed below
    
    print("Admin session value:", session.get("is_admin"))

    conn = get_db()
    cur = conn.cursor()


    # Total incidents
    cur.execute("SELECT COUNT(*) as total FROM security_incidents")
    total_attacks = cur.fetchone()["total"]

    # Attack type distribution
    cur.execute("""
        SELECT reason, COUNT(*) as count
        FROM security_incidents
        GROUP BY reason
    """)
    attack_types = cur.fetchall()

    # Risk level distribution
    cur.execute("""
        SELECT risk_level, COUNT(*) as count
        FROM security_incidents
        GROUP BY risk_level
    """)
    risk_levels = cur.fetchall()

    # Top attacking IPs
    cur.execute("""
        SELECT ip_address, COUNT(*) as count
        FROM security_incidents
        GROUP BY ip_address
        ORDER BY count DESC
        LIMIT 5
    """)
    top_ips = cur.fetchall()

    conn.close()

    return render_template(
        "security_dashboard.html",
        total_attacks=total_attacks,
        attack_types=attack_types,
        risk_levels=risk_levels,
        top_ips=top_ips
    )

@app.route("/admin/logout")
def admin_logout():
    session.pop("is_admin", None)
    return redirect(url_for("admin_login"))


# =========================
# RUN
# =========================
# if __name__ == "__main__":
#     app.run(debug=False)

if __name__ == "__main__":
    app.run(debug=True)