"""
SecureVault Micro-Finance — Main HTTPS Web Application & Security API Server.

Implements all core requirements from CSC232 Information Security Lab Project:
1. Authentication & Credential Security (Argon2id + RFC 6238 TOTP MFA + 3-attempt lockout)
2. Data Protection (AES-256-GCM field-level encryption at rest + TLS 1.2/1.3 in transit)
3. Integrity & Session Security (Ed25519 decision signatures, SHA-256 hash-chained &
   Ed25519-signed audit log, HMAC-SHA256 signed HttpOnly/SameSite=Strict session cookies)
4. Access Control (Hybrid RBAC + Customer Ownership + Append-Only Audit Policy)
5. Network & Endpoint Defence (Default-deny firewall management + live ARP/Port-scan IDS)
6. Human-Layer Defence (Consented team-only phishing exercise results & countermeasures)
7. Threat & Vulnerability Review (Top 3 threats, mitigations & accepted risks)
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import ssl
import time
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qsl, urlencode

from flask import Flask, Response, g, jsonify, make_response, request, send_from_directory
from werkzeug.middleware.proxy_fix import ProxyFix

import config
from serverless_assets import INDEX_HTML, PHISHING_RESULTS
from db.database import (
    add_network_alert,
    decrypt_customer_record,
    get_connection,
    get_user_totp_secret,
    init_db,
    mask_national_id,
)
from network_defense.ids_monitor import IDSMonitor
from security.audit import (
    append_audit_log,
    restore_audit_from_backup,
    verify_audit_chain,
)
from security.auth import (
    create_signed_token,
    get_current_totp,
    get_totp_uri,
    new_session_id,
    verify_password,
    verify_signed_token,
    verify_totp_code,
)
from security.crypto_manager import CryptoManager
from security.rbac import (
    ACCESS_MATRIX,
    DEFAULT_PAGE,
    PAGE_ALLOW,
    PAGES,
    ROLE_LABELS,
    is_owner,
    is_page_allowed,
)

class _VercelPathRewriteMiddleware:
    """Restore original PATH_INFO when Vercel rewrites all routes to /api/index."""

    def __init__(self, wsgi_app):
        self.wsgi_app = wsgi_app

    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO", "")
        qs_raw = environ.get("QUERY_STRING", "")
        if path == "/api/index" or "__sv_path=" in qs_raw:
            pairs = parse_qsl(qs_raw, keep_blank_values=True)
            restored = None
            kept = []
            for k, v in pairs:
                if k == "__sv_path" and restored is None:
                    restored = v
                else:
                    kept.append((k, v))
            if restored is None:
                restored = (
                    environ.get("HTTP_X_VERCEL_FORWARDED_PATH")
                    or environ.get("HTTP_X_ORIGINAL_URL")
                    or "/"
                )
            restored = "/" + restored.lstrip("/")
            if "?" in restored:
                restored, extra_qs = restored.split("?", 1)
                kept.extend(parse_qsl(extra_qs, keep_blank_values=True))
            environ["PATH_INFO"] = restored
            environ["QUERY_STRING"] = urlencode(kept)
        return self.wsgi_app(environ, start_response)


# ---------------------------------------------------------------------------
# Bootstrap Application & Security Subsystems
# ---------------------------------------------------------------------------
app = Flask(__name__, static_folder=str(config.BASE_DIR / "static"))
if config.IS_VERCEL:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)
    app.wsgi_app = _VercelPathRewriteMiddleware(app.wsgi_app)
crypto = CryptoManager()
init_db(crypto)
ids_monitor = IDSMonitor()

# Classroom demo helper flag: displays live RFC 6238 TOTP code in MFA drawer
# Set SECUREVAULT_DEMO_MFA=0 in production to hide the helper completely.
DEMO_MFA_HELPER = os.environ.get("SECUREVAULT_DEMO_MFA", "1") != "0"

PHISHING_RESULTS_PATH = config.BASE_DIR / "phishing_simulation" / "exercise_results.json"


# ---------------------------------------------------------------------------
# Security Response Headers (Defense in Depth)
# ---------------------------------------------------------------------------
@app.after_request
def apply_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "frame-ancestors 'none';"
    )
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


# ---------------------------------------------------------------------------
# Database Connection Lifecycle
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = get_connection()
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


# ---------------------------------------------------------------------------
# Session & RBAC Verification Helpers
# ---------------------------------------------------------------------------
def _cookie_secure_flag() -> bool:
    return request.is_secure


def _resolve_session(required_stage: str = "full"):
    """
    Validate HMAC-SHA256 signed session cookie and check server-side revocation table.
    Explicitly detects modified/tampered cookies and records a security alert.
    """
    cookie_name = (
        config.SESSION_COOKIE_NAME if required_stage == "full" else config.PRE_MFA_COOKIE_NAME
    )
    raw_token = request.cookies.get(cookie_name)
    status, payload = verify_signed_token(raw_token, crypto.session_hmac_key)

    if status == "missing":
        return "missing", None

    if status == "tampered":
        conn = get_db()
        src_ip = request.remote_addr or "127.0.0.1"
        append_audit_log(
            conn,
            crypto,
            actor_name="Unknown (Tampered Cookie)",
            actor_email="anonymous",
            actor_role="untrusted",
            action="SESSION TAMPERING",
            target=f"{cookie_name} HMAC mismatch from {src_ip}",
            result="denied",
        )
        add_network_alert(
            conn,
            event="Modified session cookie rejected (HMAC mismatch)",
            source_ip=src_ip,
            response="Blocked",
            severity="high",
            details=f"Request to {request.path} carried a forged or modified {cookie_name} cookie.",
        )
        return "tampered", None

    if status == "expired":
        return "expired", None

    assert payload is not None
    if payload.get("stage") != required_stage:
        return "tampered", None

    conn = get_db()
    row = conn.execute(
        "SELECT * FROM sessions WHERE sid = ? AND stage = ?",
        (payload["sid"], required_stage),
    ).fetchone()
    if row is not None:
        if int(row["revoked"]) == 1 or time.time() > float(row["expires_at"]):
            return "expired", None
        session_email = row["email"]
    elif config.IS_VERCEL and payload.get("email"):
        # Serverless cold-start resilience: HMAC-SHA256 & expiry already verified above
        session_email = payload["email"]
    else:
        return "expired", None

    user_row = conn.execute(
        "SELECT email, name, role FROM users WHERE email = ?", (session_email,)
    ).fetchone()
    if user_row is None:
        return "expired", None

    return "ok", {
        "sid": payload["sid"],
        "email": user_row["email"],
        "name": user_row["name"],
        "role": user_row["role"],
        "label": ROLE_LABELS[user_row["role"]],
    }


def require_auth(
    allowed_roles: Optional[List[str]] = None, resource_name: Optional[str] = None
) -> Callable:
    """Decorator enforcing authenticated MFA session + server-side RBAC."""

    def decorator(fn: Callable) -> Callable:
        @wraps(fn)
        def wrapper(*args, **kwargs):
            status, session_user = _resolve_session("full")
            if status == "tampered":
                resp = make_response(
                    jsonify(
                        {
                            "error": "Session integrity check failed. Modified cookie rejected and logged.",
                            "code": "SESSION_TAMPERED",
                        }
                    ),
                    401,
                )
                resp.delete_cookie(config.SESSION_COOKIE_NAME)
                return resp

            if status != "ok" or session_user is None:
                return jsonify({"error": "Authentication required.", "code": "UNAUTHENTICATED"}), 401

            if allowed_roles is not None and session_user["role"] not in allowed_roles:
                conn = get_db()
                target = resource_name or request.path
                append_audit_log(
                    conn,
                    crypto,
                    actor_name=session_user["name"],
                    actor_email=session_user["email"],
                    actor_role=session_user["role"],
                    action="ACCESS DENIED",
                    target=target,
                    result="denied",
                )
                return (
                    jsonify(
                        {
                            "error": f"Your role ({session_user['label']}) cannot access {target}.",
                            "code": "ACCESS_DENIED",
                            "resource": target,
                            "role": session_user["role"],
                        }
                    ),
                    403,
                )

            g.user = session_user
            return fn(*args, **kwargs)

        return wrapper

    return decorator


# ---------------------------------------------------------------------------
# Frontend Serving
# ---------------------------------------------------------------------------
@app.route("/")
@app.route("/index.html")
def index():
    for candidate in (
        config.BASE_DIR / "static" / "index.html",
        config.BASE_DIR / "templates" / "index.html",
    ):
        if candidate.is_file():
            return send_from_directory(str(candidate.parent), candidate.name)
    return Response(INDEX_HTML, mimetype="text/html; charset=utf-8")


# ---------------------------------------------------------------------------
# Authentication & MFA Endpoints (Task 1)
# ---------------------------------------------------------------------------
@app.route("/api/demo/roles", methods=["GET"])
def demo_roles():
    """Return non-sensitive demo role selector info for the login screen."""
    conn = get_db()
    rows = conn.execute("SELECT email, name, role, mfa_enabled FROM users").fetchall()
    roles_out = {}
    for r in rows:
        roles_out[r["role"]] = {
            "label": ROLE_LABELS[r["role"]],
            "name": r["name"],
            "email": r["email"],
            "default_page": DEFAULT_PAGE[r["role"]],
            "mfa_enabled": bool(r["mfa_enabled"]),
        }
    return jsonify(
        {
            "roles": roles_out,
            "pages": PAGES,
            "allow": PAGE_ALLOW,
            "tls_active": request.is_secure,
            "demo_mfa_helper": DEMO_MFA_HELPER,
        }
    )


@app.route("/api/auth/login", methods=["POST"])
def auth_login_step1():
    """Step 1: Verify Argon2id password hash and enforce 3-attempt / 30s lockout."""
    body = request.get_json(silent=True) or {}
    email = (body.get("email") or "").strip().lower()
    password = body.get("password") or ""

    conn = get_db()
    user_row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if user_row is None:
        return jsonify({"error": "Invalid email or password."}), 401

    now = time.time()
    if now < float(user_row["lock_until"]):
        remaining = int(float(user_row["lock_until"]) - now) + 1
        return (
            jsonify(
                {
                    "error": f"Account locked. Try again in {remaining} seconds.",
                    "locked": True,
                    "retry_after": remaining,
                }
            ),
            429,
        )

    if not verify_password(user_row["password_hash"], password):
        fails = int(user_row["failed_attempts"]) + 1
        if fails >= config.MAX_FAILED_ATTEMPTS:
            lock_until = now + config.LOCKOUT_DURATION_SECONDS
            conn.execute(
                "UPDATE users SET failed_attempts = 0, lock_until = ? WHERE email = ?",
                (lock_until, email),
            )
            conn.commit()
            append_audit_log(
                conn,
                crypto,
                actor_name=user_row["name"],
                actor_email=email,
                actor_role=user_row["role"],
                action="ACCOUNT LOCKED",
                target=f"3 failed password attempts ({config.LOCKOUT_DURATION_SECONDS}s lockout)",
                result="denied",
            )
            add_network_alert(
                conn,
                event=f"Brute-force lockout triggered for {email}",
                source_ip=request.remote_addr or "127.0.0.1",
                response="Locked 30s",
                severity="medium",
                details=f"Account {email} exceeded {config.MAX_FAILED_ATTEMPTS} consecutive failed password attempts.",
            )
            return (
                jsonify(
                    {
                        "error": f"Too many attempts. Account locked for {config.LOCKOUT_DURATION_SECONDS} seconds and IT has been notified.",
                        "locked": True,
                        "retry_after": config.LOCKOUT_DURATION_SECONDS,
                    }
                ),
                429,
            )

        conn.execute(
            "UPDATE users SET failed_attempts = ? WHERE email = ?",
            (fails, email),
        )
        conn.commit()
        left = config.MAX_FAILED_ATTEMPTS - fails
        append_audit_log(
            conn,
            crypto,
            actor_name=user_row["name"],
            actor_email=email,
            actor_role=user_row["role"],
            action="LOGIN FAILED",
            target=f"Wrong password ({left} attempt(s) left)",
            result="denied",
        )
        return (
            jsonify(
                {
                    "error": f"Wrong password. {left} attempt{'' if left == 1 else 's'} left.",
                    "attempts_left": left,
                }
            ),
            401,
        )

    # Password verified via Argon2id -> reset failure counters
    conn.execute("UPDATE users SET failed_attempts = 0, lock_until = 0 WHERE email = ?", (email,))

    # If MFA is disabled for this account (e.g., Customer direct demo sign-in), issue full session now
    if not int(user_row["mfa_enabled"]):
        full_sid = new_session_id()
        ttl = config.SESSION_TTL_BY_ROLE.get(user_row["role"], 900)
        exp = now + ttl
        conn.execute(
            "INSERT INTO sessions (sid, email, role, stage, created_at, expires_at) VALUES (?, ?, ?, 'full', ?, ?)",
            (full_sid, user_row["email"], user_row["role"], now, exp),
        )
        conn.commit()
        append_audit_log(
            conn,
            crypto,
            actor_name=user_row["name"],
            actor_email=user_row["email"],
            actor_role=user_row["role"],
            action="LOGIN",
            target="session started (Argon2id password-only; TOTP not required)",
            result="ok",
        )
        full_token = create_signed_token(
            {
                "sid": full_sid,
                "email": user_row["email"],
                "role": user_row["role"],
                "stage": "full",
                "exp": exp,
            },
            crypto.session_hmac_key,
        )
        resp = make_response(
            jsonify(
                {
                    "step": "done",
                    "user": {
                        "email": user_row["email"],
                        "name": user_row["name"],
                        "role": user_row["role"],
                        "label": ROLE_LABELS[user_row["role"]],
                        "default_page": DEFAULT_PAGE[user_row["role"]],
                    },
                }
            ),
            200,
        )
        resp.set_cookie(
            config.SESSION_COOKIE_NAME,
            full_token,
            httponly=True,
            secure=_cookie_secure_flag(),
            samesite="Strict",
            max_age=ttl,
        )
        return resp

    # Staff roles with MFA enabled -> issue single-use pre-MFA token for Step 2 (TOTP)
    pre_sid = new_session_id()
    exp = now + config.PRE_MFA_TTL_SECONDS
    conn.execute(
        "INSERT INTO sessions (sid, email, role, stage, created_at, expires_at) VALUES (?, ?, ?, 'premfa', ?, ?)",
        (pre_sid, email, user_row["role"], now, exp),
    )
    conn.commit()

    pre_token = create_signed_token(
        {"sid": pre_sid, "email": email, "stage": "premfa", "exp": exp},
        crypto.session_hmac_key,
    )

    payload: Dict[str, Any] = {
        "step": 2,
        "email": email,
        "name": user_row["name"],
        "role": user_row["role"],
    }
    if DEMO_MFA_HELPER:
        secret = get_user_totp_secret(user_row, crypto)
        totp_info = get_current_totp(secret)
        totp_info["uri"] = get_totp_uri(secret, email)
        payload["totp_demo"] = totp_info

    resp = make_response(jsonify(payload), 200)
    resp.set_cookie(
        config.PRE_MFA_COOKIE_NAME,
        pre_token,
        httponly=True,
        secure=_cookie_secure_flag(),
        samesite="Strict",
        max_age=config.PRE_MFA_TTL_SECONDS,
    )
    return resp


@app.route("/api/auth/totp-preview", methods=["GET"])
def auth_totp_preview():
    """Return live rotating RFC 6238 TOTP code for the pre-MFA classroom demo helper."""
    if not DEMO_MFA_HELPER:
        return jsonify({"error": "Demo MFA helper disabled in production."}), 404
    status, pre_user = _resolve_session("premfa")
    if status != "ok" or pre_user is None:
        return jsonify({"error": "Complete step 1 (password) first."}), 401
    conn = get_db()
    user_row = conn.execute(
        "SELECT email, totp_secret_enc FROM users WHERE email = ?", (pre_user["email"],)
    ).fetchone()
    secret = get_user_totp_secret(user_row, crypto)
    return jsonify(get_current_totp(secret))


@app.route("/api/auth/verify-mfa", methods=["POST"])
def auth_verify_mfa():
    """Step 2: Verify RFC 6238 6-digit TOTP code and rotate into a full signed session."""
    status, pre_user = _resolve_session("premfa")
    if status != "ok" or pre_user is None:
        return (
            jsonify({"error": "Sign-in step expired or invalid. Please enter your password again."}),
            401,
        )

    body = request.get_json(silent=True) or {}
    code = (body.get("code") or "").strip()

    conn = get_db()
    user_row = conn.execute("SELECT * FROM users WHERE email = ?", (pre_user["email"],)).fetchone()
    secret = get_user_totp_secret(user_row, crypto)

    if not verify_totp_code(secret, code):
        append_audit_log(
            conn,
            crypto,
            actor_name=user_row["name"],
            actor_email=user_row["email"],
            actor_role=user_row["role"],
            action="MFA FAILED",
            target="Invalid 6-digit TOTP code",
            result="denied",
        )
        return (
            jsonify(
                {"error": "That code is not valid. Check your authenticator app and try again."}
            ),
            401,
        )

    # Revoke single-use pre-MFA session (session fixation protection) and issue full session
    conn.execute("UPDATE sessions SET revoked = 1 WHERE sid = ?", (pre_user["sid"],))

    full_sid = new_session_id()
    now = time.time()
    ttl = config.SESSION_TTL_BY_ROLE.get(user_row["role"], 1200)
    exp = now + ttl
    conn.execute(
        "INSERT INTO sessions (sid, email, role, stage, created_at, expires_at) VALUES (?, ?, ?, 'full', ?, ?)",
        (full_sid, user_row["email"], user_row["role"], now, exp),
    )
    conn.commit()

    append_audit_log(
        conn,
        crypto,
        actor_name=user_row["name"],
        actor_email=user_row["email"],
        actor_role=user_row["role"],
        action="LOGIN",
        target="session started (Argon2id + TOTP MFA passed)",
        result="ok",
    )

    full_token = create_signed_token(
        {
            "sid": full_sid,
            "email": user_row["email"],
            "role": user_row["role"],
            "stage": "full",
            "exp": exp,
        },
        crypto.session_hmac_key,
    )

    resp = make_response(
        jsonify(
            {
                "user": {
                    "email": user_row["email"],
                    "name": user_row["name"],
                    "role": user_row["role"],
                    "label": ROLE_LABELS[user_row["role"]],
                    "default_page": DEFAULT_PAGE[user_row["role"]],
                }
            }
        ),
        200,
    )
    resp.delete_cookie(config.PRE_MFA_COOKIE_NAME)
    resp.set_cookie(
        config.SESSION_COOKIE_NAME,
        full_token,
        httponly=True,
        secure=_cookie_secure_flag(),
        samesite="Strict",
        max_age=ttl,
    )
    return resp


@app.route("/api/auth/logout", methods=["POST"])
@require_auth()
def auth_logout():
    conn = get_db()
    conn.execute("UPDATE sessions SET revoked = 1 WHERE sid = ?", (g.user["sid"],))
    conn.commit()
    append_audit_log(
        conn,
        crypto,
        actor_name=g.user["name"],
        actor_email=g.user["email"],
        actor_role=g.user["role"],
        action="LOGOUT",
        target="session ended and revoked",
        result="ok",
    )
    resp = make_response(jsonify({"ok": True}), 200)
    resp.delete_cookie(config.SESSION_COOKIE_NAME)
    return resp


@app.route("/api/auth/me", methods=["GET"])
@require_auth()
def auth_me():
    return jsonify(
        {
            "user": {
                "email": g.user["email"],
                "name": g.user["name"],
                "role": g.user["role"],
                "label": g.user["label"],
                "default_page": DEFAULT_PAGE[g.user["role"]],
            }
        }
    )


# ---------------------------------------------------------------------------
# Server-Side RBAC Page Gate (Task 4)
# ---------------------------------------------------------------------------
@app.route("/api/rbac/check/<page_key>", methods=["POST"])
@require_auth()
def rbac_check(page_key: str):
    """Explicitly check & log page-level authorization when navigating in the portal."""
    if page_key not in PAGES:
        return jsonify({"error": "Unknown page"}), 404
    if not is_page_allowed(g.user["role"], page_key):
        conn = get_db()
        append_audit_log(
            conn,
            crypto,
            actor_name=g.user["name"],
            actor_email=g.user["email"],
            actor_role=g.user["role"],
            action="ACCESS DENIED",
            target=PAGES[page_key],
            result="denied",
        )
        return (
            jsonify(
                {
                    "allowed": False,
                    "page": PAGES[page_key],
                    "role_label": g.user["label"],
                }
            ),
            403,
        )
    return jsonify({"allowed": True, "page": PAGES[page_key]})


# ---------------------------------------------------------------------------
# Loan Officer Endpoints (Tasks 2, 3, 4)
# ---------------------------------------------------------------------------
@app.route("/api/applications", methods=["GET"])
@require_auth(allowed_roles=["officer"], resource_name="Applications")
def list_applications():
    conn = get_db()
    rows = conn.execute(
        """
        SELECT id, customer_name, amount, term_months, risk, status,
               national_id_masked, decided_by, decided_at, decision_signature
        FROM loan_applications
        ORDER BY id ASC
        """
    ).fetchall()
    apps = [dict(r) for r in rows]
    return jsonify({"applications": apps})


@app.route("/api/applications/<app_id>/decide", methods=["POST"])
@require_auth(allowed_roles=["officer"], resource_name="Loan Decision")
def decide_application(app_id: str):
    body = request.get_json(silent=True) or {}
    decision = body.get("decision")
    confirmed_high_risk = bool(body.get("confirmed_high_risk", False))

    if decision not in ("Approved", "Rejected"):
        return jsonify({"error": "Decision must be 'Approved' or 'Rejected'."}), 400

    conn = get_db()
    row = conn.execute("SELECT * FROM loan_applications WHERE id = ?", (app_id,)).fetchone()
    if row is None:
        return jsonify({"error": "Application not found."}), 404
    if row["status"] != "Pending":
        return jsonify({"error": "This application has already been decided."}), 409

    # Balance security vs. usability: 1-click for Low/Medium risk, explicit confirmation for High-risk approval
    if row["risk"] == "High" and decision == "Approved" and not confirmed_high_risk:
        dec = decrypt_customer_record(row, crypto)
        return (
            jsonify(
                {
                    "requires_confirmation": True,
                    "application": {
                        "id": dec["id"],
                        "customer_name": dec["customer_name"],
                        "amount": dec["amount"],
                        "monthly_income": dec["monthly_income"],
                        "risk": dec["risk"],
                    },
                }
            ),
            200,
        )

    decided_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    decision_payload = {
        "application_id": app_id,
        "decision": decision,
        "officer_email": g.user["email"],
        "amount": int(row["amount"]),
        "decided_at": decided_at,
    }
    signature_hex = crypto.sign_payload(decision_payload)

    conn.execute(
        """
        UPDATE loan_applications
        SET status = ?, decided_by = ?, decided_at = ?, decision_payload = ?, decision_signature = ?
        WHERE id = ?
        """,
        (
            decision,
            g.user["email"],
            decided_at,
            json.dumps(decision_payload, sort_keys=True),
            signature_hex,
            app_id,
        ),
    )
    conn.commit()

    append_audit_log(
        conn,
        crypto,
        actor_name=g.user["name"],
        actor_email=g.user["email"],
        actor_role=g.user["role"],
        action=f"DECISION {decision.upper()}",
        target=f"{app_id} · Ed25519 sig {signature_hex[:12]}",
        result="ok",
    )

    return jsonify(
        {
            "ok": True,
            "id": app_id,
            "status": decision,
            "signature": signature_hex,
            "signature_short": signature_hex[:12],
            "decided_at": decided_at,
        }
    )


@app.route("/api/customers", methods=["GET"])
@require_auth(allowed_roles=["officer"], resource_name="Customer records")
def list_customers():
    """Return customer list with masked CNIC and hidden income (PII stays encrypted until opened)."""
    conn = get_db()
    rows = conn.execute(
        "SELECT id, customer_name, national_id_masked, amount, term_months, status FROM loan_applications ORDER BY id ASC"
    ).fetchall()
    return jsonify({"customers": [dict(r) for r in rows]})


@app.route("/api/customers/<app_id>", methods=["GET"])
@require_auth(allowed_roles=["officer"], resource_name="Customer PII record")
def get_customer_record(app_id: str):
    """Decrypt customer PII via AES-256-GCM and log the access to the tamper-evident audit chain."""
    conn = get_db()
    row = conn.execute("SELECT * FROM loan_applications WHERE id = ?", (app_id,)).fetchone()
    if row is None:
        return jsonify({"error": "Customer record not found."}), 404

    decrypted = decrypt_customer_record(row, crypto)

    append_audit_log(
        conn,
        crypto,
        actor_name=g.user["name"],
        actor_email=g.user["email"],
        actor_role=g.user["role"],
        action="VIEW RECORD",
        target=f"{app_id} · {row['customer_name']} (AES-256-GCM decrypted)",
        result="ok",
    )

    return jsonify({"record": decrypted})


# ---------------------------------------------------------------------------
# Auditor & Compliance Endpoints (Tasks 3 & 4)
# ---------------------------------------------------------------------------
@app.route("/api/audit", methods=["GET"])
@require_auth(allowed_roles=["auditor"], resource_name="Audit log")
def get_audit_log():
    conn = get_db()
    if request.args.get("record_view") == "1":
        append_audit_log(
            conn,
            crypto,
            actor_name=g.user["name"],
            actor_email=g.user["email"],
            actor_role=g.user["role"],
            action="VIEW",
            target="audit log",
            result="ok",
        )

    rows = conn.execute("SELECT * FROM audit_log ORDER BY seq ASC").fetchall()
    decisions = conn.execute(
        """
        SELECT id, amount, status, decided_by, decided_at, decision_payload, decision_signature
        FROM loan_applications
        WHERE decision_signature IS NOT NULL
        ORDER BY id ASC
        """
    ).fetchall()

    decision_checks = []
    for d in decisions:
        valid = False
        if d["decision_payload"] and d["decision_signature"]:
            valid = crypto.verify_payload(json.loads(d["decision_payload"]), d["decision_signature"])
        decision_checks.append(
            {
                "id": d["id"],
                "status": d["status"],
                "amount": d["amount"],
                "decided_by": d["decided_by"],
                "decided_at": d["decided_at"],
                "signature_short": d["decision_signature"][:12],
                "signature_valid": valid,
            }
        )

    return jsonify(
        {
            "entries": [dict(r) for r in rows],
            "signed_decisions": decision_checks,
        }
    )


@app.route("/api/audit/verify", methods=["POST"])
@require_auth(allowed_roles=["auditor"], resource_name="Audit verification")
def verify_audit():
    conn = get_db()
    result = verify_audit_chain(conn, crypto)

    # Also verify all Ed25519 loan decision signatures
    decisions = conn.execute(
        "SELECT id, decision_payload, decision_signature FROM loan_applications WHERE decision_signature IS NOT NULL"
    ).fetchall()
    decision_failures = []
    for d in decisions:
        if not crypto.verify_payload(json.loads(d["decision_payload"]), d["decision_signature"]):
            decision_failures.append(d["id"])

    result["decisions_checked"] = len(decisions)
    result["decisions_valid"] = len(decision_failures) == 0
    result["decision_failures"] = decision_failures
    return jsonify(result)


@app.route("/api/audit/simulate-tamper", methods=["POST"])
@require_auth(allowed_roles=["auditor"], resource_name="Audit tamper simulation")
def simulate_audit_tamper():
    """
    Demo control: modifies entry #2 directly in SQLite (simulating an attacker with
    direct database file write access) so the Auditor can prove hash-chain + Ed25519
    detection catches tampering immediately.
    """
    conn = get_db()
    rows = conn.execute("SELECT seq FROM audit_log ORDER BY seq ASC").fetchall()
    if len(rows) < 2:
        return jsonify({"error": "Perform at least one action first so entry #2 exists."}), 400

    target_seq = int(rows[1]["seq"])
    conn.execute(
        "UPDATE audit_log SET action = 'EDITED BY ATTACKER' WHERE seq = ?",
        (target_seq,),
    )
    conn.commit()
    return jsonify(
        {
            "ok": True,
            "tampered_seq": target_seq,
            "message": f"Entry #{target_seq} was modified directly in SQLite storage.",
        }
    )


@app.route("/api/audit/restore", methods=["POST"])
@require_auth(allowed_roles=["auditor"], resource_name="Audit backup restore")
def restore_audit():
    conn = get_db()
    res = restore_audit_from_backup(conn, crypto)
    if not res.get("restored"):
        return jsonify(res), 500
    append_audit_log(
        conn,
        crypto,
        actor_name=g.user["name"],
        actor_email=g.user["email"],
        actor_role=g.user["role"],
        action="BACKUP RESTORED",
        target=f"Verified signed snapshot ({res['count']} entries restored)",
        result="ok",
    )
    return jsonify({"ok": True, "restored_count": res["count"]})


@app.route("/api/access-matrix", methods=["GET"])
@require_auth(allowed_roles=["auditor", "it"], resource_name="Access matrix")
def get_access_matrix():
    return jsonify({"matrix": ACCESS_MATRIX})


# ---------------------------------------------------------------------------
# Customer Endpoints (Tasks 2 & 4 — strict ownership enforcement)
# ---------------------------------------------------------------------------
@app.route("/api/my-loan", methods=["GET"])
@require_auth(allowed_roles=["customer"], resource_name="My loans")
def get_my_loan():
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM loan_applications WHERE customer_email = ? ORDER BY id DESC",
        (g.user["email"],),
    ).fetchall()
    if not rows:
        return jsonify({"error": "No loan application found for your account."}), 404

    user_row = conn.execute(
        "SELECT mfa_enabled FROM users WHERE email = ?", (g.user["email"],)
    ).fetchone()
    mfa_active = bool(user_row["mfa_enabled"]) if user_row else False

    loans = []
    for row in rows:
        # Explicit ownership check (defense-in-depth against IDOR)
        if not is_owner(g.user["email"], row["customer_email"]):
            return jsonify({"error": "Ownership verification failed."}), 403
        rec = decrypt_customer_record(row, crypto)
        loans.append(
            {
                "id": rec["id"],
                "customer_name": rec["customer_name"],
                "amount": rec["amount"],
                "term_months": rec["term_months"],
                "risk": rec["risk"],
                "status": rec["status"],
                "national_id": rec["national_id"],
                "national_id_masked": rec["national_id_masked"],
                "monthly_income": rec["monthly_income"],
                "repayment_history": rec["repayment_history"],
                "decided_at": rec["decided_at"],
                "decision_signature": rec["decision_signature"],
                "mfa_active": mfa_active,
                "encryption": "AES-256-GCM at rest · TLS in transit",
            }
        )

    # Primary/initial loan remains first seeded or most recent
    latest = loans[0]
    summary = {
        "total_loans": len(loans),
        "pending_count": sum(1 for x in loans if x["status"] == "Pending"),
        "approved_count": sum(1 for x in loans if x["status"] == "Approved"),
        "total_requested": sum(int(x["amount"]) for x in loans),
        "monthly_income": latest["monthly_income"],
        "mfa_active": mfa_active,
    }
    return jsonify({"loan": latest, "loans": loans, "summary": summary})


@app.route("/api/my-loans/apply", methods=["POST"])
@require_auth(allowed_roles=["customer"], resource_name="Apply for loan")
def apply_for_loan():
    """Allow an authenticated Customer to submit a new micro-loan with AES-256-GCM encrypted PII."""
    body = request.get_json(silent=True) or {}
    try:
        amount = int(body.get("amount", 0))
        term_months = int(body.get("term_months", 12))
        monthly_income = int(body.get("monthly_income", 0))
    except (TypeError, ValueError):
        return jsonify({"error": "Amount, term, and monthly income must be valid numbers."}), 400

    national_id = (body.get("national_id") or "").strip()
    purpose = (body.get("purpose") or "Personal micro-finance").strip()[:120]

    if amount < 5000 or amount > 500000:
        return jsonify({"error": "Loan amount must be between PKR 5,000 and PKR 500,000."}), 400
    if term_months not in (6, 12, 18, 24):
        return jsonify({"error": "Repayment term must be 6, 12, 18, or 24 months."}), 400
    if monthly_income < 10000:
        return jsonify({"error": "Monthly income must be at least PKR 10,000."}), 400
    if len(national_id) < 8:
        return jsonify({"error": "Please provide a valid National ID (e.g. 35202-1234567-1)."}), 400

    # Risk scoring aligned with officer workflow (High risk triggers officer confirmation modal)
    if amount > monthly_income * 1.5:
        risk = "High"
    elif amount > monthly_income * 0.9:
        risk = "Medium"
    else:
        risk = "Low"

    conn = get_db()
    last_row = conn.execute("SELECT id FROM loan_applications ORDER BY id DESC LIMIT 1").fetchone()
    next_num = 1046
    if last_row and str(last_row["id"]).startswith("A-"):
        try:
            next_num = int(str(last_row["id"]).split("-")[1]) + 1
        except ValueError:
            pass
    app_id = f"A-{next_num}"

    repayment_note = f"New application · Purpose: {purpose}"
    nid_enc = crypto.encrypt_field(national_id, aad=f"app:{app_id}:national_id", purpose="pii")
    inc_enc = crypto.encrypt_field(
        str(monthly_income), aad=f"app:{app_id}:monthly_income", purpose="pii"
    )
    rep_enc = crypto.encrypt_field(
        repayment_note, aad=f"app:{app_id}:repayment_history", purpose="pii"
    )

    conn.execute(
        """
        INSERT INTO loan_applications (
            id, customer_name, customer_email, amount, term_months, risk, status,
            national_id_masked, national_id_enc, monthly_income_enc, repayment_history_enc
        ) VALUES (?, ?, ?, ?, ?, ?, 'Pending', ?, ?, ?, ?)
        """,
        (
            app_id,
            g.user["name"],
            g.user["email"],
            amount,
            term_months,
            risk,
            mask_national_id(national_id),
            nid_enc,
            inc_enc,
            rep_enc,
        ),
    )
    conn.commit()

    append_audit_log(
        conn,
        crypto,
        actor_name=g.user["name"],
        actor_email=g.user["email"],
        actor_role=g.user["role"],
        action="LOAN APPLIED",
        target=f"{app_id} · PKR {amount:,} ({term_months}m · {risk} risk · AES-256-GCM encrypted)",
        result="ok",
    )

    return (
        jsonify(
            {
                "ok": True,
                "id": app_id,
                "amount": amount,
                "term_months": term_months,
                "risk": risk,
                "status": "Pending",
            }
        ),
        201,
    )


# ---------------------------------------------------------------------------
# IT Operations Endpoints (Tasks 5, 6, 7)
# ---------------------------------------------------------------------------
@app.route("/api/security/network", methods=["GET"])
@require_auth(allowed_roles=["it"], resource_name="Network defence")
def get_network_defence():
    conn = get_db()
    rules = [
        dict(r) for r in conn.execute("SELECT * FROM firewall_rules ORDER BY id ASC").fetchall()
    ]
    alerts = [
        dict(r)
        for r in conn.execute("SELECT * FROM network_alerts ORDER BY id DESC LIMIT 25").fetchall()
    ]
    arp_snapshot = ids_monitor.inspect_local_arp_table()
    return jsonify(
        {
            "machines_monitored": 3,
            "threshold_events": config.IDS_EVENT_THRESHOLD,
            "threshold_window_s": config.IDS_WINDOW_SECONDS,
            "topology": [
                {"host": "Server (App + DB)", "ip": "10.0.0.10", "status": "Hardened · TLS"},
                {"host": "Loan Officer Workstation", "ip": "10.0.0.11", "status": "Monitored"},
                {"host": "IT & Audit Workstation", "ip": "10.0.0.12", "status": "Monitored"},
            ],
            "firewall_rules": rules,
            "alerts": alerts,
            "arp_table": arp_snapshot,
        }
    )


@app.route("/api/security/firewall/<int:rule_id>/toggle", methods=["POST"])
@require_auth(allowed_roles=["it"], resource_name="Firewall rule management")
def toggle_firewall_rule(rule_id: int):
    conn = get_db()
    row = conn.execute("SELECT * FROM firewall_rules WHERE id = ?", (rule_id,)).fetchone()
    if row is None:
        return jsonify({"error": "Rule not found."}), 404
    if row["rule_name"].lower().startswith("everything else"):
        return jsonify({"error": "Default-deny catch-all rule cannot be disabled."}), 400

    new_state = 0 if row["enabled"] else 1
    conn.execute("UPDATE firewall_rules SET enabled = ? WHERE id = ?", (new_state, rule_id))
    conn.commit()
    append_audit_log(
        conn,
        crypto,
        actor_name=g.user["name"],
        actor_email=g.user["email"],
        actor_role=g.user["role"],
        action="FIREWALL CHANGE",
        target=f"{row['rule_name']} -> {'enabled' if new_state else 'disabled'}",
        result="ok",
    )
    return jsonify({"ok": True, "id": rule_id, "enabled": bool(new_state)})


@app.route("/api/security/simulate-attack", methods=["POST"])
@require_auth(allowed_roles=["it"], resource_name="IDS attack simulation")
def simulate_network_attack():
    """
    Feed a safe, local simulated attack burst into the live IDSMonitor engine
    to prove threshold-based detection (5 events / 10 s) and automatic blocking.
    """
    body = request.get_json(silent=True) or {}
    attack_type = body.get("type", "arp_spoof")
    conn = get_db()

    if attack_type == "arp_spoof":
        attacker_ip = "10.0.0.19"
        spoofed_mac = "de:ad:be:ef:00:19"
        triggered_alert = None
        now = time.time()
        # Send 6 spoofed gateway ARP replies within 3 seconds -> exceeds 5/10s threshold
        for i in range(6):
            res = ids_monitor.observe_arp_reply(
                sender_ip=attacker_ip,
                claimed_ip=config.GATEWAY_IP,
                claimed_mac=spoofed_mac,
                timestamp=now + i * 0.4,
            )
            if res.get("alert"):
                triggered_alert = res["alert"]

        if triggered_alert:
            stored = add_network_alert(conn, **triggered_alert)
            append_audit_log(
                conn,
                crypto,
                actor_name="IDS Monitor",
                actor_email="ids@securevault.pk",
                actor_role="system",
                action="IDS ALERT",
                target=f"ARP spoof blocked from {attacker_ip} (6/10s)",
                result="denied",
            )
            return jsonify({"ok": True, "triggered": True, "alert": stored})

    elif attack_type == "port_scan":
        scanner_ip = "10.0.0.23"
        triggered_alert = None
        now = time.time()
        for idx, port in enumerate(range(1000, 1042)):
            res = ids_monitor.observe_tcp_probe(
                source_ip=scanner_ip, dst_port=port, timestamp=now + idx * 0.05
            )
            if res.get("alert"):
                triggered_alert = res["alert"]

        if triggered_alert:
            stored = add_network_alert(conn, **triggered_alert)
            append_audit_log(
                conn,
                crypto,
                actor_name="IDS Monitor",
                actor_email="ids@securevault.pk",
                actor_role="system",
                action="IDS ALERT",
                target=f"Port scan detected from {scanner_ip} (42 ports/2s)",
                result="denied",
            )
            return jsonify({"ok": True, "triggered": True, "alert": stored})

    return jsonify({"error": "Unsupported simulation type."}), 400


@app.route("/api/security/phishing", methods=["GET"])
@require_auth(allowed_roles=["it"], resource_name="Phishing exercise")
def get_phishing_report():
    if PHISHING_RESULTS_PATH.exists():
        data = json.loads(PHISHING_RESULTS_PATH.read_text(encoding="utf-8"))
        return jsonify(data)
    return jsonify(PHISHING_RESULTS)


@app.route("/api/security/threats", methods=["GET"])
@require_auth(allowed_roles=["it"], resource_name="Threats")
def get_threats():
    return jsonify(
        {
            "top_threats": [
                {
                    "threat": "Stolen staff password via phishing",
                    "likelihood": "High",
                    "impact": "High",
                    "mitigation": "RFC 6238 TOTP one-time code at sign-in, Argon2id slow hashing, 3-attempt lockout, quarterly awareness training",
                },
                {
                    "threat": "Interception on the office network",
                    "likelihood": "Medium",
                    "impact": "High",
                    "mitigation": "HTTPS (TLS 1.2/1.3) everywhere, ARP spoof IDS (5/10s threshold), default-deny firewall rules",
                },
                {
                    "threat": "Tampering with loan decisions or logs",
                    "likelihood": "Medium",
                    "impact": "High",
                    "mitigation": "Ed25519 signed decisions, SHA-256 hash-chained & signed audit log, zero edit/delete rights for any role",
                },
            ],
            "not_defended": (
                "Distributed denial-of-service (DDoS) attacks and physical hardware theft. "
                "With 500 customers and a single internal office of three machines, the probability "
                "is low for this seed-stage iteration while the cost of upstream DDoS scrubbing "
                "and HSM/full-chassis tamper hardware is disproportionately high."
            ),
            "crypto_summary": {
                "passwords": "Argon2id (t=3, m=64 MiB, p=2, 16B salt)",
                "at_rest": "AES-256-GCM field-level envelope encryption (HKDF-SHA256 subkeys + record AAD)",
                "in_transit": "TLS 1.2/1.3 (ECDSA P-256 X.509 certificate + HSTS)",
                "integrity": "Ed25519 digital signatures + SHA-256 hash-chained audit log",
                "sessions": "HMAC-SHA256 signed cookies (HttpOnly, Secure, SameSite=Strict) + server revocation",
            },
        }
    )


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------
def build_ssl_context() -> ssl.SSLContext:
    cert_path, key_path = crypto.ensure_tls_certificate()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


def main() -> None:
    parser = argparse.ArgumentParser(description="SecureVault Micro-Finance HTTPS Server")
    parser.add_argument("--host", default=config.DEFAULT_HOST, help="Bind address")
    parser.add_argument("--port", type=int, default=None, help="Bind port")
    parser.add_argument(
        "--http",
        action="store_true",
        help="Run over plain HTTP (for local debugging only; HTTPS is the default)",
    )
    args = parser.parse_args()

    if args.http:
        port = args.port or config.DEFAULT_HTTP_PORT
        print(f"[SecureVault] Starting HTTP dev server on http://{args.host}:{port}")
        app.run(host=args.host, port=port, debug=False)
    else:
        port = args.port or config.DEFAULT_HTTPS_PORT
        ssl_ctx = build_ssl_context()
        print(f"[SecureVault] Starting HTTPS (TLS 1.2/1.3) server on https://{args.host}:{port}")
        print(f"[SecureVault] Certificate: {config.TLS_CERT_PATH}")
        app.run(host=args.host, port=port, ssl_context=ssl_ctx, debug=False)


if __name__ == "__main__":
    main()
