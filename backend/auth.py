
import hmac
import os
import secrets
import time

from functools import wraps

from flask import (
    Blueprint,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from werkzeug.security import check_password_hash


auth_bp = Blueprint("auth", __name__)


# ============================================================
# LOGIN SECURITY SETTINGS
# ============================================================

LOGIN_ATTEMPTS = {}

MAX_LOGIN_ATTEMPTS = 5

LOGIN_LOCKOUT_SECONDS = 300


# ============================================================
# ADMINISTRATOR AUTHENTICATION
# ============================================================

def is_authenticated():
    """
    Check whether the current session belongs to an
    authenticated administrator.
    """

    return session.get("admin_authenticated") is True


# ============================================================
# LOGIN REQUIRED DECORATOR
# ============================================================

def login_required(function):
    """
    Protect administrator dashboard routes.

    Unauthenticated API requests receive HTTP 401.
    Unauthenticated browser requests are redirected to login.
    """

    @wraps(function)
    def decorated_function(*args, **kwargs):

        if not is_authenticated():

            if request.path.startswith("/api/"):

                return jsonify({
                    "error": "Administrator authentication required."
                }), 401

            return redirect(
                url_for("auth.login")
            )

        return function(*args, **kwargs)

    return decorated_function


# ============================================================
# ADMINISTRATOR PASSWORD VERIFICATION
# ============================================================

def verify_admin_password(password):
    """
    Verify the administrator password against the
    password hash stored in an environment variable.

    The original password is never stored in the database
    or source code.
    """

    password_hash = os.getenv(
        "NETWATCH_ADMIN_PASSWORD_HASH"
    )

    if not password_hash:

        current_app.logger.error(
            "Administrator password hash is not configured."
        )

        return False

    try:

        return check_password_hash(
            password_hash,
            password,
        )

    except (ValueError, TypeError):

        current_app.logger.exception(
            "Administrator password verification failed."
        )

        return False


# ============================================================
# ADMINISTRATOR LOGIN
# ============================================================

@auth_bp.route(
    "/login",
    methods=["GET", "POST"],
)
def login():

    # Already authenticated administrators can access dashboard.
    if is_authenticated():

        return redirect(
            url_for("home")
        )

    # --------------------------------------------------------
    # DISPLAY LOGIN PAGE
    # --------------------------------------------------------

    if request.method == "GET":

        return render_template(
            "login.html"
        )

    # --------------------------------------------------------
    # VALIDATE LOGIN REQUEST
    # --------------------------------------------------------

    if not request.is_json:

        return jsonify({
            "error": "JSON request required."
        }), 400

    data = request.get_json(silent=True)

    if not isinstance(data, dict):

        return jsonify({
            "error": "Invalid login request."
        }), 400

    password = data.get("password")

    if not isinstance(password, str) or not password:

        return jsonify({
            "error": "Password is required."
        }), 400

    if len(password) > 1024:

        return jsonify({
            "error": "Invalid credentials."
        }), 401

    # --------------------------------------------------------
    # LOGIN RATE LIMITING
    # --------------------------------------------------------

    client_ip = request.remote_addr or "unknown"

    now = time.time()

    attempts = LOGIN_ATTEMPTS.get(
        client_ip,
        [],
    )

    # Remove expired failed attempts.
    attempts = [
        timestamp
        for timestamp in attempts
        if now - timestamp < LOGIN_LOCKOUT_SECONDS
    ]

    if len(attempts) >= MAX_LOGIN_ATTEMPTS:

        LOGIN_ATTEMPTS[client_ip] = attempts

        return jsonify({
            "error": "Too many login attempts. Try again later."
        }), 429

    # --------------------------------------------------------
    # VERIFY ADMINISTRATOR PASSWORD
    # --------------------------------------------------------

    if not verify_admin_password(password):

        attempts.append(now)

        LOGIN_ATTEMPTS[client_ip] = attempts

        return jsonify({
            "error": "Invalid credentials."
        }), 401

    # --------------------------------------------------------
    # SUCCESSFUL LOGIN
    # --------------------------------------------------------

    # Clear failed attempts after successful authentication.
    LOGIN_ATTEMPTS.pop(
        client_ip,
        None,
    )

    # Clear the previous session to prevent session fixation.
    session.clear()

    # Create authenticated administrator session.
    session["admin_authenticated"] = True

    # Generate a new CSRF token for this session.
    session["csrf_token"] = secrets.token_urlsafe(32)

    return jsonify({
        "success": True,
        "redirect": url_for("home"),
        "csrf_token": session["csrf_token"],
    }), 200


# ============================================================
# ADMINISTRATOR LOGOUT
# ============================================================

@auth_bp.route(
    "/logout",
    methods=["POST"],
)
@login_required
def logout():
    """
    Log out the administrator and invalidate the session.
    CSRF validation is performed before this route executes.
    """

    session.clear()

    return jsonify({
        "success": True,
        "message": "Logged out successfully.",
    }), 200


# ============================================================
# CSRF PROTECTION
# ============================================================

def csrf_protect():
    """
    Protect administrator state-changing requests against CSRF.

    Device APIs use independent device-token authentication
    and are therefore excluded from administrator CSRF checks.

    Login is also excluded because authentication has not
    been established yet.
    """

    # Only protect state-changing HTTP methods.
    if request.method not in (
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
    ):

        return None

    # Login requests are not authenticated yet.
    if request.endpoint == "auth.login":

        return None

    # Monitoring agents authenticate using device credentials.
    if (
        request.endpoint
        and request.endpoint.startswith("device_api.")
    ):

        return None

    # Administrator authentication is required.
    if not is_authenticated():

        return jsonify({
            "error": "Administrator authentication required."
        }), 401

    # Retrieve the expected token from the session.
    expected_token = session.get(
        "csrf_token"
    )

    # Retrieve the token supplied by the client.
    supplied_token = request.headers.get(
        "X-CSRF-Token",
        "",
    )

    # Validate both tokens.
    if (
        not expected_token
        or not supplied_token
        or not hmac.compare_digest(
            expected_token,
            supplied_token,
        )
    ):

        return jsonify({
            "error": "Invalid CSRF token."
        }), 403

    return None
