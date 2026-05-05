from flask import (
    Flask, request, render_template, make_response,
    session, redirect, url_for, jsonify,
)
from PIL import Image, ImageOps, ImageEnhance, ImageStat
from io import BytesIO

# Try importing OpenCV and NumPy (needed for cap overlay face detection)
# On Vercel these may not be available due to slug size limits
try:
    import cv2
    _HAS_CV2 = True
except ImportError:
    _HAS_CV2 = False

try:
    import numpy as np
    _HAS_NUMPY = True
except ImportError:
    _HAS_NUMPY = False
from dotenv import load_dotenv
from functools import wraps

load_dotenv()
from werkzeug.security import check_password_hash, generate_password_hash
import requests
import cloudinary
import cloudinary.uploader
import cloudinary.utils
import re
import time
import os
import uuid
import base64

from db import get_db, use_supabase, db_health_info
from authlib.integrations.flask_client import OAuth

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "dev-fallback-key-change-me")

# ---------------------------------------------------------------------------
# Google OAuth setup
# ---------------------------------------------------------------------------
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "")

oauth = OAuth(app)
if GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET:
    oauth.register(
        name="google",
        client_id=GOOGLE_CLIENT_ID,
        client_secret=GOOGLE_CLIENT_SECRET,
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile"},
    )
    print(f"CONFIG: GOOGLE_CLIENT_ID is present ({GOOGLE_CLIENT_ID[:12]}...)")
else:
    print("CONFIG: Google OAuth is NOT configured (missing GOOGLE_CLIENT_ID or GOOGLE_CLIENT_SECRET)")


@app.after_request
def no_store_html_index(response):
    """Avoid stale index.html in browser while developing (background UI updates)."""
    if request.endpoint == "index" and response.status_code == 200:
        response.headers["Cache-Control"] = "no-store, max-age=0"
        response.headers["Pragma"] = "no-cache"
    return response


REMOVE_BG_API_KEY = os.getenv("REMOVE_BG_API_KEY")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin")

# ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ n8n integration config ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
N8N_ENABLED = os.getenv("N8N_ENABLED", "false").lower() in ("1", "true", "yes")
N8N_WEBHOOK_URL = os.getenv("N8N_WEBHOOK_URL", "")
N8N_CALLBACK_SECRET = os.getenv("N8N_CALLBACK_SECRET", "")

# Startup verification logging
def _log_key(name, value):
    if not value: print(f"CONFIG: {name} is MISSING")
    else: print(f"CONFIG: {name} is present ({value[:4]}...)")

_log_key("REMOVE_BG_API_KEY", REMOVE_BG_API_KEY)
_log_key("CLOUDINARY_API_KEY", os.getenv("CLOUDINARY_API_KEY"))
_log_key("N8N_WEBHOOK_URL", N8N_WEBHOOK_URL)
print(f"CONFIG: N8N_ENABLED = {N8N_ENABLED}")

cloudinary.config(
    cloud_name=os.getenv("CLOUDINARY_CLOUD_NAME"),
    api_key=os.getenv("CLOUDINARY_API_KEY"),
    api_secret=os.getenv("CLOUDINARY_API_SECRET"),
)


def safe_next(raw: str | None) -> str:
    if not raw or not isinstance(raw, str):
        return url_for("index")
    if not raw.startswith("/") or raw.startswith("//"):
        return url_for("index")
    return raw


@app.route("/api/health/db")
def api_health_db():
    """Debug: confirms Turso env (not values)  -- open without logging in."""
    return jsonify(db_health_info())


@app.context_processor
def inject_account() -> dict:
    return {
        "current_account_email": session.get("account_email"),
        "current_account_id": session.get("account_id"),
    }


# ---------------------------------------------------------------------------
# Auth gate (app users, not admin)
# ---------------------------------------------------------------------------


@app.before_request
def require_login_and_touch_account():
    path = request.path
    if path.startswith("/static"):
        return
    if path.startswith("/admin") or path.startswith("/auth/"):
        return
    if path.startswith("/api/health"):
        return
    # n8n callback endpoint uses secret header auth, not session
    if path.startswith("/api/job/") and path.endswith("/complete"):
        return
    # n8n outfit callback also uses secret header auth
    if path.startswith("/api/outfit/") and path.endswith("/complete"):
        return
    aid = session.get("account_id")
    if not aid:
        # Do not redirect POST /process: fetch() would follow to login HTML and
        # treat it as a PDF blob, showing a false "success" with embed login UI.
        if request.path in ("/process", "/process-photo") and request.method == "POST":
            return jsonify({"error": "Unauthorized"}), 401
        return redirect(url_for("auth_login", next=request.full_path))
    try:
        with get_db() as db:
            # Verify account still exists (auto-logout if deleted from Supabase)
            row = db.fetchone(
                "SELECT id FROM accounts WHERE id = %s", (aid,)
            )
            if not row:
                session.pop("account_id", None)
                session.pop("account_email", None)
                if request.path in ("/process", "/process-photo") and request.method == "POST":
                    return jsonify({"error": "Unauthorized"}), 401
                return redirect(url_for("auth_login", next=request.full_path))
            db.execute(
                "UPDATE accounts SET last_active = CURRENT_TIMESTAMP WHERE id = %s",
                (aid,),
            )
            db.commit()
    except Exception:
        pass


@app.route("/auth/login", methods=["GET", "POST"])
def auth_login():
    if session.get("account_id"):
        return redirect(safe_next(request.args.get("next")))
    error = None
    next_url = safe_next(request.args.get("next"))
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        next_url = safe_next(request.form.get("next") or next_url)
        if not email or not password:
            error = "Email and password required."
        else:
            row = None
            try:
                with get_db() as db:
                    row = db.fetchone(
                        "SELECT id, password_hash FROM accounts WHERE email = %s",
                        (email,),
                    )
            except Exception:
                error = "Could not reach database. Try again later."
            if not error:
                if row and check_password_hash(row["password_hash"], password):
                    session["account_id"] = row["id"]
                    session["account_email"] = email
                    session.permanent = True
                    return redirect(next_url)
                error = "Invalid email or password."
    return render_template("auth/login.html", error=error, next=next_url)


@app.route("/auth/signup", methods=["GET", "POST"])
def auth_signup():
    if session.get("account_id"):
        return redirect(url_for("index"))
    error = None
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm") or ""
        if not email or not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            error = "Enter a valid email."
        elif len(password) < 8:
            error = "Password must be at least 8 characters."
        elif password != confirm:
            error = "Passwords do not match."
        else:
            try:
                with get_db() as db:
                    exists = db.fetchone(
                        "SELECT id FROM accounts WHERE email = %s", (email,)
                    )
                    if exists:
                        error = "An account with this email already exists."
                    else:
                        ph = generate_password_hash(password)
                        db.execute(
                            "INSERT INTO accounts (email, password_hash) VALUES (%s, %s)",
                            (email, ph),
                        )
                        db.commit()
                        row = db.fetchone(
                            "SELECT id FROM accounts WHERE email = %s", (email,)
                        )
                        if row:
                            session["account_id"] = row["id"]
                            session["account_email"] = email
                            session.permanent = True
                            return redirect(url_for("index"))
                        error = "Could not create account. Try again."
            except Exception as exc:
                app.logger.warning("signup failed: %s", exc, exc_info=True)
                error = "Could not create account. Try again."
    return render_template("auth/signup.html", error=error)


@app.route("/auth/logout", methods=["POST"])
def auth_logout():
    session.pop("account_id", None)
    session.pop("account_email", None)
    return redirect(url_for("auth_login"))


# ---------------------------------------------------------------------------
# Google OAuth routes
# ---------------------------------------------------------------------------


@app.route("/auth/google")
def auth_google():
    """Initiate Google OAuth flow."""
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        return redirect(url_for("auth_login"))
    redirect_uri = url_for("auth_google_callback", _external=True)
    return oauth.google.authorize_redirect(redirect_uri)


@app.route("/auth/google/callback")
def auth_google_callback():
    """Handle Google OAuth callback — create or link account and log in."""
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        return redirect(url_for("auth_login"))
    try:
        token = oauth.google.authorize_access_token()
        user_info = token.get("userinfo")
        if not user_info:
            user_info = oauth.google.userinfo()
    except Exception as exc:
        app.logger.warning("Google OAuth failed: %s", exc, exc_info=True)
        return render_template("auth/login.html", error="Google sign-in failed. Please try again.", next="/")

    email = (user_info.get("email") or "").strip().lower()
    google_sub = user_info.get("sub", "")

    if not email:
        return render_template("auth/login.html", error="Could not get email from Google.", next="/")

    try:
        with get_db() as db:
            # Check if account already exists (by email or google_sub)
            row = db.fetchone(
                "SELECT id, email FROM accounts WHERE email = %s OR google_sub = %s",
                (email, google_sub),
            )
            if row:
                # Existing account — link google_sub if not set, and log in
                db.execute(
                    "UPDATE accounts SET google_sub = %s, last_active = CURRENT_TIMESTAMP WHERE id = %s",
                    (google_sub, row["id"]),
                )
                db.commit()
                session["account_id"] = row["id"]
                session["account_email"] = row["email"]
                session.permanent = True
            else:
                # New account — create with Google identity (no password)
                db.execute(
                    "INSERT INTO accounts (email, password_hash, google_sub) VALUES (%s, %s, %s)",
                    (email, "__google_oauth__", google_sub),
                )
                db.commit()
                new_row = db.fetchone(
                    "SELECT id FROM accounts WHERE email = %s", (email,)
                )
                if new_row:
                    session["account_id"] = new_row["id"]
                    session["account_email"] = email
                    session.permanent = True
    except Exception as exc:
        app.logger.warning("Google OAuth DB error: %s", exc, exc_info=True)
        return render_template("auth/login.html", error="Could not complete sign-in. Try again.", next="/")

    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Admin auth
# ---------------------------------------------------------------------------


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("is_admin"):
            return redirect(url_for("admin_login"))
        return f(*args, **kwargs)

    return decorated


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    error = None
    if request.method == "POST":
        if request.form.get("password") == ADMIN_PASSWORD:
            session["is_admin"] = True
            return redirect(url_for("admin_dashboard"))
        error = "Wrong password"
    return render_template("login.html", error=error)


@app.route("/admin/logout", methods=["POST"])
def admin_logout():
    session.pop("is_admin", None)
    return redirect(url_for("admin_login"))


@app.route("/admin")
@admin_required
def admin_dashboard():
    return render_template(
        "admin.html",
        db_warning=False,
    )


@app.route("/admin/api/stats")
@admin_required
def admin_stats():
    with get_db() as db:
        total_users = db.fetchone("SELECT COUNT(*) AS c FROM accounts")
        total_users = int(total_users["c"]) if total_users else 0
        total_jobs = db.fetchone("SELECT COUNT(*) AS c FROM jobs")
        total_jobs = int(total_jobs["c"]) if total_jobs else 0
        total_images = db.fetchone(
            "SELECT COALESCE(SUM(image_count), 0) AS c FROM jobs"
        )
        total_images = int(total_images["c"]) if total_images else 0
        successful = db.fetchone(
            "SELECT COUNT(*) AS c FROM jobs WHERE status = 'success'"
        )
        successful = int(successful["c"]) if successful else 0
        success_rate = (
            round((successful / total_jobs * 100) if total_jobs > 0 else 0, 1)
        )
        jobs_today = db.fetchone(
            "SELECT COUNT(*) AS c FROM jobs WHERE DATE(created_at) = DATE('now')"
        )
        jobs_today = int(jobs_today["c"]) if jobs_today else 0
        daily_activity = db.fetchall(
            """
            SELECT DATE(created_at) AS day, COUNT(*) AS count
            FROM jobs
            WHERE created_at >= DATE('now', '-30 days')
            GROUP BY DATE(created_at) ORDER BY day
            """
        )
        users_list = db.fetchall(
            """
            SELECT a.id, a.email, a.created_at, a.last_active,
                SUM(CASE WHEN j.status = 'success' THEN 1 ELSE 0 END) AS total_jobs,
                COALESCE(
                    SUM(
                        CASE WHEN j.status = 'success' THEN j.image_count
                        ELSE 0 END
                    ), 0
                ) AS total_images
            FROM accounts a
            LEFT JOIN jobs j ON j.account_id = a.id
            GROUP BY a.id, a.email, a.created_at, a.last_active
            ORDER BY a.last_active DESC
            LIMIT 200
            """
        )
    return jsonify(
        {
            "total_users": total_users,
            "total_jobs": total_jobs,
            "total_images": total_images,
            "success_rate": success_rate,
            "jobs_today": jobs_today,
            "daily_activity": [
                {"day": r["day"], "count": r["count"]} for r in daily_activity
            ],
            "users": [
                {
                    "id": r["id"],
                    "email": r["email"],
                    "created_at": r["created_at"],
                    "last_active": r["last_active"],
                    "total_jobs": int(r["total_jobs"] or 0),
                    "total_images": int(r["total_images"] or 0),
                }
                for r in users_list
            ],
            "use_supabase": use_supabase(),
        }
    )


@app.route("/admin/api/account/<int:account_id>/jobs")
@admin_required
def admin_account_jobs(account_id):
    with get_db() as db:
        jobs = db.fetchall(
            """
            SELECT id, image_count, total_copies, status, error_message,
                   created_at, processing_time_ms
            FROM jobs WHERE account_id = %s ORDER BY created_at DESC LIMIT 100
            """,
            (account_id,),
        )
    return jsonify(
        {
            "jobs": [
                {
                    "id": r["id"],
                    "image_count": r["image_count"],
                    "total_copies": r["total_copies"],
                    "status": r["status"],
                    "error_message": r["error_message"],
                    "created_at": r["created_at"],
                    "processing_time_ms": r["processing_time_ms"],
                }
                for r in jobs
            ]
        }
    )


# ---------------------------------------------------------------------------
# Public app (login required except blocked above)
# ---------------------------------------------------------------------------


@app.route("/")
def index():
    return render_template("index.html")


def _parse_bg_rgb(form) -> tuple[int, int, int]:
    def clamp(v: int) -> int:
        return max(0, min(255, v))

    try:
        r = clamp(int(form.get("bg_r", 255)))
        g = clamp(int(form.get("bg_g", 255)))
        b = clamp(int(form.get("bg_b", 255)))
    except (TypeError, ValueError):
        return (255, 255, 255)
    return (r, g, b)


def _to_rgba_cutout(img: Image.Image) -> Image.Image:
    """remove.bg returns RGBA or indexed PNG; normalize to RGBA for masks."""
    if img.mode == "RGBA":
        return img
    if img.mode == "LA":
        return img.convert("RGBA")
    if img.mode == "P":
        return img.convert("RGBA")
    return img.convert("RGBA")


def _composite_subject_on_bg(
    subject_rgb: Image.Image, alpha: Image.Image, bg_rgb: tuple[int, int, int]
) -> Image.Image:
    """Paste subject RGB using alpha onto a flat bg_rgb (handles size mismatch)."""
    if alpha.size != subject_rgb.size:
        alpha = alpha.resize(subject_rgb.size, Image.LANCZOS)
    canvas = Image.new("RGB", subject_rgb.size, bg_rgb)
    canvas.paste(subject_rgb, (0, 0), alpha)
    return canvas

import os as _os

# CV2 Cascades removed
face_cascade = None
profile_cascade = None


def _enhance_subject(img: Image.Image) -> Image.Image:
    """Sharpen, boost contrast and brightness for professional ID look."""
    img = ImageEnhance.Sharpness(img).enhance(1.20)
    img = ImageEnhance.Contrast(img).enhance(1.08)
    img = ImageEnhance.Brightness(img).enhance(1.04)
    return img


def _auto_face_lighting(img: Image.Image, face_box: dict | None = None) -> Image.Image:
    """Analyze face brightness and apply gentle correction if underexposed.

    Uses Pillow-only operations (no NumPy/CV2). Returns the image
    unchanged when lighting is already adequate (face L_mean >= 130).
    """
    w, h = img.size

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 1. Extract face region for analysis ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    if face_box and face_box.get("width", 0) > 0:
        fx = int(face_box.get("left", 0))
        fy = int(face_box.get("top", 0))
        fw = int(face_box.get("width", w * 0.4))
        fh = int(face_box.get("height", h * 0.4))
        crop_box = (max(0, fx), max(0, fy), min(w, fx + fw), min(h, fy + fh))
    else:
        # No face bbox  -- use center 50% of image as proxy
        cx, cy = w // 2, h // 2
        rw, rh = int(w * 0.25), int(h * 0.25)
        crop_box = (max(0, cx - rw), max(0, cy - rh),
                    min(w, cx + rw), min(h, cy + rh))

    face_crop = img.crop(crop_box)

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 2. Measure luminance of face region ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    gray = face_crop.convert("L")
    stat = ImageStat.Stat(gray)
    L_mean = stat.mean[0]

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 3. Decide correction level ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    if L_mean >= 130:
        print(f"[lighting] Face L={L_mean:.0f}  -- well-lit, skipping", flush=True)
        return img

    # Interpolate correction strength: darker face -> stronger lift
    t = max(0.0, min(1.0, (L_mean - 40) / 90.0))  # 0=very dark, 1=almost OK
    gamma = 0.72 + t * 0.23              # 0.72 (darkest) -> 0.95 (mildest)
    brightness_factor = 1.20 - t * 0.12  # 1.20 -> 1.08
    contrast_factor = 1.08 - t * 0.04    # 1.08 -> 1.04

    print(f"[lighting] Face L={L_mean:.0f}  -- correcting (gamma={gamma:.2f})", flush=True)

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 4. Gamma correction LUT (exponent < 1 lifts shadows) ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    lut = [min(255, int((i / 255.0) ** gamma * 255)) for i in range(256)]
    corrected = img.convert("RGB")
    channels = corrected.split()
    corrected = Image.merge("RGB", [ch.point(lut) for ch in channels])

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 5. Subtle brightness + contrast ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    corrected = ImageEnhance.Brightness(corrected).enhance(brightness_factor)
    corrected = ImageEnhance.Contrast(corrected).enhance(contrast_factor)

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 6. Safety clamp  -- prevent over-brightening ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    check_face = corrected.crop(crop_box).convert("L")
    new_mean = ImageStat.Stat(check_face).mean[0]
    if new_mean > 200:
        # Too bright  -- weaker correction
        weaker_gamma = (gamma + 1.0) / 2.0
        lut2 = [min(255, int((i / 255.0) ** weaker_gamma * 255)) for i in range(256)]
        corrected = img.convert("RGB")
        channels = corrected.split()
        corrected = Image.merge("RGB", [ch.point(lut2) for ch in channels])
        corrected = ImageEnhance.Brightness(corrected).enhance(
            1.0 + (brightness_factor - 1.0) * 0.4
        )
        new_mean = ImageStat.Stat(corrected.crop(crop_box).convert("L")).mean[0]

    print(f"[lighting] Face L: {L_mean:.0f} -> {new_mean:.0f}", flush=True)
    return corrected


# Face alignment removed to support serverless deployment




def _has_transparency(img: Image.Image) -> bool:
    """Check if an RGBA image has any actual transparent pixels."""
    if img.mode != "RGBA":
        return False
    extrema = img.getextrema()
    if len(extrema) >= 4:
        # extrema[3] is the (min, max) of the alpha channel
        alpha_min, _ = extrema[3]
        return alpha_min < 255
    return False


def _remove_background_api(image_bytes: bytes, source_url: str = None) -> bytes | None:
    """
    Tries remove.bg first, then Cloudinary background removal.
    Returns bytes of the PNG result or None if both fail.
    """
    # 1. Try remove.bg (Primary)
    if REMOVE_BG_API_KEY:
        try:
            print(f"[bg-api] Trying remove.bg (url={bool(source_url)})...", flush=True)
            if source_url:
                resp = requests.post(
                    "https://api.remove.bg/v1.0/removebg",
                    data={"image_url": source_url, "size": "auto", "format": "png", "type": "person"},
                    headers={"X-Api-Key": REMOVE_BG_API_KEY},
                    timeout=25,
                )
            else:
                resp = requests.post(
                    "https://api.remove.bg/v1.0/removebg",
                    files={"image_file": image_bytes},
                    data={"size": "auto", "format": "png", "type": "person"},
                    headers={"X-Api-Key": REMOVE_BG_API_KEY},
                    timeout=25,
                )
            
            if resp.status_code == 200 and len(resp.content) > 1000:
                print(f"[bg-api] remove.bg success ({len(resp.content)} bytes)", flush=True)
                return resp.content
            else:
                print(f"[bg-api] remove.bg failed ({resp.status_code}): {resp.text[:100]}", flush=True)
        except Exception as e:
            print(f"[bg-api] remove.bg error: {e}", flush=True)

    # 2. Try Cloudinary (Fallback)
    cloud_name = os.getenv("CLOUDINARY_CLOUD_NAME")
    if cloud_name and os.getenv("CLOUDINARY_API_KEY"):
        try:
            print("[bg-api] Trying Cloudinary background_removal fallback...", flush=True)
            upload_result = cloudinary.uploader.upload(
                BytesIO(image_bytes), resource_type="image"
            )
            pid = upload_result.get("public_id")
            if pid:
                url = cloudinary.utils.cloudinary_url(
                    pid,
                    transformation=[
                        {"effect": "background_removal"},
                        {"fetch_format": "png"},
                    ],
                )[0]
                resp = requests.get(url, timeout=35)
                if resp.status_code == 200 and len(resp.content) > 1000:
                    print(f"[bg-api] Cloudinary success ({len(resp.content)} bytes)", flush=True)
                    return resp.content
                else:
                    print(f"[bg-api] Cloudinary failed ({resp.status_code})", flush=True)
        except Exception as e:
            print(f"[bg-api] Cloudinary error: {e}", flush=True)

    return None


# ---------------------------------------------------------------------------
# Passport framing (ICAO 9303)
# ---------------------------------------------------------------------------

def _center_subject_in_passport_frame(
    subject_rgb: Image.Image,
    alpha: Image.Image,
    frame_w: int,
    frame_h: int,
    bg_rgb: tuple[int, int, int],
    face_data: list | None = None,
    template: str = "passport",
) -> Image.Image:
    """
    ICAO 9303 / US Passport compliant framing engine.
    Scale-first pipeline: calculates scale to achieve target head ratio,
    then composites onto frame. No enhancement filters applied.
    """
    if alpha.size != subject_rgb.size:
        alpha = alpha.resize(subject_rgb.size, Image.LANCZOS)

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 1. SUBJECT BOUNDING BOX ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    bbox = alpha.getbbox()
    if bbox is None:
        bbox = (0, 0, subject_rgb.width, subject_rgb.height)
    x0, y0, x1, y1 = bbox
    bw = max(1, x1 - x0)
    bh = max(1, y1 - y0)
    body_cx = (x0 + x1) / 2.0

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 2. ANATOMY EXTRACTION ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    crown_y = y0
    chin_y  = y0 + bh * 0.40
    eye_y   = y0 + bh * 0.22
    face_cx = body_cx

    if face_data and len(face_data) > 0:
        f = face_data[0]
        fb = f.get("bounding_box", {})
        lm = f.get("landmarks", {})
        if fb and lm:
            f_top  = fb.get("top", y0)
            f_left = fb.get("left", x0)
            f_w    = fb.get("width", bw * 0.5)
            f_h    = fb.get("height", bh * 0.35)

            le = lm.get("left_eye", {})
            re = lm.get("right_eye", {})
            if le and re:
                eye_y = (le.get("y", eye_y) + re.get("y", eye_y)) / 2.0
                face_cx = (le.get("x", face_cx) + re.get("x", face_cx)) / 2.0
            else:
                face_cx = f_left + f_w / 2.0

            ch = lm.get("chin", {})
            chin_y = ch.get("y", f_top + f_h)

            # Head height estimation with tight margins (US passport reference)
            # bbox top ÃƒÂ¢Ã¢â‚¬Â°Ã‹â€  forehead, add 15% for crown/hair
            crown_y = f_top - f_h * 0.15
            # bbox bottom ÃƒÂ¢Ã¢â‚¬Â°Ã‹â€  jawline, add 5% for chin
            chin_y_adj = (f_top + f_h) + f_h * 0.05
            # Use adjusted chin if landmark chin is not available
            if not ch:
                chin_y = chin_y_adj

    head_h = max(1, chin_y - crown_y)

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 3. EYE-BASED HEAD ESTIMATION (fallback refinement) ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    # If we have eye position, refine using anatomical proportions
    eye_to_chin_h = max(1, chin_y - eye_y)
    # Use bbox-based head_h if face_data provided anatomical margins
    # Otherwise, estimate from eye-to-chin
    if not face_data or len(face_data) == 0:
        head_h = eye_to_chin_h / 0.42  # eyes ~42% down from crown
        crown_y = chin_y - head_h

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 4. FRAMING PARAMETERS (template-aware) ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    # Passport/ID: US Passport ICAO 9303 tight crop
        # Head: 25ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“35mm = 50ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“69% of frame height
    TARGET_HEAD_RATIO = 0.68
    MIN_HEAD_RATIO    = 0.50
    MAX_HEAD_RATIO    = 0.69
    TARGET_EYE_TOP    = 0.35   # eyes at 35% from top
    MIN_EYE_TOP       = 0.314
    MAX_EYE_TOP       = 0.451

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 5. SCALE-FIRST: Calculate crop to achieve target head ratio ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    crop_h = head_h / TARGET_HEAD_RATIO
    crop_top = eye_y - TARGET_EYE_TOP * crop_h

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 6. STRICT BOUNDS VALIDATION ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    # 6a. Crown margin (ÃƒÂ¢Ã¢â‚¬Â°Ã‚Â¥ 3%)
    crown_from_top = (crown_y - crop_top) / crop_h
    if crown_from_top < 0.03:
        crop_top = crown_y - 0.03 * crop_h

    # 6b. Chin in frame (ÃƒÂ¢Ã¢â‚¬Â°Ã‚Â¤ 88%)
    chin_from_top = (chin_y - crop_top) / crop_h
    if chin_from_top > 0.88:
        needed = (chin_y - crop_top) / 0.85
        if head_h / needed >= MIN_HEAD_RATIO:
            crop_h = needed
            crop_top = eye_y - TARGET_EYE_TOP * crop_h

    # 6c. Eye position validation
    eye_from_top = (eye_y - crop_top) / crop_h
    if eye_from_top < MIN_EYE_TOP:
        crop_top = eye_y - MIN_EYE_TOP * crop_h
    elif eye_from_top > MAX_EYE_TOP:
        crop_top = eye_y - MAX_EYE_TOP * crop_h

    # 6d. Head ratio clamp  -- NEVER outside 50-69%
    actual_ratio = head_h / crop_h
    if actual_ratio > MAX_HEAD_RATIO:
        crop_h = head_h / MAX_HEAD_RATIO
        crop_top = eye_y - TARGET_EYE_TOP * crop_h
    elif actual_ratio < MIN_HEAD_RATIO:
        crop_h = head_h / MIN_HEAD_RATIO
        crop_top = eye_y - TARGET_EYE_TOP * crop_h

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 7. SCALE & COMPOSITE ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    scale = frame_h / crop_h
    new_w = max(1, int(subject_rgb.width * scale))
    new_h = max(1, int(subject_rgb.height * scale))

    resized_rgb   = subject_rgb.resize((new_w, new_h), Image.LANCZOS)
    resized_alpha = alpha.resize((new_w, new_h), Image.LANCZOS)

    paste_x = int(frame_w / 2.0 - face_cx * scale)
    paste_y = int(-crop_top * scale)

    # Horizontal clamping  -- keep subject within frame bounds
    # Prevent face from being pushed to one side with bg-fill on the other
    max_overshoot = int(frame_w * 0.05)  # allow at most 5% bg-fill per side
    if paste_x > max_overshoot:
        paste_x = max_overshoot
    if paste_x + new_w < frame_w - max_overshoot:
        paste_x = frame_w - max_overshoot - new_w


    frame = Image.new("RGB", (frame_w, frame_h), bg_rgb)
    frame.paste(resized_rgb, (paste_x, paste_y), resized_alpha)

    actual_ratio = head_h / crop_h
    print(f"[framing] headH={head_h:.0f} cropH={crop_h:.0f} ratio={actual_ratio*100:.1f}% eyeTop={((eye_y-crop_top)/crop_h)*100:.1f}%")

    return frame



# ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ AI OUTFIT GENERATION (Cloudinary gen_replace + Gemini fallback) ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
OPENAI_IMAGE_MODEL = "gpt-image-1"

# Cloudinary gen_replace uses: from_<what>;to_<replacement>
# CRITICAL: Use "from_shirt" (not "from_top") — "from_top" replaces the entire
# upper body INCLUDING the face.  "from_shirt" targets only the clothing area,
# preserving the person's face, hair, and identity.
OUTFIT_CLOUDINARY = {
    "shirt": "from_shirt;to_white formal dress shirt with collar",
    "blazer": "from_shirt;to_dark charcoal blazer over white shirt",
    "suit": "from_shirt;to_black suit with white shirt and dark tie",
}

# OpenAI prompts — very explicit about colors to ensure consistency across generations
OUTFIT_OPENAI_PROMPTS = {
    "shirt": "Replace ONLY the clothing on this person with a plain pure WHITE formal dress shirt with a clean white collar. The shirt MUST be white — not cream, not off-white, not any other color. Keep the face, hair, skin tone, and background completely identical. Do not alter anything except the clothing.",
    "blazer": "Replace ONLY the clothing on this person with a dark charcoal/black blazer jacket over a plain white dress shirt. The blazer MUST be dark black or charcoal. The shirt underneath MUST be white. Keep the face, hair, skin tone, and background completely identical. Do not alter anything except the clothing.",
    "suit": "Replace ONLY the clothing on this person with a dark black formal business suit with a plain white dress shirt and a solid dark necktie. The suit MUST be dark black or charcoal. The shirt MUST be white. The tie MUST be dark. Keep the face, hair, skin tone, and background completely identical. Do not alter anything except the clothing.",
}


def _apply_outfit_cloudinary(image_bytes: bytes, outfit_type: str) -> bytes:
    """
    PRIMARY: Uses Cloudinary gen_replace to swap clothing.
    Fast, reliable, no separate API key needed.
    """
    if outfit_type not in OUTFIT_CLOUDINARY:
        return image_bytes

    cloud_name = os.getenv("CLOUDINARY_CLOUD_NAME")
    if not cloud_name or not os.getenv("CLOUDINARY_API_KEY"):
        print("[outfit] Cloudinary not configured  -- skipping.", flush=True)
        return image_bytes

    try:
        # Upload image to Cloudinary
        upload_result = cloudinary.uploader.upload(
            BytesIO(image_bytes), resource_type="image"
        )
        public_id = upload_result.get("public_id")
        if not public_id:
            raise ValueError("Upload failed  -- no public_id")

        # Apply gen_replace transformation
        effect = f"gen_replace:{OUTFIT_CLOUDINARY[outfit_type]}"
        transformed_url = cloudinary.utils.cloudinary_url(
            public_id,
            transformation=[
                {"effect": effect},
                {"quality": "auto:best"},
                {"fetch_format": "png"},
            ],
        )[0]

        print(f"[outfit] Cloudinary gen_replace for '{outfit_type}'...", flush=True)
        t0 = time.time()
        resp = requests.get(transformed_url, timeout=30)
        elapsed = round(time.time() - t0, 1)

        if resp.status_code == 200 and len(resp.content) > 1000:
            print(f"[outfit] Cloudinary success: {len(resp.content):,} bytes in {elapsed}s", flush=True)
            return resp.content
        else:
            print(f"[outfit] Cloudinary returned {resp.status_code} in {elapsed}s", flush=True)
            return None  # Signal to try fallback

    except Exception as e:
        print(f"[outfit] Cloudinary error: {e}", flush=True)
        return None  # Signal to try fallback


def _apply_outfit_openai(image_bytes: bytes, outfit_type: str) -> bytes:
    """
    FALLBACK: Uses OpenAI gpt-image-1 to edit the photo with outfit changes.
    """
    if outfit_type not in OUTFIT_OPENAI_PROMPTS:
        return image_bytes

    api_key = OPENAI_API_KEY
    if not api_key:
        print("[outfit] OPENAI_API_KEY not set -- skipping.", flush=True)
        return image_bytes

    prompt = OUTFIT_OPENAI_PROMPTS[outfit_type]

    try:
        # Ensure image is PNG for OpenAI API
        img = Image.open(BytesIO(image_bytes))
        png_buf = BytesIO()
        img.convert("RGB").save(png_buf, format="PNG")
        png_buf.seek(0)
        png_bytes = png_buf.getvalue()

        print(f"[outfit] Calling OpenAI {OPENAI_IMAGE_MODEL} for '{outfit_type}'...", flush=True)
        t0 = time.time()

        resp = requests.post(
            "https://api.openai.com/v1/images/edits",
            headers={"Authorization": f"Bearer {api_key}"},
            files={"image": ("photo.png", BytesIO(png_bytes), "image/png")},
            data={
                "model": OPENAI_IMAGE_MODEL,
                "prompt": prompt,
                "n": "1",
                "size": "1024x1024",
                "response_format": "b64_json",
            },
            timeout=90,
        )
        elapsed = round(time.time() - t0, 1)

        if resp.status_code == 200:
            data = resp.json()
            b64 = data["data"][0]["b64_json"]
            result_bytes = base64.b64decode(b64)
            print(f"[outfit] OpenAI success: {len(result_bytes):,} bytes in {elapsed}s", flush=True)
            return result_bytes
        else:
            err_body = resp.text[:300]
            print(f"[outfit] OpenAI returned {resp.status_code} in {elapsed}s: {err_body}", flush=True)

    except requests.exceptions.Timeout:
        print(f"[outfit] OpenAI request timed out (90s)", flush=True)
    except Exception as e:
        print(f"[outfit] OpenAI failed: {e}", flush=True)

    return image_bytes


_STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")


def _apply_outfit(image_bytes: bytes, outfit_type: str) -> bytes:
    """
    Main outfit function.
    All outfits: Cloudinary gen_replace first (fast, reliable), OpenAI fallback.
    """
    if outfit_type not in OUTFIT_CLOUDINARY:
        return image_bytes

    # Try Cloudinary gen_replace first (fast, reliable)
    result = _apply_outfit_cloudinary(image_bytes, outfit_type)
    if result is None:
        print("[outfit] Cloudinary failed, trying OpenAI fallback...", flush=True)
        result = _apply_outfit_openai(image_bytes, outfit_type)

    return result




# ---------------------------------------------------------------------------
# Input Classification & Smart Pre-crop
# ---------------------------------------------------------------------------

def _classify_input_type(img: Image.Image, face_box: dict | None) -> str:
    """
    Classify input as: 'full_body', 'half_body', 'close_up', or 'unknown'.
    Based on face-to-image height ratio:
      - close_up:  face > 40% of image height
      - half_body: face = 15-40% of image height
      - full_body: face < 15% of image height
    """
    if not face_box:
        return "unknown"
    img_h = img.height
    face_h = face_box.get("height", 0)
    if face_h <= 0 or img_h <= 0:
        return "unknown"
    ratio = face_h / img_h
    if ratio > 0.40:
        return "close_up"
    elif ratio > 0.15:
        return "half_body"
    else:
        return "full_body"


def _smart_precrop(img_bytes: bytes, face_box: dict, input_type: str) -> bytes:
    """
    Pre-crop full-body or half-body images to upper body (head + chest region)
    BEFORE background removal. This preserves image quality by avoiding
    extreme upscaling of a small face region.
    
    Returns: cropped image bytes (PNG format)
    """
    if input_type not in ("full_body", "half_body"):
        return img_bytes

    img = Image.open(BytesIO(img_bytes)).convert("RGB")
    iW, iH = img.size

    f_top = face_box.get("top", 0)
    f_left = face_box.get("left", 0)
    f_w = face_box.get("width", iW * 0.3)
    f_h = face_box.get("height", iH * 0.2)

    face_cx = f_left + f_w / 2
    crown_y = max(0, f_top - f_h * 0.35)  # above head with margin
    chin_y = f_top + f_h

    # Target bottom: chin + 1.5ÃƒÆ’Ã¢â‚¬â€ face height for chest
    target_bottom = min(iH, chin_y + f_h * 1.6)

    # Target width: ~2.5ÃƒÆ’Ã¢â‚¬â€ face width centered on face, for shoulders
    target_w = f_w * 2.8
    target_left = max(0, face_cx - target_w / 2)
    target_right = min(iW, face_cx + target_w / 2)

    # Crop
    crop_box = (
        int(target_left),
        int(crown_y),
        int(target_right),
        int(target_bottom),
    )
    cropped = img.crop(crop_box)

    # Ensure minimum resolution (upscale if needed)
    if cropped.width < 600:
        scale = 600 / cropped.width
        cropped = cropped.resize(
            (int(cropped.width * scale), int(cropped.height * scale)),
            Image.LANCZOS,
        )

    buf = BytesIO()
    cropped.save(buf, format="PNG")
    buf.seek(0)
    print(f"Pre-crop: {input_type} {iW}ÃƒÆ’Ã¢â‚¬â€{iH} -> {cropped.width}ÃƒÆ’Ã¢â‚¬â€{cropped.height}")
    return buf.getvalue()


def _needs_upscale(face_box: dict | None, img: Image.Image) -> bool:
    """Check if the face region is too small and needs AI upscaling."""
    if not face_box:
        return img.width < 400 or img.height < 400
    face_h = face_box.get("height", 0)
    return face_h < 250  # Face smaller than 250px needs upscale


def process_single_image(
    input_image_bytes, bg_rgb: tuple[int, int, int], frame_w: int, frame_h: int,
    outfit: str = "none", pre_cropped: bool = False, template: str = "passport",
):
    _template = template  # stored for use in framing call
    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ Pre-check: reject strongly side-facing before spending API credits ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    if _HAS_CV2 and _HAS_NUMPY:
        try:
            pre_img = Image.open(BytesIO(input_image_bytes)).convert("RGB")
            pre_face = _analyze_face(np.array(pre_img))
            if pre_face and abs(pre_face["yaw"]) > _YAW_REJECT_THRESHOLD:
                raise ValueError(
                    f"side_facing:{pre_face['yaw']:.0f}deg  -- please upload a front-facing photo"
                )
        except ValueError:
            raise
        except Exception:
            pass  # non-fatal; continue to API pipeline

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ Apply AI outfit if selected (before bg removal for best blending) ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    if outfit and outfit != "none":
        input_image_bytes = _apply_outfit(input_image_bytes, outfit)

    # ÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚Â
    # PRE-CROPPED FAST PATH: Frontend already framed the image.
    # Only do bg removal (preserving canvas), then composite onto bg color.
    # Skip Cloudinary gen_restore/rotation/upscale  -- they can shift the subject.
    # ÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚Â
    if pre_cropped:
        # Load the image (it might have an outfit applied already)
        orig_img = Image.open(BytesIO(input_image_bytes)).convert("RGB")
        orig_w, orig_h = orig_img.size
        print(f"[pre_cropped] input={orig_w}x{orig_h}, target={frame_w}x{frame_h}")

        bg_bytes = _remove_background_api(input_image_bytes)
        
        if bg_bytes:
            cutout = Image.open(BytesIO(bg_bytes)).convert("RGBA")
            # CRITICAL: If the API resized the image, we MUST restore its canvas
            # to match orig_img to maintain the user's framing geometry.
            if cutout.size != (orig_w, orig_h):
                print(f"[pre_cropped] API changed size: {cutout.size} -> restoring {orig_w}x{orig_h}")
                if abs(cutout.width/cutout.height - orig_w/orig_h) < 0.01:
                    cutout = cutout.resize((orig_w, orig_h), Image.LANCZOS)
                else:
                    # Paste onto original sized canvas to avoid distortion
                    new_canvas = Image.new("RGBA", (orig_w, orig_h), (0,0,0,0))
                    new_canvas.paste(cutout, ((orig_w - cutout.width)//2, (orig_h - cutout.height)//2))
                    cutout = new_canvas
            
            subject_rgb = cutout.convert("RGB")
            alpha_mask = cutout.split()[3]
        else:
            print("[pre_cropped] Background removal failed, using original")
            subject_rgb = orig_img
            alpha_mask = Image.new("L", orig_img.size, 255)

        # Auto face lighting correction (subtle, only if underexposed)
        subject_rgb = _auto_face_lighting(subject_rgb)

        # Scale to target frame size while preserving aspect ratio (it should already match)
        resized_rgb = subject_rgb.resize((frame_w, frame_h), Image.LANCZOS)
        resized_alpha = alpha_mask.resize((frame_w, frame_h), Image.LANCZOS)

        frame = Image.new("RGB", (frame_w, frame_h), bg_rgb)
        frame.paste(resized_rgb, (0, 0), resized_alpha)
        print(f"[pre_cropped] DONE - output={frame_w}x{frame_h}")
        return frame

    # ÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚Â
    # NON-CROPPED PATH: Full pipeline with Cloudinary enhancement + ICAO framing
    # ÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚Â


    # Save original input dimensions BEFORE APIs may change them
    _orig_input = Image.open(BytesIO(input_image_bytes))
    orig_canvas_w, orig_canvas_h = _orig_input.size
    _orig_input.close()

    bg_bytes = _remove_background_api(input_image_bytes)
    if not bg_bytes:
        print("Background removal failed or keys missing. Using fallback (no background removal).")
        cutout = Image.open(BytesIO(input_image_bytes)).convert("RGBA")
        alpha_cutout = Image.new("L", cutout.size, 255)
        enh_rgb = cutout.convert("RGB")
    else:
        cutout = Image.open(BytesIO(bg_bytes)).convert("RGBA")
        alpha_cutout = cutout.split()[3]

    cloud_name = os.getenv("CLOUDINARY_CLOUD_NAME")
    if cloud_name and os.getenv("CLOUDINARY_API_KEY"):
        try:
            buffer = BytesIO()
            cutout.save(buffer, format="PNG")
            buffer.seek(0)
            upload_result = cloudinary.uploader.upload(
                buffer,
                resource_type="image",
                detection="adv_face",
                faces=True
            )
            
            faces = upload_result.get("faces", [])
            if len(faces) > 1:
                raise ValueError("Multiple faces detected. Please use a single portrait.")
            
            face_data = upload_result.get("info", {}).get("detection", {}).get("adv_face", {}).get("data", [])
            rotation_angle = 0
            face_box = None
            if face_data and len(face_data) > 0:
                first_face = face_data[0]
                face_box = first_face.get("bounding_box", {})
                attributes = first_face.get("attributes", {})
                if attributes.get("blur", {}).get("value", 0) > 0.5:
                    raise ValueError("Image is too blurry. Please upload a sharper photo.")
                
                head_pose = first_face.get("head_pose", {})
                rotation_angle = head_pose.get("roll", 0)
                
                if abs(head_pose.get("yaw", 0)) > 45:
                    raise ValueError("Face is turned too much. Please use a front-facing photo.")

            image_url = upload_result.get("secure_url")
            public_id = upload_result.get("public_id")
            if not image_url:
                raise ValueError("cloudinary_upload_failed")

            transformations = [
                {"effect": "gen_restore"}
            ]
            if abs(rotation_angle) > 1:
                transformations.append({"angle": -rotation_angle})
            
            if _needs_upscale(face_box, cutout):
                transformations.append({"effect": "upscale"})
                print("AI upscale applied  -- small face region detected.")
            
            enhanced_url = cloudinary.utils.cloudinary_url(
                public_id,
                transformation=transformations + [
                    {"quality": "auto:best"},
                    {"fetch_format": "png"}
                ],
            )[0]
            enhanced_img_data = requests.get(enhanced_url).content
            enh = Image.open(BytesIO(enhanced_img_data))
            enh_rgb = enh.convert("RGB")
        except Exception as e:
            print(f"Cloudinary enhancement failed: {e}. Using unenhanced image.")
            enh_rgb = cutout.convert("RGB")
    else:
        print("Cloudinary credentials missing. Skipping enhancement.")
        enh_rgb = cutout.convert("RGB")
    if alpha_cutout.size != enh_rgb.size:
        alpha_cutout = alpha_cutout.resize(enh_rgb.size, Image.LANCZOS)

    # Auto face lighting correction (uses face_box from Cloudinary if available)
    _fb = locals().get("face_box")
    enh_rgb = _auto_face_lighting(enh_rgb, face_box=_fb)

    f_data = locals().get("face_data")

    _tmpl = locals().get("_template", "passport")


    return _center_subject_in_passport_frame(
        enh_rgb, alpha_cutout, frame_w, frame_h, bg_rgb, face_data=f_data, template=_tmpl
    )


def log_job(
    account_id: int,
    image_count: int,
    total_copies: int,
    status: str,
    error_message: str | None,
    elapsed_ms: int,
) -> None:
    sid_key = f"acc:{account_id}"
    try:
        with get_db() as db:
            db.execute(
                """
                INSERT INTO jobs (
                    user_session_id, account_id, image_count, total_copies,
                    status, error_message, processing_time_ms
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    sid_key,
                    account_id,
                    image_count,
                    total_copies,
                    status,
                    error_message,
                    elapsed_ms,
                ),
            )
            db.commit()
    except Exception:
        pass


# Face quality check removed for Vercel slug size limits


# ---------------------------------------------------------------------------
# n8n Async Processing API
# ---------------------------------------------------------------------------



# Ã¢â€â‚¬Ã¢â€â‚¬ AI Outfit Generation via n8n (Gemini) Ã¢â€â‚¬Ã¢â€â‚¬

@app.route("/api/outfit/generate", methods=["POST"])
def api_outfit_generate():
    """Upload photo + fire n8n webhook to generate AI outfit via OpenAI.

    Called when user selects an outfit (shirt/blazer/suit). The n8n workflow
    receives the image + prompt, calls OpenAI API, uploads the result
    to Cloudinary, and calls back with the result_url.
    """
    aid = session.get("account_id")
    if not aid:
        return jsonify({"error": "Unauthorized"}), 401

    if not N8N_ENABLED or not N8N_WEBHOOK_URL:
        return jsonify({"error": "n8n processing not enabled"}), 503

    file = request.files.get("image")
    existing_url = request.form.get("image_url", "").strip()

    outfit_type = request.form.get("outfit", "").strip()
    if not outfit_type or outfit_type not in OUTFIT_OPENAI_PROMPTS:
        return jsonify({"error": f"Unknown outfit type: {outfit_type}"}), 400

    prompt = OUTFIT_OPENAI_PROMPTS[outfit_type]
    input_url = existing_url
    if file:
        img_bytes = file.read()
        if len(img_bytes) < 500:
            return jsonify({"error": "Image too small"}), 400
        cloud_name = os.getenv("CLOUDINARY_CLOUD_NAME")
        if not cloud_name or not os.getenv("CLOUDINARY_API_KEY"):
            return jsonify({"error": "Cloudinary not configured"}), 503
        try:
            upload_result = cloudinary.uploader.upload(
                BytesIO(img_bytes), resource_type="image"
            )
            input_url = upload_result.get("secure_url")
            if not input_url:
                raise ValueError("Upload failed -- no URL returned")
        except Exception as e:
            print(f"[outfit-gen] Cloudinary upload failed: {e}")
            return jsonify({"error": "Image upload failed"}), 500

    if not input_url:
        return jsonify({"error": "No image provided"}), 400

    job_id = str(uuid.uuid4())
    try:
        with get_db() as db:
            db.execute(
                "INSERT INTO n8n_jobs (id, account_id, status, input_url, outfit, template, frame_w, frame_h, copies, paper_size) VALUES (%s, %s, 'pending', %s, %s, 'outfit_preview', 600, 750, 1, '4x6')",
                (job_id, aid, input_url, outfit_type),
            )
            db.commit()
    except Exception as e:
        print(f"[outfit-gen] DB insert failed: {e}")
        return jsonify({"error": "Could not create job"}), 500

    scheme = request.headers.get("X-Forwarded-Proto", request.scheme)
    host = request.headers.get("X-Forwarded-Host", request.host)
    callback_url = f"{scheme}://{host}/api/outfit/{job_id}/complete"


    webhook_payload = {
        "action": "outfit",
        "job_id": job_id,
        "image_url": input_url,
        "outfit_type": outfit_type,
        "prompt": prompt,
        "callback_url": callback_url,
        "callback_secret": N8N_CALLBACK_SECRET,
        "openai_api_key": OPENAI_API_KEY or "",
        "cloudinary_cloud_name": os.getenv("CLOUDINARY_CLOUD_NAME", ""),
        "cloudinary_upload_preset": "photopro_unsigned",
    }

    try:
        n8n_resp = requests.post(N8N_WEBHOOK_URL, json=webhook_payload, timeout=8)
        print(f"[outfit-gen] Webhook fired -> {n8n_resp.status_code}")
        if n8n_resp.status_code not in (200, 201, 202):
            with get_db() as db:
                db.execute("UPDATE n8n_jobs SET status='error', error_message=%s WHERE id=%s",
                    (f"n8n webhook returned {n8n_resp.status_code}", job_id))
                db.commit()
            return jsonify({"error": "Processing service unavailable"}), 503
    except requests.exceptions.Timeout:
        print(f"[outfit-gen] Webhook timed out (8s) -- processing asynchronously")
    except Exception as e:
        print(f"[outfit-gen] Webhook failed: {e}")
        with get_db() as db:
            db.execute("UPDATE n8n_jobs SET status='error', error_message=%s WHERE id=%s", (str(e), job_id))
            db.commit()
        return jsonify({"error": "Could not reach processing service"}), 503

    try:
        with get_db() as db:
            db.execute("UPDATE n8n_jobs SET status='processing' WHERE id=%s AND status='pending'", (job_id,))
            db.commit()
    except Exception:
        pass

    print(f"[outfit-gen] Job {job_id} created -- outfit={outfit_type}")
    return jsonify({"job_id": job_id}), 202


@app.route("/api/outfit/<job_id>/status", methods=["GET"])
def api_outfit_status(job_id):
    """Poll outfit generation job status."""
    aid = session.get("account_id")
    if not aid:
        return jsonify({"error": "Unauthorized"}), 401
    try:
        with get_db() as db:
            row = db.fetchone(
                "SELECT status, result_url, error_message FROM n8n_jobs WHERE id=%s AND account_id=%s",
                (job_id, aid))
    except Exception:
        return jsonify({"error": "Database error"}), 500
    if not row:
        return jsonify({"error": "Job not found"}), 404
    return jsonify({"status": row["status"], "result_url": row["result_url"], "error_message": row["error_message"]})


@app.route("/api/outfit/<job_id>/complete", methods=["POST"])
def api_outfit_complete(job_id):
    """n8n callback for outfit generation -- sets job to done with result_url."""
    provided_secret = request.headers.get("X-N8N-Secret", "")
    body = request.get_json(force=True, silent=True) or {}
    if not provided_secret:
        provided_secret = body.get("callback_secret", "")
    if N8N_CALLBACK_SECRET and provided_secret != N8N_CALLBACK_SECRET:
        print(f"[outfit-gen] Callback rejected -- bad secret for job {job_id}")
        return jsonify({"error": "Forbidden"}), 403
    status = body.get("status", "done")
    result_url = body.get("result_url", "")
    error_message = body.get("error_message", "")
    if status == "done" and not result_url:
        return jsonify({"error": "result_url required for done status"}), 400
    try:
        with get_db() as db:
            db.execute("UPDATE n8n_jobs SET status=%s, result_url=%s, error_message=%s, updated_at=CURRENT_TIMESTAMP WHERE id=%s",
                (status, result_url, error_message, job_id))
            db.commit()
    except Exception as e:
        print(f"[outfit-gen] Callback DB update failed: {e}")
        return jsonify({"error": "Database error"}), 500
    print(f"[outfit-gen] Job {job_id} -> {status} (result_url={'yes' if result_url else 'no'})")
    return jsonify({"ok": True})

@app.route("/api/outfit-prep", methods=["POST"])
def api_outfit_prep():
    """Upload image to Cloudinary and return the gen_replace transformation URL.

    This is a lightweight endpoint (~2s) that only does the Cloudinary upload.
    The actual AI outfit swap happens when the browser fetches the returned URL
    directly from Cloudinary, avoiding Vercel's 10s function timeout.
    """
    aid = session.get("account_id")
    if not aid:
        return jsonify({"error": "Unauthorized"}), 401

    file = request.files.get("image")
    if not file:
        return jsonify({"error": "No image uploaded"}), 400

    outfit_type = request.form.get("outfit", "none")
    if outfit_type not in OUTFIT_CLOUDINARY:
        return jsonify({"error": f"Unknown outfit: {outfit_type}"}), 400

    img_bytes = file.read()
    if len(img_bytes) < 500:
        return jsonify({"error": "Image too small"}), 400

    # All outfits use Cloudinary two-step URL approach:
    # 1. Upload image to Cloudinary (~1-2s)
    # 2. Return gen_replace transformation URL for browser to fetch directly
    cloud_name = os.getenv("CLOUDINARY_CLOUD_NAME")
    if not cloud_name or not os.getenv("CLOUDINARY_API_KEY"):
        return jsonify({"error": "Cloudinary not configured"}), 503

    try:
        # Upload original image to Cloudinary (~1-2s)
        upload_result = cloudinary.uploader.upload(
            BytesIO(img_bytes), resource_type="image"
        )
        public_id = upload_result.get("public_id")
        if not public_id:
            raise ValueError("Upload failed  -- no public_id")

        # Build gen_replace transformation URL (instant  -- no API call)
        effect = f"gen_replace:{OUTFIT_CLOUDINARY[outfit_type]}"
        transformed_url = cloudinary.utils.cloudinary_url(
            public_id,
            secure=True,
            transformation=[
                {"effect": effect},
                {"quality": "auto:best"},
                {"fetch_format": "png"},
            ],
        )[0]

        print(f"[outfit-prep] Uploaded {public_id}, outfit={outfit_type}", flush=True)
        return jsonify({
            "transformed_url": transformed_url,
            "public_id": public_id,
        })

    except Exception as e:
        print(f"[outfit-prep] Error: {e}", flush=True)
        return jsonify({"error": "Upload failed"}), 500


@app.route("/api/job/create", methods=["POST"])
def api_job_create():
    """Upload image to Cloudinary, create job, trigger n8n webhook."""
    aid = session.get("account_id")
    if not aid:
        return jsonify({"error": "Unauthorized"}), 401

    if not N8N_ENABLED or not N8N_WEBHOOK_URL:
        return jsonify({"error": "n8n processing not enabled"}), 503

    file = request.files.get("image_0") or request.files.get("image")
    if not file:
        return jsonify({"error": "No image uploaded"}), 400

    img_bytes = file.read()
    if len(img_bytes) < 500:
        return jsonify({"error": "Image too small"}), 400

    # Parse settings from form
    template = request.form.get("template", "passport")
    frame_w = int(request.form.get("width", 600))
    frame_h = int(request.form.get("height", 750))
    if template == "standard_id":
        frame_w, frame_h = 480, 600
    elif template == "square":
        frame_w, frame_h = 600, 600

    bg_r = int(request.form.get("bg_r", 255))
    bg_g = int(request.form.get("bg_g", 255))
    bg_b = int(request.form.get("bg_b", 255))
    outfit = request.form.get("outfit", "none")
    pre_cropped = request.form.get("pre_cropped", "0") == "1"
    copies = int(request.form.get("copies_0", request.form.get("copies", 6)))
    paper_size = request.form.get("paper_size", "4x6")
    spacing = int(request.form.get("spacing", 10))
    border = int(request.form.get("border", 2))

    # 1. Upload original image to Cloudinary
    cloud_name = os.getenv("CLOUDINARY_CLOUD_NAME")
    if not cloud_name or not os.getenv("CLOUDINARY_API_KEY"):
        return jsonify({"error": "Cloudinary not configured"}), 503

    try:
        upload_result = cloudinary.uploader.upload(
            BytesIO(img_bytes), resource_type="image"
        )
        input_url = upload_result.get("secure_url")
        if not input_url:
            raise ValueError("Upload failed  -- no URL returned")
    except Exception as e:
        print(f"[n8n] Cloudinary upload failed: {e}")
        return jsonify({"error": "Image upload failed"}), 500

    # 2. Create job in database
    job_id = str(uuid.uuid4())
    try:
        with get_db() as db:
            db.execute(
                """INSERT INTO n8n_jobs
                   (id, account_id, status, input_url, outfit,
                    bg_r, bg_g, bg_b, template, frame_w, frame_h,
                    pre_cropped, copies, paper_size, spacing, border_px)
                   VALUES (%s, %s, 'pending', %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (job_id, aid, input_url, outfit,
                 bg_r, bg_g, bg_b, template, frame_w, frame_h,
                 1 if pre_cropped else 0, copies, paper_size, spacing, border),
            )
            db.commit()
    except Exception as e:
        print(f"[n8n] DB insert failed: {e}")
        return jsonify({"error": "Could not create job"}), 500

    # 3. Build callback URL for n8n to call back
    # On Vercel, use the request host; locally use localhost
    scheme = request.headers.get("X-Forwarded-Proto", request.scheme)
    host = request.headers.get("X-Forwarded-Host", request.host)
    callback_url = f"{scheme}://{host}/api/job/{job_id}/complete"

    # 4. Fire webhook to n8n
    webhook_payload = {
        "action": "bg_remove",
        "job_id": job_id,
        "image_url": input_url,
        "outfit": outfit,
        "bg_r": bg_r,
        "bg_g": bg_g,
        "bg_b": bg_b,
        "template": template,
        "frame_w": frame_w,
        "frame_h": frame_h,
        "pre_cropped": pre_cropped,
        "callback_url": callback_url,
        "callback_secret": N8N_CALLBACK_SECRET,
        "remove_bg_api_key": REMOVE_BG_API_KEY or "",
    }

    try:
        n8n_resp = requests.post(
            N8N_WEBHOOK_URL,
            json=webhook_payload,
            timeout=8,  # Must be < Vercel's 10s limit
        )
        print(f"[n8n] Webhook fired -> {n8n_resp.status_code}")
        if n8n_resp.status_code not in (200, 201, 202):
            # Update job status to error
            with get_db() as db:
                db.execute(
                    "UPDATE n8n_jobs SET status='error', error_message=%s WHERE id=%s",
                    (f"n8n webhook returned {n8n_resp.status_code}", job_id),
                )
                db.commit()
            return jsonify({"error": "Processing service unavailable"}), 503
    except requests.exceptions.Timeout:
        # n8n acknowledged but slow  -- job is still processing, that's OK
        print(f"[n8n] Webhook timed out (8s) -- n8n is processing asynchronously")
    except Exception as e:
        print(f"[n8n] Webhook failed: {e}")
        with get_db() as db:
            db.execute(
                "UPDATE n8n_jobs SET status='error', error_message=%s WHERE id=%s",
                (str(e), job_id),
            )
            db.commit()
        return jsonify({"error": "Could not reach processing service"}), 503

    # Update status to processing
    try:
        with get_db() as db:
            db.execute(
                "UPDATE n8n_jobs SET status='processing' WHERE id=%s AND status='pending'",
                (job_id,),
            )
            db.commit()
    except Exception:
        pass

    print(f"[n8n] Job {job_id} created -- outfit={outfit}, pre_cropped={pre_cropped}")
    return jsonify({"job_id": job_id}), 202


@app.route("/api/job/<job_id>/status", methods=["GET"])
def api_job_status(job_id):
    """Poll job status. Frontend calls this every 2-3 seconds."""
    aid = session.get("account_id")
    if not aid:
        return jsonify({"error": "Unauthorized"}), 401

    try:
        with get_db() as db:
            row = db.fetchone(
                "SELECT status, result_url, error_message FROM n8n_jobs WHERE id=%s AND account_id=%s",
                (job_id, aid),
            )
    except Exception:
        return jsonify({"error": "Database error"}), 500

    if not row:
        return jsonify({"error": "Job not found"}), 404

    return jsonify({
        "status": row["status"],
        "result_url": row["result_url"],
        "error_message": row["error_message"],
    })


@app.route("/api/job/<job_id>/complete", methods=["POST"])
def api_job_complete(job_id):
    """n8n callback  -- sets job to done with result_url.
    Protected by X-N8N-Secret header (not session auth)."""
    # Verify secret
    provided_secret = request.headers.get("X-N8N-Secret", "")
    body = request.get_json(force=True, silent=True) or {}

    # Also accept secret in body (n8n HTTP Request node convenience)
    if not provided_secret:
        provided_secret = body.get("callback_secret", "")

    if N8N_CALLBACK_SECRET and provided_secret != N8N_CALLBACK_SECRET:
        print(f"[n8n] Callback rejected -- bad secret for job {job_id}")
        return jsonify({"error": "Forbidden"}), 403

    status = body.get("status", "done")
    result_url = body.get("result_url", "")
    error_message = body.get("error_message", "")

    if status == "done" and not result_url:
        return jsonify({"error": "result_url required for done status"}), 400

    try:
        with get_db() as db:
            db.execute(
                """UPDATE n8n_jobs
                   SET status=%s, result_url=%s, error_message=%s,
                       updated_at=CURRENT_TIMESTAMP
                   WHERE id=%s""",
                (status, result_url, error_message, job_id),
            )
            db.commit()
    except Exception as e:
        print(f"[n8n] Callback DB update failed: {e}")
        return jsonify({"error": "Database error"}), 500

    print(f"[n8n] Job {job_id} -> {status} (result_url={'yes' if result_url else 'no'})")
    return jsonify({"ok": True})


@app.route("/api/job/<job_id>/download", methods=["POST"])
def api_job_download(job_id):
    """Generate PDF sheet from the processed n8n result.
    Downloads the single processed photo from result_url,
    arranges copies on a sheet, returns PDF."""
    t_start = time.time()
    aid = session.get("account_id")
    if not aid:
        return jsonify({"error": "Unauthorized"}), 401

    try:
        with get_db() as db:
            row = db.fetchone(
                """SELECT status, result_url, input_url, outfit, copies, paper_size,
                          spacing, border_px, template, frame_w, frame_h,
                          bg_r, bg_g, bg_b
                   FROM n8n_jobs WHERE id=%s AND account_id=%s""",
                (job_id, aid),
            )
    except Exception:
        return jsonify({"error": "Database error"}), 500

    if not row:
        return jsonify({"error": "Job not found"}), 404
    if row["status"] != "done":
        return jsonify({"error": f"Job not done (status={row['status']})"}), 400
    if not row["result_url"]:
        return jsonify({"error": "No result available"}), 400

    # Download the processed photo from Cloudinary
    try:
        img_resp = requests.get(row["result_url"], timeout=10)
        if img_resp.status_code != 200:
            return jsonify({"error": "Could not download result image"}), 500
        raw_img = Image.open(BytesIO(img_resp.content))
    except Exception as e:
        return jsonify({"error": f"Download failed: {e}"}), 500

    # Resize to target frame dimensions
    frame_w = row["frame_w"] or 600
    frame_h = row["frame_h"] or 750

    # Composite transparent cutout onto the user's chosen background color
    bg_r = row["bg_r"] if row["bg_r"] is not None else 255
    bg_g = row["bg_g"] if row["bg_g"] is not None else 255
    bg_b = row["bg_b"] if row["bg_b"] is not None else 255
    bg_rgb = (bg_r, bg_g, bg_b)

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ AI OUTFIT SWAP ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    # If user selected an outfit, apply it first.
    try:
        outfit = row["outfit"]
    except (KeyError, IndexError):
        outfit = "none"

    if outfit and outfit != "none":
        print(f"[n8n-download] Outfit requested: {outfit}", flush=True)
        try:
            # Get the best source for the outfit swap (original input is best)
            try:
                orig_url = row["input_url"] or row["result_url"]
            except (KeyError, IndexError):
                orig_url = row["result_url"]

            orig_resp = requests.get(orig_url, timeout=15)
            if orig_resp.status_code == 200:
                # Apply outfit (Cloudinary or OpenAI)
                outfit_bytes = _apply_outfit(orig_resp.content, outfit)
                raw_img = Image.open(BytesIO(outfit_bytes))
                print(f"[n8n-download] Outfit applied, result size: {raw_img.size}", flush=True)
            else:
                print(f"[n8n-download] Failed to get orig image for outfit: {orig_resp.status_code}")
        except Exception as e:
            print(f"[n8n-download] Outfit swap error: {e}")

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ ENSURE BACKGROUND REMOVAL ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    # Check if the current raw_img (either from n8n or after outfit) needs background removal.
    # It needs removal if it's not RGBA or if it's RGBA but fully opaque.
    needs_bg_removal = (raw_img.mode != "RGBA") or (not _has_transparency(raw_img))
    
    if needs_bg_removal:
        print(f"[n8n-download] Image is opaque ({raw_img.mode}), removing background...", flush=True)
        # Convert raw_img to bytes for the API
        buf = BytesIO()
        raw_img.convert("RGB").save(buf, format="JPEG", quality=95)
        current_bytes = buf.getvalue()

        # Try unified background removal API
        # If we didn't apply an outfit, we can pass the result_url to remove.bg for efficiency
        src_url = row["result_url"] if (outfit == "none" or not outfit) else None
        bg_bytes = _remove_background_api(current_bytes, source_url=src_url)
        
        if bg_bytes:
            raw_img = Image.open(BytesIO(bg_bytes)).convert("RGBA")
            print(f"[n8n-download] Background removal successful: {raw_img.size}", flush=True)
        else:
            print("[n8n-download] Background removal failed, using image as-is", flush=True)
            raw_img = raw_img.convert("RGBA")

    raw_img = raw_img.resize((frame_w, frame_h), Image.LANCZOS)

    # Auto face lighting correction before compositing onto bg
    if raw_img.mode == "RGBA":
        # Apply lighting to the RGB channels only (preserve alpha)
        _rgb_part = _auto_face_lighting(raw_img.convert("RGB"))
        _alpha_part = raw_img.split()[3]
        raw_img = _rgb_part.convert("RGBA")
        raw_img.putalpha(_alpha_part)

    if raw_img.mode == "RGBA":
        # Has transparency  -- composite subject onto solid bg color
        passport_img = Image.new("RGB", (frame_w, frame_h), bg_rgb)
        passport_img.paste(raw_img.convert("RGB"), (0, 0), raw_img.split()[3])
    else:
        passport_img = raw_img.convert("RGB")

    # Add border
    border = row["border_px"] or 2
    passport_img = ImageOps.expand(passport_img, border=border, fill="black")

    copies = row["copies"] or 6
    spacing = row["spacing"] or 10
    paper_size = row["paper_size"] or "4x6"

    paste_w = frame_w + 2 * border
    paste_h = frame_h + 2 * border

    # Sheet dimensions
    if paper_size == "a4":
        sheet_w, sheet_h = 2480, 3508
        margin_x, margin_y, horizontal_gap = 20, 20, 20
    else:
        sheet_w, sheet_h = 1200, 1800
        margin_x, margin_y, horizontal_gap = 10, 10, 10

    # Auto-scale to fit grid
    avail_w = sheet_w - 2 * margin_x
    avail_h = sheet_h - 2 * margin_y
    target_cols, target_rows = 2, 3

    max_photo_w = (avail_w - (target_cols - 1) * horizontal_gap) // target_cols
    max_photo_h = (avail_h - (target_rows - 1) * spacing) // target_rows

    if paste_w > max_photo_w or paste_h > max_photo_h:
        scale = min(max_photo_w / paste_w, max_photo_h / paste_h)
        paste_w = int(paste_w * scale)
        paste_h = int(paste_h * scale)
        passport_img = passport_img.resize((paste_w, paste_h), Image.LANCZOS)

    # Build pages
    page_bg = (255, 255, 255)
    pages = []
    current_page = Image.new("RGB", (sheet_w, sheet_h), page_bg)

    cols_actual = min(target_cols, max(1, (avail_w + horizontal_gap) // (paste_w + horizontal_gap)))
    grid_w = cols_actual * paste_w + (cols_actual - 1) * horizontal_gap
    start_x = (sheet_w - grid_w) // 2
    x, y = start_x, margin_y

    for _ in range(copies):
        if x + paste_w > sheet_w - margin_x + 5:
            x = start_x
            y += paste_h + spacing
        if y + paste_h > sheet_h - margin_y + 5:
            pages.append(current_page)
            current_page = Image.new("RGB", (sheet_w, sheet_h), page_bg)
            x, y = start_x, margin_y
        current_page.paste(passport_img, (x, y))
        x += paste_w + horizontal_gap
    pages.append(current_page)

    # Generate PDF
    output = BytesIO()
    if len(pages) == 1:
        pages[0].save(output, format="PDF", dpi=(300, 300))
    else:
        pages[0].save(output, format="PDF", dpi=(300, 300),
                      save_all=True, append_images=pages[1:])
    output.seek(0)

    elapsed_ms = int((time.time() - t_start) * 1000)
    log_job(aid, 1, copies, "success", None, elapsed_ms)

    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "application/pdf"
    response.headers["Content-Disposition"] = "attachment; filename=passport-sheet.pdf"
    return response


@app.route("/process", methods=["POST"])
def process():
    t_start = time.time()
    aid = session.get("account_id")
    if not aid:
        return {"error": "Unauthorized"}, 401

    # Resolution setup based on template (Passport/ID = 600x750, Square = 600x600)
    template = request.form.get("template", "passport")
    paper_size = request.form.get("paper_size", "4x6")
    
    DPI = 300
    # Sheet dimensions based on paper size selection
    if paper_size == "12x16":
        sheet_w, sheet_h = 3600, 4800   # 12ÃƒÆ’Ã¢â‚¬â€16 inches at 300 DPI
        margin_x, margin_y, horizontal_gap = 30, 30, 30
    elif paper_size == "a4":
        sheet_w, sheet_h = 2480, 3508   # A4: 8.27 ÃƒÆ’Ã¢â‚¬â€ 11.69 inches at 300 DPI
        margin_x, margin_y, horizontal_gap = 20, 20, 20
    else:  # 4x6 (default)
        sheet_w, sheet_h = 1200, 1800   # 4ÃƒÆ’Ã¢â‚¬â€6 inches at 300 DPI
        margin_x, margin_y, horizontal_gap = 10, 10, 10

    if template == "standard_id":
        passport_width = 480 
        passport_height = 600
    elif template == "square":
        passport_width  = 600
        passport_height = 600
    else:
        passport_width  = int(request.form.get("width", 600))
        passport_height = int(request.form.get("height", int(passport_width * 1.25)))
        
    border = int(request.form.get("border", 2))
    spacing = int(request.form.get("spacing", 10))
    bg_rgb = _parse_bg_rgb(request.form)
    outfit = request.form.get("outfit", "none")


    images_data = []
    i = 0
    while f"image_{i}" in request.files:
        file = request.files[f"image_{i}"]
        copies = int(request.form.get(f"copies_{i}", 6))
        images_data.append((file.read(), copies))
        i += 1
    if not images_data and "image" in request.files:
        file = request.files["image"]
        copies = int(request.form.get("copies", 6))
        images_data.append((file.read(), copies))
    if not images_data:
        return "No image uploaded", 400

    pre_cropped = request.form.get("pre_cropped", "0") == "1"
    print(f"[process] template={template}, size={passport_width}ÃƒÆ’Ã¢â‚¬â€{passport_height}, pre_cropped={pre_cropped}, outfit={outfit}")

    total_copies = sum(c for _, c in images_data)
    passport_images = []
    for idx, (img_bytes, copies) in enumerate(images_data):
        try:
            img = process_single_image(
                img_bytes, bg_rgb, passport_width, passport_height,
                outfit=outfit, pre_cropped=pre_cropped, template=template,
            )
            img = ImageOps.expand(img, border=border, fill="black")
            passport_images.append((img, copies))
        except Exception as e:
            err_str = str(e)
            elapsed_ms = int((time.time() - t_start) * 1000)
            if "410" in err_str or "face" in err_str.lower():
                log_job(
                    aid,
                    len(images_data),
                    total_copies,
                    "error",
                    "face_detection_failed",
                    elapsed_ms,
                )
                return {"error": "face_detection_failed"}, 410
            elif (
                "429" in err_str
                or "quota" in err_str.lower()
                or "credit" in err_str.lower()
            ):
                log_job(
                    aid,
                    len(images_data),
                    total_copies,
                    "error",
                    "quota_exceeded",
                    elapsed_ms,
                )
                return {"error": "quota_exceeded"}, 429
            else:
                log_job(
                    aid,
                    len(images_data),
                    total_copies,
                    "error",
                    err_str,
                    elapsed_ms,
                )
                return {"error": f"{e.__class__.__name__}: {err_str}"}, 500

    paste_w = passport_width + 2 * border
    paste_h = passport_height + 2 * border

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ AUTO-SCALE for 4x6 paper ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    # On 4x6, full-size photos (600x750) don't fit 2 columns.
    # Auto-scale to fit a 2-col x 3-row grid (6 photos per page).
    avail_w = sheet_w - 2 * margin_x
    avail_h = sheet_h - 2 * margin_y
    target_cols = 2
    target_rows = 3

    max_photo_w = (avail_w - (target_cols - 1) * horizontal_gap) // target_cols
    max_photo_h = (avail_h - (target_rows - 1) * spacing) // target_rows

    if paste_w > max_photo_w or paste_h > max_photo_h:
        scale = min(max_photo_w / paste_w, max_photo_h / paste_h)
        paste_w = int(paste_w * scale)
        paste_h = int(paste_h * scale)
        # Scale all processed images to fit
        passport_images = [
            (img.resize((paste_w, paste_h), Image.LANCZOS), copies)
            for img, copies in passport_images
        ]
        print(f"Auto-scaled photos to {paste_w}x{paste_h} for {sheet_w}x{sheet_h} sheet")

    pages = []
    # Keep sheet neutral white; bg_rgb is only for each cutout's internal background.
    page_bg = (255, 255, 255)
    current_page = Image.new("RGB", (sheet_w, sheet_h), page_bg)

    # Center the grid on the page
    cols_actual = min(target_cols, max(1, (avail_w + horizontal_gap) // (paste_w + horizontal_gap)))
    grid_w = cols_actual * paste_w + (cols_actual - 1) * horizontal_gap
    start_x = (sheet_w - grid_w) // 2
    x, y = start_x, margin_y

    def new_page():
        nonlocal current_page, x, y
        pages.append(current_page)
        current_page = Image.new("RGB", (sheet_w, sheet_h), page_bg)
        x, y = start_x, margin_y

    for passport_img, copies in passport_images:
        for _ in range(copies):
            if x + paste_w > sheet_w - margin_x + 5:  # +5 tolerance
                x = start_x
                y += paste_h + spacing
            if y + paste_h > sheet_h - margin_y + 5:
                new_page()
            current_page.paste(passport_img, (x, y))
            x += paste_w + horizontal_gap
    pages.append(current_page)

    output = BytesIO()
    if len(pages) == 1:
        pages[0].save(output, format="PDF", dpi=(300, 300))
    else:
        pages[0].save(
            output,
            format="PDF",
            dpi=(300, 300),
            save_all=True,
            append_images=pages[1:],
        )
    output.seek(0)

    elapsed_ms = int((time.time() - t_start) * 1000)
    log_job(aid, len(images_data), total_copies, "success", None, elapsed_ms)

    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "application/pdf"
    response.headers["Content-Disposition"] = (
        "attachment; filename=passport-sheet.pdf"
    )
    return response


@app.route("/process-photo", methods=["POST"])
def process_photo():
    """Return a single processed passport photo as JPEG (no PDF sheet)."""
    t_start = time.time()
    aid = session.get("account_id")
    if not aid:
        return {"error": "Unauthorized"}, 401

    template = request.form.get("template", "passport")

    DPI = 300
    if template == "standard_id":
        passport_width = 480
        passport_height = 600
    elif template == "square":
        passport_width = 600
        passport_height = 600
    else:
        passport_width = int(request.form.get("width", 600))
        passport_height = int(passport_width * 1.25)

    bg_rgb = _parse_bg_rgb(request.form)
    outfit = request.form.get("outfit", "none")
    fmt = request.form.get("format", "jpg").lower()
    pre_cropped = request.form.get("pre_cropped", "0") == "1"


    file = request.files.get("image_0") or request.files.get("image")
    if not file:
        return "No image uploaded", 400

    img_bytes = file.read()

    try:
        img = process_single_image(
            img_bytes, bg_rgb, passport_width, passport_height,
            outfit=outfit, pre_cropped=pre_cropped, template=template,
        )
    except Exception as e:
        err_str = str(e)
        elapsed_ms = int((time.time() - t_start) * 1000)
        if "410" in err_str or "face" in err_str.lower():
            log_job(aid, 1, 1, "error", "face_detection_failed", elapsed_ms)
            return {"error": "face_detection_failed"}, 410
        elif "429" in err_str or "quota" in err_str.lower() or "credit" in err_str.lower():
            log_job(aid, 1, 1, "error", "quota_exceeded", elapsed_ms)
            return {"error": "quota_exceeded"}, 429
        else:
            log_job(aid, 1, 1, "error", err_str, elapsed_ms)
            return {"error": f"{e.__class__.__name__}: {err_str}"}, 500

    output = BytesIO()
    if fmt == "png":
        img.save(output, format="PNG")
        mime = "image/png"
        ext = "png"
    else:
        img.save(output, format="JPEG", quality=95, dpi=(300, 300))
        mime = "image/jpeg"
        ext = "jpg"
    output.seek(0)

    elapsed_ms = int((time.time() - t_start) * 1000)
    log_job(aid, 1, 1, "success", None, elapsed_ms)

    response = make_response(output.getvalue())
    response.headers["Content-Type"] = mime
    response.headers["Content-Disposition"] = f"attachment; filename=passport-photo.{ext}"
    return response


@app.route("/api/config-status")
def config_status():
    """Diagnostic endpoint to check if API keys are configured."""
    return jsonify({
        "remove_bg": bool(REMOVE_BG_API_KEY),
        "cloudinary": bool(os.getenv("CLOUDINARY_API_KEY")),
        "db": use_supabase(),
        "n8n_enabled": N8N_ENABLED
    })


@app.route("/api/credits/removebg")
def api_credits_removebg():
    """Programmatically check remove.bg credit balance."""
    if not REMOVE_BG_API_KEY:
        return jsonify({"error": "Key missing"}), 404
    try:
        resp = requests.get(
            "https://api.remove.bg/v1.0/account",
            headers={"X-Api-Key": REMOVE_BG_API_KEY},
            timeout=5
        )
        if resp.status_code == 200:
            data = resp.json()
            # The API returns credits under data.attributes.credits
            credits = data.get("data", {}).get("attributes", {}).get("credits", {})
            total = credits.get("total", 0)
            return jsonify({"total": total})
        elif resp.status_code == 401:
            return jsonify({"error": "Invalid API key"}), 401
        else:
            return jsonify({"error": f"API Error ({resp.status_code})"}), resp.status_code
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
