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

from db import get_db, use_turso, IS_VERCEL, db_health_info

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "dev-fallback-key-change-me")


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
            db.execute(
                "UPDATE accounts SET last_active = CURRENT_TIMESTAMP WHERE id = ?",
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
                        "SELECT id, password_hash FROM accounts WHERE email = ?",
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
                        "SELECT id FROM accounts WHERE email = ?", (email,)
                    )
                    if exists:
                        error = "An account with this email already exists."
                    else:
                        ph = generate_password_hash(password)
                        db.execute(
                            "INSERT INTO accounts (email, password_hash) VALUES (?, ?)",
                            (email, ph),
                        )
                        db.commit()
                        row = db.fetchone(
                            "SELECT id FROM accounts WHERE email = ?", (email,)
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
        db_warning=IS_VERCEL and not use_turso(),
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
            "use_turso": use_turso(),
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
            FROM jobs WHERE account_id = ? ORDER BY created_at DESC LIMIT 100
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


# ---------------------------------------------------------------------------
# Convocation Studio Backdrop
# ---------------------------------------------------------------------------

# Preset studio backdrop colour themes  (center_rgb, edge_rgb)
CONV_BACKDROP_PRESETS = {
    "dark_smoky":  ((90, 85, 80),   (20, 18, 16)),    # Warm dark gray
    "dark_blue":   ((50, 65, 100),  (10, 12, 25)),     # Deep navy
    "dark_maroon": ((95, 40, 45),   (25, 10, 12)),     # Rich burgundy
    "dark_green":  ((40, 80, 55),   (10, 22, 14)),     # Forest green
    "classic_gray":((120, 118, 115),(45, 43, 40)),     # Medium gray
}


def _convocation_backdrop(width: int, height: int, style: str = "dark_smoky") -> Image.Image:
    """Generate a studio-quality dark background with radial gradient and noise texture.

    Returns an RGB Image of (width, height) that mimics a professional studio backdrop.
    """
    import random as _rand

    center_rgb, edge_rgb = CONV_BACKDROP_PRESETS.get(
        style, CONV_BACKDROP_PRESETS["dark_smoky"]
    )

    # 1. Build radial gradient
    backdrop = Image.new("RGB", (width, height), edge_rgb)
    cx, cy = width // 2, int(height * 0.38)  # center glow slightly above middle (behind head)
    max_dist = ((width * 0.7) ** 2 + (height * 0.7) ** 2) ** 0.5

    pixels = backdrop.load()
    for y_px in range(height):
        for x_px in range(width):
            dx = x_px - cx
            dy = y_px - cy
            dist = (dx * dx + dy * dy) ** 0.5
            t = min(dist / max_dist, 1.0)
            # Smooth fall-off (ease-in-out)
            t = t * t * (3.0 - 2.0 * t)
            r = int(center_rgb[0] + (edge_rgb[0] - center_rgb[0]) * t)
            g = int(center_rgb[1] + (edge_rgb[1] - center_rgb[1]) * t)
            b = int(center_rgb[2] + (edge_rgb[2] - center_rgb[2]) * t)
            pixels[x_px, y_px] = (r, g, b)

    # 2. Add subtle noise texture for that "canvas/smoky" feel
    _rand.seed(42)  # deterministic noise
    noise_strength = 12
    for y_px in range(0, height, 2):
        for x_px in range(0, width, 2):
            n = _rand.randint(-noise_strength, noise_strength)
            pr, pg, pb = pixels[x_px, y_px]
            pixels[x_px, y_px] = (
                max(0, min(255, pr + n)),
                max(0, min(255, pg + n)),
                max(0, min(255, pb + n)),
            )

    # 3. Slight Gaussian blur to smooth the noise (if available)
    try:
        from PIL import ImageFilter
        backdrop = backdrop.filter(ImageFilter.GaussianBlur(radius=2))
    except Exception:
        pass

    return backdrop


def _convocation_composite(
    subject_rgb: Image.Image,
    alpha_mask: Image.Image,
    frame_w: int,
    frame_h: int,
    backdrop_style: str = "dark_smoky",
    custom_bg_bytes: bytes = None,
    border_width: int = 8,
) -> Image.Image:
    """Composite a bg-removed subject onto a studio backdrop with a white border frame.

    Args:
        subject_rgb: The subject image (RGB, already framed/cropped)
        alpha_mask:  The transparency mask matching subject_rgb
        frame_w, frame_h: Target output dimensions (portrait area, excluding border)
        backdrop_style: One of CONV_BACKDROP_PRESETS keys
        custom_bg_bytes: If set, use this uploaded image as backdrop instead of preset
        border_width: Width of the white inner border frame in pixels

    Returns:
        Final composited RGB Image (frame_w + 2*border, frame_h + 2*border).
    """
    # Build or load the backdrop canvas
    if custom_bg_bytes:
        try:
            bg_img = Image.open(BytesIO(custom_bg_bytes)).convert("RGB")
            # Cover-fit: resize to fill the frame, then center-crop
            bg_ratio = max(frame_w / bg_img.width, frame_h / bg_img.height)
            bg_img = bg_img.resize(
                (int(bg_img.width * bg_ratio), int(bg_img.height * bg_ratio)),
                Image.LANCZOS,
            )
            # Center crop to exact frame size
            left = (bg_img.width - frame_w) // 2
            top = (bg_img.height - frame_h) // 2
            bg_img = bg_img.crop((left, top, left + frame_w, top + frame_h))
            canvas = bg_img
        except Exception:
            canvas = _convocation_backdrop(frame_w, frame_h, backdrop_style)
    else:
        canvas = _convocation_backdrop(frame_w, frame_h, backdrop_style)

    # Resize subject + alpha to fit the frame
    subj_resized = subject_rgb.resize((frame_w, frame_h), Image.LANCZOS)
    alpha_resized = alpha_mask.resize((frame_w, frame_h), Image.LANCZOS)

    # Composite subject onto backdrop
    canvas.paste(subj_resized, (0, 0), alpha_resized)

    # Add white border frame
    if border_width > 0:
        bordered = Image.new(
            "RGB",
            (frame_w + 2 * border_width, frame_h + 2 * border_width),
            (255, 255, 255),
        )
        bordered.paste(canvas, (border_width, border_width))
        return bordered

    return canvas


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
    return_with_alpha: bool = False,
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
    if template == "convocation":
        # Convocation: half-body portrait showing cap, gown, and hands
        # Head ~25% of frame so gown and diploma are visible
        TARGET_HEAD_RATIO = 0.25
        MIN_HEAD_RATIO    = 0.18
        MAX_HEAD_RATIO    = 0.35
        TARGET_EYE_TOP    = 0.20   # eyes at 20% from top (cap above)
        MIN_EYE_TOP       = 0.12
        MAX_EYE_TOP       = 0.28
    else:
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

    # Return RGBA frame (for convocation studio backdrop compositing)
    if return_with_alpha:
        frame_rgba = Image.new("RGBA", (frame_w, frame_h), (0, 0, 0, 0))
        rgba_subject = Image.merge("RGBA", (*resized_rgb.split(), resized_alpha))
        frame_rgba.paste(rgba_subject, (paste_x, paste_y), resized_alpha)
        actual_ratio = head_h / crop_h
        print(f"[framing] headH={head_h:.0f} cropH={crop_h:.0f} ratio={actual_ratio*100:.1f}% eyeTop={((eye_y-crop_top)/crop_h)*100:.1f}%")
        return frame_rgba

    frame = Image.new("RGB", (frame_w, frame_h), bg_rgb)
    frame.paste(resized_rgb, (paste_x, paste_y), resized_alpha)

    actual_ratio = head_h / crop_h
    print(f"[framing] headH={head_h:.0f} cropH={crop_h:.0f} ratio={actual_ratio*100:.1f}% eyeTop={((eye_y-crop_top)/crop_h)*100:.1f}%")

    return frame



# ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ AI OUTFIT GENERATION (Cloudinary gen_replace + Gemini fallback) ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_IMAGE_MODELS = [
    "gemini-2.5-flash-image",
    "gemini-3.1-flash-image-preview",
    "gemini-3-pro-image-preview",
]

# Cloudinary gen_replace uses: from_<what>;to_<replacement>
OUTFIT_CLOUDINARY = {
    "shirt": "from_shirt;to_professional white formal dress shirt with clean collar natural fabric folds",
    "blazer": "from_shirt;to_dark navy blazer jacket over white dress shirt with clean collar",
    "suit": "from_shirt;to_dark formal business suit jacket with white dress shirt and dark silk tie symmetrical collar",
    "convocation": "from_shirt;to_dark navy academic graduation gown with golden V-shaped stole sash on chest over white shirt with tie",
    "convocation_tu": "from_shirt;to_dark navy academic graduation gown with golden yellow and blue V-shaped stole sash on chest over white shirt with striped tie holding a certificate",
    "convocation_pu": "from_shirt;to_dark navy academic graduation gown with pink and golden yellow V-shaped stole sash on chest over white shirt holding a certificate",
}

OUTFIT_GEMINI_PROMPTS = {
    "shirt": "Replace the clothing/shirt visible on this person with a professional white formal dress shirt with a clean collar and natural fabric folds. Keep the face, hair, skin tone, and background completely unchanged. Only modify the clothing area below the chin.",
    "blazer": "Replace the clothing visible on this person with a professional dark navy blazer jacket over a white dress shirt with a clean collar. Keep the face, hair, skin tone, and background completely unchanged. Only modify the clothing area below the chin.",
    "suit": "Replace the clothing visible on this person with a professional dark formal business suit jacket with a white dress shirt and a dark silk tie, with a symmetrical collar. Keep the face, hair, skin tone, and background completely unchanged. Only modify the clothing area.",
    "convocation": "Transform this person into a university graduation convocation photo. Place a square mortarboard graduation cap ON TOP of the person's head with a yellow tassel hanging from it. Replace all clothing with a dark navy/black academic graduation gown. Add a colored V-shaped stole/sash draped over the shoulders. Show the person holding a certificate/diploma in both hands in front of them. CRITICAL: Do NOT change the person's face, eyes, nose, mouth, skin tone, or facial features in any way. The face must remain 100% identical to the original.",
    "convocation_tu": "IMPORTANT: You must follow these instructions EXACTLY with NO creative interpretation. Transform ONLY the clothing of this person into a Tribhuvan University (TU) graduation outfit. The output MUST contain ALL of these elements: 1) A DARK NAVY BLUE square mortarboard graduation cap placed ON TOP of the head with a GOLD/YELLOW tassel hanging from the left side. 2) A DARK NAVY BLUE full-length academic graduation gown covering the entire body from shoulders down. The gown must be DARK NAVY BLUE (not black, not white, not grey). 3) Underneath the gown, a WHITE dress shirt with a STRIPED TIE visible at the collar. 4) A V-shaped academic stole/sash draped symmetrically over both shoulders. The stole has THREE chevron stripes: GOLD/YELLOW outer stripe, DARK NAVY BLUE middle stripe, and GOLD/YELLOW inner stripe. 5) The person holding a rolled diploma/certificate tied with a ribbon in both hands in front of them. ABSOLUTE REQUIREMENTS: The face, eyes, nose, mouth, hair, skin tone, and facial expression must remain 100% IDENTICAL to the original photo. Do NOT alter any facial features. The background should be a neutral dark grey studio backdrop. Generate the EXACT same outfit every time with NO variation in colors or style.",
    "convocation_pu": "IMPORTANT: You must follow these instructions EXACTLY with NO creative interpretation. Transform ONLY the clothing of this person into a Pokhara University (PU) graduation outfit. The output MUST contain ALL of these elements: 1) A BLACK square mortarboard graduation cap placed ON TOP of the head with a GOLD/YELLOW tassel hanging from the left side. 2) A DARK BLACK full-length academic graduation gown covering the entire body from shoulders down. The gown must be BLACK (not navy, not white, not grey). 3) Underneath the gown, a WHITE dress shirt visible at the collar. 4) A V-shaped academic stole/sash draped symmetrically over both shoulders. The stole has stripes in MAROON/CRIMSON RED and GOLD/YELLOW colors. 5) The person holding a rolled diploma/certificate tied with a ribbon in both hands in front of them. ABSOLUTE REQUIREMENTS: The face, eyes, nose, mouth, hair, skin tone, and facial expression must remain 100% IDENTICAL to the original photo. Do NOT alter any facial features. The background should be a neutral dark grey studio backdrop. Generate the EXACT same outfit every time with NO variation in colors or style.",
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


def _apply_outfit_gemini(image_bytes: bytes, outfit_type: str) -> bytes:
    """
    FALLBACK: Uses Google Gemini image editing. Tries multiple models.
    """
    if outfit_type not in OUTFIT_GEMINI_PROMPTS:
        return image_bytes

    api_key = GEMINI_API_KEY
    if not api_key:
        return image_bytes

    prompt = OUTFIT_GEMINI_PROMPTS[outfit_type]

    try:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)

        for model_name in GEMINI_IMAGE_MODELS:
            try:
                print(f"[outfit] Trying Gemini {model_name}...", flush=True)
                t0 = time.time()
                response = client.models.generate_content(
                    model=model_name,
                    contents=[
                        types.Part.from_bytes(data=image_bytes, mime_type="image/jpeg"),
                        prompt + " Return the edited image.",
                    ],
                    config=types.GenerateContentConfig(
                        response_modalities=["IMAGE", "TEXT"],
                    ),
                )
                elapsed = round(time.time() - t0, 1)

                for part in response.candidates[0].content.parts:
                    if part.inline_data and part.inline_data.data:
                        print(f"[outfit] Gemini returned {len(part.inline_data.data):,} bytes in {elapsed}s", flush=True)
                        return part.inline_data.data

            except Exception as model_err:
                if "RESOURCE_EXHAUSTED" in str(model_err):
                    print(f"[outfit] {model_name} quota exhausted, trying next...", flush=True)
                    continue
                else:
                    print(f"[outfit] {model_name} error: {str(model_err)[:120]}", flush=True)
                    break

    except Exception as e:
        print(f"[outfit] Gemini failed: {e}", flush=True)

    return image_bytes


# ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ Template-based Convocation Gown Compositing ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
# Deterministic: user's head is pasted onto pre-made gown body templates.
# No AI variation ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â pixel-perfect, consistent results every time.

_STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
_CAP_IMAGE_PATH = os.path.join(_STATIC_DIR, "graduation_cap.png")

# Gown body templates: RGBA PNGs (1024ÃƒÆ’Ã¢â‚¬â€1024) with transparent background.
# Each shows a headless body in a graduation gown from neck/collar down.
GOWN_TEMPLATES = {
    "convocation":       os.path.join(_STATIC_DIR, "gown_gold.png"),
    "convocation_black": os.path.join(_STATIC_DIR, "gown_black.png"),
    "convocation_gold":  os.path.join(_STATIC_DIR, "gown_gold.png"),
    "convocation_red":   os.path.join(_STATIC_DIR, "gown_red.png"),
    "convocation_phd":   os.path.join(_STATIC_DIR, "gown_phd.png"),
}


def _composite_head_on_gown(image_bytes: bytes, outfit_type: str) -> bytes:
    """Composite the user's head onto a pre-made gown body template.

    Pipeline:
    1. Remove background from user photo
    2. Detect face with OpenCV ÃƒÂ¢Ã¢â‚¬Â Ã¢â‚¬â„¢ find chin position
    3. Load gown template for the selected style
    4. Scale user's head to match gown's neck opening
    5. Paste head on top of gown body with gradient blending
    6. Overlay graduation cap
    7. Return composited result as PNG bytes

    Returns image bytes (PNG) with the composited result.
    """
    from PIL import ImageFilter

    gown_path = GOWN_TEMPLATES.get(outfit_type)
    if not gown_path or not os.path.exists(gown_path):
        print(f"[gown] Template not found for {outfit_type}, using original", flush=True)
        return image_bytes

    try:
        gown = Image.open(gown_path).convert("RGBA")
    except Exception as e:
        print(f"[gown] Failed to load template: {e}", flush=True)
        return image_bytes

    gown_w, gown_h = gown.size
    print(f"[gown] Template: {outfit_type} ({gown_w}ÃƒÆ’Ã¢â‚¬â€{gown_h})", flush=True)

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 1. Remove background from user photo ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    bg_bytes = _remove_background_api(image_bytes)
    if bg_bytes:
        user_rgba = Image.open(BytesIO(bg_bytes)).convert("RGBA")
        print(f"[gown] BG removed: {user_rgba.size}", flush=True)
    else:
        # Fallback: use original with white bg as-is
        print("[gown] BG removal failed, using original image", flush=True)
        user_rgba = Image.open(BytesIO(image_bytes)).convert("RGBA")

    user_rgb = user_rgba.convert("RGB")
    user_alpha = user_rgba.split()[3]

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 2. Detect face with OpenCV ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    face_box = None
    if _HAS_CV2 and _HAS_NUMPY:
        try:
            import numpy as np
            gray = cv2.cvtColor(np.array(user_rgb), cv2.COLOR_RGB2GRAY)
            face_cascade = cv2.CascadeClassifier(
                cv2.data.haarcascades + "haarcascade_frontalface_default.xml"
            )
            faces = face_cascade.detectMultiScale(gray, 1.1, 5, minSize=(50, 50))
            if len(faces) > 0:
                fx, fy, fw, fh = max(faces, key=lambda f: f[2] * f[3])
                face_box = (int(fx), int(fy), int(fw), int(fh))
                print(f"[gown] Face detected: x={fx} y={fy} w={fw} h={fh}", flush=True)
        except Exception as e:
            print(f"[gown] Face detection error: {e}", flush=True)

    if not face_box:
        # Heuristic fallback: assume face centered in upper portion
        uw, uh = user_rgb.size
        face_box = (
            int(uw * 0.25),   # x
            int(uh * 0.08),   # y
            int(uw * 0.50),   # w
            int(uh * 0.35),   # h
        )
        print(f"[gown] Using heuristic face box: {face_box}", flush=True)

    face_x, face_y, face_w, face_h = face_box
    uw, uh = user_rgb.size

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 3. Calculate head extraction region ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    # Cut at the jawline ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â NO neck exposed.
    # The gown's V-neck collar sits high enough to fully cover the transition.
    chin_y = face_y + face_h  # Exactly at jawline (face bbox bottom)
    # Minimal extension ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â just enough for anti-aliasing feather
    cut_y = min(chin_y + int(face_h * 0.02), uh)

    # Head center X
    head_cx = face_x + face_w // 2

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 4. Scale head to match gown template ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    # The user's face width should be ~28-32% of gown width for natural proportions.
    # (Average head width vs shoulder width ratio in graduation photos)
    target_face_w = int(gown_w * 0.30)
    head_scale = target_face_w / max(1, face_w)

    # Scale the entire user image
    scaled_w = max(1, int(uw * head_scale))
    scaled_h = max(1, int(uh * head_scale))
    user_scaled = user_rgba.resize((scaled_w, scaled_h), Image.LANCZOS)

    # Update positions after scaling
    scaled_cut_y = int(cut_y * head_scale)
    scaled_head_cx = int(head_cx * head_scale)
    scaled_face_x = int(face_x * head_scale)
    scaled_face_y = int(face_y * head_scale)
    scaled_face_w = int(face_w * head_scale)
    scaled_face_h = int(face_h * head_scale)
    scaled_chin_y = int(chin_y * head_scale)

    print(f"[gown] head_scale={head_scale:.2f} scaled_face={scaled_face_w}x{scaled_face_h} cut_y={scaled_cut_y}", flush=True)

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 5. Find gown's neck merge point ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    # Scan gown alpha to find where the body starts (first substantial row).
    # Skip the top 5% of the image to avoid stray alpha pixels.
    gown_alpha = gown.split()[3]
    gown_neck_y = int(gown_h * 0.05)  # Default: 5% from top
    start_scan = int(gown_h * 0.02)
    for row_y in range(start_scan, gown_h):
        row_pixels = list(gown_alpha.crop((0, row_y, gown_w, row_y + 1)).getdata())
        opaque_count = sum(1 for p in row_pixels if p > 128)
        if opaque_count > gown_w * 0.30:  # At least 30% of row is opaque
            gown_neck_y = row_y
            break
    print(f"[gown] Gown neck starts at y={gown_neck_y} (of {gown_h})", flush=True)

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 6. Composite head onto gown ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    # The output canvas needs to be tall enough for head + gown body.
    head_above_gown = scaled_cut_y
    extra_top = max(0, head_above_gown - gown_neck_y)

    out_h = extra_top + gown_h
    out_w = gown_w
    output = Image.new("RGBA", (out_w, out_h), (0, 0, 0, 0))

    # Paste gown template (shifted down by extra_top)
    output.paste(gown, (0, extra_top), gown)

    # Position head so chin sits just above the gown's collar.
    # The gown collar will naturally cover the neck transition.
    overlap = int(scaled_face_h * 0.45)  # Collar covers transition zone without obscuring chin
    head_paste_y = extra_top + gown_neck_y - scaled_cut_y + overlap
    head_paste_x = (out_w // 2) - scaled_head_cx

    # Crop the user image to JUST the head ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â tight crop eliminates shoulder/shirt ghosts.
    # 1.5x face width captures head + ears while excluding the shirt collar area.
    head_crop_w = int(scaled_face_w * 1.5)
    head_crop_left = max(0, scaled_head_cx - head_crop_w // 2)
    head_crop_right = min(scaled_w, head_crop_left + head_crop_w)
    head_crop_left = max(0, head_crop_right - head_crop_w)  # Re-adjust if right was clamped
    head_region = user_scaled.crop((head_crop_left, 0, head_crop_right, scaled_cut_y))
    # Adjust paste X to account for the narrower crop
    head_paste_x = (out_w // 2) - (scaled_head_cx - head_crop_left)

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ Build refined head mask ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    # Combines BG-removal alpha with:
    #   (a) Progressive side fade below jawline ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â eliminates shirt collar ghosts
    #   (b) Bottom feather ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â smooth anti-aliased transition into gown collar
    #   (c) Skin-to-collar color blending at the jaw boundary
    import numpy as np
    hr_w, hr_h = head_region.size
    alpha_arr = np.array(head_region.split()[3], dtype=np.float32)

    # Jaw Y position within the cropped head region
    jaw_y_in_crop = scaled_chin_y  # chin is at this Y in the cropped region
    FEATHER_PX = 18  # Bottom feather pixels
    SIDE_FADE_START = max(0, jaw_y_in_crop - int(scaled_face_h * 0.15))

    # Vectorized: create x-distance array once
    x_coords = np.arange(hr_w, dtype=np.float32)
    cx = hr_w / 2.0

    for y_px in range(hr_h):
        # (a) Side fade: progressively narrow the visible width below jawline
        if y_px > SIDE_FADE_START:
            progress = (y_px - SIDE_FADE_START) / max(1, hr_h - SIDE_FADE_START)
            # Visible width narrows from 100% to 60% at the bottom
            visible_half_w = cx * (1.0 - 0.4 * progress)
            fade_zone = max(8, cx * 0.12)  # 12% fade zone, min 8px
            dist_from_center = np.abs(x_coords - cx)
            side_fade = np.clip(1.0 - (dist_from_center - visible_half_w + fade_zone) / fade_zone, 0.0, 1.0)
            alpha_arr[y_px, :] *= side_fade

        # (b) Bottom feather: linear fade in last FEATHER_PX rows
        dist_from_bottom = hr_h - 1 - y_px
        if dist_from_bottom < FEATHER_PX:
            alpha_arr[y_px, :] *= dist_from_bottom / FEATHER_PX

    head_mask = Image.fromarray(alpha_arr.clip(0, 255).astype(np.uint8), mode="L")

    # (c) Skin-to-collar color blending at the jaw boundary.
    # Sample gown collar color and blend the bottom edge of the head toward it.
    # This eliminates the visible skin-tone mismatch at the transition.
    BLEND_ZONE = 25  # pixels of color blending above the bottom
    head_rgb_arr = np.array(head_region.convert("RGB"), dtype=np.float32)
    # Sample gown collar color from just below where the head will be pasted
    gown_sample_y = min(gown_h - 1, gown_neck_y + 10)
    gown_rgb = np.array(gown.convert("RGB"), dtype=np.float32)
    collar_strip = gown_rgb[gown_sample_y, gown_w // 4 : gown_w * 3 // 4, :]
    # Use median color of the collar center strip
    collar_color = np.median(collar_strip, axis=0)
    for y_px in range(max(0, hr_h - BLEND_ZONE), hr_h):
        blend_t = (y_px - (hr_h - BLEND_ZONE)) / max(1, BLEND_ZONE)
        blend_t = blend_t ** 1.5  # Ease-in: subtle at top, stronger at bottom
        head_rgb_arr[y_px, :, :] = head_rgb_arr[y_px, :, :] * (1.0 - blend_t) + collar_color * blend_t
    # Rebuild head_region RGBA with blended colors
    blended_rgb = Image.fromarray(head_rgb_arr.clip(0, 255).astype(np.uint8), mode="RGB")
    head_region = Image.merge("RGBA", (*blended_rgb.split(), head_region.split()[3]))

    # Paste head onto output ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â gown collar covers the chin-to-neck transition
    output.paste(head_region, (head_paste_x, head_paste_y), head_mask)

    print(f"[gown] Head pasted at ({head_paste_x}, {head_paste_y}), crop_w={head_crop_w} out={out_w}x{out_h}", flush=True)

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 7. Overlay graduation cap BEFORE final resize ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    # The pre-resize canvas (out_w ÃƒÆ’Ã¢â‚¬â€ out_h) has more headroom above the face
    # than the final 1024ÃƒÆ’Ã¢â‚¬â€1024, so the cap fits naturally.
    # NOTE: face_x within cropped region = scaled_face_x - head_crop_left
    cap_face_box = (
        head_paste_x + (scaled_face_x - head_crop_left),
        head_paste_y + scaled_face_y,
        scaled_face_w,
        scaled_face_h,
    )
    print(f"[gown] Cap face_box (pre-resize): {cap_face_box}", flush=True)

    # Convert to bytes for cap overlay
    buf = BytesIO()
    output.convert("RGB").save(buf, format="PNG")
    buf.seek(0)
    capped_bytes = _overlay_graduation_cap(buf.getvalue(), face_box=cap_face_box)

    # Reload with cap applied
    output = Image.open(BytesIO(capped_bytes)).convert("RGBA")

    # Resize output to gown template's original size
    if output.size[1] != gown_h or output.size[0] != gown_w:
        output = output.resize((gown_w, gown_h), Image.LANCZOS)

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ 8. Final output ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    buf = BytesIO()
    output.convert("RGB").save(buf, format="PNG")
    buf.seek(0)
    result_bytes = buf.getvalue()

    print(f"[gown] Template composite complete: {len(result_bytes):,} bytes", flush=True)
    return result_bytes


def _apply_outfit(image_bytes: bytes, outfit_type: str) -> bytes:
    """
    Main outfit function.
    All outfits: Cloudinary gen_replace first (fast, reliable), Gemini fallback.
    Convocation outfits get a graduation cap overlay applied after the outfit swap.
    """
    if outfit_type not in OUTFIT_CLOUDINARY:
        return image_bytes

    is_convocation = outfit_type.startswith("convocation")

    # Try Cloudinary gen_replace first (fast, reliable)
    result = _apply_outfit_cloudinary(image_bytes, outfit_type)
    if result is None:
        print("[outfit] Cloudinary failed, trying Gemini fallback...", flush=True)
        result = _apply_outfit_gemini(image_bytes, outfit_type)

    # For convocation outfits, overlay the graduation cap
    if is_convocation and result and result != image_bytes:
        print(f"[outfit] Adding graduation cap for '{outfit_type}'...", flush=True)
        result = _overlay_graduation_cap(result, face_box=None)

    return result




def _overlay_graduation_cap(image_bytes: bytes, face_box: tuple = None) -> bytes:
    """
    Overlay a graduation cap PNG on top of the person's head.
    face_box: (x, y, w, h) from OpenCV face detection on the ORIGINAL image.
    """
    try:
        cap_img = Image.open(_CAP_IMAGE_PATH).convert("RGBA")
    except Exception as e:
        print(f"[cap] Cap image not found: {e}", flush=True)
        return image_bytes

    try:
        img = Image.open(BytesIO(image_bytes)).convert("RGBA")
        img_w, img_h = img.size

        if face_box:
            face_left, face_top, face_w, face_h = face_box
            print(f"[cap] Using pre-detected face: top={face_top} left={face_left} w={face_w} h={face_h}", flush=True)
        else:
            # Try OpenCV on this image
            if _HAS_CV2 and _HAS_NUMPY:
                try:
                    import numpy as np
                    img_arr = np.array(img.convert("RGB"))
                    gray = cv2.cvtColor(img_arr, cv2.COLOR_RGB2GRAY)
                    face_cascade = cv2.CascadeClassifier(
                        cv2.data.haarcascades + "haarcascade_frontalface_default.xml"
                    )
                    faces = face_cascade.detectMultiScale(gray, 1.1, 5, minSize=(50, 50))
                    if len(faces) > 0:
                        fx, fy, fw, fh = max(faces, key=lambda f: f[2] * f[3])
                        face_left, face_top, face_w, face_h = int(fx), int(fy), int(fw), int(fh)
                    else:
                        raise ValueError("No face found")
                except Exception:
                    face_w = int(img_w * 0.30)
                    face_h = int(img_h * 0.20)
                    face_left = (img_w - face_w) // 2
                    face_top = int(img_h * 0.15)
                    print("[cap] Using heuristic face position", flush=True)
            else:
                face_w = int(img_w * 0.30)
                face_h = int(img_h * 0.20)
                face_left = (img_w - face_w) // 2
                face_top = int(img_h * 0.15)
                print("[cap] Using heuristic face position", flush=True)

        # Size cap adaptively based on face-to-image ratio:
        #   close-up (face > 40% img): cap at 1.10x face width
        #   half-body (15-40%): cap at 1.20x face width
        #   full-body (< 15%): cap at 1.40x face width
        face_ratio = face_h / img_h
        if face_ratio > 0.40:
            cap_mult = 1.10
        elif face_ratio > 0.15:
            cap_mult = 1.20
        else:
            cap_mult = 1.40
        cap_w = int(face_w * cap_mult)
        # Clamp cap to max 55% of image width
        cap_w = min(cap_w, int(img_w * 0.55))
        cap_h = int(cap_img.height * cap_w / cap_img.width)
        cap_resized = cap_img.resize((cap_w, cap_h), Image.LANCZOS)
        print(f"[cap] face_ratio={face_ratio:.2f} cap_mult={cap_mult} cap_size={cap_w}x{cap_h}", flush=True)

        # Horizontal: blend face center with image center for better alignment.
        face_center_x = face_left + face_w // 2
        head_center_x = int(face_center_x * 0.7 + (img_w // 2) * 0.3)
        cap_x = head_center_x - cap_w // 2

        # Vertical: position cap so dome sits firmly ON the skull.
        # Cap PNG analysis: dome bottom rim is at 67% of cap height.
        # Reference photos show the dome bottom should be at mid-forehead
        # (roughly 40-50% into the face bbox from top).
        # face_top in OpenCV ÃƒÂ¢Ã¢â‚¬Â°Ã‹â€  forehead/eyebrow line.
        dome_bottom_ratio = 0.67
        cap_y = face_top - int(cap_h * dome_bottom_ratio)
        # Push dome down so rim sits at forehead level (above eyebrows).
        # 30% of face_h places the dome rim at the upper forehead,
        # ensuring it doesn't cover the eyes.
        cap_y += int(face_h * 0.30)

        # Clamp horizontal only
        cap_x = max(0, min(cap_x, img_w - cap_w))

        # Handle negative cap_y: instead of clamping to 0 (which makes the
        # cap float), crop the top of the cap so the dome still sits at
        # the correct position on the skull. We sacrifice some mortarboard
        # but the dome placement is always correct.
        if cap_y < 0:
            crop_top = abs(cap_y)
            # Only crop if we'd still have at least 30% of the cap visible
            if crop_top < cap_h * 0.70:
                cap_resized = cap_resized.crop((0, crop_top, cap_w, cap_h))
                cap_h = cap_resized.height
                print(f"[cap] Cropped {crop_top}px from top (cap_y was {cap_y})", flush=True)
                cap_y = 0
            else:
                cap_y = 0  # Extreme case: just clamp

        # Composite
        img.paste(cap_resized, (cap_x, cap_y), cap_resized)

        buf = BytesIO()
        result = img.convert("RGB")
        result.save(buf, format="PNG")
        buf.seek(0)
        print(f"[cap] Cap overlaid at ({cap_x}, {cap_y}), size {cap_w}ÃƒÆ’Ã¢â‚¬â€{cap_h}", flush=True)
        return buf.getvalue()

    except Exception as e:
        print(f"[cap] Overlay failed: {e}", flush=True)
        return image_bytes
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
    conv_bg: str = "dark_smoky", conv_bg_image: bytes = None,
):
    _template = template  # stored for use in framing call
    _conv_bg = conv_bg
    _conv_bg_image = conv_bg_image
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

        # Convocation: use studio backdrop instead of flat bg color
        if _template == "convocation":
            frame = _convocation_composite(
                resized_rgb, resized_alpha, frame_w, frame_h,
                backdrop_style=_conv_bg, custom_bg_bytes=_conv_bg_image,
            )
            print(f"[pre_cropped] DONE convocation - output={frame.size}")
            return frame

        frame = Image.new("RGB", (frame_w, frame_h), bg_rgb)
        frame.paste(resized_rgb, (0, 0), resized_alpha)
        print(f"[pre_cropped] DONE - output={frame_w}x{frame_h}")
        return frame

    # ÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚Â
    # NON-CROPPED PATH: Full pipeline with Cloudinary enhancement + ICAO framing
    # ÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚ÂÃƒÂ¢Ã¢â‚¬Â¢Ã‚Â

    # Template-composited convocation: skip all the heavy processing.
    # The composite already has the gown, cap, and correct proportions.
    if _is_template_composite and _template == "convocation":
        print("[non-cropped] Template composite detected ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â skipping bg removal, going straight to backdrop")
        comp_img = Image.open(BytesIO(input_image_bytes)).convert("RGB")
        resized_rgb = comp_img.resize((frame_w, frame_h), Image.LANCZOS)
        import numpy as np
        arr = np.array(resized_rgb)
        gray = np.mean(arr, axis=2)
        alpha_arr = np.where(gray > 15, 255, 0).astype(np.uint8)
        resized_alpha = Image.fromarray(alpha_arr, mode="L")
        return _convocation_composite(
            resized_rgb, resized_alpha, frame_w, frame_h,
            backdrop_style=_conv_bg, custom_bg_bytes=_conv_bg_image,
        )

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

    # Convocation: frame the subject first, then composite onto studio backdrop
    if _tmpl == "convocation":
        # Use framing to get properly cropped subject with alpha
        framed = _center_subject_in_passport_frame(
            enh_rgb, alpha_cutout, frame_w, frame_h, (0, 0, 0),
            face_data=f_data, template=_tmpl, return_with_alpha=True,
        )
        # If framing returned RGBA (with alpha), split and composite
        if framed.mode == "RGBA":
            f_rgb = framed.convert("RGB")
            f_alpha = framed.split()[3]
        else:
            f_rgb = framed
            f_alpha = Image.new("L", framed.size, 255)
        return _convocation_composite(
            f_rgb, f_alpha, frame_w, frame_h,
            backdrop_style=_conv_bg, custom_bg_bytes=_conv_bg_image,
        )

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
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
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
    """Upload photo + fire n8n webhook to generate AI gown via Gemini.

    Called when user clicks a gown card (TU/PU). The n8n workflow
    receives the image + prompt, calls Gemini API, uploads the result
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
    if not outfit_type or outfit_type not in OUTFIT_GEMINI_PROMPTS:
        return jsonify({"error": f"Unknown outfit type: {outfit_type}"}), 400

    prompt = OUTFIT_GEMINI_PROMPTS[outfit_type]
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
                "INSERT INTO n8n_jobs (id, account_id, status, input_url, outfit, template, frame_w, frame_h, copies, paper_size) VALUES (?, ?, 'pending', ?, ?, 'outfit_preview', 600, 750, 1, '4x6')",
                (job_id, aid, input_url, outfit_type),
            )
            db.commit()
    except Exception as e:
        print(f"[outfit-gen] DB insert failed: {e}")
        return jsonify({"error": "Could not create job"}), 500

    scheme = request.headers.get("X-Forwarded-Proto", request.scheme)
    host = request.headers.get("X-Forwarded-Host", request.host)
    callback_url = f"{scheme}://{host}/api/outfit/{job_id}/complete"

    # Build the gown reference image URL so Gemini can SEE the exact outfit
    gown_image_map = {
        "convocation_tu": "/static/gown_tu.png",
        "convocation_pu": "/static/gown_pu.png",
    }
    gown_ref_path = gown_image_map.get(outfit_type, "")
    gown_reference_url = f"{scheme}://{host}{gown_ref_path}" if gown_ref_path else ""

    webhook_payload = {
        "action": "outfit",
        "job_id": job_id,
        "image_url": input_url,
        "outfit_type": outfit_type,
        "prompt": prompt + " Return the edited image.",
        "gown_reference_url": gown_reference_url,
        "callback_url": callback_url,
        "callback_secret": N8N_CALLBACK_SECRET,
        "gemini_api_key": GEMINI_API_KEY or "",
        "cloudinary_cloud_name": os.getenv("CLOUDINARY_CLOUD_NAME", ""),
        "cloudinary_upload_preset": "photopro_unsigned",
    }

    try:
        n8n_resp = requests.post(N8N_WEBHOOK_URL, json=webhook_payload, timeout=8)
        print(f"[outfit-gen] Webhook fired -> {n8n_resp.status_code}")
        if n8n_resp.status_code not in (200, 201, 202):
            with get_db() as db:
                db.execute("UPDATE n8n_jobs SET status='error', error_message=? WHERE id=?",
                    (f"n8n webhook returned {n8n_resp.status_code}", job_id))
                db.commit()
            return jsonify({"error": "Processing service unavailable"}), 503
    except requests.exceptions.Timeout:
        print(f"[outfit-gen] Webhook timed out (8s) -- processing asynchronously")
    except Exception as e:
        print(f"[outfit-gen] Webhook failed: {e}")
        with get_db() as db:
            db.execute("UPDATE n8n_jobs SET status='error', error_message=? WHERE id=?", (str(e), job_id))
            db.commit()
        return jsonify({"error": "Could not reach processing service"}), 503

    try:
        with get_db() as db:
            db.execute("UPDATE n8n_jobs SET status='processing' WHERE id=? AND status='pending'", (job_id,))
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
                "SELECT status, result_url, error_message FROM n8n_jobs WHERE id=? AND account_id=?",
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
            db.execute("UPDATE n8n_jobs SET status=?, result_url=?, error_message=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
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
                   VALUES (?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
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
                    "UPDATE n8n_jobs SET status='error', error_message=? WHERE id=?",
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
                "UPDATE n8n_jobs SET status='error', error_message=? WHERE id=?",
                (str(e), job_id),
            )
            db.commit()
        return jsonify({"error": "Could not reach processing service"}), 503

    # Update status to processing
    try:
        with get_db() as db:
            db.execute(
                "UPDATE n8n_jobs SET status='processing' WHERE id=? AND status='pending'",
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
                "SELECT status, result_url, error_message FROM n8n_jobs WHERE id=? AND account_id=?",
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
                   SET status=?, result_url=?, error_message=?,
                       updated_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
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
                   FROM n8n_jobs WHERE id=? AND account_id=?""",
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
                # Apply outfit (Cloudinary or Gemini)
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

    if template == "convocation":
        passport_width  = int(request.form.get("width", 900))
        passport_height = int(request.form.get("height", 1200))  # 3:4 ratio
    elif template == "standard_id":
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

    # Convocation studio backdrop selection
    conv_bg = request.form.get("conv_bg", "dark_smoky")
    conv_bg_image = None
    if "conv_bg_image" in request.files:
        _cbf = request.files["conv_bg_image"]
        if _cbf and _cbf.filename:
            conv_bg_image = _cbf.read()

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
                conv_bg=conv_bg, conv_bg_image=conv_bg_image,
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

    # ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ CONVOCATION: single large portrait per page ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬ÃƒÂ¢Ã¢â‚¬ÂÃ¢â€šÂ¬
    if template == "convocation":
        pages = []
        page_bg = (25, 22, 20)  # Dark page background
        for passport_img, copies in passport_images:
            # The image already has white border from _convocation_composite
            # Scale to fill the page with margins
            img_w, img_h = passport_img.size
            avail_page_w = sheet_w - 2 * margin_x
            avail_page_h = sheet_h - 2 * margin_y
            scale_fit = min(avail_page_w / img_w, avail_page_h / img_h)
            final_w = int(img_w * scale_fit)
            final_h = int(img_h * scale_fit)
            scaled_img = passport_img.resize((final_w, final_h), Image.LANCZOS)
            for _ in range(copies):
                page = Image.new("RGB", (sheet_w, sheet_h), page_bg)
                px = (sheet_w - final_w) // 2
                py = (sheet_h - final_h) // 2
                page.paste(scaled_img, (px, py))
                pages.append(page)

        output = BytesIO()
        if len(pages) == 1:
            pages[0].save(output, format="PDF", dpi=(300, 300))
        else:
            pages[0].save(
                output, format="PDF", dpi=(300, 300),
                save_all=True, append_images=pages[1:],
            )
        output.seek(0)
        elapsed_ms = int((time.time() - t_start) * 1000)
        log_job(aid, len(images_data), total_copies, "success", None, elapsed_ms)
        response = make_response(output.getvalue())
        response.headers["Content-Type"] = "application/pdf"
        response.headers["Content-Disposition"] = "attachment; filename=convocation-portrait.pdf"
        return response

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
    if template == "convocation":
        passport_width = int(request.form.get("width", 900))
        passport_height = int(request.form.get("height", 1200))
    elif template == "standard_id":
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

    # Convocation studio backdrop
    conv_bg = request.form.get("conv_bg", "dark_smoky")
    conv_bg_image = None
    if "conv_bg_image" in request.files:
        _cbf = request.files["conv_bg_image"]
        if _cbf and _cbf.filename:
            conv_bg_image = _cbf.read()

    file = request.files.get("image_0") or request.files.get("image")
    if not file:
        return "No image uploaded", 400

    img_bytes = file.read()

    try:
        img = process_single_image(
            img_bytes, bg_rgb, passport_width, passport_height,
            outfit=outfit, pre_cropped=pre_cropped, template=template,
            conv_bg=conv_bg, conv_bg_image=conv_bg_image,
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
        "db": use_turso(),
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
