from flask import (
    Flask, request, render_template, make_response,
    session, redirect, url_for, jsonify,
)
from PIL import Image, ImageOps, ImageEnhance
from io import BytesIO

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
    """Debug: confirms Turso env (not values) — open without logging in."""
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
    aid = session.get("account_id")
    if not aid:
        # Do not redirect POST /process: fetch() would follow to login HTML and
        # treat it as a PDF blob, showing a false "success" with embed login UI.
        if request.path == "/process" and request.method == "POST":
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

try:
    import cv2
    _YUNET_MODEL = _os.path.join(_os.path.dirname(__file__), "face_detection_yunet.onnx")
    face_cascade = cv2.CascadeClassifier(
        cv2.data.haarcascades + "haarcascade_frontalface_default.xml"
    )
    profile_cascade = cv2.CascadeClassifier(
        cv2.data.haarcascades + "haarcascade_profileface.xml"
    )
    _HAS_CV2 = True
except ImportError:
    _HAS_CV2 = False


def _enhance_subject(img: Image.Image) -> Image.Image:
    """Sharpen, boost contrast and brightness for professional ID look."""
    img = ImageEnhance.Sharpness(img).enhance(1.20)
    img = ImageEnhance.Contrast(img).enhance(1.08)
    img = ImageEnhance.Brightness(img).enhance(1.04)
    return img


# ---------------------------------------------------------------------------
# Face analysis via OpenCV FaceDetectorYN (YuNet)
# Returns 5 keypoints: right_eye, left_eye, nose, right_mouth, left_mouth
# ---------------------------------------------------------------------------

def _analyze_face(img_rgb: np.ndarray) -> dict | None:
    """
    Detect face + 5 landmarks using YuNet via cv2.FaceDetectorYN.
    Returns a dict with pixel coords and estimated yaw/pitch/roll,
    or None if no face is found.

    YuNet detection row format (15 values):
      x, y, w, h,
      right_eye_x, right_eye_y,
      left_eye_x,  left_eye_y,
      nose_x, nose_y,
      right_mouth_x, right_mouth_y,
      left_mouth_x,  left_mouth_y,
      confidence
    """
    h, w = img_rgb.shape[:2]

    # FaceDetectorYN needs BGR
    bgr = cv2.cvtColor(img_rgb, cv2.COLOR_RGB2BGR)

    detector = cv2.FaceDetectorYN.create(_YUNET_MODEL, "", (w, h), 0.6, 0.3, 5000)
    detector.setInputSize((w, h))
    _, detections = detector.detect(bgr)

    if detections is None or len(detections) == 0:
        return None

    # Pick the largest face (by area)
    det = max(detections, key=lambda d: d[2] * d[3])

    # Extract landmarks (pixel coords)
    right_eye = (float(det[4]),  float(det[5]))
    left_eye  = (float(det[6]),  float(det[7]))
    nose      = (float(det[8]),  float(det[9]))
    r_mouth   = (float(det[10]), float(det[11]))
    l_mouth   = (float(det[12]), float(det[13]))

    # Derived geometry
    eye_mid  = ((left_eye[0] + right_eye[0]) / 2, (left_eye[1] + right_eye[1]) / 2)
    eye_dist = max(1.0, np.hypot(right_eye[0] - left_eye[0], right_eye[1] - left_eye[1]))

    # Face box
    fx, fy, fw, fh = float(det[0]), float(det[1]), float(det[2]), float(det[3])

    # ── Roll (head tilt) ──
    dy = right_eye[1] - left_eye[1]
    dx = right_eye[0] - left_eye[0]
    roll = float(np.degrees(np.arctan2(dy, dx)))

    # ── Yaw (left-right turn) via nose offset from eye midpoint ──
    nose_offset_x = nose[0] - eye_mid[0]
    yaw = float(np.degrees(np.arctan2(nose_offset_x, eye_dist))) * 2.5

    # ── Pitch (up-down nod) ──
    mouth_mid_y = (l_mouth[1] + r_mouth[1]) / 2
    face_h_lm = max(1.0, mouth_mid_y - eye_mid[1])
    nose_ratio = (nose[1] - eye_mid[1]) / face_h_lm
    pitch = float((nose_ratio - 0.45) * 70)  # 0.45 ≈ neutral

    # Estimate forehead & chin from face box
    forehead = (fx + fw / 2, fy)
    chin     = (fx + fw / 2, fy + fh)

    return {
        "left_eye": left_eye,
        "right_eye": right_eye,
        "nose": nose,
        "chin": chin,
        "forehead": forehead,
        "l_mouth": l_mouth,
        "r_mouth": r_mouth,
        "eye_mid": eye_mid,
        "eye_dist": eye_dist,
        "roll": round(roll, 1),
        "yaw": round(yaw, 1),
        "pitch": round(pitch, 1),
        "image_size": (w, h),
    }


# ---------------------------------------------------------------------------
# Affine face alignment (corrects roll + moderate yaw)
# ---------------------------------------------------------------------------

def _align_face_affine(
    subject_rgb: Image.Image,
    alpha: Image.Image,
    face: dict,
) -> tuple[Image.Image, Image.Image]:
    """
    Warp subject so that:
      • eyes are perfectly horizontal (roll → 0)
      • nose is on the vertical centreline (yaw → 0 for mild angles)
    Uses a 3-point affine transform (left eye, right eye, nose).
    Works naturally for |yaw| ≲ 12-15°; beyond that distortion appears.
    """
    w, h = subject_rgb.size
    src_le = face["left_eye"]
    src_re = face["right_eye"]
    src_nose = face["nose"]
    eye_dist = face["eye_dist"]

    # Target positions: eyes level, centred; nose on vertical midline
    mid_y = (src_le[1] + src_re[1]) / 2.0
    cx = w / 2.0
    dst_le = (cx - eye_dist / 2.0, mid_y)
    dst_re = (cx + eye_dist / 2.0, mid_y)
    dst_nose = (cx, src_nose[1])   # keep vertical depth unchanged

    src_pts = np.float32([src_le, src_re, src_nose])
    dst_pts = np.float32([dst_le, dst_re, dst_nose])

    M = cv2.getAffineTransform(src_pts, dst_pts)

    img_cv = cv2.cvtColor(np.array(subject_rgb), cv2.COLOR_RGB2BGR)
    alpha_cv = np.array(alpha)

    aligned_cv = cv2.warpAffine(
        img_cv, M, (w, h),
        flags=cv2.INTER_LANCZOS4,
        borderMode=cv2.BORDER_REFLECT_101,
    )
    aligned_alpha = cv2.warpAffine(
        alpha_cv, M, (w, h),
        flags=cv2.INTER_LANCZOS4,
        borderValue=0,
    )

    aligned_rgb = Image.fromarray(cv2.cvtColor(aligned_cv, cv2.COLOR_BGR2RGB))
    aligned_a   = Image.fromarray(aligned_alpha)
    return aligned_rgb, aligned_a


# ---------------------------------------------------------------------------
# Full face correction pipeline (tilt + yaw alignment)
# ---------------------------------------------------------------------------

_YAW_REJECT_THRESHOLD = 20   # degrees – too side-facing to fix
_YAW_ALIGN_THRESHOLD  = 3    # degrees – below this we skip alignment
_ROLL_ALIGN_THRESHOLD = 1.5  # degrees


def _correct_and_align_face(
    subject_rgb: Image.Image,
    alpha: Image.Image,
) -> tuple[Image.Image, Image.Image, dict | None]:
    """
    1. Analyse face with OpenCV YuNet.
    2. If |yaw| > reject threshold → return as-is with face data (caller decides).
    3. If |roll| or |yaw| above align threshold → affine-align.
    Returns (rgb, alpha, face_analysis_dict_or_None).
    Falls back to (rgb, alpha, None) when cv2/numpy are unavailable.
    """
    if alpha.size != subject_rgb.size:
        alpha = alpha.resize(subject_rgb.size, Image.LANCZOS)

    if not (_HAS_CV2 and _HAS_NUMPY):
        return subject_rgb, alpha, None

    img_np = np.array(subject_rgb)
    face = _analyze_face(img_np)

    if face is None:
        return subject_rgb, alpha, None

    needs_align = (
        abs(face["roll"]) > _ROLL_ALIGN_THRESHOLD
        or abs(face["yaw"]) > _YAW_ALIGN_THRESHOLD
    )

    if needs_align and abs(face["yaw"]) <= _YAW_REJECT_THRESHOLD:
        subject_rgb, alpha = _align_face_affine(subject_rgb, alpha, face)
        # Re-analyse after alignment for updated geometry
        face = _analyze_face(np.array(subject_rgb)) or face

    return subject_rgb, alpha, face


# ---------------------------------------------------------------------------
# Passport framing (ICAO 9303)
# ---------------------------------------------------------------------------

def _center_subject_in_passport_frame(
    subject_rgb: Image.Image,
    alpha: Image.Image,
    frame_w: int,
    frame_h: int,
    bg_rgb: tuple[int, int, int],
) -> Image.Image:
    """
    Produce a centred upper-body ID-style portrait.
    Shows head, neck, shoulders, and mid-chest — NOT a tight face crop.
    Face (crown-to-chin) targets ~35-40 % of frame height.
    Crown anchored at ~7 % from top.  Lower body overflows intentionally.
    """
    from PIL import ImageDraw

    if alpha.size != subject_rgb.size:
        alpha = alpha.resize(subject_rgb.size, Image.LANCZOS)

    # ── Align face ──
    subject_rgb, alpha, face = _correct_and_align_face(subject_rgb, alpha)

    # ── Alpha bounding box (visible subject region) ──
    bbox = alpha.getbbox()
    if bbox is None:
        bbox = (0, 0, subject_rgb.width, subject_rgb.height)
    x0, y0, x1, y1 = bbox
    bw = max(1, x1 - x0)
    bh = max(1, y1 - y0)
    body_cx = (x0 + x1) / 2.0
    body_cy = (y0 + y1) / 2.0

    if face:
        # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
        # PATH A — Face detection available (local dev)
        # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
        face_cx  = face["eye_mid"][0]
        eye_y    = face["eye_mid"][1]
        chin_y   = face["chin"][1]
        crown_y  = y0
        head_height = max(1, chin_y - crown_y)
        
        # User constraint: "Place the face exactly at the horizontal center"
        center_x = face_cx

        # Requirements:
        # - Face exactly in horizontal center => paste_x = frame_w/2 - center_x * scale
        # - Both shoulders equally visible => naturally follows horizontal centering of the face
        # - Head (chin to top) = 70–75% of image height => try 70%
        # - Top space above head = 5-8% => try 6.5%
        # - Bottom space below chest = 10-15% => try 12.5%
        # - Eyes slightly above vertical center => natural with 6.5% top space + 70% head
        
        # We target a scale where head takes ~50% to 70% of frame. Since they asked for
        # Head = 70%, BUT "Face should NOT be zoomed in", let's use a scale that primarily fits
        # the upper body with the requested top/bottom margins, but caps the head at 70%.
        
        # Target vertical body fit: 81% of frame height (leaves 6.5% top, 12.5% bottom)
        s_body_vert = (frame_h * 0.81) / max(1, bh)
        # Target head size: 70% of frame height
        s_head_vert = (frame_h * 0.70) / max(1, head_height)
        # Target horizontal width: strict max of 85% width to lock shoulder framing
        s_body_horiz = (frame_w * 0.85) / max(1, bw)
        
        # We will use the strictly minimum scale to ensure no dimensional crop
        scale = min(s_body_vert, s_head_vert, s_body_horiz)

        new_w = max(1, int(subject_rgb.width * scale))
        new_h = max(1, int(subject_rgb.height * scale))
        resized_rgb   = subject_rgb.resize((new_w, new_h), Image.LANCZOS)
        resized_alpha = alpha.resize((new_w, new_h), Image.LANCZOS)
        resized_rgb   = _enhance_subject(resized_rgb)

        # Top space above head: target ~6.5% margin
        paste_y = int(round(frame_h * 0.065 - y0 * scale))
        
        # Face must be exactly in the horizontal center
        paste_x = int(round(frame_w / 2.0 - center_x * scale))

    else:
        # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
        # PATH B — No face detection (Vercel / fallback)
        # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
        center_x = body_cx
        head_height = bh * 0.30  # Estimate head is top 30%

        # Run the same logic
        s_body_vert = (frame_h * 0.81) / max(1, bh)
        s_head_vert = (frame_h * 0.70) / max(1, head_height)
        s_body_horiz = (frame_w * 0.85) / max(1, bw)
        scale = min(s_body_vert, s_head_vert, s_body_horiz)

        new_w = max(1, int(subject_rgb.width * scale))
        new_h = max(1, int(subject_rgb.height * scale))
        resized_rgb   = subject_rgb.resize((new_w, new_h), Image.LANCZOS)
        resized_alpha = alpha.resize((new_w, new_h), Image.LANCZOS)
        resized_rgb   = _enhance_subject(resized_rgb)

        # Space above head: target ~6.5% margin
        paste_y = int(round(frame_h * 0.065 - y0 * scale))
        
        # Center horizontally on body (since face isn't detected)
        paste_x = int(round(frame_w / 2.0 - center_x * scale))

    # ── Debug log ──
    with open("debug_frame.txt", "a") as f:
        f.write("\n=== NEW FRAME (upper-body) ===\n")
        f.write(f"Face detected: {face is not None}\n")
        f.write(f"Image size: {subject_rgb.size}\n")
        f.write(f"Alpha bbox: x0={x0}, y0={y0}, x1={x1}, y1={y1}\n")
        f.write(f"Geometry: bw={bw:.1f}, bh={bh:.1f}\n")
        f.write(f"Scale: {scale:.3f}, paste=({paste_x},{paste_y})\n")

    print(f"[FRAME] paste=({paste_x},{paste_y}) result=({new_w}x{new_h}) frame=({frame_w}x{frame_h})")

    # ── Composite ──
    frame = Image.new("RGB", (frame_w, frame_h), bg_rgb)
    frame.paste(resized_rgb, (paste_x, paste_y), resized_alpha)

    # ── Rounded corners ──
    cr = int(min(frame_w, frame_h) * 0.04)
    if cr > 1:
        mask = Image.new("L", (frame_w, frame_h), 255)
        draw = ImageDraw.Draw(mask)
        draw.rectangle([0, 0, cr, cr], fill=0)
        draw.rectangle([frame_w - cr, 0, frame_w, cr], fill=0)
        draw.rectangle([0, frame_h - cr, cr, frame_h], fill=0)
        draw.rectangle([frame_w - cr, frame_h - cr, frame_w, frame_h], fill=0)
        draw.ellipse([0, 0, cr * 2, cr * 2], fill=255)
        draw.ellipse([frame_w - cr * 2, 0, frame_w, cr * 2], fill=255)
        draw.ellipse([0, frame_h - cr * 2, cr * 2, frame_h], fill=255)
        draw.ellipse([frame_w - cr * 2, frame_h - cr * 2, frame_w, frame_h], fill=255)
        bg_frame = Image.new("RGB", (frame_w, frame_h), bg_rgb)
        frame = Image.composite(frame, bg_frame, mask)

    return frame


def process_single_image(
    input_image_bytes, bg_rgb: tuple[int, int, int], frame_w: int, frame_h: int
):
    # ── Pre-check: reject strongly side-facing before spending API credits ──
    if _HAS_CV2 and _HAS_NUMPY:
        try:
            pre_img = Image.open(BytesIO(input_image_bytes)).convert("RGB")
            pre_face = _analyze_face(np.array(pre_img))
            if pre_face and abs(pre_face["yaw"]) > _YAW_REJECT_THRESHOLD:
                raise ValueError(
                    f"side_facing:{pre_face['yaw']:.0f}deg — please upload a front-facing photo"
                )
        except ValueError:
            raise
        except Exception:
            pass  # non-fatal; continue to API pipeline

    response = requests.post(
        "https://api.remove.bg/v1.0/removebg",
        files={"image_file": input_image_bytes},
        data={"size": "auto"},
        headers={"X-Api-Key": REMOVE_BG_API_KEY},
    )
    if response.status_code != 200:
        print(f"remove.bg API failed ({response.status_code}). Using fallback (no background removal).")
        # Fallback to local processing without background removal for testing
        cutout = Image.open(BytesIO(input_image_bytes)).convert("RGBA")
        alpha_cutout = Image.new("L", cutout.size, 255) # Full opacity mask
        enh_rgb = cutout.convert("RGB")
    else:
        cutout = _to_rgba_cutout(Image.open(BytesIO(response.content)))
        alpha_cutout = cutout.split()[3]

        try:
            # Upload transparent PNG so gen_restore runs on the subject; enhanced JPEG
            # often comes back opaque white — we re-apply bg_rgb after using the cutout mask.
            buffer = BytesIO()
            cutout.save(buffer, format="PNG")
            buffer.seek(0)
            upload_result = cloudinary.uploader.upload(buffer, resource_type="image")
            image_url = upload_result.get("secure_url")
            public_id = upload_result.get("public_id")
            if not image_url:
                raise ValueError("cloudinary_upload_failed")

            enhanced_url = cloudinary.utils.cloudinary_url(
                public_id,
                transformation=[
                    {"effect": "gen_restore"},
                    {"quality": "auto"},
                    {"fetch_format": "auto"},
                ],
            )[0]
            enhanced_img_data = requests.get(enhanced_url).content
            enh = Image.open(BytesIO(enhanced_img_data))
            enh_rgb = enh.convert("RGB")
        except Exception as e:
            print(f"Cloudinary enhancement failed: {e}. Using unenhanced image.")
            enh_rgb = cutout.convert("RGB")
    if alpha_cutout.size != enh_rgb.size:
        alpha_cutout = alpha_cutout.resize(enh_rgb.size, Image.LANCZOS)
    return _center_subject_in_passport_frame(
        enh_rgb, alpha_cutout, frame_w, frame_h, bg_rgb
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


# ---------------------------------------------------------------------------
# Face quality check (lightweight, before expensive processing)
# ---------------------------------------------------------------------------


@app.route("/api/face-check", methods=["POST"])
def api_face_check():
    """Return face quality metadata so the frontend can warn early."""
    aid = session.get("account_id")
    if not aid:
        return jsonify({"error": "Unauthorized"}), 401

    if "image" not in request.files:
        return jsonify({"error": "No image provided"}), 400

    img_bytes = request.files["image"].read()
    try:
        img = Image.open(BytesIO(img_bytes)).convert("RGB")
    except Exception:
        return jsonify({"error": "Invalid image"}), 400

    # When cv2/numpy are unavailable (Vercel), return basic result
    if not (_HAS_CV2 and _HAS_NUMPY):
        return jsonify({
            "face_detected": True,
            "face_count": 1,
            "tilt_angle": 0.0,
            "yaw_angle": 0.0,
            "pitch_angle": 0.0,
            "is_front_facing": True,
            "eyes_detected": False,
            "quality": "good",
            "warnings": [],
        })

    img_np = np.array(img)
    face = _analyze_face(img_np)

    result = {
        "face_detected": face is not None,
        "face_count": 1 if face else 0,
        "tilt_angle": 0.0,
        "yaw_angle": 0.0,
        "pitch_angle": 0.0,
        "is_front_facing": True,
        "eyes_detected": False,
        "quality": "unknown",
        "warnings": [],
    }

    if face is None:
        # Fallback: try OpenCV cascades (maybe an unusual image)
        gray = cv2.cvtColor(img_np, cv2.COLOR_RGB2GRAY)
        frontal = face_cascade.detectMultiScale(gray, 1.1, 5, minSize=(30, 30))
        profile = profile_cascade.detectMultiScale(gray, 1.1, 3, minSize=(30, 30))
        if len(profile) > 0 and len(frontal) == 0:
            result["warnings"].append("side_facing")
            result["is_front_facing"] = False
            result["quality"] = "poor"
        else:
            result["warnings"].append("no_face")
            result["quality"] = "poor"
        return jsonify(result)

    result["eyes_detected"] = True
    result["tilt_angle"] = face["roll"]
    result["yaw_angle"]  = face["yaw"]
    result["pitch_angle"] = face["pitch"]

    h, w = face["image_size"][1], face["image_size"][0]
    nose = face["nose"]
    result["face_box"] = {
        "x": round((nose[0] - face["eye_dist"]) / w, 3),
        "y": round(face["forehead"][1] / h, 3),
        "w": round(face["eye_dist"] * 2 / w, 3),
        "h": round((face["chin"][1] - face["forehead"][1]) / h, 3),
    }

    # ── Classify quality ──
    abs_yaw  = abs(face["yaw"])
    abs_roll = abs(face["roll"])

    if abs_yaw > _YAW_REJECT_THRESHOLD:
        result["is_front_facing"] = False
        result["warnings"].append("side_facing")
    elif abs_yaw > 10:
        result["warnings"].append("slight_angle")

    if abs_roll > 5:
        result["warnings"].append("face_tilted")

    if abs(face["pitch"]) > 15:
        result["warnings"].append("head_tilted_updown")

    # Low-res check (eyes too close ≈ small face)
    if face["eye_dist"] < 50:
        result["warnings"].append("low_resolution")

    if "side_facing" in result["warnings"]:
        result["quality"] = "poor"
    elif result["warnings"]:
        result["quality"] = "fair"
    else:
        result["quality"] = "good"

    return jsonify(result)


@app.route("/process", methods=["POST"])
def process():
    t_start = time.time()
    aid = session.get("account_id")
    if not aid:
        return {"error": "Unauthorized"}, 401

    requested_width = int(request.form.get("width", 600))
    # Maintain strict 4:5 aspect ratio at all resolutions (e.g. 600x750, 1200x1500)
    # This guarantees the composition and framing never shifts when zooming or resizing.
    passport_width = requested_width
    passport_height = int(requested_width * 1.25)
    border = int(request.form.get("border", 2))
    spacing = int(request.form.get("spacing", 10))
    bg_rgb = _parse_bg_rgb(request.form)
    margin_x, margin_y, horizontal_gap = 10, 10, 10
    a4_w, a4_h = 2480, 3508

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

    total_copies = sum(c for _, c in images_data)
    passport_images = []
    for idx, (img_bytes, copies) in enumerate(images_data):
        try:
            img = process_single_image(
                img_bytes, bg_rgb, passport_width, passport_height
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
    pages = []
    # Keep A4 sheet neutral; bg_rgb is only for each cutout's internal background.
    page_bg = (255, 255, 255)
    current_page = Image.new("RGB", (a4_w, a4_h), page_bg)
    x, y = margin_x, margin_y

    def new_page():
        nonlocal current_page, x, y
        pages.append(current_page)
        current_page = Image.new("RGB", (a4_w, a4_h), page_bg)
        x, y = margin_x, margin_y

    for passport_img, copies in passport_images:
        for _ in range(copies):
            if x + paste_w > a4_w - margin_x:
                x = margin_x
                y += paste_h + spacing
            if y + paste_h > a4_h - margin_y:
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


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
