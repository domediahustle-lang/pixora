from flask import (
    Flask, request, render_template, make_response,
    session, redirect, url_for, jsonify,
)
from PIL import Image, ImageOps
from io import BytesIO
from dotenv import load_dotenv
from functools import wraps
import requests
import cloudinary
import cloudinary.uploader
import cloudinary.utils
import sqlite3
import uuid
import time
import os

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "dev-fallback-key-change-me")

REMOVE_BG_API_KEY = os.getenv("REMOVE_BG_API_KEY")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin")
IS_VERCEL = os.getenv("VERCEL", "") != ""
if IS_VERCEL:
    DB_PATH = "/tmp/instantphotos.db"
else:
    DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "instantphotos.db")

cloudinary.config(
    cloud_name=os.getenv("CLOUDINARY_CLOUD_NAME"),
    api_key=os.getenv("CLOUDINARY_API_KEY"),
    api_secret=os.getenv("CLOUDINARY_API_SECRET"),
)


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT UNIQUE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_active TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            total_jobs INTEGER DEFAULT 0,
            total_images INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_session_id TEXT NOT NULL,
            image_count INTEGER DEFAULT 0,
            total_copies INTEGER DEFAULT 0,
            status TEXT DEFAULT 'pending',
            error_message TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            processing_time_ms INTEGER DEFAULT 0
        );
    """)
    conn.commit()
    conn.close()


try:
    init_db()
except Exception:
    pass


# ---------------------------------------------------------------------------
# Session tracking middleware
# ---------------------------------------------------------------------------

@app.before_request
def track_user_session():
    if request.path.startswith("/static"):
        return
    if "user_session" not in session:
        session["user_session"] = str(uuid.uuid4())
    sid = session["user_session"]
    try:
        conn = get_db()
        existing = conn.execute(
            "SELECT id FROM users WHERE session_id = ?", (sid,)
        ).fetchone()
        if existing:
            conn.execute(
                "UPDATE users SET last_active = CURRENT_TIMESTAMP WHERE session_id = ?",
                (sid,),
            )
        else:
            conn.execute("INSERT INTO users (session_id) VALUES (?)", (sid,))
        conn.commit()
        conn.close()
    except Exception:
        pass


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
    return render_template("admin.html")


@app.route("/admin/api/stats")
@admin_required
def admin_stats():
    conn = get_db()
    total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    total_jobs = conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
    total_images = conn.execute(
        "SELECT COALESCE(SUM(image_count), 0) FROM jobs"
    ).fetchone()[0]
    successful = conn.execute(
        "SELECT COUNT(*) FROM jobs WHERE status = 'success'"
    ).fetchone()[0]
    success_rate = round((successful / total_jobs * 100) if total_jobs > 0 else 0, 1)
    jobs_today = conn.execute(
        "SELECT COUNT(*) FROM jobs WHERE DATE(created_at) = DATE('now')"
    ).fetchone()[0]
    daily_activity = conn.execute("""
        SELECT DATE(created_at) as day, COUNT(*) as count
        FROM jobs WHERE created_at >= DATE('now', '-30 days')
        GROUP BY DATE(created_at) ORDER BY day
    """).fetchall()
    users_list = conn.execute("""
        SELECT session_id, created_at, last_active, total_jobs, total_images
        FROM users ORDER BY last_active DESC LIMIT 200
    """).fetchall()
    conn.close()
    return jsonify({
        "total_users": total_users, "total_jobs": total_jobs,
        "total_images": total_images, "success_rate": success_rate,
        "jobs_today": jobs_today,
        "daily_activity": [{"day": r["day"], "count": r["count"]} for r in daily_activity],
        "users": [{"session_id": r["session_id"], "created_at": r["created_at"],
                    "last_active": r["last_active"], "total_jobs": r["total_jobs"],
                    "total_images": r["total_images"]} for r in users_list],
    })


@app.route("/admin/api/user/<session_id>/jobs")
@admin_required
def admin_user_jobs(session_id):
    conn = get_db()
    jobs = conn.execute("""
        SELECT id, image_count, total_copies, status, error_message,
               created_at, processing_time_ms
        FROM jobs WHERE user_session_id = ? ORDER BY created_at DESC LIMIT 100
    """, (session_id,)).fetchall()
    conn.close()
    return jsonify({"jobs": [{"id": r["id"], "image_count": r["image_count"],
        "total_copies": r["total_copies"], "status": r["status"],
        "error_message": r["error_message"], "created_at": r["created_at"],
        "processing_time_ms": r["processing_time_ms"]} for r in jobs]})


# ---------------------------------------------------------------------------
# Public routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


def process_single_image(input_image_bytes):
    response = requests.post(
        "https://api.remove.bg/v1.0/removebg",
        files={"image_file": input_image_bytes},
        data={"size": "auto"},
        headers={"X-Api-Key": REMOVE_BG_API_KEY},
    )
    if response.status_code != 200:
        try:
            error_info = response.json()
            if error_info.get("errors"):
                error_code = error_info["errors"][0].get("code", "unknown_error")
                raise ValueError(f"bg_removal_failed:{error_code}:{response.status_code}")
        except ValueError:
            raise
        except Exception:
            pass
        raise ValueError(f"bg_removal_failed:unknown:{response.status_code}")

    bg_removed = BytesIO(response.content)
    img = Image.open(bg_removed)
    if img.mode in ("RGBA", "LA"):
        background = Image.new("RGB", img.size, (255, 255, 255))
        background.paste(img, mask=img.split()[-1])
        processed_img = background
    else:
        processed_img = img.convert("RGB")

    buffer = BytesIO()
    processed_img.save(buffer, format="PNG")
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
    img = Image.open(BytesIO(enhanced_img_data))
    if img.mode in ("RGBA", "LA"):
        background = Image.new("RGB", img.size, (255, 255, 255))
        background.paste(img, mask=img.split()[-1])
        passport_img = background
    else:
        passport_img = img.convert("RGB")
    return passport_img


def log_job(sid, image_count, total_copies, status, error_message, elapsed_ms):
    try:
        conn = get_db()
        conn.execute(
            "INSERT INTO jobs (user_session_id, image_count, total_copies, status, error_message, processing_time_ms) VALUES (?, ?, ?, ?, ?, ?)",
            (sid, image_count, total_copies, status, error_message, elapsed_ms),
        )
        if status == "success":
            conn.execute(
                "UPDATE users SET total_jobs = total_jobs + 1, total_images = total_images + ? WHERE session_id = ?",
                (image_count, sid),
            )
        conn.commit()
        conn.close()
    except Exception:
        pass


@app.route("/process", methods=["POST"])
def process():
    t_start = time.time()
    sid = session.get("user_session", "unknown")
    passport_width = int(request.form.get("width", 390))
    passport_height = int(request.form.get("height", 480))
    border = int(request.form.get("border", 2))
    spacing = int(request.form.get("spacing", 10))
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
            img = process_single_image(img_bytes)
            img = img.resize((passport_width, passport_height), Image.LANCZOS)
            img = ImageOps.expand(img, border=border, fill="black")
            passport_images.append((img, copies))
        except Exception as e:
            err_str = str(e)
            elapsed_ms = int((time.time() - t_start) * 1000)
            if "410" in err_str or "face" in err_str.lower():
                log_job(sid, len(images_data), total_copies, "error", "face_detection_failed", elapsed_ms)
                return {"error": "face_detection_failed"}, 410
            elif "429" in err_str or "quota" in err_str.lower() or "credit" in err_str.lower():
                log_job(sid, len(images_data), total_copies, "error", "quota_exceeded", elapsed_ms)
                return {"error": "quota_exceeded"}, 429
            else:
                log_job(sid, len(images_data), total_copies, "error", err_str, elapsed_ms)
                return {"error": f"{e.__class__.__name__}: {err_str}"}, 500

    paste_w = passport_width + 2 * border
    paste_h = passport_height + 2 * border
    pages = []
    current_page = Image.new("RGB", (a4_w, a4_h), "white")
    x, y = margin_x, margin_y

    def new_page():
        nonlocal current_page, x, y
        pages.append(current_page)
        current_page = Image.new("RGB", (a4_w, a4_h), "white")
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
        pages[0].save(output, format="PDF", dpi=(300, 300), save_all=True, append_images=pages[1:])
    output.seek(0)

    elapsed_ms = int((time.time() - t_start) * 1000)
    log_job(sid, len(images_data), total_copies, "success", None, elapsed_ms)

    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "application/pdf"
    response.headers["Content-Disposition"] = "attachment; filename=passport-sheet.pdf"
    return response


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
