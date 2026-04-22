# -*- coding: utf-8 -*-
"""Test the n8n async API endpoints locally."""
import sys, os
sys.stdout.reconfigure(encoding='utf-8')

import requests, json
from io import BytesIO
from PIL import Image

base = 'http://127.0.0.1:5000'
s = requests.Session()
passed = 0
failed = 0

def check(name, condition, detail=""):
    global passed, failed
    if condition:
        passed += 1
        print(f"  PASS: {name} {detail}")
    else:
        failed += 1
        print(f"  FAIL: {name} {detail}")

print("=" * 60)
print("TEST 1: Auth guard on n8n endpoints")
print("=" * 60)

# No auth should redirect (302)
r = s.post(f'{base}/api/job/create', allow_redirects=False)
check("No-auth create -> redirect", r.status_code in (302, 401), f"status={r.status_code}")

r = s.get(f'{base}/api/job/fake/status', allow_redirects=False)
check("No-auth status -> redirect", r.status_code in (302, 401), f"status={r.status_code}")

# Callback does NOT need session (uses secret header)
r = requests.post(f'{base}/api/job/test-id/complete',
    json={"status": "error", "error_message": "test", "callback_secret": "photopro-n8n-secret-change-me"})
check("Callback without session works", r.status_code == 200, f"status={r.status_code}")

print()
print("=" * 60)
print("TEST 2: Sign up / Login and test with N8N_ENABLED=false")
print("=" * 60)

# Try signup first, if user exists, login instead
email = 'n8ntest2@erys.com'
password = 'password123'

r = s.post(f'{base}/auth/signup', data={
    'email': email, 'password': password, 'confirm': password,
}, allow_redirects=False)

if r.status_code == 200:
    # User may already exist, try login
    r = s.post(f'{base}/auth/login', data={
        'email': email, 'password': password,
    }, allow_redirects=False)
    check("Login (existing user)", r.status_code == 302, f"status={r.status_code}")
else:
    check("Signup (new user)", r.status_code == 302, f"status={r.status_code}")

# Verify we're authenticated - visit home page
r = s.get(f'{base}/', allow_redirects=False)
check("Authenticated (home=200)", r.status_code == 200, f"status={r.status_code}")

# Create a test image
img = Image.new('RGB', (200, 200), (128, 128, 128))
buf = BytesIO()
img.save(buf, format='PNG')
buf.seek(0)

r = s.post(f'{base}/api/job/create',
    files={'image_0': ('test.png', buf.getvalue(), 'image/png')},
    data={'template': 'passport', 'outfit': 'none'})
check("Create job (n8n off) -> 503", r.status_code == 503,
      f"status={r.status_code} body={r.text[:120]}")

# Status for non-existent job
r = s.get(f'{base}/api/job/nonexistent-uuid/status')
check("Status (fake job) -> 404", r.status_code == 404,
      f"status={r.status_code} body={r.text[:120]}")

print()
print("=" * 60)
print("TEST 3: Simulate full n8n async flow")
print("=" * 60)

# Manually insert a job into the DB
import sqlite3
db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'instantphotos.db')
conn = sqlite3.connect(db_path)
conn.row_factory = sqlite3.Row

# Get the test user's account_id
row = conn.execute(f"SELECT id FROM accounts WHERE email=?", (email,)).fetchone()
if not row:
    print("  SKIP: Could not find test account in DB")
else:
    aid = row['id']
    test_job_id = "test-job-aaa-bbb-ccc"

    # Clean up any previous test
    conn.execute("DELETE FROM n8n_jobs WHERE id=?", (test_job_id,))

    # Insert a test job (status=processing)
    conn.execute("""INSERT INTO n8n_jobs
        (id, account_id, status, input_url, outfit, bg_r, bg_g, bg_b,
         template, frame_w, frame_h, pre_cropped, copies, paper_size, spacing, border_px)
        VALUES (?, ?, 'processing', 'https://res.cloudinary.com/demo/image/upload/sample.jpg', 'none',
                255, 255, 255, 'passport', 600, 750, 0, 6, '4x6', 10, 2)""",
        (test_job_id, aid))
    conn.commit()
    print(f"  Inserted test job: {test_job_id} (account_id={aid})")

    # 3a. Poll status - should be 'processing'
    r = s.get(f'{base}/api/job/{test_job_id}/status')
    check("Poll status = processing", r.status_code == 200 and r.json()['status'] == 'processing',
          f"status={r.status_code} body={r.text[:100]}")

    # 3b. Simulate n8n callback - mark job as done
    test_result_url = "https://res.cloudinary.com/demo/image/upload/sample.jpg"
    r = requests.post(f'{base}/api/job/{test_job_id}/complete',
        json={
            "status": "done",
            "result_url": test_result_url,
            "callback_secret": "photopro-n8n-secret-change-me"
        })
    check("n8n callback -> done", r.status_code == 200 and r.json().get('ok') == True,
          f"status={r.status_code} body={r.text[:100]}")

    # 3c. Poll status again - should now be 'done' with result_url
    r = s.get(f'{base}/api/job/{test_job_id}/status')
    data = r.json()
    check("Poll status = done + url",
          data['status'] == 'done' and data['result_url'] == test_result_url,
          f"status={data['status']} has_url={'yes' if data.get('result_url') else 'no'}")

    # 3d. Download PDF sheet from the result
    print("  Downloading PDF sheet (may take a moment)...")
    r = s.post(f'{base}/api/job/{test_job_id}/download')
    ct = r.headers.get('Content-Type', '')
    check("Download PDF sheet",
          r.status_code == 200 and 'pdf' in ct,
          f"status={r.status_code} type={ct} size={len(r.content)} bytes")

    # Clean up
    conn.execute("DELETE FROM n8n_jobs WHERE id=?", (test_job_id,))
    conn.commit()
    print(f"  Cleaned up test job")

conn.close()

print()
print("=" * 60)
print("TEST 4: Callback auth (bad secret rejected)")
print("=" * 60)

r = requests.post(f'{base}/api/job/test-id/complete',
    json={"status": "done", "result_url": "https://example.com/x.png",
          "callback_secret": "wrong-secret"})
check("Bad secret -> 403", r.status_code == 403, f"status={r.status_code}")

r = requests.post(f'{base}/api/job/test-id/complete',
    json={"status": "done", "result_url": "https://example.com/x.png"})
check("No secret -> 403", r.status_code == 403, f"status={r.status_code}")

print()
print("=" * 60)
if failed == 0:
    print(f"ALL {passed} TESTS PASSED!")
else:
    print(f"RESULTS: {passed} passed, {failed} failed")
print("=" * 60)
