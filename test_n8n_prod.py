# -*- coding: utf-8 -*-
"""Full e2e test against Vercel: Flask -> n8n -> callback -> PDF"""
import sys, time
sys.stdout.reconfigure(encoding='utf-8')

import requests
from io import BytesIO
from PIL import Image

base = 'https://photopro-bice.vercel.app'
s = requests.Session()

# Signup / Login
print("=== Authenticating ===")
r = s.post(f'{base}/auth/signup', data={
    'email': 'n8nprodtest@erys.com', 'password': 'password123', 'confirm': 'password123'
}, allow_redirects=False)
print(f"  Signup: {r.status_code}")
if r.status_code == 200:
    r = s.post(f'{base}/auth/login', data={
        'email': 'n8nprodtest@erys.com', 'password': 'password123'
    }, allow_redirects=False)
    print(f"  Login: {r.status_code}")

# Verify auth
r = s.get(f'{base}/', allow_redirects=False)
is_auth = r.status_code == 200
print(f"  Authenticated: {is_auth} (status={r.status_code})")
if not is_auth:
    print("  FAILED: Not authenticated. Exiting.")
    sys.exit(1)

# Create test image
img = Image.new('RGB', (400, 500), (180, 150, 130))
buf = BytesIO()
img.save(buf, format='PNG')

print("\n=== Creating n8n job ===")
r = s.post(f'{base}/api/job/create',
    files={'image_0': ('test.png', buf.getvalue(), 'image/png')},
    data={
        'template': 'passport', 'outfit': 'none',
        'bg_r': '255', 'bg_g': '255', 'bg_b': '255',
        'copies_0': '4', 'paper_size': '4x6',
        'spacing': '10', 'border': '2', 'pre_cropped': '1',
    })
print(f"  Status: {r.status_code}")
print(f"  Body: {r.text[:250]}")

if r.status_code == 202:
    job_id = r.json()['job_id']
    print(f"  Job ID: {job_id}")

    print("\n=== Polling for completion ===")
    final_data = None
    for i in range(40):
        time.sleep(3)
        sr = s.get(f'{base}/api/job/{job_id}/status')
        data = sr.json()
        status = data.get('status', '?')
        extra = ""
        if data.get('result_url'):
            extra = " | HAS RESULT URL"
        if data.get('error_message'):
            extra = f" | error: {data['error_message'][:80]}"
        print(f"  [{(i+1)*3:3d}s] {status}{extra}")
        if status in ('done', 'error'):
            final_data = data
            break

    if final_data and final_data['status'] == 'done':
        print(f"\n=== JOB DONE! Downloading PDF ===")
        dr = s.post(f'{base}/api/job/{job_id}/download')
        ct = dr.headers.get('Content-Type', '')
        sz = len(dr.content)
        print(f"  PDF: status={dr.status_code} type={ct} size={sz} bytes")
        if dr.status_code == 200 and 'pdf' in ct:
            with open('test_output.pdf', 'wb') as f:
                f.write(dr.content)
            print(f"  Saved: test_output.pdf")
            print("\n  >>> FULL END-TO-END TEST PASSED! <<<")
        else:
            print(f"  Body preview: {dr.text[:200]}")
            print("\n  >>> PDF download FAILED <<<")
    elif final_data and final_data['status'] == 'error':
        print(f"\n  >>> JOB ERROR: {final_data.get('error_message')} <<<")
    else:
        print(f"\n  >>> TIMEOUT ({(i+1)*3}s) <<<")
elif r.status_code == 503:
    print("\n  >>> N8N NOT ENABLED on Vercel <<<")
    print("  Add N8N_ENABLED=true in Vercel env vars and redeploy.")
else:
    print(f"\n  >>> Unexpected status {r.status_code} <<<")
