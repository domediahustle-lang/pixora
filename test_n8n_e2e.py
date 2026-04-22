# -*- coding: utf-8 -*-
"""Full end-to-end test: Flask -> n8n webhook -> poll -> download PDF"""
import sys, time
sys.stdout.reconfigure(encoding='utf-8')

import requests
from io import BytesIO
from PIL import Image

base = 'http://127.0.0.1:5000'
s = requests.Session()

# Login / signup
r = s.post(f'{base}/auth/signup', data={
    'email': 'fulltest2@erys.com', 'password': 'password123', 'confirm': 'password123'
}, allow_redirects=False)
if r.status_code == 200:
    s.post(f'{base}/auth/login', data={
        'email': 'fulltest2@erys.com', 'password': 'password123'
    }, allow_redirects=False)
print("Authenticated")

# Create a test image (simple colored rectangle)
img = Image.new('RGB', (400, 500), (180, 140, 120))
buf = BytesIO()
img.save(buf, format='PNG')

print("\n=== Creating n8n job (outfit=none) ===")
r = s.post(f'{base}/api/job/create',
    files={'image_0': ('test.png', buf.getvalue(), 'image/png')},
    data={
        'template': 'passport', 'outfit': 'none',
        'bg_r': '255', 'bg_g': '255', 'bg_b': '255',
        'copies_0': '6', 'paper_size': '4x6',
        'spacing': '10', 'border': '2', 'pre_cropped': '0',
    })
print(f"  Response: {r.status_code}")
body = r.text[:300]
print(f"  Body: {body}")

if r.status_code == 202:
    job_id = r.json()['job_id']
    print(f"  Job ID: {job_id}")

    # Poll for completion
    print("\n=== Polling for status ===")
    final_data = None
    for i in range(24):
        time.sleep(3)
        sr = s.get(f'{base}/api/job/{job_id}/status')
        data = sr.json()
        status = data.get('status', '?')
        msg = ""
        if data.get('result_url'):
            msg = " | result_url=YES"
        if data.get('error_message'):
            msg = f" | error={data['error_message'][:80]}"
        print(f"  Poll {i+1:2d} ({(i+1)*3:3d}s): {status}{msg}")

        if status in ('done', 'error'):
            final_data = data
            break

    if final_data and final_data['status'] == 'done':
        print(f"\n=== Job DONE! Downloading PDF ===")
        print(f"  Result URL: {final_data['result_url'][:80]}...")
        dr = s.post(f'{base}/api/job/{job_id}/download')
        ct = dr.headers.get('Content-Type', '')
        print(f"  PDF: status={dr.status_code} type={ct} size={len(dr.content)} bytes")
        if dr.status_code == 200 and 'pdf' in ct:
            print("\n  >>> FULL END-TO-END TEST PASSED! <<<")
        else:
            print("\n  >>> PDF download failed <<<")
    elif final_data and final_data['status'] == 'error':
        print(f"\n  >>> Job FAILED: {final_data.get('error_message', 'unknown')} <<<")
    else:
        print("\n  >>> TIMEOUT: Job did not complete in 72 seconds <<<")
else:
    print(f"\n  >>> Job creation failed: {r.status_code} <<<")
