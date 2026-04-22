# -*- coding: utf-8 -*-
import sys; sys.stdout.reconfigure(encoding='utf-8')
import requests

base = 'https://photopro-bice.vercel.app'

# Test basic connectivity
r = requests.get(base + '/', allow_redirects=False)
print(f"GET /: status={r.status_code}")

# Test new endpoints (no auth - should redirect)
r = requests.post(base + '/api/job/create', allow_redirects=False)
print(f"POST /api/job/create (no auth): status={r.status_code}")

r = requests.get(base + '/api/job/test123/status', allow_redirects=False)
print(f"GET /api/job/test/status (no auth): status={r.status_code}")

# Callback endpoint bypasses auth - uses secret
r = requests.post(base + '/api/job/test123/complete',
    json={"status": "error", "error_message": "connectivity test", 
          "callback_secret": "photopro-n8n-secret-change-me"})
print(f"POST /api/job/test/complete: status={r.status_code} body={r.text[:150]}")

# Bad secret should be rejected
r = requests.post(base + '/api/job/test123/complete',
    json={"status": "done", "result_url": "x", "callback_secret": "wrong"})
print(f"POST /api/job/test/complete (bad secret): status={r.status_code}")
