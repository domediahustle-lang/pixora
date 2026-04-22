# -*- coding: utf-8 -*-
import sys; sys.stdout.reconfigure(encoding='utf-8')
import requests
from io import BytesIO
from PIL import Image

img = Image.new('RGB', (100, 100), (180, 150, 130))
buf = BytesIO()
img.save(buf, format='PNG')
buf.seek(0)

r = requests.post('https://api.remove.bg/v1.0/removebg',
    files={'image_file': ('test.png', buf.getvalue(), 'image/png')},
    data={'size': 'auto'},
    headers={'X-Api-Key': 'EkpKPPKwjxUWauco3uiuhDJS'})

print(f"Status: {r.status_code}")
ct = r.headers.get('Content-Type', '')
print(f"Content-Type: {ct}")
if r.status_code == 200:
    print(f"Success! Image size: {len(r.content)} bytes")
    cred = r.headers.get('X-Credits-Remaining', 'unknown')
    print(f"Credits remaining: {cred}")
else:
    print(f"Error: {r.text[:300]}")
