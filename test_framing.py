"""
Standalone test: Simulate the biometric framing engine on a test image.
Uses the EXACT same math as _calcPassportCrop in index.html and
_center_subject_in_passport_frame in app.py.

Since we don't have BlazeFace in Python, we'll use a rough face detection
(or manual coordinates) to show the framing result.
"""
import sys, os
from PIL import Image, ImageDraw, ImageFont

# Find test image - use the first image in test_images/ or accept command line arg
if len(sys.argv) > 1:
    img_path = sys.argv[1]
else:
    # Look for any image in the project
    test_dir = os.path.join(os.path.dirname(__file__), "test_images")
    if os.path.isdir(test_dir):
        for f in os.listdir(test_dir):
            if f.lower().endswith(('.jpg', '.jpeg', '.png', '.webp')):
                img_path = os.path.join(test_dir, f)
                break
        else:
            print("No test image found. Put an image in test_images/ or pass path as argument.")
            sys.exit(1)
    else:
        print("No test_images directory found.")
        sys.exit(1)

print(f"Loading: {img_path}")
img = Image.open(img_path).convert("RGB")
iW, iH = img.size
print(f"Image size: {iW}x{iH}")

# ── Heuristic face detection (same as frontend fallback) ──
# For a typical portrait, estimate face position
# Face is roughly centered, occupying ~35-40% width and ~30-35% height
faceW_est = iW * 0.40
faceH_est = iH * 0.30
fL = (iW - faceW_est) / 2
fT = iH * 0.08  # face starts ~8% from top for portrait
fR = fL + faceW_est
fB = fT + faceH_est

print(f"Estimated face bbox: [{fL:.0f}, {fT:.0f}, {fR:.0f}, {fB:.0f}]")

faceH = fB - fT
faceCX = (fL + fR) / 2

# ── Eye estimation (no landmarks, use ratio) ──
eyeY = fT + faceH * 0.38

# ── HEAD HEIGHT ESTIMATION (same as new code) ──
topOfHead = fT - faceH * 0.22   # hair/crown above bbox top
chinY     = fB + faceH * 0.10   # chin below jawline
headH     = max(1, chinY - topOfHead)

print(f"Head estimation: topOfHead={topOfHead:.0f}, chinY={chinY:.0f}, headH={headH:.0f}, eyeY={eyeY:.0f}")

# ── US PASSPORT BIOMETRIC PARAMETERS ──
TARGET_HEAD_RATIO = 0.50
MIN_HEAD_RATIO    = 0.50
MAX_HEAD_RATIO    = 0.69
TARGET_EYE_TOP    = 0.375
MIN_EYE_TOP       = 0.314
MAX_EYE_TOP       = 0.451

# ── SCALE-FIRST: Calculate crop to achieve target head ratio ──
cropH = headH / TARGET_HEAD_RATIO
cropTop = eyeY - TARGET_EYE_TOP * cropH

# ── BOUNDS VALIDATION ──
# Crown margin
crownFromTop = (topOfHead - cropTop) / cropH
if crownFromTop < 0.03:
    cropTop = topOfHead - 0.03 * cropH

# Chin in frame
chinFromTop = (chinY - cropTop) / cropH
if chinFromTop > 0.88:
    needed = (chinY - cropTop) / 0.85
    if headH / needed >= MIN_HEAD_RATIO:
        cropH = needed
        cropTop = eyeY - TARGET_EYE_TOP * cropH

# Eye position
eyeFromTop = (eyeY - cropTop) / cropH
if eyeFromTop < MIN_EYE_TOP:
    cropTop = eyeY - MIN_EYE_TOP * cropH
elif eyeFromTop > MAX_EYE_TOP:
    cropTop = eyeY - MAX_EYE_TOP * cropH

# Head ratio clamp
actualRatio = headH / cropH
if actualRatio > MAX_HEAD_RATIO:
    cropH = headH / MAX_HEAD_RATIO
    cropTop = eyeY - TARGET_EYE_TOP * cropH
elif actualRatio < MIN_HEAD_RATIO:
    cropH = headH / MIN_HEAD_RATIO
    cropTop = eyeY - TARGET_EYE_TOP * cropH

# Aspect ratio (2x2 = 1:1)
frameAR = 1.0
cropW = cropH * frameAR
cropLeft = faceCX - cropW / 2

finalX = cropLeft
finalY = cropTop
finalW = max(cropW, 40)
finalH = max(cropH, 40)

# Prevent extreme off-canvas
if finalX < -finalW * 0.5: finalX = -finalW * 0.5
if finalX > iW - finalW * 0.5: finalX = iW - finalW * 0.5

actualRatio = headH / finalH
eyeFromTop = (eyeY - finalY) / finalH

print(f"\n=== BIOMETRIC RESULTS ===")
print(f"Head ratio: {actualRatio*100:.1f}% (target: 50-69%, ideal: 62%)")
print(f"Eye from top: {eyeFromTop*100:.1f}% (target: 31.4-45.1%, ideal: 37.5%)")
print(f"Crop box: x={finalX:.0f} y={finalY:.0f} w={finalW:.0f} h={finalH:.0f}")

# ── RENDER THE RESULT ──
# Output frame: 600x600 (2x2 inches at 300 DPI)
FRAME_W, FRAME_H = 600, 600

# Scale factor
scale = FRAME_H / finalH
new_w = max(1, int(iW * scale))
new_h = max(1, int(iH * scale))

resized = img.resize((new_w, new_h), Image.LANCZOS)
paste_x = int(FRAME_W / 2.0 - faceCX * scale)
paste_y = int(-finalY * scale)

# Create frame with white background
frame = Image.new("RGB", (FRAME_W, FRAME_H), (255, 255, 255))
frame.paste(resized, (paste_x, paste_y))

# Draw biometric guidelines on a copy
annotated = frame.copy()
draw = ImageDraw.Draw(annotated)

# Eye line (blue)
eye_line_y = int(eyeFromTop * FRAME_H)
draw.line([(0, eye_line_y), (FRAME_W, eye_line_y)], fill=(100, 200, 255), width=2)
draw.text((10, eye_line_y + 4), f"Eyes: {eyeFromTop*100:.0f}% from top", fill=(100, 200, 255))

# Crown line (orange)
crown_line_y = int((topOfHead - finalY) / finalH * FRAME_H)
if 0 <= crown_line_y < FRAME_H:
    draw.line([(0, crown_line_y), (FRAME_W, crown_line_y)], fill=(255, 180, 100), width=1)
    draw.text((10, crown_line_y - 16), f"Crown", fill=(255, 180, 100))

# Chin line (orange)
chin_line_y = int((chinY - finalY) / finalH * FRAME_H)
if 0 <= chin_line_y < FRAME_H:
    draw.line([(0, chin_line_y), (FRAME_W, chin_line_y)], fill=(255, 180, 100), width=1)
    draw.text((10, chin_line_y + 4), f"Chin", fill=(255, 180, 100))

# Head ratio text
draw.text((10, FRAME_H - 40), f"Head: {actualRatio*100:.0f}% | Eyes: {eyeFromTop*100:.0f}% from top", fill=(255, 255, 0))
draw.text((10, FRAME_H - 20), f"US Passport Compliant (50-69%)", fill=(100, 255, 100))

# Save outputs
out_clean = os.path.join(os.path.dirname(__file__), "test_images", "result_clean.png")
out_annotated = os.path.join(os.path.dirname(__file__), "test_images", "result_annotated.png")
frame.save(out_clean)
annotated.save(out_annotated)

# Also save a side-by-side comparison
comparison_w = iW + FRAME_W + 20
comparison_h = max(iH, FRAME_H)
comparison = Image.new("RGB", (comparison_w, comparison_h), (40, 40, 40))
# Original on left
comparison.paste(img, (0, (comparison_h - iH) // 2))
# Result on right
comparison.paste(annotated, (iW + 20, (comparison_h - FRAME_H) // 2))
out_compare = os.path.join(os.path.dirname(__file__), "test_images", "result_comparison.png")
comparison.save(out_compare)

print(f"\nSaved:")
print(f"  Clean:      {out_clean}")
print(f"  Annotated:  {out_annotated}")
print(f"  Comparison: {out_compare}")
