"""
Test biometric framing on HALF-BODY portrait (like user's shirt+tie photo).
Simulates: face at 15-20% of image height, half_body classification.
Uses the EXACT same math as _calcPassportCrop in index.html.
"""
import sys, os
from PIL import Image, ImageDraw

img_path = sys.argv[1] if len(sys.argv) > 1 else "test_images/half_body_portrait.jpg"
print(f"Loading: {img_path}")
img = Image.open(img_path).convert("RGB")
iW, iH = img.size
print(f"Image size: {iW}x{iH}")

# -- HALF-BODY face estimation --
# For half-body (shirt+tie visible, belt area), face is in upper portion
# Face bbox: roughly centered, face ~18% of image height, starting ~5% from top
faceW_est = iW * 0.30
faceH_est = iH * 0.18
fL = (iW - faceW_est) / 2
fT = iH * 0.05
fR = fL + faceW_est
fB = fT + faceH_est

faceH = fB - fT
faceCX = (fL + fR) / 2
inputType = "half_body" if (faceH / iH) <= 0.40 and (faceH / iH) > 0.15 else "full_body"
print(f"Face bbox: [{fL:.0f}, {fT:.0f}, {fR:.0f}, {fB:.0f}], faceH={faceH:.0f} ({faceH/iH*100:.0f}% of image)")
print(f"Input type: {inputType}")

# Eye position
eyeY = fT + faceH * 0.38

# HEAD HEIGHT ESTIMATION (same as new code)
topOfHead = fT - faceH * 0.22
chinY     = fB + faceH * 0.10
headH     = max(1, chinY - topOfHead)
print(f"Head: top={topOfHead:.0f} chin={chinY:.0f} headH={headH:.0f} eyeY={eyeY:.0f}")

# US PASSPORT BIOMETRIC PARAMETERS (matching latest code)
TARGET_HEAD_RATIO = 0.50
MIN_HEAD_RATIO    = 0.50
MAX_HEAD_RATIO    = 0.69
TARGET_EYE_TOP    = 0.375
MIN_EYE_TOP       = 0.314
MAX_EYE_TOP       = 0.451

# SCALE-FIRST crop calculation
cropH = headH / TARGET_HEAD_RATIO
cropTop = eyeY - TARGET_EYE_TOP * cropH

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

# Eye position validation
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
cropW = cropH * 1.0
cropLeft = faceCX - cropW / 2

finalX = cropLeft
finalY = cropTop
finalW = max(cropW, 40)
finalH = max(cropH, 40)

# Horizontal clamping — keep crop inside image bounds
if finalW <= iW:
    if finalX < 0: finalX = 0
    if finalX + finalW > iW: finalX = iW - finalW
else:
    finalX = (iW - finalW) / 2

# Vertical bounds — limit off-canvas
if finalY < -finalH * 0.15: finalY = -finalH * 0.15
if finalY + finalH > iH + finalH * 0.15: finalY = iH - finalH * 0.85

actualRatio = headH / finalH
eyeFromTop = (eyeY - finalY) / finalH

print(f"\n=== BIOMETRIC RESULTS ===")
print(f"Head ratio: {actualRatio*100:.1f}% (legal: 50-69%)")
print(f"Eye from top: {eyeFromTop*100:.1f}% (legal: 31.4-45.1%)")
print(f"Crop box: x={finalX:.0f} y={finalY:.0f} w={finalW:.0f} h={finalH:.0f}")
print(f"Below chin: {(1 - (chinY-finalY)/finalH)*100:.1f}% of frame for upper chest")

# RENDER
FRAME_W, FRAME_H = 600, 600
scale = FRAME_H / finalH
new_w = max(1, int(iW * scale))
new_h = max(1, int(iH * scale))

resized = img.resize((new_w, new_h), Image.LANCZOS)
paste_x = int(FRAME_W / 2.0 - faceCX * scale)
paste_y = int(-finalY * scale)

frame = Image.new("RGB", (FRAME_W, FRAME_H), (255, 255, 255))
frame.paste(resized, (paste_x, paste_y))

# Annotate
annotated = frame.copy()
draw = ImageDraw.Draw(annotated)

eye_line_y = int(eyeFromTop * FRAME_H)
draw.line([(0, eye_line_y), (FRAME_W, eye_line_y)], fill=(100, 200, 255), width=2)
draw.text((10, eye_line_y + 4), f"Eyes: {eyeFromTop*100:.0f}% from top", fill=(100, 200, 255))

crown_line_y = int((topOfHead - finalY) / finalH * FRAME_H)
if 0 <= crown_line_y < FRAME_H:
    draw.line([(0, crown_line_y), (FRAME_W, crown_line_y)], fill=(255, 180, 100), width=1)
    draw.text((10, crown_line_y - 16), "Crown", fill=(255, 180, 100))

chin_line_y = int((chinY - finalY) / finalH * FRAME_H)
if 0 <= chin_line_y < FRAME_H:
    draw.line([(0, chin_line_y), (FRAME_W, chin_line_y)], fill=(255, 180, 100), width=1)
    draw.text((10, chin_line_y + 4), "Chin", fill=(255, 180, 100))

draw.text((10, FRAME_H - 40), f"Head: {actualRatio*100:.0f}% | Eyes: {eyeFromTop*100:.0f}% from top", fill=(255, 255, 0))
draw.text((10, FRAME_H - 20), f"US Passport (50-69%) | {inputType}", fill=(100, 255, 100))

# Save
out_clean = os.path.join("test_images", "halfbody_clean.png")
out_anno  = os.path.join("test_images", "halfbody_annotated.png")
frame.save(out_clean)
annotated.save(out_anno)

# Comparison
comp_w = iW + FRAME_W + 20
comp_h = max(iH, FRAME_H)
comp = Image.new("RGB", (comp_w, comp_h), (40, 40, 40))
comp.paste(img, (0, (comp_h - iH) // 2))
comp.paste(annotated, (iW + 20, (comp_h - FRAME_H) // 2))
comp.save(os.path.join("test_images", "halfbody_comparison.png"))

print(f"\nSaved: halfbody_clean.png, halfbody_annotated.png, halfbody_comparison.png")
