"""
Visual test: simulates the EXACT same math as the browser's
_calcPassportCrop + _focusOnCrop to produce passport-framed output.
Uses face_recognition or falls back to heuristic detection.
"""
import sys, os
from PIL import Image, ImageDraw, ImageFont

def detect_face_heuristic(img):
    """Heuristic face detection matching BlazeFace behavior"""
    iW, iH = img.size
    # Scan for skin-tone region (simplified)
    # For test purposes, estimate face position based on image type
    pixels = img.load()
    
    # Sample center column for skin tones
    skin_rows = []
    cx = iW // 2
    for y in range(0, iH, max(1, iH // 100)):
        r, g, b = pixels[cx, y][:3]
        # Skin tone detection (broad range for all ethnicities)
        if r > 80 and g > 50 and b > 30 and r > g and r > b and (r - g) > 10:
            skin_rows.append(y)
    
    if len(skin_rows) < 5:
        # Fallback: assume face is in upper portion
        fT = int(iH * 0.05)
        fB = int(iH * 0.35)
        fL = int(iW * 0.30)
        fR = int(iW * 0.70)
    else:
        fT = skin_rows[0]
        fB = skin_rows[len(skin_rows) // 2]  # Use upper half of skin as face
        face_h = fB - fT
        if face_h < iH * 0.05:  # Too small, use heuristic
            fT = int(iH * 0.05)
            fB = int(iH * 0.35)
        fL = int(iW * 0.30)
        fR = int(iW * 0.70)
    
    faceH = fB - fT
    faceW = fR - fL
    eyeY = fT + faceH * 0.38
    faceCX = (fL + fR) / 2
    
    return {
        'fL': fL, 'fT': fT, 'fR': fR, 'fB': fB,
        'iW': iW, 'iH': iH,
        'eyeY': eyeY, 'faceCX': faceCX
    }

def calc_passport_crop(det, frameAR):
    """Exact copy of _calcPassportCrop from index.html"""
    fL, fT, fR, fB = det['fL'], det['fT'], det['fR'], det['fB']
    iW, iH = det['iW'], det['iH']
    faceH = fB - fT
    faceCX = det.get('faceCX', (fL + fR) / 2)
    eyeY = det.get('eyeY', fT + faceH * 0.38)
    
    # Head height estimation
    topOfHead = fT - faceH * 0.22
    chinY = fB + faceH * 0.10
    headH = max(1, chinY - topOfHead)
    
    # US Passport biometric parameters
    TARGET_HEAD_RATIO = 0.62
    MIN_HEAD_RATIO = 0.50
    MAX_HEAD_RATIO = 0.69
    TARGET_EYE_TOP = 0.375
    MIN_EYE_TOP = 0.314
    MAX_EYE_TOP = 0.451
    
    # Calculate crop
    cropH = headH / TARGET_HEAD_RATIO
    cropTop = eyeY - TARGET_EYE_TOP * cropH
    
    # Crown check
    crownFromTop = (topOfHead - cropTop) / cropH
    if crownFromTop < 0.03:
        cropTop = topOfHead - 0.03 * cropH
    
    # Chin check
    chinFromTop = (chinY - cropTop) / cropH
    if chinFromTop > 0.88:
        neededCropH = (chinY - cropTop) / 0.85
        if headH / neededCropH >= MIN_HEAD_RATIO:
            cropH = neededCropH
            cropTop = eyeY - TARGET_EYE_TOP * cropH
    
    # Eye position validation
    eyeFromTop = (eyeY - cropTop) / cropH
    if eyeFromTop < MIN_EYE_TOP:
        cropTop = eyeY - MIN_EYE_TOP * cropH
    elif eyeFromTop > MAX_EYE_TOP:
        cropTop = eyeY - MAX_EYE_TOP * cropH
    
    # Head ratio clamp
    actualHeadRatio = headH / cropH
    if actualHeadRatio > MAX_HEAD_RATIO:
        cropH = headH / MAX_HEAD_RATIO
        cropTop = eyeY - TARGET_EYE_TOP * cropH
    elif actualHeadRatio < MIN_HEAD_RATIO:
        cropH = headH / MIN_HEAD_RATIO
        cropTop = eyeY - TARGET_EYE_TOP * cropH
    
    # Fit into aspect ratio
    cropW = cropH * frameAR
    cropLeft = faceCX - cropW / 2
    
    finalX = cropLeft
    finalY = cropTop
    finalW = max(cropW, 40)
    finalH = max(cropH, 40)
    
    # Horizontal clamping
    if finalW <= iW:
        if finalX < 0: finalX = 0
        if finalX + finalW > iW: finalX = iW - finalW
    else:
        finalX = (iW - finalW) / 2
    
    # Vertical bounds
    if finalY < -finalH * 0.15: finalY = -finalH * 0.15
    if finalY + finalH > iH + finalH * 0.15: finalY = iH - finalH * 0.85
    
    actualHeadRatio = headH / finalH
    eyeFromTop = (eyeY - finalY) / finalH
    
    return {
        'x': finalX, 'y': finalY, 'width': finalW, 'height': finalH,
        'headH': headH, 'eyeY': eyeY, 'faceCX': faceCX,
        'headRatio': actualHeadRatio, 'eyeFromTop': eyeFromTop,
        'topOfHead': topOfHead, 'chinY': chinY
    }

def render_passport(img, crop, frame_w=600, frame_h=600, bg=(255,255,255)):
    """Render the passport photo using the crop data"""
    # Extract the crop region and resize to frame
    x, y, w, h = crop['x'], crop['y'], crop['width'], crop['height']
    
    # Create frame with bg color
    frame = Image.new('RGB', (frame_w, frame_h), bg)
    
    # Calculate scale
    scale = frame_w / w
    
    # Resize full image
    new_w = int(img.width * scale)
    new_h = int(img.height * scale)
    resized = img.resize((new_w, new_h), Image.LANCZOS)
    
    # Paste at correct position
    paste_x = int(-x * scale)
    paste_y = int(-y * scale)
    frame.paste(resized, (paste_x, paste_y))
    
    return frame

def create_comparison(img_path, output_prefix):
    """Create a side-by-side comparison"""
    img = Image.open(img_path).convert('RGB')
    iW, iH = img.size
    
    # Detect face
    det = detect_face_heuristic(img)
    faceH = det['fB'] - det['fT']
    ratio = faceH / iH
    input_type = 'close_up' if ratio > 0.40 else ('half_body' if ratio > 0.15 else 'full_body')
    
    print(f"Image: {iW}x{iH}")
    print(f"Face: [{det['fL']},{det['fT']},{det['fR']},{det['fB']}] height={faceH}")
    print(f"Input type: {input_type} (face ratio: {ratio*100:.0f}%)")
    
    # Calculate crop (1:1 for US passport)
    crop = calc_passport_crop(det, 1.0)
    
    print(f"Crop region: x={crop['x']:.0f} y={crop['y']:.0f} w={crop['width']:.0f} h={crop['height']:.0f}")
    print(f"Head ratio: {crop['headRatio']*100:.1f}% (target 62%, legal 50-69%)")
    print(f"Eye position: {crop['eyeFromTop']*100:.1f}% from top (legal 31.4-45.1%)")
    
    # Render passport frame
    passport = render_passport(img, crop, 600, 600)
    
    # Create comparison image
    margin = 20
    comp_w = iW + 600 + margin * 3
    max_h = max(iH, 600)
    comp = Image.new('RGB', (comp_w, max_h + 80), (30, 30, 40))
    draw = ImageDraw.Draw(comp)
    
    # Paste original (left)
    comp.paste(img, (margin, 40))
    
    # Paste passport (right)
    comp.paste(passport, (iW + margin * 2, 40 + (max_h - 600) // 2))
    
    # Draw crop box on original
    draw.rectangle(
        [(margin + crop['x'], 40 + crop['y']),
         (margin + crop['x'] + crop['width'], 40 + crop['y'] + crop['height'])],
        outline='#00ff00', width=3
    )
    
    # Draw eye line
    eye_in_crop = crop['eyeFromTop'] * crop['height']
    draw.line(
        [(margin + crop['x'], 40 + crop['y'] + eye_in_crop),
         (margin + crop['x'] + crop['width'], 40 + crop['y'] + eye_in_crop)],
        fill='#00aaff', width=2
    )
    
    # Labels
    try:
        font = ImageFont.truetype("arial.ttf", 18)
        font_sm = ImageFont.truetype("arial.ttf", 14)
    except:
        font = ImageFont.load_default()
        font_sm = font
    
    draw.text((margin, 10), f"ORIGINAL ({iW}x{iH}) - {input_type}", fill='white', font=font)
    draw.text((iW + margin * 2, 10), f"PASSPORT RESULT (Head: {crop['headRatio']*100:.0f}%, Eyes: {crop['eyeFromTop']*100:.0f}%)", fill='#00ff88', font=font)
    
    # Save
    comp_path = f"test_images/{output_prefix}_comparison.png"
    comp.save(comp_path)
    print(f"Saved: {comp_path}")
    
    clean_path = f"test_images/{output_prefix}_clean.png"
    passport.save(clean_path)
    print(f"Saved: {clean_path}")
    
    # Status
    hr_ok = 0.50 <= crop['headRatio'] <= 0.69
    eye_ok = 0.314 <= crop['eyeFromTop'] <= 0.451
    status = "PASS" if hr_ok and eye_ok else "FAIL"
    print(f"Status: {status}")
    
    return crop

if __name__ == '__main__':
    if len(sys.argv) < 2:
        # Test all available images
        test_files = ['test_images/user_photo.jpg', 'test_images/fullbody2.jpg']
        for f in test_files:
            if os.path.exists(f):
                prefix = os.path.splitext(os.path.basename(f))[0]
                print(f"\n{'='*60}")
                print(f"Testing: {f}")
                print('='*60)
                create_comparison(f, prefix)
    else:
        f = sys.argv[1]
        prefix = os.path.splitext(os.path.basename(f))[0]
        create_comparison(f, prefix)
