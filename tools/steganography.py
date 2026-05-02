import io
from PIL import Image


def detect_hidden_data(file_bytes: bytes) -> dict:
    """
    Detect possible hidden data in images using LSB (Least Significant Bit) analysis.
    Natural images have specific statistical properties. Steganography alters these.
    """
    result = {
        'suspicious': False,
        'verdict': '',
        'confidence': '',
        'details': {},
        'error': None
    }

    try:
        img = Image.open(io.BytesIO(file_bytes)).convert('RGB')
        width, height = img.size
        pixels = list(img.getdata())

        total_pixels = len(pixels)

        # Extract LSBs for each channel
        r_lsbs = [p[0] & 1 for p in pixels]
        g_lsbs = [p[1] & 1 for p in pixels]
        b_lsbs = [p[2] & 1 for p in pixels]

        r_ratio = sum(r_lsbs) / total_pixels
        g_ratio = sum(g_lsbs) / total_pixels
        b_ratio = sum(b_lsbs) / total_pixels
        avg_lsb = (r_ratio + g_ratio + b_ratio) / 3

        # Chi-square like anomaly check
        # Natural images: LSB ratios cluster near 0.5 but with patterns
        # Stego images: ratios are very close to exactly 0.5 (randomized)
        anomaly_score = 0

        # Check if all channels are suspiciously close to 0.5
        for ratio in [r_ratio, g_ratio, b_ratio]:
            if 0.48 <= ratio <= 0.52:
                anomaly_score += 1

        # Check file size vs image dimensions (stego images are often larger)
        file_size = len(file_bytes)
        expected_size = width * height * 3  # uncompressed RGB
        compression_ratio = file_size / expected_size if expected_size > 0 else 1

        # Calculate uniformity of LSB distribution
        r_uniformity = 1 - abs(r_ratio - 0.5) * 2
        g_uniformity = 1 - abs(g_ratio - 0.5) * 2
        b_uniformity = 1 - abs(b_ratio - 0.5) * 2
        avg_uniformity = (r_uniformity + g_uniformity + b_uniformity) / 3

        suspicious = anomaly_score >= 3 or avg_uniformity > 0.92

        result['suspicious'] = suspicious
        result['details'] = {
            'Image Size': f"{width} x {height} pixels",
            'Total Pixels': f"{total_pixels:,}",
            'File Size': f"{file_size:,} bytes",
            'R Channel LSB Ratio': f"{r_ratio:.4f}",
            'G Channel LSB Ratio': f"{g_ratio:.4f}",
            'B Channel LSB Ratio': f"{b_ratio:.4f}",
            'Average LSB': f"{avg_lsb:.4f}",
            'LSB Uniformity Score': f"{avg_uniformity:.4f}",
            'Anomaly Score': f"{anomaly_score}/3",
        }

        if suspicious:
            result['verdict'] = '⚠️ Suspicious — Possible hidden data detected'
            result['confidence'] = 'Medium-High'
            result['explanation'] = (
                'The LSB distribution is unusually uniform across all color channels. '
                'This pattern is common in images that have been modified using '
                'steganography tools. This does NOT confirm hidden data — further '
                'forensic analysis is recommended.'
            )
        else:
            result['verdict'] = '✅ No obvious hidden data detected'
            result['confidence'] = 'Medium'
            result['explanation'] = (
                'LSB distribution appears natural. No obvious statistical anomalies '
                'detected. Note: Advanced steganography methods may not be detected '
                'by basic LSB analysis alone.'
            )

    except Exception as e:
        result['error'] = f"Analysis failed: {str(e)}"
        result['verdict'] = '❌ Could not analyze image'

    return result
