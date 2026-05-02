import exifread
import io
from PIL import Image


def extract_metadata(file_bytes: bytes) -> dict:
    """Extract EXIF metadata from image bytes."""
    result = {
        'basic': {},
        'exif': {},
        'gps': None,
        'error': None
    }

    # Basic image info via Pillow
    try:
        img = Image.open(io.BytesIO(file_bytes))
        result['basic'] = {
            'Format': img.format,
            'Mode': img.mode,
            'Width': img.width,
            'Height': img.height,
            'Size (pixels)': f"{img.width} x {img.height}",
        }
    except Exception as e:
        result['error'] = f"Could not open image: {str(e)}"
        return result

    # Detailed EXIF via exifread
    try:
        stream = io.BytesIO(file_bytes)
        tags = exifread.process_file(stream, details=False)

        exif_map = {
            'Image Make':              'Camera Make',
            'Image Model':             'Camera Model',
            'Image DateTime':          'Date/Time',
            'EXIF DateTimeOriginal':   'Date Taken',
            'EXIF ExposureTime':       'Exposure Time',
            'EXIF FNumber':            'F-Number',
            'EXIF ISOSpeedRatings':    'ISO Speed',
            'EXIF Flash':              'Flash',
            'EXIF FocalLength':        'Focal Length',
            'Image Software':          'Software',
            'Image Artist':            'Artist',
            'Image Copyright':         'Copyright',
            'Image XResolution':       'X Resolution',
            'Image YResolution':       'Y Resolution',
        }

        for tag_key, label in exif_map.items():
            if tag_key in tags:
                result['exif'][label] = str(tags[tag_key])

        # GPS extraction
        gps = extract_gps(tags)
        if gps:
            result['gps'] = gps

    except Exception as e:
        result['error'] = f"EXIF extraction warning: {str(e)}"

    return result


def extract_gps(tags: dict) -> dict | None:
    """Convert GPS EXIF tags to readable coordinates."""
    try:
        lat_ref = str(tags.get('GPS GPSLatitudeRef', 'N'))
        lon_ref = str(tags.get('GPS GPSLongitudeRef', 'E'))

        lat_vals = tags.get('GPS GPSLatitude')
        lon_vals = tags.get('GPS GPSLongitude')

        if not lat_vals or not lon_vals:
            return None

        def to_decimal(values):
            parts = str(values).strip('[]').split(',')
            degrees = float(parts[0].strip())
            minutes = float(parts[1].strip()) if len(parts) > 1 else 0
            seconds = 0
            if len(parts) > 2:
                sec_part = parts[2].strip()
                if '/' in sec_part:
                    num, den = sec_part.split('/')
                    seconds = float(num) / float(den)
                else:
                    seconds = float(sec_part)
            return degrees + (minutes / 60.0) + (seconds / 3600.0)

        lat = to_decimal(lat_vals)
        lon = to_decimal(lon_vals)

        if lat_ref == 'S':
            lat = -lat
        if lon_ref == 'W':
            lon = -lon

        return {
            'latitude': round(lat, 6),
            'longitude': round(lon, 6),
            'google_maps': f"https://www.google.com/maps?q={lat},{lon}"
        }
    except Exception:
        return None
