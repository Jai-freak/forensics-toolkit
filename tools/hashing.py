import hashlib


def generate_hashes(data: bytes) -> dict:
    """Generate MD5, SHA1, SHA256 hashes for given bytes."""
    return {
        'MD5':    hashlib.md5(data).hexdigest(),
        'SHA-1':  hashlib.sha1(data).hexdigest(),
        'SHA-256': hashlib.sha256(data).hexdigest(),
        'SHA-512': hashlib.sha512(data).hexdigest(),
    }


def compare_hash(data: bytes, known_hash: str) -> dict:
    """Compare file hash against a known hash string."""
    known_hash = known_hash.strip().lower()
    computed = {
        'MD5':    hashlib.md5(data).hexdigest(),
        'SHA-1':  hashlib.sha1(data).hexdigest(),
        'SHA-256': hashlib.sha256(data).hexdigest(),
        'SHA-512': hashlib.sha512(data).hexdigest(),
    }

    match_found = None
    for algo, value in computed.items():
        if value == known_hash:
            match_found = algo
            break

    return {
        'match': match_found is not None,
        'matched_algorithm': match_found,
        'hashes': computed,
        'provided_hash': known_hash
    }
