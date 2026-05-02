import re
from urllib.parse import urlparse


PHISHING_KEYWORDS = [
    'login', 'signin', 'verify', 'secure', 'account', 'update',
    'banking', 'paypal', 'amazon', 'ebay', 'apple', 'microsoft',
    'google', 'facebook', 'support', 'confirm', 'suspended',
    'unusual', 'activity', 'click-here', 'free', 'winner'
]

TRUSTED_DOMAINS = [
    'google.com', 'microsoft.com', 'apple.com', 'amazon.com',
    'facebook.com', 'twitter.com', 'github.com', 'youtube.com',
    'wikipedia.org', 'linkedin.com', 'instagram.com'
]


def scan_url(url: str) -> dict:
    """Analyze a URL for phishing and suspicious patterns."""
    result = {
        'url': url,
        'domain': '',
        'flags': [],
        'risk_level': 'LOW',
        'risk_score': 0,
        'safe_signals': [],
        'details': {}
    }

    # Normalize URL
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        path = parsed.path.lower()
        full_url = url.lower()

        result['domain'] = domain
        result['details']['Protocol'] = parsed.scheme.upper()
        result['details']['Domain'] = domain
        result['details']['Path'] = parsed.path or '/'
        result['details']['Query'] = parsed.query or 'None'
        result['details']['URL Length'] = len(url)

        score = 0

        # ─── Risk Checks ─────────────────────────────────────────

        # 1. HTTP (not HTTPS)
        if parsed.scheme == 'http':
            score += 1
            result['flags'].append("Uses HTTP instead of HTTPS (not encrypted)")
        else:
            result['safe_signals'].append("Uses HTTPS (encrypted connection)")

        # 2. Domain length
        if len(domain) > 30:
            score += 2
            result['flags'].append(f"Very long domain name ({len(domain)} chars)")

        # 3. Too many subdomains
        subdomain_count = domain.count('.') 
        if subdomain_count > 3:
            score += 2
            result['flags'].append(f"Excessive subdomains ({subdomain_count} dots in domain)")

        # 4. IP address instead of domain
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
            score += 3
            result['flags'].append("Uses raw IP address instead of domain name")

        # 5. Phishing keywords in domain
        keyword_hits = [kw for kw in PHISHING_KEYWORDS if kw in domain]
        if keyword_hits:
            score += len(keyword_hits) * 1
            result['flags'].append(f"Phishing keywords in domain: {', '.join(keyword_hits)}")

        # 6. Phishing keywords in path/query
        path_hits = [kw for kw in PHISHING_KEYWORDS if kw in path]
        if path_hits:
            score += 1
            result['flags'].append(f"Suspicious keywords in path: {', '.join(path_hits)}")

        # 7. Hyphens in domain (often used to mimic legit sites)
        hyphen_count = domain.replace('.', '').count('-')
        if hyphen_count >= 2:
            score += 1
            result['flags'].append(f"Multiple hyphens in domain ({hyphen_count}) — common in phishing")

        # 8. Brand impersonation (typosquatting check)
        for trusted in TRUSTED_DOMAINS:
            brand = trusted.split('.')[0]
            if brand in domain and trusted not in domain:
                score += 3
                result['flags'].append(f"Possible brand impersonation of '{trusted}'")

        # 9. URL shorteners
        shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'buff.ly']
        if any(s in domain for s in shorteners):
            score += 1
            result['flags'].append("URL shortener detected — destination unknown")

        # 10. Trusted domain check
        if any(trusted in domain for trusted in TRUSTED_DOMAINS):
            score -= 2
            result['safe_signals'].append("Domain matches a known trusted brand")

        # 11. Numbers in domain
        num_count = len(re.findall(r'\d', domain.split('.')[0]))
        if num_count >= 3:
            score += 1
            result['flags'].append("Domain contains many numbers (suspicious pattern)")

        # Final risk level
        score = max(0, score)
        result['risk_score'] = score
        result['details']['Risk Score'] = f"{score} points"

        if score == 0:
            result['risk_level'] = 'LOW'
        elif score <= 3:
            result['risk_level'] = 'MEDIUM'
        elif score <= 6:
            result['risk_level'] = 'HIGH'
        else:
            result['risk_level'] = 'CRITICAL'

    except Exception as e:
        result['flags'].append(f"Error parsing URL: {str(e)}")
        result['risk_level'] = 'UNKNOWN'

    return result
