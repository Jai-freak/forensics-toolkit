import re
from collections import Counter
from datetime import datetime


SUSPICIOUS_KEYWORDS = [
    'sql', 'drop table', 'union select', 'exec(', 'xss', '<script',
    '../', '..\\', 'passwd', '/etc/', 'cmd.exe', 'powershell',
    'wget ', 'curl ', 'base64', 'eval(', 'alert(', 'document.cookie'
]

FAILED_PATTERNS = [
    r'failed password',
    r'authentication failure',
    r'invalid user',
    r'failed login',
    r'unauthorized',
    r'access denied',
    r'login failed',
    r'incorrect password',
    r'bad credentials',
    r'permission denied',
]

IP_PATTERN = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
TIMESTAMP_PATTERN = re.compile(
    r'(\d{4}[-/]\d{2}[-/]\d{2}[\sT]\d{2}:\d{2}:\d{2})|'
    r'(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2})'
)


def analyze_log(content: str) -> dict:
    """Full log file analysis."""
    lines = content.splitlines()
    lines = [l for l in lines if l.strip()]  # Remove blank lines

    # Failed login detection
    failed_lines = []
    for line in lines:
        for pattern in FAILED_PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                failed_lines.append(line)
                break

    # IP extraction and frequency
    all_ips = IP_PATTERN.findall(content)
    ip_counts = Counter(all_ips).most_common(10)

    # Suspicious keyword detection
    keyword_hits = []
    for i, line in enumerate(lines, 1):
        for kw in SUSPICIOUS_KEYWORDS:
            if kw.lower() in line.lower():
                keyword_hits.append({
                    'line_number': i,
                    'keyword': kw,
                    'line': line[:200]  # truncate very long lines
                })

    # HTTP status code analysis (for web server logs)
    status_codes = {}
    status_pattern = re.compile(r'\s(2\d{2}|3\d{2}|4\d{2}|5\d{2})\s')
    for line in lines:
        match = status_pattern.search(line)
        if match:
            code = match.group(1)
            status_codes[code] = status_codes.get(code, 0) + 1

    # Determine risk level
    risk_score = 0
    if len(failed_lines) > 10: risk_score += 2
    if len(failed_lines) > 50: risk_score += 3
    if keyword_hits: risk_score += 2
    if any(count > 20 for _, count in ip_counts): risk_score += 2

    if risk_score >= 6:
        risk = 'HIGH'
    elif risk_score >= 3:
        risk = 'MEDIUM'
    else:
        risk = 'LOW'

    return {
        'total_lines': len(lines),
        'failed_attempts': len(failed_lines),
        'failed_samples': failed_lines[:10],
        'top_ips': ip_counts,
        'keyword_hits': keyword_hits[:15],
        'status_codes': status_codes,
        'risk_level': risk,
        'unique_ips': len(set(all_ips)),
    }
