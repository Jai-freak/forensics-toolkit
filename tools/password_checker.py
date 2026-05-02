import re

COMMON_PASSWORDS = [
    'password', '123456', '12345678', '1234567890', 'qwerty', 'abc123',
    'password1', 'letmein', 'welcome', 'admin', 'login', 'passw0rd',
    'iloveyou', 'monkey', 'dragon', 'master', 'sunshine', 'princess',
    '123456789', 'football', 'shadow', 'superman', 'michael', 'password123'
]


def analyze_password(pwd: str) -> dict:
    """Analyze password strength and return detailed feedback."""
    score = 0
    feedback = []
    passed = []

    # Length checks
    if len(pwd) < 6:
        feedback.append("Too short — use at least 8 characters")
    elif len(pwd) < 8:
        score += 1
        feedback.append("Increase length to at least 8 characters")
    elif len(pwd) >= 8:
        score += 1
        passed.append(f"Good length ({len(pwd)} characters)")

    if len(pwd) >= 12:
        score += 1
        passed.append("Excellent length (12+ characters)")

    if len(pwd) >= 16:
        score += 1
        passed.append("Outstanding length (16+ characters)")

    # Character class checks
    if re.search(r'[A-Z]', pwd):
        score += 1
        passed.append("Contains uppercase letters")
    else:
        feedback.append("Add uppercase letters (A-Z)")

    if re.search(r'[a-z]', pwd):
        score += 1
        passed.append("Contains lowercase letters")
    else:
        feedback.append("Add lowercase letters (a-z)")

    if re.search(r'\d', pwd):
        score += 1
        passed.append("Contains numbers")
    else:
        feedback.append("Add numbers (0-9)")

    if re.search(r'[!@#$%^&*()\-_=+\[\]{};:\'",.<>?/\\|`~]', pwd):
        score += 1
        passed.append("Contains special characters")
    else:
        feedback.append("Add special characters (!@#$%^&*...)")

    # Pattern checks
    if re.search(r'(.)\1{2,}', pwd):
        score -= 1
        feedback.append("Avoid repeating characters (aaa, 111)")

    if re.search(r'(012|123|234|345|456|567|678|789|890|abc|bcd|cde|qwerty)', pwd.lower()):
        score -= 1
        feedback.append("Avoid sequential patterns (123, abc, qwerty)")

    # Common password check
    if pwd.lower() in COMMON_PASSWORDS:
        score = 0
        feedback.insert(0, "⚠️ This is a commonly used password — change it immediately!")

    # Entropy estimation
    charset = 0
    if re.search(r'[a-z]', pwd): charset += 26
    if re.search(r'[A-Z]', pwd): charset += 26
    if re.search(r'\d', pwd): charset += 10
    if re.search(r'[^a-zA-Z0-9]', pwd): charset += 32
    entropy = round(len(pwd) * (charset.bit_length() if charset else 1), 1)

    # Final score clamping
    score = max(0, min(score, 10))

    # Strength label
    if score <= 2:
        strength = 'Very Weak'
        color = '#e74c3c'
    elif score <= 4:
        strength = 'Weak'
        color = '#e67e22'
    elif score <= 6:
        strength = 'Moderate'
        color = '#f1c40f'
    elif score <= 8:
        strength = 'Strong'
        color = '#2ecc71'
    else:
        strength = 'Very Strong'
        color = '#27ae60'

    return {
        'score': score,
        'max_score': 10,
        'strength': strength,
        'color': color,
        'percentage': int((score / 10) * 100),
        'feedback': feedback,
        'passed': passed,
        'length': len(pwd),
        'entropy': entropy
    }
