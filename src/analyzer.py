"""
Password Strength Analyzer
Core analysis engine - checks strength, patterns, and entropy.
"""

import re
import math
import string
from dataclasses import dataclass, field
from typing import List


@dataclass
class AnalysisResult:
    password: str
    score: int = 0                    # 0-100
    strength_label: str = ""          # Weak / Fair / Strong / Very Strong
    entropy_bits: float = 0.0
    length: int = 0
    issues: List[str] = field(default_factory=list)
    suggestions: List[str] = field(default_factory=list)
    patterns_found: List[str] = field(default_factory=list)
    pwned_count: int = -1             # -1 = not checked, 0 = not found, N = times seen
    charset_size: int = 0


COMMON_PASSWORDS = {
    "password", "123456", "password1", "qwerty", "abc123",
    "letmein", "monkey", "master", "dragon", "111111",
    "baseball", "iloveyou", "trustno1", "sunshine", "princess",
    "welcome", "shadow", "superman", "michael", "football",
    "pass", "test", "guest", "admin", "login", "root",
}

KEYBOARD_WALKS = [
    "qwerty", "qwertyuiop", "asdfgh", "asdfghjkl", "zxcvbn",
    "123456", "1234567890", "abcdef", "abcdefgh",
    "qazwsx", "wsxedc", "edcrfv",
]

LEET_MAP = str.maketrans("@4310|!", "aaeiol!")


def calculate_entropy(password: str) -> tuple[float, int]:
    """Calculate Shannon entropy and effective charset size."""
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))

    charset = 0
    if has_lower:   charset += 26
    if has_upper:   charset += 26
    if has_digit:   charset += 10
    if has_symbol:  charset += 32

    entropy = len(password) * math.log2(charset) if charset > 0 else 0
    return round(entropy, 2), charset


def detect_patterns(password: str) -> List[str]:
    """Detect common weak patterns in the password."""
    found = []
    lower = password.lower()
    normalized = lower.translate(LEET_MAP)

    # Repeated characters
    if re.search(r"(.)\1{2,}", password):
        found.append("Repeated characters (e.g. 'aaa')")

    # Sequential numbers
    if re.search(r"(012|123|234|345|456|567|678|789|987|876|765|654|543|432|321|210)", password):
        found.append("Sequential numbers")

    # Sequential letters
    if re.search(r"(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)", lower):
        found.append("Sequential letters")

    # Keyboard walks
    for walk in KEYBOARD_WALKS:
        if walk in lower or walk in normalized:
            found.append(f"Keyboard pattern detected ('{walk[:6]}...')")
            break

    # Common passwords (with leet-speak check)
    if lower in COMMON_PASSWORDS or normalized in COMMON_PASSWORDS:
        found.append("This is a very common password")

    # All same character class
    if password.isdigit():
        found.append("Only digits — no letters or symbols")
    elif password.isalpha():
        found.append("Only letters — no digits or symbols")

    # Year patterns
    if re.search(r"(19|20)\d{2}", password):
        found.append("Contains a year (easily guessable)")

    # Dates
    if re.search(r"\b(0?[1-9]|[12]\d|3[01])[/\-\.](0?[1-9]|1[012])[/\-\.](\d{2}|\d{4})\b", password):
        found.append("Contains a date pattern")

    return found


def analyze_password(password: str) -> AnalysisResult:
    """Run full strength analysis on a password."""
    result = AnalysisResult(password=password)
    result.length = len(password)
    result.entropy_bits, result.charset_size = calculate_entropy(password)
    result.patterns_found = detect_patterns(password)

    score = 0

    # --- Length scoring (0-30 pts) ---
    if result.length >= 20:     score += 30
    elif result.length >= 16:   score += 25
    elif result.length >= 12:   score += 18
    elif result.length >= 10:   score += 12
    elif result.length >= 8:    score += 6
    else:
        result.issues.append(f"Too short ({result.length} chars) — use at least 12")

    # --- Character variety (0-30 pts) ---
    has_lower  = bool(re.search(r"[a-z]", password))
    has_upper  = bool(re.search(r"[A-Z]", password))
    has_digit  = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))

    variety = sum([has_lower, has_upper, has_digit, has_symbol])
    score += variety * 7  # max 28 pts

    if not has_upper:   result.suggestions.append("Add uppercase letters (A-Z)")
    if not has_lower:   result.suggestions.append("Add lowercase letters (a-z)")
    if not has_digit:   result.suggestions.append("Add numbers (0-9)")
    if not has_symbol:  result.suggestions.append("Add symbols (!@#$%^&*)")

    # --- Entropy bonus (0-20 pts) ---
    if result.entropy_bits >= 80:    score += 20
    elif result.entropy_bits >= 60:  score += 15
    elif result.entropy_bits >= 40:  score += 10
    elif result.entropy_bits >= 28:  score += 5

    # --- Pattern penalties ---
    penalty = len(result.patterns_found) * 10
    score = max(0, score - penalty)

    for p in result.patterns_found:
        result.issues.append(f"Weak pattern: {p}")

    # --- Suggestions ---
    if result.length < 16:
        result.suggestions.append("Increase length to 16+ characters")
    if not result.suggestions and score < 80:
        result.suggestions.append("Consider using a passphrase (e.g. 'horse-battery-staple-7!')")

    result.score = min(score, 100)

    if result.score >= 80:      result.strength_label = "Very Strong"
    elif result.score >= 60:    result.strength_label = "Strong"
    elif result.score >= 40:    result.strength_label = "Fair"
    else:                       result.strength_label = "Weak"

    return result