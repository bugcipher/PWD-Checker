"""
HaveIBeenPwned API Integration
Uses the k-anonymity model — your full password is NEVER sent to the API.
Only the first 5 chars of the SHA-1 hash are transmitted.
"""

import hashlib
import urllib.request
import urllib.error
from typing import Optional


HIBP_API_URL = "https://api.pwnedpasswords.com/range/{prefix}"
REQUEST_TIMEOUT = 5  # seconds


def _sha1_hash(password: str) -> str:
    """Return uppercase SHA-1 hex digest of the password."""
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def _query_hibp(hash_prefix: str) -> Optional[str]:
    """
    Query the HIBP API with the first 5 chars of the SHA-1 hash.
    Returns the raw response text, or None on error.
    """
    url = HIBP_API_URL.format(prefix=hash_prefix)
    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "PasswordStrengthAnalyzer/1.0",
                "Add-Padding": "true",   # Recommended by HIBP for privacy
            }
        )
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as response:
            return response.read().decode("utf-8")
    except urllib.error.URLError:
        return None
    except Exception:
        return None


def _parse_response(response_text: str, hash_suffix: str) -> int:
    """
    Parse the HIBP response to find how many times our hash suffix appears.
    Returns the breach count (0 if not found).
    """
    for line in response_text.splitlines():
        parts = line.split(":")
        if len(parts) == 2:
            suffix, count = parts
            if suffix.strip().upper() == hash_suffix.upper():
                try:
                    return int(count.strip())
                except ValueError:
                    return 0
    return 0


def check_pwned(password: str) -> tuple[int, bool]:
    """
    Check if a password has been seen in known data breaches.

    Uses k-anonymity: only the first 5 chars of the SHA-1 hash are sent.
    Your actual password never leaves your machine.

    Returns:
        (count, api_available)
        count: number of times seen in breaches (0 = clean, -1 = API error)
        api_available: True if API was reachable
    """
    if not password:
        return 0, True

    full_hash = _sha1_hash(password)
    prefix = full_hash[:5]
    suffix = full_hash[5:]

    response = _query_hibp(prefix)
    if response is None:
        return -1, False

    count = _parse_response(response, suffix)
    return count, True


def get_pwned_status_message(count: int, api_available: bool) -> str:
    """Return a human-readable status message for the pwned check."""
    if not api_available:
        return "⚠  Could not reach HaveIBeenPwned API (check your internet connection)"
    if count == -1:
        return "⚠  HIBP check failed"
    if count == 0:
        return "✓  Not found in any known data breaches"
    if count < 10:
        return f"✗  Found {count} times in data breaches — avoid this password"
    if count < 1000:
        return f"✗  Found {count:,} times in data breaches — do not use this password"
    return f"✗  Found {count:,} times in data breaches — extremely compromised, never use this"