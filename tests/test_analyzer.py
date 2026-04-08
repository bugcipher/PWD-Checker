"""
Unit tests for Password Strength Analyzer
Run with: python -m pytest tests/ -v
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from src.analyzer import analyze_password, calculate_entropy, detect_patterns
from src.hibp import _sha1_hash, _parse_response
from src.report import to_json


# ──────────────────────────────────────────────
#  Analyzer tests
# ──────────────────────────────────────────────

class TestLength:
    def test_very_short_password_is_weak(self):
        r = analyze_password("abc")
        assert r.strength_label == "Weak"
        assert r.score < 40

    def test_long_password_scores_higher(self):
        short = analyze_password("Hello1!")
        long  = analyze_password("Hello1!Hello1!Hello1!")
        assert long.score > short.score

    def test_length_recorded(self):
        r = analyze_password("password")
        assert r.length == 8


class TestCharacterVariety:
    def test_all_lowercase_penalized(self):
        r = analyze_password("abcdefghijkl")
        assert "Add uppercase letters" in " ".join(r.suggestions)

    def test_mixed_case_digits_symbol_scores_well(self):
        r = analyze_password("Tr0ub4dor&3!!xyz")
        assert r.score >= 60

    def test_only_digits_flagged(self):
        r = analyze_password("12345678901234")
        assert any("digit" in i.lower() or "only" in i.lower() for i in r.issues + r.patterns_found)


class TestPatternDetection:
    def test_common_password_flagged(self):
        r = analyze_password("password")
        assert any("common" in p.lower() for p in r.patterns_found)

    def test_keyboard_walk_flagged(self):
        r = analyze_password("qwerty123")
        assert any("keyboard" in p.lower() for p in r.patterns_found)

    def test_repeated_chars_flagged(self):
        r = analyze_password("aaabbbccc123!")
        assert any("repeated" in p.lower() for p in r.patterns_found)

    def test_sequential_numbers_flagged(self):
        r = analyze_password("abc123456XYZ!")
        assert any("sequential" in p.lower() for p in r.patterns_found)

    def test_year_flagged(self):
        r = analyze_password("mypass2023!")
        assert any("year" in p.lower() for p in r.patterns_found)

    def test_clean_password_no_patterns(self):
        r = analyze_password("Xk#9mPqL!wZ2rT&v")
        assert len(r.patterns_found) == 0


class TestEntropy:
    def test_entropy_increases_with_length(self):
        _, e1 = calculate_entropy("abc")
        _, e2 = calculate_entropy("abcdefghij")
        assert e2 > e1

    def test_entropy_increases_with_charset(self):
        e_lower, _ = calculate_entropy("abcdefghijklmnop")
        e_mixed, _ = calculate_entropy("AbCdEfGh1!2@3#4$")
        assert e_mixed > e_lower

    def test_empty_entropy_is_zero(self):
        e, cs = calculate_entropy("")
        assert e == 0.0


class TestScoreLabels:
    def test_weak_label(self):
        r = analyze_password("abc")
        assert r.strength_label == "Weak"

    def test_strong_label(self):
        r = analyze_password("Xk#9mPqL!wZ2rT&v99")
        assert r.strength_label in ("Strong", "Very Strong")

    def test_score_between_0_and_100(self):
        for pwd in ["", "a", "password", "Xk#9mPqL!wZ2rT&v"]:
            r = analyze_password(pwd)
            assert 0 <= r.score <= 100


# ──────────────────────────────────────────────
#  HIBP module tests (no real API calls)
# ──────────────────────────────────────────────

class TestHIBP:
    def test_sha1_hash_correct(self):
        # Known SHA-1 of "password" = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        assert _sha1_hash("password") == "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"

    def test_sha1_hash_uppercase(self):
        h = _sha1_hash("test")
        assert h == h.upper()

    def test_parse_response_found(self):
        fake_response = "ABCDE:5\nFGHIJ:100\nKLMNO:3"
        count = _parse_response(fake_response, "FGHIJ")
        assert count == 100

    def test_parse_response_not_found(self):
        fake_response = "ABCDE:5\nFGHIJ:100"
        count = _parse_response(fake_response, "ZZZZZ")
        assert count == 0

    def test_parse_response_case_insensitive(self):
        fake_response = "abcde:7"
        count = _parse_response(fake_response, "ABCDE")
        assert count == 7


# ──────────────────────────────────────────────
#  Report tests
# ──────────────────────────────────────────────

class TestReport:
    def test_json_output_has_required_fields(self):
        import json
        r = analyze_password("TestPass123!")
        output = to_json(r, "Not found")
        data = json.loads(output)
        for field in ("score", "strength", "length", "entropy_bits", "issues", "suggestions"):
            assert field in data

    def test_json_score_matches_result(self):
        import json
        r = analyze_password("TestPass123!")
        data = json.loads(to_json(r))
        assert data["score"] == r.score


if __name__ == "__main__":
    pytest.main([__file__, "-v"])