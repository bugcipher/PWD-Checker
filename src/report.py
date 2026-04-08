"""
Report Generator
Formats analysis results as colored terminal output or plain JSON.
"""

import json
from src.analyzer import AnalysisResult


# ANSI color codes
class Colors:
    RED     = "\033[91m"
    YELLOW  = "\033[93m"
    GREEN   = "\033[92m"
    CYAN    = "\033[96m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RESET   = "\033[0m"

    @staticmethod
    def strip(text: str) -> str:
        """Remove all ANSI codes from a string."""
        import re
        return re.sub(r"\033\[[0-9;]*m", "", text)


def _score_color(score: int) -> str:
    if score >= 80:   return Colors.GREEN
    if score >= 60:   return Colors.CYAN
    if score >= 40:   return Colors.YELLOW
    return Colors.RED


def _strength_bar(score: int, width: int = 20) -> str:
    filled = int((score / 100) * width)
    bar = "█" * filled + "░" * (width - filled)
    color = _score_color(score)
    return f"{color}{bar}{Colors.RESET}"


def _pwned_color(count: int) -> str:
    if count == 0:   return Colors.GREEN
    if count < 10:   return Colors.YELLOW
    return Colors.RED


def print_report(result: AnalysisResult, pwned_message: str = "", no_color: bool = False) -> None:
    """Print a formatted terminal report."""

    c = Colors
    if no_color:
        c.RED = c.YELLOW = c.GREEN = c.CYAN = c.BOLD = c.DIM = c.RESET = ""

    score_col = _score_color(result.score)
    masked = "*" * len(result.password)

    print(f"\n{c.BOLD}{'─' * 50}{c.RESET}")
    print(f"{c.BOLD}  Password Strength Report{c.RESET}")
    print(f"{'─' * 50}")

    print(f"  Password   : {c.DIM}{masked}{c.RESET}")
    print(f"  Length     : {result.length} characters")
    print(f"  Charset    : {result.charset_size} possible characters")
    print(f"  Entropy    : {result.entropy_bits:.1f} bits")
    print()

    bar = _strength_bar(result.score)
    print(f"  Score      : {score_col}{c.BOLD}{result.score}/100{c.RESET}  {bar}")
    print(f"  Strength   : {score_col}{c.BOLD}{result.strength_label}{c.RESET}")
    print()

    # HIBP status
    if pwned_message:
        pwned_col = _pwned_color(result.pwned_count)
        print(f"  HIBP Check : {pwned_col}{pwned_message}{c.RESET}")
        print()

    # Issues
    if result.issues:
        print(f"  {c.RED}{c.BOLD}Issues:{c.RESET}")
        for issue in result.issues:
            print(f"    {c.RED}✗{c.RESET}  {issue}")
        print()

    # Suggestions
    if result.suggestions:
        print(f"  {c.CYAN}{c.BOLD}Suggestions:{c.RESET}")
        for tip in result.suggestions:
            print(f"    {c.CYAN}→{c.RESET}  {tip}")
        print()

    # Patterns
    if result.patterns_found:
        print(f"  {c.YELLOW}{c.BOLD}Patterns detected:{c.RESET}")
        for pat in result.patterns_found:
            print(f"    {c.YELLOW}⚠{c.RESET}  {pat}")
        print()

    print(f"{'─' * 50}\n")


def to_json(result: AnalysisResult, pwned_message: str = "") -> str:
    """Serialize the result to a JSON string."""
    data = {
        "score": result.score,
        "strength": result.strength_label,
        "length": result.length,
        "charset_size": result.charset_size,
        "entropy_bits": result.entropy_bits,
        "pwned_count": result.pwned_count,
        "pwned_message": pwned_message,
        "issues": result.issues,
        "suggestions": result.suggestions,
        "patterns_found": result.patterns_found,
    }
    return json.dumps(data, indent=2)


def print_batch_summary(results: list[tuple[AnalysisResult, str]]) -> None:
    """Print a compact summary table for batch mode."""
    c = Colors
    header = f"{'#':<4} {'Strength':<12} {'Score':<7} {'Entropy':<10} {'HIBP'}"
    print(f"\n{c.BOLD}{header}{c.RESET}")
    print("─" * 55)

    for i, (result, pwned_msg) in enumerate(results, 1):
        col = _score_color(result.score)
        pwned_col = _pwned_color(result.pwned_count) if result.pwned_count >= 0 else Colors.YELLOW
        pwned_short = "Not found" if result.pwned_count == 0 else \
                      f"{result.pwned_count:,} breaches" if result.pwned_count > 0 else "Unavailable"

        print(
            f"{i:<4} "
            f"{col}{result.strength_label:<12}{c.RESET} "
            f"{col}{result.score:<7}{c.RESET} "
            f"{result.entropy_bits:<10.1f} "
            f"{pwned_col}{pwned_short}{c.RESET}"
        )
    print()