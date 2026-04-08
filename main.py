#!/usr/bin/env python3


import argparse
import getpass
import secrets
import string
import sys

from src.analyzer import analyze_password # type: ignore
from src.hibp import check_pwned, get_pwned_status_message
from src.report import print_report, to_json, print_batch_summary


BANNER = r"""
 ____  __ __  ____  ____     __   __  _  ____  _  _  ____  ____
||    |  |  ||    ||    \   /  \ |  \| ||    || \| ||    ||    |
||__  |  |  | ||  ||  D  ) |    ||   ' | ||   ||  ' | ||  | ||  |
|[]_| |  |  | ||  ||     \ |    ||     | ||   ||    | ||  | ||  |
||    |  :  | ||  ||  D  | |    ||  .  | ||   ||  .  | ||  | ||  |
||___ |     | ||  ||     |  \__/ |__|\_||____||__|\||||____|____||
|_____|_____|_____|____|                  Password Strength Analyzer
"""


def generate_password(length: int = 20) -> str:
    """Generate a cryptographically secure password."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]"
    while True:
        pwd = "".join(secrets.choice(alphabet) for _ in range(length))
        # Ensure all character classes are present
        if (any(c.islower() for c in pwd) and
            any(c.isupper() for c in pwd) and
            any(c.isdigit() for c in pwd) and
            any(c in "!@#$%^&*()-_=+[]" for c in pwd)):
            return pwd


def run_analysis(password: str, skip_hibp: bool, json_output: bool, no_color: bool) -> int:
    """Run analysis on a single password. Returns exit code."""
    result = analyze_password(password)

    pwned_count = -1
    pwned_message = ""

    if not skip_hibp:
        print("  Checking HaveIBeenPwned database...", end="\r")
        pwned_count, api_ok = check_pwned(password)
        result.pwned_count = pwned_count
        pwned_message = get_pwned_status_message(pwned_count, api_ok)
        print(" " * 50, end="\r")  # clear the checking line

    if json_output:
        print(to_json(result, pwned_message))
    else:
        print_report(result, pwned_message, no_color=no_color)

    # Exit code: 0 = strong, 1 = weak/pwned
    if result.score < 60 or pwned_count > 0:
        return 1
    return 0


def interactive_mode(skip_hibp: bool, no_color: bool) -> None:
    """Run in interactive mode — prompt for passwords until the user quits."""
    print(BANNER)
    print("  Type a password to analyze it. Press Ctrl+C or type 'quit' to exit.\n")

    while True:
        try:
            password = getpass.getpass("  Enter password: ")
        except (KeyboardInterrupt, EOFError):
            print("\n\n  Bye!\n")
            break

        if password.lower() in ("quit", "exit", "q"):
            print("\n  Bye!\n")
            break
        if not password:
            print("  (empty password — try again)\n")
            continue

        run_analysis(password, skip_hibp=skip_hibp, json_output=False, no_color=no_color)


def batch_mode(filepath: str, skip_hibp: bool, no_color: bool) -> None:
    """Analyze all passwords in a file (one per line)."""
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            passwords = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"  Error: File not found: {filepath}", file=sys.stderr)
        sys.exit(1)

    print(f"\n  Analyzing {len(passwords)} password(s) from '{filepath}'...\n")

    results = []
    for pwd in passwords:
        result = analyze_password(pwd)
        pwned_message = ""
        if not skip_hibp:
            count, api_ok = check_pwned(pwd)
            result.pwned_count = count
            pwned_message = get_pwned_status_message(count, api_ok)
        results.append((result, pwned_message))

    print_batch_summary(results)

    # Full details for weak passwords only
    weak = [(r, m) for r, m in results if r.score < 60]
    if weak:
        print(f"  Detailed report for {len(weak)} weak password(s):\n")
        for result, pwned_message in weak:
            print_report(result, pwned_message, no_color=no_color)


def main():
    parser = argparse.ArgumentParser(
        description="Analyze password strength with HaveIBeenPwned integration",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("-p", "--password", help="Password to analyze")
    parser.add_argument("-f", "--file", help="File with one password per line (batch mode)")
    parser.add_argument("--no-hibp", action="store_true", help="Skip HaveIBeenPwned API check")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    parser.add_argument("--generate", action="store_true", help="Generate a strong password")
    parser.add_argument("--length", type=int, default=20, help="Length for --generate (default: 20)")
    args = parser.parse_args()

    # Generate mode
    if args.generate:
        pwd = generate_password(args.length)
        print(f"\n  Generated password: {pwd}\n")
        run_analysis(pwd, skip_hibp=args.no_hibp, json_output=args.json, no_color=args.no_color)
        return

    # Batch mode
    if args.file:
        batch_mode(args.file, skip_hibp=args.no_hibp, no_color=args.no_color)
        return

    # Single password mode
    if args.password:
        code = run_analysis(
            args.password,
            skip_hibp=args.no_hibp,
            json_output=args.json,
            no_color=args.no_color,
        )
        sys.exit(code)
        return

    # Default: interactive
    interactive_mode(skip_hibp=args.no_hibp, no_color=args.no_color)


if __name__ == "__main__":
    main()