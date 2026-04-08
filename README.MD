# 🔐 Password Strength Analyzer

A command-line tool that analyzes password strength using entropy calculation, pattern detection, and real-time breach checking via the [HaveIBeenPwned](https://haveibeenpwned.com/) API.

> **Privacy note:** Your password is **never sent** to any server. Only the first 5 characters of its SHA-1 hash are transmitted using the [k-anonymity model](https://haveibeenpwned.com/API/v3#SearchingPwnedPasswordsByRange).

---

## Features

- **Entropy-based scoring** — calculates real bit-entropy, not just rule checks
- **Pattern detection** — catches keyboard walks, sequential chars, years, dates, repeated chars, leet-speak substitutions, and 20+ common passwords
- **HaveIBeenPwned integration** — checks against 800M+ breached passwords using k-anonymity (privacy-safe)
- **Batch mode** — analyze a file of passwords at once
- **Password generator** — generates cryptographically secure passwords
- **JSON output** — pipe results into other tools or scripts
- **Zero dependencies** — pure Python stdlib, nothing to install for the core tool

---

## Project Structure

```
password-strength-analyzer/
├── main.py              # CLI entry point
├── src/
│   ├── __init__.py
│   ├── analyzer.py      # Strength scoring engine
│   ├── hibp.py          # HaveIBeenPwned API (k-anonymity)
│   └── report.py        # Terminal + JSON output formatter
├── tests/
│   └── test_analyzer.py # Unit tests (pytest)
├── requirements.txt     # Dev dependencies (pytest only)
├── DISCLAIMER.md
└── README.md
```

---

## Installation

```bash
git clone https://github.com/bugcipher/PWD-Checker.git
cd password-strength-analyzer

# No install needed for the core tool — pure Python stdlib
# Install dev dependencies only if you want to run tests:
pip install -r requirements.txt
```

---

## Usage

### Interactive mode (default)
```bash
python main.py
```

### Analyze a single password
```bash
python main.py -p "MyPassword123!"
```

### Skip the HaveIBeenPwned check (offline use)
```bash
python main.py -p "MyPassword123!" --no-hibp
```

### Batch mode — one password per line
```bash
python main.py -f passwords.txt
```

### JSON output (for scripting)
```bash
python main.py -p "MyPassword123!" --json
```

### Generate a strong password
```bash
python main.py --generate
python main.py --generate --length 32
```

---

## Example Output

```
──────────────────────────────────────────────────
  Password Strength Report
──────────────────────────────────────────────────
  Password   : ****************
  Length     : 16 characters
  Charset    : 94 possible characters
  Entropy    : 105.0 bits

  Score      : 87/100  ████████████████░░░░
  Strength   : Very Strong

  HIBP Check : ✓  Not found in any known data breaches

  Suggestions:
    →  Increase length to 16+ characters
──────────────────────────────────────────────────
```

---

## Scoring System

| Score | Label       | What it means                          |
|-------|-------------|----------------------------------------|
| 80–100 | Very Strong | Long, complex, no patterns, not pwned |
| 60–79  | Strong      | Good but could improve                |
| 40–59  | Fair        | Usable but has weaknesses             |
| 0–39   | Weak        | Do not use — too easy to crack        |

**Score is based on:**
- Length (up to 30 pts)
- Character variety — lower, upper, digit, symbol (up to 28 pts)
- Shannon entropy (up to 20 pts)
- Pattern penalties (−10 per pattern found)

---

## Running Tests

```bash
python -m pytest tests/ -v
python -m pytest tests/ --cov=src   # with coverage
```

---

## How the HIBP Check Works (k-Anonymity)

1. SHA-1 hash of the password is computed **locally**
2. Only the **first 5 characters** of that hash are sent to the HIBP API
3. The API returns all hash suffixes matching that prefix (~500 entries)
4. The full hash is matched **locally** — your password never leaves your machine

This is the official k-anonymity model recommended by HIBP.

---
