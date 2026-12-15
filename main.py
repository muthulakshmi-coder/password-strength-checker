"""Password Strength Checker

Scores a password using three measurements:
  1. Length
  2. Entropy (length * log2(character pool size))
  3. Variety of character types
Then subtracts penalties for common passwords and predictable patterns,
and produces a final score out of 100 with a verdict and improvement tips.

Passwords are read with getpass (hidden input) and are never stored or logged.
"""

import getpass
import math
import string

COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456", "12345678", "123456789",
    "1234567890", "qwerty", "qwerty123", "abc123", "111111", "000000",
    "iloveyou", "admin", "admin123", "welcome", "welcome1", "letmein",
    "monkey", "dragon", "football", "baseball", "login", "master",
    "sunshine", "princess", "passw0rd", "p@ssw0rd", "pass1234", "qazwsx",
    "trustno1", "superman", "batman", "shadow", "michael", "changeme",
}

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]

SYMBOLS = string.punctuation  # 32 symbols


def character_pool_size(password: str) -> int:
    """Size of the character set the password draws from."""
    pool = 0
    if any(c in string.ascii_lowercase for c in password):
        pool += 26
    if any(c in string.ascii_uppercase for c in password):
        pool += 26
    if any(c in string.digits for c in password):
        pool += 10
    if any(c in SYMBOLS for c in password):
        pool += len(SYMBOLS)
    if any(not c.isascii() for c in password):
        pool += 100  # rough allowance for other Unicode characters
    return pool


def calculate_entropy(password: str) -> float:
    """Entropy in bits: length * log2(pool size)."""
    pool = character_pool_size(password)
    if pool == 0:
        return 0.0
    return round(len(password) * math.log2(pool), 2)


def count_character_types(password: str) -> int:
    checks = [
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(c in SYMBOLS for c in password),
    ]
    return sum(checks)


def has_sequence(password: str, run: int = 4) -> bool:
    """Detect runs like abcd, 1234, dcba, or keyboard rows like qwer."""
    p = password.lower()
    sources = [string.ascii_lowercase, string.digits] + KEYBOARD_ROWS
    for src in sources:
        for s in (src, src[::-1]):
            for i in range(len(s) - run + 1):
                if s[i:i + run] in p:
                    return True
    return False


def has_repeats(password: str, run: int = 3) -> bool:
    """Detect the same character repeated (aaa, 111)."""
    return any(
        password[i] == password[i + 1] == password[i + 2]
        for i in range(len(password) - run + 1)
    )


def normalize_leetspeak(password: str) -> str:
    table = str.maketrans("@4310$5!7", "aaeiosslt")
    return password.lower().translate(table)


def is_common(password: str) -> bool:
    p = password.lower()
    return p in COMMON_PASSWORDS or normalize_leetspeak(password) in COMMON_PASSWORDS


def estimate_crack_time(entropy: float, guesses_per_second: float = 1e10) -> str:
    """Average time for an offline attacker (10 billion guesses/sec)."""
    if entropy <= 0:
        return "instantly"
    seconds = (2 ** entropy) / 2 / guesses_per_second
    units = [
        ("years", 365 * 24 * 3600),
        ("days", 24 * 3600),
        ("hours", 3600),
        ("minutes", 60),
    ]
    if seconds < 1:
        return "instantly"
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if name == "years" and value >= 1e9:
                return "billions of years"
            return f"{value:,.0f} {name}"
    return f"{seconds:,.0f} seconds"


def verdict_for(score: int) -> str:
    if score < 20:
        return "Very Weak"
    if score < 40:
        return "Weak"
    if score < 60:
        return "Moderate"
    if score < 80:
        return "Strong"
    return "Very Strong"


def score_password(password: str) -> dict:
    """Analyse a password and return a result dictionary."""
    length = len(password)
    entropy = calculate_entropy(password)
    types = count_character_types(password)
    feedback = []

    # Parameter 1: length (max 30 points, full marks at 16+ characters)
    length_points = min(length / 16, 1) * 30
    # Parameter 2: entropy (max 50 points, full marks at 80+ bits)
    entropy_points = min(entropy / 80, 1) * 50
    # Parameter 3: variety (max 20 points, 5 per character type)
    variety_points = types * 5

    score = length_points + entropy_points + variety_points

    # Penalties
    if is_common(password):
        score = min(score, 10)
        feedback.append("This is a very common password. Attackers try these first.")
    if has_sequence(password):
        score -= 15
        feedback.append("Avoid sequences such as 'abcd', '1234' or 'qwer'.")
    if has_repeats(password):
        score -= 10
        feedback.append("Avoid repeating the same character (e.g. 'aaa').")

    # Improvement tips
    if length < 12:
        feedback.append("Use at least 12 characters (16+ is better).")
    if not any(c.islower() for c in password):
        feedback.append("Add lowercase letters.")
    if not any(c.isupper() for c in password):
        feedback.append("Add uppercase letters.")
    if not any(c.isdigit() for c in password):
        feedback.append("Add numbers.")
    if not any(c in SYMBOLS for c in password):
        feedback.append("Add symbols such as ! @ # $ %.")
    if length >= 12 and types >= 3 and not feedback:
        feedback.append("Great job. Consider a passphrase of random words plus a password manager.")

    score = max(0, min(100, round(score)))

    return {
        "length": length,
        "entropy": entropy,
        "score": score,
        "verdict": verdict_for(score),
        "crack_time": estimate_crack_time(entropy),
        "feedback": feedback,
    }


def main():
    print("🔐 Password Strength Checker 🔐")
    try:
        password = getpass.getpass("Enter a password to check (hidden): ")
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.")
        return

    if not password:
        print("No password entered.")
        return

    result = score_password(password)
    print("\n--- Password Analysis ---")
    print(f"Length:     {result['length']}")
    print(f"Entropy:    {result['entropy']} bits")
    print(f"Score:      {result['score']} / 100")
    print(f"Verdict:    {result['verdict']}")
    print(f"Crack time: ~{result['crack_time']} (offline attack estimate)")

    if result["feedback"]:
        print("\nSuggestions:")
        for tip in result["feedback"]:
            print(f"  - {tip}")


if __name__ == "__main__":
    main()
