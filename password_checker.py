"""
password_checker.py
-------------------
Core cybersecurity analysis engine for evaluating password strength locally.

Security guarantees:
- All checks run strictly in memory; passwords are never logged, persisted, or
  transmitted over any network.
- Error messages and analysis outputs never echo back the raw password.
- Strength estimation combines deterministic policy/regex checks, information
  entropy, common-password/pattern detection, and optional zxcvbn estimation.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any

# Optional zxcvbn import for realistic pattern and dictionary-based estimation.
# If zxcvbn is not installed, the analyzer falls back cleanly to built-in logic.
try:
    from zxcvbn import zxcvbn as _zxcvbn_evaluate  # type: ignore

    ZXCVBN_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised when zxcvbn is absent
    _zxcvbn_evaluate = None
    ZXCVBN_AVAILABLE = False


# Maximum accepted length to guard against excessive CPU/memory consumption.
MAX_PASSWORD_LENGTH = 256
# zxcvbn documentation recommends capping input length to keep evaluation fast.
_ZXCVBN_MAX_LENGTH = 72

# Curated list of frequently breached and easily guessed passwords (lowercase).
COMMON_PASSWORDS: frozenset[str] = frozenset(
    {
        "123456",
        "password",
        "12345678",
        "qwerty",
        "123456789",
        "12345",
        "1234",
        "111111",
        "1234567",
        "dragon",
        "123123",
        "baseball",
        "abc123",
        "football",
        "monkey",
        "letmein",
        "shadow",
        "master",
        "666666",
        "qwertyuiop",
        "123321",
        "mustang",
        "1234567890",
        "michael",
        "654321",
        "superman",
        "1qaz2wsx",
        "7777777",
        "121212",
        "000000",
        "qazwsx",
        "123qwe",
        "killer",
        "trustno1",
        "jordan",
        "jennifer",
        "zxcvbnm",
        "asdfgh",
        "hunter",
        "buster",
        "soccer",
        "harley",
        "batman",
        "andrew",
        "tigger",
        "sunshine",
        "iloveyou",
        "2000",
        "charlie",
        "robert",
        "thomas",
        "hockey",
        "ranger",
        "daniel",
        "starwars",
        "klaster",
        "112233",
        "george",
        "computer",
        "michelle",
        "jessica",
        "pepper",
        "1111",
        "zxcvbn",
        "555555",
        "11111111",
        "131313",
        "freedom",
        "777777",
        "pass",
        "maggie",
        "159753",
        "aaaaaa",
        "ginger",
        "princess",
        "joshua",
        "cheese",
        "amanda",
        "summer",
        "love",
        "ashley",
        "nicole",
        "chelsea",
        "biteme",
        "matthew",
        "access",
        "yankees",
        "987654321",
        "dallas",
        "austin",
        "thunder",
        "taylor",
        "matrix",
        "admin",
        "admin123",
        "administrator",
        "root",
        "toor",
        "welcome",
        "welcome123",
        "changeme",
        "guest",
        "password1",
        "password123",
        "passw0rd",
        "qwerty123",
        "letmein123",
        "default",
        "secret",
        "test",
        "test123",
        "user",
        "login",
        "pass123",
        "p@ssword",
        "p@ssw0rd",
        "india123",
        "google",
        "linkedin",
    }
)

# Common character substitutions ("leetspeak") attackers test automatically.
_LEET_TRANSLATION = str.maketrans(
    {
        "@": "a",
        "4": "a",
        "8": "b",
        "3": "e",
        "1": "i",
        "!": "i",
        "|": "l",
        "0": "o",
        "$": "s",
        "5": "s",
        "7": "t",
        "+": "t",
    }
)

_KEYBOARD_ROWS = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
)

# Precompiled regular expressions for character-class and pattern detection.
_UPPERCASE_RE = re.compile(r"[A-Z]")
_LOWERCASE_RE = re.compile(r"[a-z]")
_DIGIT_RE = re.compile(r"[0-9]")
_SPECIAL_RE = re.compile(r"[^A-Za-z0-9\s]")
_WHITESPACE_RE = re.compile(r"\s")
_REPEATED_CHAR_RE = re.compile(r"(.)\1{2,}")
_YEAR_RE = re.compile(r"(?:19\d{2}|20\d{2})")
_TRAILING_NON_ALPHA_RE = re.compile(r"[\d\W_]+$")
_LEADING_NON_ALPHA_RE = re.compile(r"^[\d\W_]+")


@dataclass(frozen=True)
class PasswordAnalysis:
    """Structured result of a local password evaluation (never stores raw input)."""

    length: int
    score: int
    classification: str
    entropy_bits: float
    pool_size: int
    unique_chars: int
    has_uppercase: bool
    has_lowercase: bool
    has_digit: bool
    has_special: bool
    has_whitespace: bool
    is_common_password: bool
    has_weak_pattern: bool
    pattern_warnings: list[str]
    checklist: list[dict[str, Any]]
    suggestions: list[str]
    estimated_crack_time: str
    zxcvbn_score: int | None
    used_zxcvbn: bool


def _is_common_or_variant(password: str) -> tuple[bool, bool]:
    """
    Check if a password matches a known common password directly or after
    normalizing common leetspeak substitutions and leading/trailing digits or symbols.

    Returns:
        (is_exact_common, is_variant_common)
    """
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS:
        return True, False

    # Strip simple prefix/suffix numbers or symbols before and after de-leeting
    # so inputs like "P@ssw0rd!" normalize cleanly to "password".
    stripped_outer = _LEADING_NON_ALPHA_RE.sub("", _TRAILING_NON_ALPHA_RE.sub("", lowered))
    de_leeted = lowered.translate(_LEET_TRANSLATION)
    de_leeted_outer = stripped_outer.translate(_LEET_TRANSLATION)
    stripped_de_leeted = _LEADING_NON_ALPHA_RE.sub(
        "", _TRAILING_NON_ALPHA_RE.sub("", de_leeted)
    )

    for candidate in (de_leeted, de_leeted_outer, stripped_de_leeted):
        if len(candidate) >= 4 and candidate in COMMON_PASSWORDS:
            return False, True

    return False, False


def _has_sequential_run(password: str, min_run: int = 4) -> bool:
    """Detect ascending or descending runs of letters or digits (e.g., 1234, abcd)."""
    if len(password) < min_run:
        return False

    lowered = password.lower()
    asc_count = 1
    desc_count = 1

    for idx in range(1, len(lowered)):
        prev_char = lowered[idx - 1]
        curr_char = lowered[idx]

        # Only compare consecutive characters within the same alphanumeric group.
        same_alpha = prev_char.isalpha() and curr_char.isalpha()
        same_digit = prev_char.isdigit() and curr_char.isdigit()

        if (same_alpha or same_digit) and (ord(curr_char) - ord(prev_char) == 1):
            asc_count += 1
        else:
            asc_count = 1

        if (same_alpha or same_digit) and (ord(prev_char) - ord(curr_char) == 1):
            desc_count += 1
        else:
            desc_count = 1

        if asc_count >= min_run or desc_count >= min_run:
            return True

    return False


def _has_keyboard_walk(password: str, min_run: int = 4) -> bool:
    """Detect adjacent keyboard row sequences (forward or reverse), e.g., 'qwer'."""
    lowered = password.lower()
    if len(lowered) < min_run:
        return False

    for row in _KEYBOARD_ROWS:
        reversed_row = row[::-1]
        for start in range(len(row) - min_run + 1):
            chunk = row[start : start + min_run]
            rev_chunk = reversed_row[start : start + min_run]
            if chunk in lowered or rev_chunk in lowered:
                return True

    return False


def _format_duration(seconds: float) -> str:
    """Format a duration in seconds into a human-readable crack-time estimate."""
    if seconds < 1:
        return "Less than 1 second"
    if seconds < 60:
        return f"{int(seconds)} seconds"
    minutes = seconds / 60
    if minutes < 60:
        return f"{int(minutes)} minutes"
    hours = minutes / 60
    if hours < 24:
        return f"{int(hours)} hours"
    days = hours / 24
    if days < 365:
        return f"{int(days)} days"
    years = days / 365.25
    if years < 1_000:
        return f"{int(years)} years"
    if years < 1_000_000:
        return f"{years / 1_000:.1f} thousand years"
    if years < 1_000_000_000:
        return f"{years / 1_000_000:.1f} million years"
    return "Centuries+"


def _estimate_offline_crack_time(entropy_bits: float) -> str:
    """
    Conservative fallback crack-time estimate assuming an offline GPU rig
    attempting 10^10 (10 billion) fast hashes per second.
    """
    if entropy_bits <= 0:
        return "Instant"
    # Average search space is 50% of 2^entropy_bits.
    capped_bits = min(entropy_bits, 120.0)
    average_guesses = (2.0**capped_bits) / 2.0
    guesses_per_second = 1e10
    seconds = average_guesses / guesses_per_second
    return _format_duration(seconds)


def _classify_score(score: int) -> str:
    """Map a numeric score (0-100) to one of five strength classifications."""
    if score <= 20:
        return "Very Weak"
    if score <= 40:
        return "Weak"
    if score <= 65:
        return "Medium"
    if score <= 85:
        return "Strong"
    return "Very Strong"


def analyze_password(password: str, use_zxcvbn: bool = True) -> PasswordAnalysis:
    """
    Evaluate password strength using regex character checks, entropy calculation,
    common-password/pattern detection, and optional zxcvbn estimation.

    Args:
        password: The plaintext password string to evaluate in memory.
        use_zxcvbn: Whether to incorporate zxcvbn estimation when installed.

    Returns:
        PasswordAnalysis containing score, classification, checklist, and tips.

    Raises:
        TypeError: If password is not a string.
        ValueError: If password is empty, whitespace-only, or exceeds max length.
    """
    if not isinstance(password, str):
        raise TypeError("Invalid input: password must be a text string.")

    if not password:
        raise ValueError("Please enter a password to analyze.")

    if not password.strip():
        raise ValueError("Password cannot contain only whitespace characters.")

    length = len(password)
    if length > MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"Password exceeds the maximum supported length of {MAX_PASSWORD_LENGTH} characters."
        )

    # 1. Regex character-class detection
    has_uppercase = bool(_UPPERCASE_RE.search(password))
    has_lowercase = bool(_LOWERCASE_RE.search(password))
    has_digit = bool(_DIGIT_RE.search(password))
    has_special = bool(_SPECIAL_RE.search(password))
    has_whitespace = bool(_WHITESPACE_RE.search(password))
    unique_chars = len(set(password))

    # 2. Character pool & Shannon-style pool entropy
    pool_size = 0
    if has_lowercase:
        pool_size += 26
    if has_uppercase:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_special:
        pool_size += 32
    if has_whitespace:
        pool_size += 1

    entropy_bits = round(length * math.log2(pool_size), 2) if pool_size > 0 else 0.0

    # 3. Common password and predictable pattern checks
    is_exact_common, is_variant_common = _is_common_or_variant(password)
    is_common_password = is_exact_common or is_variant_common

    has_repeats = bool(_REPEATED_CHAR_RE.search(password))
    has_sequence = _has_sequential_run(password)
    has_kboard_walk = _has_keyboard_walk(password)
    has_year = bool(_YEAR_RE.search(password))

    pattern_warnings: list[str] = []
    if is_exact_common:
        pattern_warnings.append("Matches a widely known, commonly breached password.")
    elif is_variant_common:
        pattern_warnings.append(
            "Closely resembles a common password with simple substitutions or digits."
        )
    if has_repeats:
        pattern_warnings.append("Contains repeated consecutive characters (e.g., 'aaa' or '111').")
    if has_sequence:
        pattern_warnings.append("Contains predictable ascending or descending sequences.")
    if has_kboard_walk:
        pattern_warnings.append("Contains a predictable keyboard-row pattern.")
    if has_year:
        pattern_warnings.append("Contains a 4-digit year pattern that attackers often guess.")

    has_weak_pattern = has_repeats or has_sequence or has_kboard_walk

    # 4. Optional zxcvbn estimation (truncated to _ZXCVBN_MAX_LENGTH for speed)
    zxcvbn_score: int | None = None
    zxcvbn_crack_time: str | None = None
    zxcvbn_suggestions: list[str] = []
    used_zxcvbn = False

    if use_zxcvbn and ZXCVBN_AVAILABLE and _zxcvbn_evaluate is not None:
        z_result = _zxcvbn_evaluate(password[:_ZXCVBN_MAX_LENGTH])
        zxcvbn_score = int(z_result.get("score", 0))
        crack_displays = z_result.get("crack_times_display", {})
        zxcvbn_crack_time = crack_displays.get("offline_fast_hashing_1e10_per_second")
        feedback = z_result.get("feedback", {})
        zxcvbn_suggestions = [
            str(item) for item in feedback.get("suggestions", []) if isinstance(item, str)
        ]
        used_zxcvbn = True

    # 5. Deterministic 0-100 scoring model
    # Length contributes up to 35 points.
    if length >= 16:
        length_points = 35
    elif length >= 12:
        length_points = 28
    elif length >= 8:
        length_points = 18
    elif length >= 6:
        length_points = 8
    else:
        length_points = 2

    # Character variety contributes up to 25 points.
    variety_points = (
        (6 if has_uppercase else 0)
        + (6 if has_lowercase else 0)
        + (6 if has_digit else 0)
        + (7 if has_special else 0)
    )

    # Character diversity (unique characters relative to length) contributes up to 10 points.
    diversity_ratio = unique_chars / length
    diversity_points = round(min(1.0, diversity_ratio) * 10)

    # Pattern resistance & zxcvbn/entropy bonus contributes up to 30 points.
    if used_zxcvbn and zxcvbn_score is not None:
        pattern_points = zxcvbn_score * 7  # 0, 7, 14, 21, 28
        if not has_weak_pattern and not is_common_password:
            pattern_points += 2
    else:
        entropy_bonus = min(10, int(max(0.0, entropy_bits - 28.0) / 5.0))
        pattern_points = 20 + entropy_bonus
        if has_repeats:
            pattern_points -= 10
        if has_sequence:
            pattern_points -= 10
        if has_kboard_walk:
            pattern_points -= 10
        if has_year:
            pattern_points -= 5
        pattern_points = max(0, min(30, pattern_points))

    raw_score = length_points + variety_points + diversity_points + pattern_points

    # Apply strict security caps so obvious weaknesses cannot score "Strong".
    if is_exact_common:
        raw_score = min(raw_score, 15)
    elif is_variant_common:
        raw_score = min(raw_score, 30)

    if length < 6:
        raw_score = min(raw_score, 20)
    elif length < 8:
        raw_score = min(raw_score, 38)

    if entropy_bits < 36.0:
        raw_score = min(raw_score, 35)
    elif entropy_bits < 52.0:
        raw_score = min(raw_score, 60)
    elif length < 12 or entropy_bits < 72.0:
        raw_score = min(raw_score, 85)

    if has_weak_pattern and length < 12:
        raw_score = min(raw_score, 55)

    if used_zxcvbn and zxcvbn_score is not None:
        if zxcvbn_score == 0:
            raw_score = min(raw_score, 20)
        elif zxcvbn_score == 1:
            raw_score = min(raw_score, 40)
        elif zxcvbn_score == 2:
            raw_score = min(raw_score, 65)

    score = max(0, min(100, int(raw_score)))
    classification = _classify_score(score)

    # 6. Estimated crack time
    if is_exact_common:
        estimated_crack_time = "Instant (found in common password lists)"
    elif zxcvbn_crack_time:
        estimated_crack_time = str(zxcvbn_crack_time).capitalize()
    else:
        estimated_crack_time = _estimate_offline_crack_time(entropy_bits)

    # 7. Security checklist
    checklist = [
        {
            "id": "min_length",
            "label": "Minimum Length (8+ characters)",
            "passed": length >= 8,
            "detail": f"Current length: {length} characters",
        },
        {
            "id": "rec_length",
            "label": "Recommended Length (12+ characters)",
            "passed": length >= 12,
            "detail": "12-16+ characters strongly recommended",
        },
        {
            "id": "uppercase",
            "label": "Uppercase Letters (A-Z)",
            "passed": has_uppercase,
            "detail": "At least one uppercase letter",
        },
        {
            "id": "lowercase",
            "label": "Lowercase Letters (a-z)",
            "passed": has_lowercase,
            "detail": "At least one lowercase letter",
        },
        {
            "id": "numbers",
            "label": "Numbers (0-9)",
            "passed": has_digit,
            "detail": "At least one numeric digit",
        },
        {
            "id": "special",
            "label": "Special Characters (!@#$...)",
            "passed": has_special,
            "detail": "At least one symbol outside A-Z, a-z, 0-9",
        },
        {
            "id": "not_common",
            "label": "Not a Common or Leaked Password",
            "passed": not is_common_password,
            "detail": "Checked against common dictionary/leaked entries",
        },
        {
            "id": "no_patterns",
            "label": "No Predictable Patterns or Repeats",
            "passed": not has_weak_pattern,
            "detail": "Checks for sequences, repeats, and keyboard walks",
        },
    ]

    # 8. Actionable improvement suggestions (never echoing the password)
    suggestions: list[str] = []
    if is_common_password:
        suggestions.append(
            "Replace this password immediately—it matches or closely resembles a commonly breached password."
        )
    if length < 12:
        suggestions.append(
            "Increase the length to at least 12 characters (16+ characters provides much stronger resistance)."
        )
    if not has_uppercase:
        suggestions.append("Add uppercase letters (A-Z) to expand the character pool.")
    if not has_lowercase:
        suggestions.append("Add lowercase letters (a-z) for balanced character diversity.")
    if not has_digit:
        suggestions.append("Include numbers (0-9) placed unpredictably, not just at the end.")
    if not has_special:
        suggestions.append("Include special characters (such as !, @, #, %, &) to increase complexity.")
    if has_repeats:
        suggestions.append("Avoid repeating the same character three or more times in a row.")
    if has_sequence:
        suggestions.append("Avoid sequential numbers or letters (such as 1234 or abcd).")
    if has_kboard_walk:
        suggestions.append("Avoid adjacent keyboard patterns (such as qwerty or asdf).")
    if has_year:
        suggestions.append("Avoid including calendar or birth years.")
    if unique_chars < max(4, length // 2):
        suggestions.append("Use more distinct characters instead of reusing the same few characters.")

    for z_tip in zxcvbn_suggestions:
        if z_tip not in suggestions:
            suggestions.append(z_tip)

    if not suggestions:
        suggestions.append(
            "Great structure! Keep this password unique to one account and enable Multi-Factor Authentication (MFA)."
        )

    return PasswordAnalysis(
        length=length,
        score=score,
        classification=classification,
        entropy_bits=entropy_bits,
        pool_size=pool_size,
        unique_chars=unique_chars,
        has_uppercase=has_uppercase,
        has_lowercase=has_lowercase,
        has_digit=has_digit,
        has_special=has_special,
        has_whitespace=has_whitespace,
        is_common_password=is_common_password,
        has_weak_pattern=has_weak_pattern,
        pattern_warnings=pattern_warnings,
        checklist=checklist,
        suggestions=suggestions,
        estimated_crack_time=estimated_crack_time,
        zxcvbn_score=zxcvbn_score,
        used_zxcvbn=used_zxcvbn,
    )
