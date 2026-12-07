"""
password_generator.py
---------------------
Cryptographically secure random password generator using Python's `secrets`
module.

Why `secrets` instead of `random`?
- Python's `random` module uses a Mersenne Twister PRNG designed for
  simulations, not security; its internal state can be inferred from outputs.
- `secrets` uses the operating system's cryptographically secure random number
  generator (CSPRNG), making generated passwords unpredictable.
"""

from __future__ import annotations

import secrets
import string

MIN_GENERATED_LENGTH = 4
MAX_GENERATED_LENGTH = 128

UPPERCASE_CHARS = string.ascii_uppercase
LOWERCASE_CHARS = string.ascii_lowercase
DIGIT_CHARS = string.digits
SPECIAL_CHARS = "!@#$%^&*()-_=+[]{}|;:,.<>?"
AMBIGUOUS_CHARS = frozenset("O0Il1")


def _filter_ambiguous(chars: str, exclude_ambiguous: bool) -> str:
    """Remove visually similar characters (O, 0, I, l, 1) when requested."""
    if not exclude_ambiguous:
        return chars
    return "".join(ch for ch in chars if ch not in AMBIGUOUS_CHARS)


def _secure_shuffle(items: list[str]) -> None:
    """
    Shuffle a list in place using the Fisher-Yates algorithm powered by
    `secrets.randbelow` (cryptographically secure).
    """
    for idx in range(len(items) - 1, 0, -1):
        swap_idx = secrets.randbelow(idx + 1)
        items[idx], items[swap_idx] = items[swap_idx], items[idx]


def generate_secure_password(
    length: int = 16,
    use_uppercase: bool = True,
    use_lowercase: bool = True,
    use_digits: bool = True,
    use_special: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """
    Generate a cryptographically secure random password.

    Guarantees at least one character from each enabled character group, then
    fills the remaining positions from the combined character pool and shuffles
    securely.

    Args:
        length: Desired password length (4 to 128).
        use_uppercase: Include uppercase letters (A-Z).
        use_lowercase: Include lowercase letters (a-z).
        use_digits: Include numeric digits (0-9).
        use_special: Include special symbols.
        exclude_ambiguous: Omit visually confusing characters (O, 0, I, l, 1).

    Returns:
        A randomly generated password string (never logged or stored).

    Raises:
        ValueError: If length or character-pool options are invalid.
    """
    if isinstance(length, bool) or not isinstance(length, int):
        raise ValueError("Password length must be a valid integer.")

    if length < MIN_GENERATED_LENGTH or length > MAX_GENERATED_LENGTH:
        raise ValueError(
            f"Password length must be between {MIN_GENERATED_LENGTH} and {MAX_GENERATED_LENGTH} characters."
        )

    pools: list[str] = []
    if use_uppercase:
        pools.append(_filter_ambiguous(UPPERCASE_CHARS, exclude_ambiguous))
    if use_lowercase:
        pools.append(_filter_ambiguous(LOWERCASE_CHARS, exclude_ambiguous))
    if use_digits:
        pools.append(_filter_ambiguous(DIGIT_CHARS, exclude_ambiguous))
    if use_special:
        pools.append(SPECIAL_CHARS)

    # Filter out any empty pools just in case.
    pools = [pool for pool in pools if pool]

    if not pools:
        raise ValueError("Please select at least one character type.")

    if length < len(pools):
        raise ValueError(
            f"Password length must be at least {len(pools)} to include one character from each selected group."
        )

    # Guarantee one character from every selected character pool.
    password_chars: list[str] = [secrets.choice(pool) for pool in pools]

    # Fill the remaining positions from the unified pool.
    combined_pool = "".join(pools)
    for _ in range(length - len(password_chars)):
        password_chars.append(secrets.choice(combined_pool))

    # Shuffle securely so guaranteed positions are unpredictable.
    _secure_shuffle(password_chars)

    return "".join(password_chars)
