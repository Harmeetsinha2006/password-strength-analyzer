"""
Sample unit tests for password_checker.py and password_generator.py.

Run with:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import unittest

from password_checker import MAX_PASSWORD_LENGTH, analyze_password
from password_generator import AMBIGUOUS_CHARS, generate_secure_password


class TestPasswordChecker(unittest.TestCase):
    """Test cases for password strength evaluation and input validation."""

    def test_common_password_is_very_weak(self) -> None:
        result = analyze_password("password123", use_zxcvbn=False)
        self.assertTrue(result.is_common_password)
        self.assertEqual(result.classification, "Very Weak")
        self.assertLessEqual(result.score, 20)

    def test_leetspeak_common_variant_is_flagged(self) -> None:
        result = analyze_password("P@ssw0rd!", use_zxcvbn=False)
        self.assertTrue(result.is_common_password)
        self.assertIn(result.classification, {"Very Weak", "Weak"})

    def test_short_password_is_weak_or_very_weak(self) -> None:
        result = analyze_password("Ab1!", use_zxcvbn=False)
        self.assertEqual(result.classification, "Very Weak")
        self.assertLessEqual(result.score, 20)

    def test_medium_and_strong_classifications(self) -> None:
        medium_result = analyze_password("mygarden9", use_zxcvbn=False)
        self.assertEqual(medium_result.classification, "Medium")
        self.assertFalse(medium_result.has_uppercase)
        self.assertTrue(medium_result.has_lowercase)
        self.assertTrue(medium_result.has_digit)
        self.assertFalse(medium_result.has_special)

        strong_result = analyze_password("RiverStone9", use_zxcvbn=False)
        self.assertEqual(strong_result.classification, "Strong")
        self.assertTrue(strong_result.has_uppercase)

    def test_very_strong_password_passes_all_checks(self) -> None:
        result = analyze_password("K9$mP2!xQ7@vL4#nR8", use_zxcvbn=False)
        self.assertEqual(result.classification, "Very Strong")
        self.assertGreaterEqual(result.score, 86)
        self.assertTrue(all(item["passed"] for item in result.checklist))

    def test_pattern_detection_sequences_and_repeats(self) -> None:
        result = analyze_password("Aa1234aaa!@#", use_zxcvbn=False)
        self.assertTrue(result.has_weak_pattern)
        self.assertGreaterEqual(len(result.pattern_warnings), 2)

    def test_keyboard_walk_detection(self) -> None:
        result = analyze_password("MyQwerPass!9", use_zxcvbn=False)
        self.assertTrue(result.has_weak_pattern)

    def test_invalid_inputs_raise_without_leaking_secret(self) -> None:
        with self.assertRaises(ValueError):
            analyze_password("")
        with self.assertRaises(ValueError):
            analyze_password("   ")
        with self.assertRaises(TypeError):
            analyze_password(12345)  # type: ignore[arg-type]

        oversized = "SecretToken!" * 30
        with self.assertRaises(ValueError) as ctx:
            analyze_password(oversized)
        self.assertGreater(len(oversized), MAX_PASSWORD_LENGTH)
        self.assertNotIn("SecretToken", str(ctx.exception))


class TestPasswordGenerator(unittest.TestCase):
    """Test cases for cryptographically secure password generation."""

    def test_default_generation_meets_all_character_classes(self) -> None:
        pw = generate_secure_password(length=16)
        self.assertEqual(len(pw), 16)
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))
        self.assertTrue(any(not c.isalnum() for c in pw))

    def test_exclude_ambiguous_characters(self) -> None:
        pw = generate_secure_password(length=40, use_special=False, exclude_ambiguous=True)
        self.assertFalse(any(ch in AMBIGUOUS_CHARS for ch in pw))

    def test_invalid_generator_options_raise_value_error(self) -> None:
        with self.assertRaises(ValueError):
            generate_secure_password(length=3)
        with self.assertRaises(ValueError):
            generate_secure_password(
                length=12,
                use_uppercase=False,
                use_lowercase=False,
                use_digits=False,
                use_special=False,
            )


if __name__ == "__main__":
    unittest.main()
