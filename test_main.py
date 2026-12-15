import unittest
from main import score_password, calculate_entropy


class TestPasswordChecker(unittest.TestCase):
    def test_entropy_lower_digits(self):
        # 8 chars from a 36-character pool: 8 * log2(36)
        self.assertEqual(calculate_entropy("abcd5678"), 41.36)

    def test_common_password_is_weak(self):
        self.assertLess(score_password("password123")["score"], 20)

    def test_leetspeak_common_password(self):
        self.assertLess(score_password("P@ssw0rd")["score"], 20)

    def test_sequence_penalised(self):
        self.assertLess(score_password("abcd1234XY")["score"],
                        score_password("xK7mQ2pLdR")["score"])

    def test_strong_password(self):
        self.assertGreaterEqual(score_password("T9#vLq2!mZx8@Rw4")["score"], 80)

    def test_empty_password(self):
        self.assertEqual(score_password("")["score"], 0)


if __name__ == "__main__":
    unittest.main()
