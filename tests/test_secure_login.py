import os
import unittest
from unittest.mock import patch

from secure_app.secure_login import (
    LoginService,
    PasswordRecord,
    load_pepper_from_environment,
)


TEST_PEPPER = b"test-only-pepper-value-at-least-32-bytes"


class LoginServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.service = LoginService(TEST_PEPPER)

    def test_registration_stores_hash_and_unique_salt_not_password(self) -> None:
        password = "correct horse battery staple"
        self.service.register("learner_1", password)

        record = self.service._users["learner_1"]
        self.assertIsInstance(record, PasswordRecord)
        self.assertNotEqual(record.digest, password.encode("utf-8"))
        self.assertEqual(len(record.salt), 16)
        self.assertTrue(self.service.authenticate("learner_1", password))

    def test_each_registration_uses_a_different_salt(self) -> None:
        self.service.register("learner_1", "correct horse battery staple")
        self.service.register("learner_2", "correct horse battery staple")

        first = self.service._users["learner_1"]
        second = self.service._users["learner_2"]
        self.assertNotEqual(first.salt, second.salt)
        self.assertNotEqual(first.digest, second.digest)

    def test_bad_password_and_unknown_user_have_same_result(self) -> None:
        self.service.register("learner_1", "correct horse battery staple")

        self.assertFalse(self.service.authenticate("learner_1", "wrong password"))
        self.assertFalse(self.service.authenticate("unknown_1", "wrong password"))

    def test_unknown_username_still_uses_password_hashing_work(self) -> None:
        with patch.object(
            self.service, "_hash_password", wraps=self.service._hash_password
        ) as hash_password:
            self.assertFalse(
                self.service.authenticate("unknown_1", "wrong password")
            )

        hash_password.assert_called_once()

    def test_registration_rejects_invalid_username_and_password(self) -> None:
        with self.assertRaises(ValueError):
            self.service.register("x!", "correct horse battery staple")
        with self.assertRaises(ValueError):
            self.service.register("learner_1", "short")
        with self.assertRaises(ValueError):
            self.service.register("learner_1", "p" * 129)

    def test_environment_pepper_must_be_present_and_long_enough(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "SECURE_LOGIN_PEPPER"):
                load_pepper_from_environment()

        with patch.dict(os.environ, {"SECURE_LOGIN_PEPPER": "too-short"}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "SECURE_LOGIN_PEPPER"):
                load_pepper_from_environment()

        with patch.dict(
            os.environ,
            {"SECURE_LOGIN_PEPPER": "a-random-test-value-at-least-32-bytes"},
            clear=True,
        ):
            self.assertGreaterEqual(len(load_pepper_from_environment()), 32)


if __name__ == "__main__":
    unittest.main()