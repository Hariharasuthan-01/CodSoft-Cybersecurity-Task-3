"""A small, local-only login demonstration with safer credential handling."""

import getpass
import hashlib
import hmac
import os
import re
import secrets
from dataclasses import dataclass
from typing import Dict


_USERNAME_PATTERN = re.compile(r"[A-Za-z0-9_]{3,32}\Z")
_MIN_PASSWORD_LENGTH = 12
_MAX_PASSWORD_LENGTH = 128
_PBKDF2_ITERATIONS = 600_000
_PEPPER_ENVIRONMENT_VARIABLE = "SECURE_LOGIN_PEPPER"
_DUMMY_SALT = bytes(16)


@dataclass(frozen=True)
class PasswordRecord:
    """The values retained for a user; the original password is never stored."""

    salt: bytes
    digest: bytes
    iterations: int


def load_pepper_from_environment() -> bytes:
    """Read the secret pepper without printing or exposing its value."""
    pepper = os.environ.get(_PEPPER_ENVIRONMENT_VARIABLE)
    if pepper is None or len(pepper.encode("utf-8")) < 32:
        raise RuntimeError(
            f"Set {_PEPPER_ENVIRONMENT_VARIABLE} to a random value "
            "of at least 32 bytes before starting the secure demo."
        )
    return pepper.encode("utf-8")


class LoginService:
    """In-memory registration and login service for a local learning exercise."""

    def __init__(self, pepper: bytes) -> None:
        if len(pepper) < 32:
            raise ValueError("The pepper must contain at least 32 bytes.")
        self._pepper = pepper
        self._users: Dict[str, PasswordRecord] = {}

    @staticmethod
    def _valid_username(username: str) -> bool:
        return _USERNAME_PATTERN.fullmatch(username) is not None

    @staticmethod
    def _valid_password(password: str) -> bool:
        return _MIN_PASSWORD_LENGTH <= len(password) <= _MAX_PASSWORD_LENGTH

    def _hash_password(self, password: str, salt: bytes) -> bytes:
        # A per-user random salt and a slow KDF make offline guessing harder.
        # HMAC applies the server-side pepper supplied outside the source code.
        peppered_password = hmac.new(
            self._pepper, password.encode("utf-8"), hashlib.sha256
        ).digest()
        return hashlib.pbkdf2_hmac(
            "sha256", peppered_password, salt, _PBKDF2_ITERATIONS
        )

    def register(self, username: str, password: str) -> None:
        """Validate and store a password hash, raising safe input errors."""
        if not self._valid_username(username):
            raise ValueError(
                "Username must be 3-32 characters using letters, numbers, or _."
            )
        if not self._valid_password(password):
            raise ValueError("Password must be between 12 and 128 characters.")
        if username in self._users:
            raise ValueError("That username is already registered.")

        salt = secrets.token_bytes(16)
        digest = self._hash_password(password, salt)
        self._users[username] = PasswordRecord(
            salt=salt, digest=digest, iterations=_PBKDF2_ITERATIONS
        )

    def authenticate(self, username: str, password: str) -> bool:
        """Return one generic result for invalid names and incorrect passwords."""
        if not self._valid_username(username) or not self._valid_password(password):
            return False

        record = self._users.get(username)
        salt = record.salt if record is not None else _DUMMY_SALT
        candidate_digest = self._hash_password(password, salt)
        if record is None:
            return False
        return hmac.compare_digest(record.digest, candidate_digest)


def main() -> int:
    """Run the interactive demo. Accounts exist only until this process exits."""
    try:
        pepper = load_pepper_from_environment()
    except RuntimeError as error:
        print(error)
        return 2

    service = LoginService(pepper)
    print("SECURE LOGIN DEMO - local only; accounts are not saved to disk.")

    while True:
        print("\n1) Register  2) Log in  3) Exit")
        choice = input("Choose an option: ").strip()
        if choice == "1":
            username = input("New username: ")
            password = getpass.getpass("New password (12-128 characters): ")
            try:
                service.register(username, password)
            except ValueError as error:
                print(error)
            else:
                print("Registration successful.")
        elif choice == "2":
            username = input("Username: ")
            password = getpass.getpass("Password: ")
            if service.authenticate(username, password):
                print("Login successful.")
            else:
                print("Invalid username or password.")
        elif choice == "3":
            return 0
        else:
            print("Choose 1, 2, or 3.")


if __name__ == "__main__":
    raise SystemExit(main())