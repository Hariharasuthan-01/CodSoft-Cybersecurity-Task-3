"""Intentionally vulnerable, local-only login example for security training.

Do not reuse this example or put real credentials in it. It does not open a
network listener or contact any external service.
"""

from typing import Dict, Tuple


# Deliberately plaintext, fake demo credentials. Never use real credentials.
DEMO_USERS: Dict[str, str] = {"demo_user": "demo_password"}

# Deliberately hardcoded placeholder to demonstrate why secrets don't belong
# in source code. This value is not a real or usable application secret.
DEMO_APP_SECRET = "local-only-placeholder-secret"


def authenticate(username: str, password: str) -> Tuple[bool, str]:
    """Authenticate against the deliberately unsafe in-memory demo store."""
    stored_password = DEMO_USERS.get(username)

    # These separate errors disclose whether a username exists.
    if stored_password is None:
        return False, "No account exists for that username."
    if stored_password != password:
        return False, "Password is incorrect."

    return True, "Login successful."


def main() -> None:
    """Run one local login attempt; this demonstration has no network access."""
    print("INSECURE TRAINING DEMO - use fake values only; local process only.")
    username = input("Username: ")
    password = input("Password: ")
    _, message = authenticate(username, password)
    print(message)


if __name__ == "__main__":
    main()