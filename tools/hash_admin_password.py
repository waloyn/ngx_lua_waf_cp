#!/usr/bin/env python3
"""Generate admin_password_hash without putting the password in argv/history."""
import getpass
import hashlib
import secrets

if __name__ == "__main__":
    password = getpass.getpass("New administrator password (at least 16 characters): ")
    if len(password) < 16:
        raise SystemExit("Password must contain at least 16 characters")
    if password != getpass.getpass("Confirm password: "):
        raise SystemExit("Passwords do not match")
    salt = secrets.token_bytes(16)
    rounds = 600000
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    print(f'admin_password_hash = "pbkdf2-sha256${rounds}${salt.hex()}${digest.hex()}"')
