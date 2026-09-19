"""
Password hashing utilities (Argon2id).

Pure utilities — no login routes, no user model access, no session
handling. This module only knows how to hash and verify a string.
"""

import secrets

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError

# Argon2id is the OWASP-recommended variant; PasswordHasher defaults to
# argon2id with reasonable parameters. Tuned defaults kept explicit so
# they're visible/auditable rather than implicit library defaults.
_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=64 * 1024,  # 64 MB
    parallelism=2,
    hash_len=32,
    salt_len=16,
)


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password. Returns an encoded Argon2id hash string."""
    return _hasher.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verify a plaintext password against a stored hash.

    Returns False on mismatch or malformed hash rather than raising,
    so call sites can treat this as a simple boolean check.
    """
    try:
        return _hasher.verify(hashed_password, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(hashed_password: str) -> bool:
    """
    True if the stored hash was created with outdated parameters and
    should be re-hashed next time the plaintext is available (e.g. on
    next successful login).
    """
    return _hasher.check_needs_rehash(hashed_password)


# KI-002 mitigation: a valid-format Argon2id hash of an arbitrary,
# unguessable value that no real user will ever have as their actual
# password hash. Computed once at import time (this IS the expensive
# operation being amortized), not per request. Callers that need to
# reject a login attempt for a username that doesn't exist should still
# call verify_password() against this constant before raising, so the
# same Argon2 verification cost is paid whether or not the username is
# real -- otherwise the *response time* alone (independent of the
# response body, which is already correctly identical either way)
# leaks whether a given username exists.
DUMMY_HASH_FOR_TIMING_SAFETY = hash_password(secrets.token_urlsafe(32))
