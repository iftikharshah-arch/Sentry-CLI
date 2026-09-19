import time
from datetime import timedelta

import jwt
import pytest

from app.core.exceptions import AuthenticationError
from app.security.tokens import (
    TokenType,
    _create_token,
    create_access_token,
    create_refresh_token,
    decode_token,
)


class TestTokenCreationAndDecoding:
    def test_access_token_roundtrip(self):
        token = create_access_token(subject="user-123")
        payload = decode_token(token, expected_type=TokenType.ACCESS)

        assert payload["sub"] == "user-123"
        assert payload["type"] == TokenType.ACCESS.value

    def test_refresh_token_roundtrip(self):
        token = create_refresh_token(subject="user-123")
        payload = decode_token(token, expected_type=TokenType.REFRESH)

        assert payload["sub"] == "user-123"
        assert payload["type"] == TokenType.REFRESH.value

    def test_decode_rejects_wrong_token_type(self):
        access_token = create_access_token(subject="user-123")
        with pytest.raises(AuthenticationError):
            decode_token(access_token, expected_type=TokenType.REFRESH)

    def test_decode_rejects_expired_token(self):
        expired = _create_token(
            subject="user-123",
            token_type=TokenType.ACCESS,
            expires_delta=timedelta(seconds=-1),
        )
        with pytest.raises(AuthenticationError):
            decode_token(expired, expected_type=TokenType.ACCESS)

    def test_decode_rejects_garbage_token(self):
        with pytest.raises(AuthenticationError):
            decode_token("not.a.valid.token")

    def test_decode_rejects_token_signed_with_wrong_key(self):
        bad_token = jwt.encode({"sub": "user-123", "type": "access"}, "wrong-key", algorithm="HS256")
        with pytest.raises(AuthenticationError):
            decode_token(bad_token)

    def test_extra_claims_are_preserved(self):
        token = create_access_token(subject="user-123", extra_claims={"foo": "bar"})
        payload = decode_token(token)
        assert payload["foo"] == "bar"
