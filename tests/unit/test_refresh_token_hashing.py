from app.repositories.refresh_token_repository import hash_token


class TestTokenHashing:
    def test_same_input_produces_same_hash(self):
        assert hash_token("abc123") == hash_token("abc123")

    def test_different_input_produces_different_hash(self):
        assert hash_token("abc123") != hash_token("xyz789")

    def test_hash_is_hex_sha256_length(self):
        assert len(hash_token("anything")) == 64
