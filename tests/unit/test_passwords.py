from app.security.passwords import hash_password, needs_rehash, verify_password


class TestPasswordHashing:
    def test_hash_and_verify_roundtrip(self):
        plain = "correct horse battery staple"
        hashed = hash_password(plain)

        assert hashed != plain
        assert verify_password(plain, hashed) is True

    def test_verify_rejects_wrong_password(self):
        hashed = hash_password("real-password")
        assert verify_password("wrong-password", hashed) is False

    def test_verify_rejects_malformed_hash(self):
        assert verify_password("anything", "not-a-real-hash") is False

    def test_needs_rehash_false_for_freshly_hashed(self):
        hashed = hash_password("some-password")
        assert needs_rehash(hashed) is False

    def test_two_hashes_of_same_password_differ(self):
        # Argon2 uses a random salt per hash.
        h1 = hash_password("same-password")
        h2 = hash_password("same-password")
        assert h1 != h2
