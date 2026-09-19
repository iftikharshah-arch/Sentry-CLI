"""Tests for app/security/password_policy.py."""

import pytest

from app.config.settings import Settings
from app.core.exceptions import ValidationAppException
from app.security.password_policy import validate_password_strength


@pytest.fixture
def settings() -> Settings:
    return Settings(
        ENVIRONMENT="testing",
        JWT_SECRET_KEY="test-secret-key-not-for-production",
        DATABASE_URL="postgresql+asyncpg://postgres:postgres@localhost:5432/vulnscanner_test",
    )


class TestValidatePasswordStrength:
    def test_valid_password_raises_nothing(self, settings: Settings):
        validate_password_strength("Str0ng!Passw0rd", settings=settings)  # should not raise

    def test_too_short_is_rejected(self, settings: Settings):
        with pytest.raises(ValidationAppException) as exc_info:
            validate_password_strength("Sh0rt!", settings=settings)
        issues = {d["issue"] for d in exc_info.value.details}
        assert f"min_length_{settings.PASSWORD_MIN_LENGTH}" in issues

    def test_too_long_is_rejected(self, settings: Settings):
        with pytest.raises(ValidationAppException) as exc_info:
            validate_password_strength("A1!" + "a" * settings.PASSWORD_MAX_LENGTH, settings=settings)
        issues = {d["issue"] for d in exc_info.value.details}
        assert f"max_length_{settings.PASSWORD_MAX_LENGTH}" in issues

    def test_missing_uppercase_is_rejected(self, settings: Settings):
        with pytest.raises(ValidationAppException) as exc_info:
            validate_password_strength("lowercase123!pass", settings=settings)
        issues = {d["issue"] for d in exc_info.value.details}
        assert "requires_uppercase" in issues

    def test_missing_lowercase_is_rejected(self, settings: Settings):
        with pytest.raises(ValidationAppException) as exc_info:
            validate_password_strength("UPPERCASE123!PASS", settings=settings)
        issues = {d["issue"] for d in exc_info.value.details}
        assert "requires_lowercase" in issues

    def test_missing_number_is_rejected(self, settings: Settings):
        with pytest.raises(ValidationAppException) as exc_info:
            validate_password_strength("NoNumbersHere!Pass", settings=settings)
        issues = {d["issue"] for d in exc_info.value.details}
        assert "requires_number" in issues

    def test_missing_special_character_is_rejected(self, settings: Settings):
        with pytest.raises(ValidationAppException) as exc_info:
            validate_password_strength("NoSpecialChars123", settings=settings)
        issues = {d["issue"] for d in exc_info.value.details}
        assert "requires_special_character" in issues

    def test_common_weak_password_is_rejected_even_if_it_meets_every_other_rule(self, settings: Settings):
        """
        "Password123!" satisfies every character-class rule -- length,
        uppercase, lowercase, number, special character -- yet is still
        one of the first passwords an attacker would try. The common-
        password check exists specifically to catch this class of
        "technically compliant but trivially guessable" password.
        """
        with pytest.raises(ValidationAppException) as exc_info:
            validate_password_strength("Password123!", settings=settings)
        issues = {d["issue"] for d in exc_info.value.details}
        assert "too_common" in issues

    def test_leading_or_trailing_whitespace_is_rejected(self, settings: Settings):
        with pytest.raises(ValidationAppException) as exc_info:
            validate_password_strength(" Str0ng!Passw0rd", settings=settings)
        issues = {d["issue"] for d in exc_info.value.details}
        assert "leading_or_trailing_whitespace" in issues

    def test_multiple_violations_are_all_reported_at_once(self, settings: Settings):
        """The frontend needs every unmet rule in one response to render a live checklist, not one-at-a-time."""
        with pytest.raises(ValidationAppException) as exc_info:
            validate_password_strength("short", settings=settings)
        issues = {d["issue"] for d in exc_info.value.details}
        assert len(issues) > 1

    def test_error_code_is_weak_password(self, settings: Settings):
        with pytest.raises(ValidationAppException) as exc_info:
            validate_password_strength("short", settings=settings)
        assert exc_info.value.error_code == "WEAK_PASSWORD"
