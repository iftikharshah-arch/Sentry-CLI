"""
Tests for app/config/settings.py's get_settings() production guard.

No test coverage existed for this at all before -- found during the
final auth review pass. Covers both the pre-existing placeholder check
and the minimum-length check added in the same pass.
"""

import pytest

from app.config.settings import Settings, get_settings


@pytest.fixture(autouse=True)
def _clear_settings_cache():
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


class TestProductionSecretGuard:
    def test_placeholder_secret_rejected_in_production(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setenv("JWT_SECRET_KEY", "CHANGE_ME_IN_ENV")

        with pytest.raises(RuntimeError, match="placeholder secret"):
            get_settings()

    def test_short_secret_rejected_in_production(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setenv("JWT_SECRET_KEY", "too-short")

        with pytest.raises(RuntimeError, match="too short"):
            get_settings()

    def test_adequate_secret_accepted_in_production(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setenv("JWT_SECRET_KEY", "a" * 32)
        monkeypatch.setenv("DEBUG", "false")
        monkeypatch.setenv("EMAIL_PROVIDER", "smtp")
        monkeypatch.setenv("SMTP_HOST", "smtp.example.test")

        settings = get_settings()
        assert settings.JWT_SECRET_KEY.get_secret_value() == "a" * 32

    def test_placeholder_secret_allowed_outside_production(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "testing")
        monkeypatch.setenv("JWT_SECRET_KEY", "CHANGE_ME_IN_ENV")

        settings = get_settings()
        assert settings.JWT_SECRET_KEY.get_secret_value() == "CHANGE_ME_IN_ENV"

    def test_short_secret_allowed_outside_production(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "development")
        monkeypatch.setenv("JWT_SECRET_KEY", "dev")

        settings = get_settings()
        assert settings.JWT_SECRET_KEY.get_secret_value() == "dev"


class TestProductionDebugGuard:
    def test_debug_true_rejected_in_production(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setenv("JWT_SECRET_KEY", "a" * 32)
        monkeypatch.setenv("DEBUG", "true")

        with pytest.raises(RuntimeError, match="DEBUG=true"):
            get_settings()

    def test_debug_false_accepted_in_production(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setenv("JWT_SECRET_KEY", "a" * 32)
        monkeypatch.setenv("DEBUG", "false")
        monkeypatch.setenv("EMAIL_PROVIDER", "smtp")
        monkeypatch.setenv("SMTP_HOST", "smtp.example.test")

        settings = get_settings()
        assert settings.DEBUG is False

    def test_debug_true_allowed_outside_production(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "development")
        monkeypatch.setenv("DEBUG", "true")

        settings = get_settings()
        assert settings.DEBUG is True


class TestProductionCorsGuard:
    def test_wildcard_origin_rejected_in_production(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setenv("JWT_SECRET_KEY", "a" * 32)
        monkeypatch.setenv("DEBUG", "false")
        monkeypatch.setenv("CORS_ALLOWED_ORIGINS", '["*"]')

        with pytest.raises(RuntimeError, match="CORS_ALLOWED_ORIGINS"):
            get_settings()

    def test_specific_origins_accepted_in_production(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setenv("JWT_SECRET_KEY", "a" * 32)
        monkeypatch.setenv("DEBUG", "false")
        monkeypatch.setenv("CORS_ALLOWED_ORIGINS", '["https://real-frontend.example.com"]')
        monkeypatch.setenv("EMAIL_PROVIDER", "smtp")
        monkeypatch.setenv("SMTP_HOST", "smtp.example.test")

        settings = get_settings()
        assert settings.CORS_ALLOWED_ORIGINS == ["https://real-frontend.example.com"]

    def test_wildcard_origin_allowed_outside_production(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "development")
        monkeypatch.setenv("CORS_ALLOWED_ORIGINS", '["*"]')

        settings = get_settings()
        assert settings.CORS_ALLOWED_ORIGINS == ["*"]
