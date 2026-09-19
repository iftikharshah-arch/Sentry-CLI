import pytest

from app.core.exceptions import AuthorizationError
from app.engine.security.target_validation import TargetType, validate_target_submission


class TestSSRFGuardIPLiterals:
    @pytest.mark.asyncio
    async def test_allows_public_ip(self):
        validated = await validate_target_submission("8.8.8.8")
        assert validated.target_type == TargetType.IP
        assert validated.resolved_ip == "8.8.8.8"

    @pytest.mark.parametrize(
        "blocked_ip",
        [
            "127.0.0.1",       # loopback
            "10.0.0.1",        # private
            "172.16.0.1",      # private
            "192.168.1.1",     # private
            "169.254.169.254", # link-local / cloud metadata
            "224.0.0.1",       # multicast
            "0.0.0.0",         # unspecified
        ],
    )
    @pytest.mark.asyncio
    async def test_rejects_disallowed_ip_ranges(self, blocked_ip):
        with pytest.raises(AuthorizationError):
            await validate_target_submission(blocked_ip)

    @pytest.mark.asyncio
    async def test_rejects_ipv6_loopback(self):
        with pytest.raises(AuthorizationError):
            await validate_target_submission("::1")


class TestSSRFGuardDomains:
    @pytest.mark.asyncio
    async def test_rejects_malformed_domain(self):
        with pytest.raises(AuthorizationError):
            await validate_target_submission("not a domain!!")

    @pytest.mark.asyncio
    async def test_rejects_metadata_hostname_literal(self):
        with pytest.raises(AuthorizationError):
            await validate_target_submission("metadata.google.internal")

    @pytest.mark.asyncio
    async def test_accepts_valid_domain_format(self, monkeypatch):
        # Isolate from real DNS -- unit test, not integration.
        # NOTE: renamed to _resolve_domain_blocking when the blocking-DNS
        # bug was fixed (it's now only ever called via asyncio.to_thread).
        import app.engine.security.target_validation as tv

        monkeypatch.setattr(tv, "_resolve_domain_blocking", lambda domain: "93.184.216.34")
        validated = await validate_target_submission("example.com")
        assert validated.target_type == TargetType.DOMAIN
        assert validated.resolved_ip == "93.184.216.34"

    @pytest.mark.asyncio
    async def test_rejects_domain_resolving_to_private_ip(self, monkeypatch):
        # DNS rebinding scenario: domain looks fine but resolves internally.
        import app.engine.security.target_validation as tv

        monkeypatch.setattr(tv, "_resolve_domain_blocking", lambda domain: "127.0.0.1")
        with pytest.raises(AuthorizationError):
            await validate_target_submission("evil.example.com")

    @pytest.mark.asyncio
    async def test_rejects_mixed_public_and_private_dns_answers(self, monkeypatch):
        import app.engine.security.target_validation as tv

        monkeypatch.setattr(
            tv, "_resolve_domain_blocking", lambda domain: ("93.184.216.34", "127.0.0.1")
        )
        with pytest.raises(AuthorizationError):
            await validate_target_submission("rebinding.example.com")
