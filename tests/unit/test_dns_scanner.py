import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ModuleStatus, ScanContext
from app.engine.scanners.dns_scanner import DNSScanner


class TestDNSScannerIPShortCircuit:
    @pytest.mark.asyncio
    async def test_ip_target_skips_dns_resolution(self, monkeypatch):
        monkeypatch.setattr(
            "app.engine.scanners.dns_scanner.revalidate_before_connect", async_noop_revalidate
        )

        scanner = DNSScanner()
        context = ScanContext(target_value="8.8.8.8", target_type="ip", resolved_ip="8.8.8.8")

        result = await scanner.run(context)

        assert result.status == ModuleStatus.SUCCESS
        assert "IP address" in result.summary


class TestDNSScannerFailureModeDistinction:
    """Gatekeeper Phase 2 regression tests for the fix confirmed necessary
    by HANDOFF_claude4_network_scanners.md: a resolver that never answers
    must not be reported identically to a domain that genuinely has no
    records of a given type."""

    @pytest.mark.asyncio
    async def test_resolver_timeout_is_distinguished_from_genuine_no_answer(self, monkeypatch):
        import dns.exception
        import dns.resolver

        import app.engine.scanners.dns_scanner as mod

        monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)

        class _FakeAnswer(list):
            pass

        async def fake_resolve(self, target, record_type):
            if record_type == "A":
                return _FakeAnswer(["203.0.113.10"])  # RFC 5737 TEST-NET-3
            if record_type == "TXT":
                raise dns.resolver.NoAnswer()  # genuine: domain exists, no TXT configured
            # AAAA/MX/NS: simulate an unreachable/blackholed resolver
            raise dns.exception.Timeout()

        monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", fake_resolve)

        scanner = DNSScanner()
        context = ScanContext(target_value="example.test", target_type="domain", resolved_ip="203.0.113.10")
        result = await scanner.run(context)

        assert result.raw_data["resolution_status"]["A"] == "resolved"
        assert result.raw_data["resolution_status"]["TXT"] == "no_answer"
        assert result.raw_data["resolution_status"]["AAAA"] == "resolver_error"
        assert result.raw_data["resolution_status"]["MX"] == "resolver_error"
        assert result.raw_data["resolution_status"]["NS"] == "resolver_error"
        assert result.raw_data["resolver_error_count"] == 3
        # The old bug: both TXT (genuine no-answer) and AAAA/MX/NS
        # (resolver never answered) collapsed to identical records=[] with
        # no way to tell them apart. Confirm they're now distinguishable
        # even though `records` itself is still [] in both cases.
        assert result.raw_data["records"]["TXT"] == []
        assert result.raw_data["records"]["AAAA"] == []
        assert "did not receive a real answer" in result.summary

    @pytest.mark.asyncio
    async def test_fully_healthy_resolution_has_zero_resolver_errors(self, monkeypatch):
        import app.engine.scanners.dns_scanner as mod

        monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)

        async def fake_resolve(self, target, record_type):
            return [f"{record_type.lower()}-value"]

        monkeypatch.setattr(mod.dns.asyncresolver.Resolver, "resolve", fake_resolve)

        scanner = DNSScanner()
        context = ScanContext(target_value="example.test", target_type="domain", resolved_ip="203.0.113.10")
        result = await scanner.run(context)

        assert result.raw_data["resolver_error_count"] == 0
        assert all(status == "resolved" for status in result.raw_data["resolution_status"].values())
        assert "did not receive a real answer" not in result.summary

