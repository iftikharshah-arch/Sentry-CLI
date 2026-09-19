import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ScanContext
from app.engine.scanners.email_security_scanner import EmailSecurityScanner


class _TXT:
    def __init__(self, value): self.strings = [value.encode()]


class _ChunkedTXT:
    """A TXT record split across multiple DNS strings, as real name
    servers do for any record over 255 bytes (common for domains with
    many SPF includes: Google Workspace + SendGrid + Salesforce, etc.).
    """
    def __init__(self, chunks): self.strings = [c.encode() for c in chunks]


class _Resolver:
    def __init__(self, records, errors=None):
        self.records = records; self.errors = errors or {}; self.timeout = None; self.lifetime = None
    async def resolve(self, name, record_type):
        if name in self.errors: raise self.errors[name]
        if name not in self.records:
            import dns.resolver
            raise dns.resolver.NXDOMAIN()
        return [_TXT(value) for value in self.records[name]]


def _configure(monkeypatch, records, errors=None):
    import app.engine.scanners.email_security_scanner as mod
    monkeypatch.setattr(mod.dns.asyncresolver, "Resolver", lambda: _Resolver(records, errors))
    monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)


def _context():
    return ScanContext(target_value="example.com", target_type="domain", resolved_ip="93.184.216.34")


class TestEmailSecurityScanner:
    def test_psl_domain_extraction_handles_multi_label_suffix(self, monkeypatch):
        import app.engine.scanners.email_security_scanner as mod

        class _Extractor:
            def __call__(self, hostname):
                assert hostname == "www.example.co.uk"
                from types import SimpleNamespace
                return SimpleNamespace(domain="example", suffix="co.uk")

        monkeypatch.setattr(mod, "_PSL_EXTRACTOR", _Extractor())
        assert mod._email_policy_domain("www.example.co.uk") == "example.co.uk"

    @pytest.mark.asyncio
    async def test_missing_policies_are_low_configuration_findings(self, monkeypatch):
        _configure(monkeypatch, {})
        result = await EmailSecurityScanner().run(_context())
        findings = {finding.category: finding for finding in result.findings}
        assert findings["missing_spf_record"].severity == "low"
        assert findings["missing_dmarc_record"].severity == "low"
        assert all(f.finding_type == "configuration" for f in findings.values())

    @pytest.mark.asyncio
    async def test_dns_timeout_does_not_become_missing_policy(self, monkeypatch):
        import dns.exception
        errors = {
            "example.com": dns.exception.Timeout(),
            "_dmarc.example.com": dns.exception.Timeout(),
        }
        _configure(monkeypatch, {}, errors)
        result = await EmailSecurityScanner().run(_context())
        assert not any(f.category in {"missing_spf_record", "missing_dmarc_record"} for f in result.findings)
        assert result.raw_data["spf_query_status"] == "lookup_error"
        assert result.raw_data["dmarc_query_status"] == "lookup_error"

    @pytest.mark.asyncio
    async def test_multiple_spf_records_are_invalid(self, monkeypatch):
        _configure(monkeypatch, {
            "example.com": ["v=spf1 -all", "v=spf1 include:mail.example.com -all"],
            "_dmarc.example.com": ["v=DMARC1; p=reject"],
        })
        result = await EmailSecurityScanner().run(_context())
        assert any(f.category == "multiple_spf_records" for f in result.findings)

    @pytest.mark.asyncio
    async def test_plus_all_is_confirmed_configuration_error(self, monkeypatch):
        _configure(monkeypatch, {
            "example.com": ["v=spf1 include:mail.example.com +all"],
            "_dmarc.example.com": ["v=DMARC1; p=reject"],
        })
        result = await EmailSecurityScanner().run(_context())
        finding = next(f for f in result.findings if f.category == "permissive_spf_record")
        assert finding.severity == "high"
        assert finding.verification_status == "confirmed"

    @pytest.mark.asyncio
    async def test_dmarc_none_is_informational_rollout_observation(self, monkeypatch):
        _configure(monkeypatch, {
            "example.com": ["v=spf1 -all"],
            "_dmarc.example.com": ["v=DMARC1; p=none; rua=mailto:test@example.com"],
        })
        result = await EmailSecurityScanner().run(_context())
        finding = next(f for f in result.findings if f.category == "weak_dmarc_policy")
        assert finding.severity == "info"

    @pytest.mark.asyncio
    async def test_no_guessed_dkim_selector_creates_missing_finding(self, monkeypatch):
        _configure(monkeypatch, {
            "example.com": ["v=spf1 -all"],
            "_dmarc.example.com": ["v=DMARC1; p=reject"],
        })
        result = await EmailSecurityScanner().run(_context())
        assert not any("dkim" in f.category for f in result.findings)

    @pytest.mark.asyncio
    async def test_strict_valid_policies_have_no_findings(self, monkeypatch):
        _configure(monkeypatch, {
            "example.com": ["v=spf1 -all"],
            "_dmarc.example.com": ["v=DMARC1; p=reject"],
        })
        result = await EmailSecurityScanner().run(_context())
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_spf_record_split_across_multiple_txt_chunks_is_reassembled(self, monkeypatch):
        """DNS TXT strings over 255 bytes are split into multiple chunks
        by the nameserver. A long SPF record with several includes is a
        very common real-world shape. If the scanner only read the first
        chunk (a classic parsing bug), the terminating qualifier (here
        '-all', in the second chunk) would be lost, and the record would
        be misread as having no 'all' mechanism at all."""
        import app.engine.scanners.email_security_scanner as mod

        chunks = [
            "v=spf1 include:_spf.google.com include:sendgrid.net "
            "include:mailgun.org include:spf.protection.outlook.com "
            "include:_spf.salesforce.com include:servers.mcsv.net ",
            "-all",
        ]

        class _Resolver:
            async def resolve(self, name, record_type):
                if name == "example.com":
                    return [_ChunkedTXT(chunks)]
                if name == "_dmarc.example.com":
                    return [_TXT("v=DMARC1; p=reject")]
                import dns.resolver
                raise dns.resolver.NXDOMAIN()

        monkeypatch.setattr(mod.dns.asyncresolver, "Resolver", lambda: _Resolver())
        monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)

        result = await EmailSecurityScanner().run(_context())

        assert result.raw_data["spf_query_status"] == "present"
        assert result.raw_data["spf_records"][0].endswith("-all")
        assert not any(f.category == "missing_spf_record" for f in result.findings)
        assert not any(f.category == "permissive_spf_record" for f in result.findings)
