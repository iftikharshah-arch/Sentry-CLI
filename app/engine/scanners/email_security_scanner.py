"""Evidence-based SPF, DMARC, and informational DKIM checks."""

from __future__ import annotations

from dataclasses import dataclass

import dns.asyncresolver
import dns.exception
import dns.resolver

try:  # Dependency is optional at import time for older packaged installs.
    import tldextract
except ImportError:  # pragma: no cover - exercised only by incomplete installs
    tldextract = None

from app.engine.scanners.base import FindingCandidate, FindingLocation, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.security.target_validation import revalidate_before_connect


_COMMON_DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "dkim", "mail", "k1", "s1"]
_PSL_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=()) if tldextract is not None else None


@dataclass(frozen=True)
class TXTQueryResult:
    name: str
    status: str  # present | no_record | lookup_error
    records: list[str]
    error_type: str | None = None


async def _resolve_txt(resolver: "dns.asyncresolver.Resolver", name: str) -> TXTQueryResult:
    try:
        answer = await resolver.resolve(name, "TXT")
        records = [
            "".join(part.decode(errors="replace") if isinstance(part, bytes) else str(part) for part in record.strings)
            for record in answer
        ]
        return TXTQueryResult(name, "present" if records else "no_record", records)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return TXTQueryResult(name, "no_record", [])
    except (dns.exception.Timeout, dns.resolver.NoNameservers) as exc:
        return TXTQueryResult(name, "lookup_error", [], type(exc).__name__)
    except Exception as exc:
        # Unknown resolver failures are not absence evidence.
        return TXTQueryResult(name, "lookup_error", [], type(exc).__name__)


def _tag_value(record: str, tag: str) -> str | None:
    for part in record.split(";"):
        key, separator, value = part.strip().partition("=")
        if separator and key.strip().lower() == tag.lower():
            return value.strip().lower()
    return None


def _email_policy_domain(hostname: str) -> str | None:
    """Conservatively map an apex or conventional www host to mail policy.

    A full registrable-domain calculation needs a maintained Public Suffix
    List. Until one is intentionally introduced, arbitrary subdomains are
    suppressed rather than guessed.
    """
    normalized = hostname.rstrip(".").lower()
    if _PSL_EXTRACTOR is not None:
        extracted = _PSL_EXTRACTOR(normalized)
        if extracted.domain and extracted.suffix:
            return f"{extracted.domain}.{extracted.suffix}".lower()

    # Fail closed for arbitrary subdomains if a package installation is
    # incomplete. This fallback exists only to preserve safe behavior while
    # making the dependency issue visible in output.
    labels = normalized.split(".")
    if len(labels) == 2:
        return ".".join(labels)
    if len(labels) >= 3 and labels[0] == "www":
        return ".".join(labels[1:])
    return None


def _finding(category: str, title: str, description: str, severity: str, evidence: str, method: str, dns_name: str):
    informational = severity == "info"
    return FindingCandidate(
        category=category,
        title=title,
        description=description,
        severity=severity,
        evidence=evidence,
        confidence="low" if informational else "high",
        verification_status="informational" if informational else "confirmed",
        finding_type="informational" if informational else "configuration",
        manual_verification_required=False,
        detection_method=method,
        root_cause_key=f"email_security_scanner:{category}",
        lifecycle="observation" if informational else "likely",
        rule_id=f"VULNSCAN-DNS-{category.upper()}",
        rule_version="1",
        location=FindingLocation(kind="dns", value=dns_name),
    )


class EmailSecurityScanner(ScannerModule):
    name = "email_security_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)
        if context.target_type == "ip":
            return ModuleResult(
                module_name=self.name,
                status=ModuleStatus.SUCCESS,
                raw_data={"note": "IP targets do not have domain-scoped email policy records."},
                summary="IP target; email policy checks not applicable.",
            )

        requested_host = context.target_value.rstrip(".").lower()
        domain = _email_policy_domain(requested_host)
        if domain is None:
            return ModuleResult(
                module_name=self.name,
                status=ModuleStatus.SUCCESS,
                raw_data={"checked": False, "requested_host": requested_host,
                          "note": "Mail-policy domain cannot be determined safely for this subdomain."},
                summary="Email policy checks not applicable to this subdomain without registrable-domain evidence.",
            )
        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 5

        domain_txt = await _resolve_txt(resolver, domain)
        dmarc_txt = await _resolve_txt(resolver, f"_dmarc.{domain}")
        spf_records = [record for record in domain_txt.records if record.strip().lower().startswith("v=spf1")]
        dmarc_records = [record for record in dmarc_txt.records if record.strip().lower().startswith("v=dmarc1")]

        if context.report_detail:
            await context.report_detail(f"SPF: {'found' if spf_records else 'not found'} for {domain}")
            await context.report_detail(f"DMARC: {'found' if dmarc_records else 'not found'} for {domain}")

        dkim_queries = {}
        dkim_found = {}
        for selector in _COMMON_DKIM_SELECTORS:
            result = await _resolve_txt(resolver, f"{selector}._domainkey.{domain}")
            dkim_queries[selector] = result.status
            valid = [record for record in result.records if record.strip().lower().startswith("v=dkim1")]
            if valid:
                dkim_found[selector] = valid[0][:200]
                if context.report_detail:
                    await context.report_detail(f"DKIM selector confirmed: {selector}._domainkey.{domain}")

        findings: list[FindingCandidate] = []

        if domain_txt.status == "no_record" or (domain_txt.status == "present" and not spf_records):
            findings.append(_finding(
                "missing_spf_record",
                "SPF policy not published",
                f"No v=spf1 TXT policy was found for {domain}. This is an email-authentication configuration gap; actual spoofing acceptance depends on recipient policy and DMARC alignment.",
                "low",
                f"TXT {domain} -> DNS status={domain_txt.status}; SPF record count=0",
                "DNS TXT lookup for the exact SPF policy location", domain,
            ))
        elif len(spf_records) > 1:
            findings.append(_finding(
                "multiple_spf_records",
                "Multiple SPF records published",
                "Multiple v=spf1 records cause SPF PermError and should be consolidated into one policy.",
                "medium",
                f"TXT {domain} -> {len(spf_records)} SPF records",
                "DNS TXT lookup and SPF record cardinality validation", domain,
            ))
        elif spf_records:
            mechanisms = spf_records[0].lower().split()
            if "+all" in mechanisms or "all" in mechanisms:
                findings.append(_finding(
                    "permissive_spf_record",
                    "SPF explicitly authorizes all senders",
                    "The SPF policy contains +all (or unqualified all), authorizing every sender instead of restricting mail sources.",
                    "high",
                    f"TXT {domain} -> SPF mechanism '+all/all' present",
                "DNS TXT lookup and SPF mechanism parsing", domain,
                ))

        if dmarc_txt.status == "no_record" or (dmarc_txt.status == "present" and not dmarc_records):
            findings.append(_finding(
                "missing_dmarc_record",
                "DMARC policy not published",
                f"No v=DMARC1 policy was found at _dmarc.{domain}. This is a configuration gap, not proof that spoofed messages will be accepted by every recipient.",
                "low",
                f"TXT _dmarc.{domain} -> DNS status={dmarc_txt.status}; DMARC record count=0",
                "DNS TXT lookup for the exact DMARC policy location", f"_dmarc.{domain}",
            ))
        elif len(dmarc_records) > 1:
            findings.append(_finding(
                "multiple_dmarc_records",
                "Multiple DMARC records published",
                "Multiple DMARC policy records are invalid and can prevent consistent policy evaluation.",
                "medium",
                f"TXT _dmarc.{domain} -> {len(dmarc_records)} DMARC records",
                "DNS TXT lookup and DMARC record cardinality validation", f"_dmarc.{domain}",
            ))
        elif dmarc_records:
            policy = _tag_value(dmarc_records[0], "p")
            if policy == "none":
                findings.append(_finding(
                    "weak_dmarc_policy",
                    "DMARC is monitoring-only",
                    "The DMARC policy is p=none. This can be intentional during rollout; it requests reporting without quarantine or rejection.",
                    "info",
                    f"TXT _dmarc.{domain} -> p=none",
                    "DNS TXT lookup and DMARC tag parsing", f"_dmarc.{domain}",
                ))
            elif policy not in {"quarantine", "reject"}:
                findings.append(_finding(
                    "invalid_dmarc_policy",
                    "DMARC policy tag missing or invalid",
                    "A DMARC record exists but its required p tag is absent or unsupported.",
                    "medium",
                    f"TXT _dmarc.{domain} -> parsed p={policy!r}",
                    "DNS TXT lookup and DMARC tag validation", f"_dmarc.{domain}",
                ))

        lookup_errors = {
            "spf": domain_txt.error_type if domain_txt.status == "lookup_error" else None,
            "dmarc": dmarc_txt.error_type if dmarc_txt.status == "lookup_error" else None,
        }
        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "spf_query_status": domain_txt.status,
                "requested_host": requested_host,
                "policy_domain": domain,
                "spf_records": spf_records,
                "dmarc_query_status": dmarc_txt.status,
                "dmarc_records": dmarc_records,
                "dkim_selectors_checked": _COMMON_DKIM_SELECTORS,
                "dkim_selector_query_status": dkim_queries,
                "dkim_selectors_found": dkim_found,
                "lookup_errors": lookup_errors,
                "finding_class": "configuration",
            },
            summary=(
                f"SPF lookup {domain_txt.status} ({len(spf_records)} policy record(s)); "
                f"DMARC lookup {dmarc_txt.status} ({len(dmarc_records)} policy record(s)); "
                f"DKIM observed on {len(dkim_found)} of {len(_COMMON_DKIM_SELECTORS)} sampled selectors."
            ),
            findings=findings,
        )
