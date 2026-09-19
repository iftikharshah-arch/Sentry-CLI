"""
Scanner registry -- SCAN_MANAGER.md §6, §10.

MODULE_EXECUTION_ORDER is "an ordered array in configuration, not
hardcoded branching logic" per §10, so adding a module later is
additive here.

All 13 modules (§6's 13-item list, with security_header_scanner
implemented as a distinct module -- see that module's docstring for
the ADR note), PLUS 3 modules added by Claude 5 / Vulnerability
Research (open_redirect_scanner, email_security_scanner,
api_security_scanner -- see each module's own docstring for scope and
rationale) = 16 modules, PLUS 7 modules added by the parallel
vulnerability-scanner-expansion pass (csrf_scanner, ssrf_scanner,
idor_scanner, command_injection_scanner, xxe_scanner, ssti_scanner,
insecure_deserialization_scanner -- see INTEGRATION_REPORT.md and each
module's own docstring/HANDOFF for scope and review notes) = 23
modules total, are registered below.

CVE-technology-matching (the 8th assignment in that expansion pass) is
deliberately NOT a ScannerModule here -- it's an orchestrator-level
enrichment step (app/services/cve_intelligence/) invoked after
technology_scanner/service_scanner complete, not a plugin module. See
HANDOFF_cve_matching.md.

The 7 new modules are appended at the END of MODULE_EXECUTION_ORDER,
after api_security_scanner, rather than interleaved near topically-
related existing entries. This is deliberate for two reasons: (1)
orchestrator.py enumerates this list generically (no code depends on a
specific module being at a specific index), so appending is the change
with the smallest blast radius -- it cannot alter the order or index
of any existing module; (2) every one of the 7 new modules that reuses
context.prior_results depends on directory_scanner, sensitive_file_scanner,
robots_scanner, and/or api_security_scanner -- all of which are earlier
in this list, with api_security_scanner last among them -- so appending
after api_security_scanner is also a correctness requirement, not just
convention.

Order among the 7 new modules matches their original assignment order
(CSRF, SSRF, IDOR, Command Injection, XXE, SSTI, Insecure
Deserialization); none of the 7 depends on another's output via
prior_results, so no further ordering constraint applies between them.

Round 4 appends cve_correlation_scanner last because it consumes the
versioned fingerprints produced by technology_scanner and service_scanner.
"""

from app.engine.scanners.api_security_scanner import APISecurityScanner
from app.engine.scanners.backup_exposure_scanner import BackupExposureScanner
from app.engine.scanners.base import ScannerModule
from app.engine.scanners.command_injection_scanner import CommandInjectionScanner
from app.engine.scanners.cve_correlation_scanner import CVECorrelationScanner
from app.engine.scanners.csrf_scanner import CSRFScanner
from app.engine.scanners.crawler_scanner import CrawlerScanner
from app.engine.scanners.default_credential_scanner import DefaultCredentialScanner
from app.engine.scanners.directory_scanner import DirectoryScanner
from app.engine.scanners.dns_scanner import DNSScanner
from app.engine.scanners.dns_zone_transfer_scanner import DnsZoneTransferScanner
from app.engine.scanners.email_security_scanner import EmailSecurityScanner
from app.engine.scanners.exposed_service_scanner import ExposedServiceScanner
from app.engine.scanners.file_upload_scanner import FileUploadScanner
from app.engine.scanners.ftp_scanner import FTPScanner
from app.engine.scanners.graphql_scanner import GraphQLScanner
from app.engine.scanners.header_scanner import HeaderScanner
from app.engine.scanners.http_method_scanner import HTTPMethodScanner
from app.engine.scanners.idor_scanner import IDORScanner
from app.engine.scanners.insecure_deserialization_scanner import InsecureDeserializationScanner
from app.engine.scanners.open_redirect_scanner import OpenRedirectScanner
from app.engine.scanners.port_scanner import PortScanner
from app.engine.scanners.robots_scanner import RobotsScanner
from app.engine.scanners.security_header_scanner import SecurityHeaderScanner
from app.engine.scanners.session_security_scanner import SessionSecurityScanner
from app.engine.scanners.sensitive_file_scanner import SensitiveFileScanner
from app.engine.scanners.service_scanner import ServiceScanner
from app.engine.scanners.sqli_scanner import SQLiScanner
from app.engine.scanners.ssrf_scanner import SSRFScanner
from app.engine.scanners.ssti_scanner import SSTIScanner
from app.engine.scanners.smtp_relay_scanner import SmtpRelayScanner
from app.engine.scanners.technology_scanner import TechnologyScanner
from app.engine.scanners.tls_scanner import TLSScanner
from app.engine.scanners.xss_scanner import XSSScanner
from app.engine.scanners.xxe_scanner import XXEScanner

MODULE_EXECUTION_ORDER: list[str] = [
    "dns_scanner",
    "port_scanner",
    "service_scanner",
    "technology_scanner",
    "header_scanner",
    "security_header_scanner",
    "tls_scanner",
    "robots_scanner",
    "directory_scanner",
    "sensitive_file_scanner",
    "crawler_scanner",
    "sqli_scanner",
    "xss_scanner",
    "http_method_scanner",
    "open_redirect_scanner",
    "email_security_scanner",
    "api_security_scanner",
    "csrf_scanner",
    "ssrf_scanner",
    "idor_scanner",
    "command_injection_scanner",
    "xxe_scanner",
    "ssti_scanner",
    "insecure_deserialization_scanner",
    "dns_zone_transfer_scanner",
    "exposed_service_scanner",
    "backup_exposure_scanner",
    "smtp_relay_scanner",
    "default_credential_scanner",
    "file_upload_scanner",
    "session_security_scanner",
    "ftp_scanner",
    "graphql_scanner",
    "cve_correlation_scanner",
]

REGISTRY: dict[str, ScannerModule] = {
    "dns_scanner": DNSScanner(),
    "port_scanner": PortScanner(),
    "service_scanner": ServiceScanner(),
    "technology_scanner": TechnologyScanner(),
    "header_scanner": HeaderScanner(),
    "security_header_scanner": SecurityHeaderScanner(),
    "tls_scanner": TLSScanner(),
    "robots_scanner": RobotsScanner(),
    "directory_scanner": DirectoryScanner(),
    "sensitive_file_scanner": SensitiveFileScanner(),
    "sqli_scanner": SQLiScanner(),
    "xss_scanner": XSSScanner(),
    "http_method_scanner": HTTPMethodScanner(),
    "open_redirect_scanner": OpenRedirectScanner(),
    "email_security_scanner": EmailSecurityScanner(),
    "api_security_scanner": APISecurityScanner(),
    "csrf_scanner": CSRFScanner(),
    "ssrf_scanner": SSRFScanner(),
    "idor_scanner": IDORScanner(),
    "command_injection_scanner": CommandInjectionScanner(),
    "xxe_scanner": XXEScanner(),
    "ssti_scanner": SSTIScanner(),
    "insecure_deserialization_scanner": InsecureDeserializationScanner(),
    "crawler_scanner": CrawlerScanner(),
    "dns_zone_transfer_scanner": DnsZoneTransferScanner(),
    "exposed_service_scanner": ExposedServiceScanner(),
    "backup_exposure_scanner": BackupExposureScanner(),
    "smtp_relay_scanner": SmtpRelayScanner(),
    "default_credential_scanner": DefaultCredentialScanner(),
    "file_upload_scanner": FileUploadScanner(),
    "session_security_scanner": SessionSecurityScanner(),
    "ftp_scanner": FTPScanner(),
    "graphql_scanner": GraphQLScanner(),
    "cve_correlation_scanner": CVECorrelationScanner(),
}
